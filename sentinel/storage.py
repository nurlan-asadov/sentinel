from __future__ import annotations
import json
import sqlite3
import time
from pathlib import Path
from .model import fingerprint


class Store:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=10)
        self.db.row_factory = sqlite3.Row
        try:
            result = self.db.execute("PRAGMA quick_check").fetchone()[0]
            if result != "ok":
                raise sqlite3.DatabaseError("Integrity check failed")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript("""
              CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, time REAL, kind TEXT, process_key TEXT, payload TEXT);
              CREATE INDEX IF NOT EXISTS event_time ON events(time);
              CREATE INDEX IF NOT EXISTS event_kind_id ON events(kind,id);
              CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, time REAL, last_seen REAL, process_key TEXT, score INTEGER, level TEXT, status TEXT, payload TEXT);
              CREATE INDEX IF NOT EXISTS alert_time ON alerts(time);
              CREATE TABLE IF NOT EXISTS reputation(source TEXT, indicator TEXT, time REAL, expires REAL, payload TEXT, PRIMARY KEY(source,indicator));
              CREATE TABLE IF NOT EXISTS suppression(process_key TEXT PRIMARY KEY, expires REAL, reason TEXT);
              CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, time REAL, action TEXT, payload TEXT);
              CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
            """)
        except sqlite3.DatabaseError:
            self.db.close()
            # Do not discard forensic history automatically.
            raise RuntimeError(f"Database damaged: {path}. Close Sentinel, preserve DB/WAL/SHM, then move them aside to start fresh.")

    def close(self):
        self.db.commit()
        self.db.close()

    def event(self, kind, payload, pk="", stamp=None):
        self.db.execute("INSERT INTO events(time,kind,process_key,payload) VALUES(?,?,?,?)",
                        (time.time() if stamp is None else stamp, kind, pk, json.dumps(payload)))

    def alert(self, p, result, now):
        if result["score"] < 20:
            return None
        row = self.db.execute("SELECT expires FROM suppression WHERE process_key=?", (p.key,)).fetchone()
        if row and row[0] > now:
            return None
        from dataclasses import asdict
        uid = fingerprint(p.key, result)
        previous = self.db.execute("SELECT score,level FROM alerts WHERE id=?", (uid,)).fetchone()
        prior_for_process = self.db.execute(
            "SELECT level FROM alerts WHERE process_key=? ORDER BY score DESC,last_seen DESC LIMIT 1",
            (p.key,)).fetchone()
        payload = json.dumps({"process": asdict(p), **result})
        self.db.execute("""INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen,score=excluded.score,level=excluded.level,payload=excluded.payload""",
            (uid, now, now, p.key, result["score"], result["level"], "open", payload))
        created = previous is None
        rank = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
        escalated = bool((previous and rank.get(result["level"], 0) > rank.get(previous["level"], 0)) or
                         (prior_for_process and rank.get(result["level"], 0) > rank.get(prior_for_process["level"], 0)))
        if created or escalated:
            self.event("alert_escalated" if escalated else "alert_created",
                       {"id": uid, "score": result["score"], "level": result["level"],
                        "process": p.name, "pid": p.pid, "reason": result.get("indicators", [])},
                       p.key, now)
            return {"id": uid, "created": created, "escalated": escalated,
                    "notify": bool(escalated or (created and prior_for_process is None)),
                    "level": result["level"], "score": result["score"],
                    "process": p.name, "pid": p.pid,
                    "reason": result.get("indicators", [])}
        return None

    def set_status(self, uid, status):
        if status not in {"open", "acknowledged", "false_positive"}:
            raise ValueError("Invalid alert status")
        self.db.execute("UPDATE alerts SET status=? WHERE id=?", (status, uid))
        self.audit("alert_status", {"id": uid, "status": status})

    def suppress(self, pk, hours=24, reason="User suppression"):
        if not pk or not 1 <= hours <= 168:
            raise ValueError("Invalid suppression")
        self.db.execute("INSERT OR REPLACE INTO suppression VALUES(?,?,?)", (pk, time.time()+hours*3600, reason))
        self.audit("suppression", {"process_key": pk, "hours": hours, "reason": reason})

    def audit(self, action, payload):
        self.db.execute("INSERT INTO audit(time,action,payload) VALUES(?,?,?)", (time.time(), action, json.dumps(payload)))

    def cache_put(self, source, ip, payload, ttl=86400):
        now = time.time()
        self.db.execute("INSERT OR REPLACE INTO reputation VALUES(?,?,?,?,?)", (source, ip, now, now+ttl, json.dumps(payload)))

    def cache_get(self, source, ip):
        row = self.db.execute("SELECT * FROM reputation WHERE source=? AND indicator=?", (source, ip)).fetchone()
        if not row:
            return None
        try:
            data = json.loads(row["payload"])
            if not isinstance(data, dict):
                raise ValueError("Invalid cached payload")
            return {**data, "stale": row["expires"] <= time.time()}
        except (ValueError, TypeError):
            self.db.execute("DELETE FROM reputation WHERE source=? AND indicator=?", (source, ip))
            return None

    def rows(self, table, start=0, end=None, limit=2000):
        if table not in {"events", "alerts", "audit", "reputation", "suppression"}:
            raise ValueError("Invalid table")
        field = "expires" if table == "suppression" else "time"
        rows = self.db.execute(f"SELECT * FROM {table} WHERE {field}>=? AND {field}<=? ORDER BY {field} DESC LIMIT ?",
            (start, end if end is not None else time.time()+1, limit)).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            if "payload" in d:
                try:
                    d["payload"] = json.loads(d["payload"])
                except ValueError:
                    d["payload"] = {"error": "invalid stored JSON"}
            result.append(d)
        return result

    def prune(self, days, max_rows):
        floor = time.time()-days*86400
        for table in ("events", "alerts", "audit", "reputation"):
            self.db.execute(f"DELETE FROM {table} WHERE time<?", (floor,))
            self.db.execute(f"DELETE FROM {table} WHERE rowid NOT IN (SELECT rowid FROM {table} ORDER BY time DESC LIMIT ?)", (max_rows,))
        self.db.execute("DELETE FROM suppression WHERE expires<?", (time.time(),))
        self.db.commit()
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

