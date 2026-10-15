from __future__ import annotations
import logging
import json
import os
import queue
import threading
import time
from dataclasses import asdict
from datetime import datetime
from .collector import Collector
from .detection import Detector
from .intel import Reputation
from .storage import Store
from .windows import (SysmonReader, attribute_sysmon_direction, sysmon_connection,
                      sysmon_direction, is_local_path)
from .model import Indicator, score

log = logging.getLogger("sentinel")


class Engine:
    def __init__(self, config, directory, publish):
        self.config, self.directory, self.publish = config, directory, publish
        self.stop_event = threading.Event()
        self.refresh_event = threading.Event()
        self.pause_event = threading.Event()
        self.enrichments = queue.Queue(maxsize=256)
        self.metadata_requests = queue.Queue(maxsize=256)
        self.sysmon_queue = queue.Queue(maxsize=2048)
        self.thread = None
        self.sysmon_thread = None
        self.metadata_thread = None
        self.lifecycle_lock = threading.Lock()
        self.metrics_lock = threading.Lock()
        self.metrics = {"snapshot_cycles": 0, "snapshot_failures": 0,
                        "processes_seen": 0, "connections_seen": 0,
                        "sysmon_events_received": 0, "sysmon_events_enqueued": 0,
                        "sysmon_events_dropped": 0, "sysmon_events_processed": 0,
                        "metadata_jobs_dropped": 0, "metadata_results_dropped": 0}
        self.last_snapshot_at = None
        self.started = False
        self.worker_restarts = {"collector": 0, "process-metadata": 0, "sysmon": 0}
        self.worker_retry_after = {}

    def metric_add(self, name, value=1):
        with self.metrics_lock:
            self.metrics[name] += value

    def health_snapshot(self):
        with self.metrics_lock:
            health = dict(self.metrics)
            health["last_snapshot_at"] = self.last_snapshot_at
        health.update({"sysmon_queue_depth": self.sysmon_queue.qsize(),
                       "sysmon_queue_capacity": self.sysmon_queue.maxsize,
                       "metadata_queue_depth": self.metadata_requests.qsize(),
                       "metadata_queue_capacity": self.metadata_requests.maxsize,
                       "worker_restarts": dict(self.worker_restarts)})
        return health

    def start(self):
        with self.lifecycle_lock:
            self.started = True
        return self.ensure_workers(initial=True)

    def ensure_workers(self, initial=False):
        """Start missing workers; unexpected exits retry with bounded exponential backoff."""
        targets = [("collector", self.run)]
        if self.config.sysmon_enabled:
            targets.append(("sysmon", self.sysmon_loop))
        targets.append(("process-metadata", self.metadata_loop))
        restarted = []
        now = time.monotonic()
        with self.lifecycle_lock:
            if not self.started or self.stop_event.is_set():
                return restarted
            for name, target in targets:
                thread = getattr(self, self._thread_attribute(name))
                if thread and thread.is_alive():
                    continue
                if thread and not initial:
                    retry_at = self.worker_retry_after.get(name, 0)
                    if now < retry_at:
                        continue
                    attempt = self.worker_restarts[name] + 1
                    self.worker_restarts[name] = attempt
                    delay = min(60, 2 ** min(attempt - 1, 6))
                    self.worker_retry_after[name] = now + delay
                    log.warning("worker_restarting", extra={"worker": name, "attempt": attempt, "retry_delay_s": delay})
                    restarted.append(name)
                thread = threading.Thread(target=target, name=name, daemon=True)
                setattr(self, self._thread_attribute(name), thread)
                thread.start()
        return restarted

    @staticmethod
    def _thread_attribute(name):
        return {"collector": "thread", "sysmon": "sysmon_thread",
                "process-metadata": "metadata_thread"}[name]

    def stop(self):
        self.stop_event.set()
        self.refresh_event.set()

    def request_refresh(self):
        """Wake the existing collector thread; never enumerate sockets on the UI thread."""
        self.refresh_event.set()

    def set_paused(self, paused):
        if paused:
            self.pause_event.set()
            # Interrupt a long polling wait so the worker can enter the paused state now.
            self.refresh_event.set()
        else:
            self.pause_event.clear()
            self.refresh_event.set()
        log.info("monitoring_paused" if paused else "monitoring_resumed")

    def metadata_loop(self):
        """Hash and verify a bounded number of newly observed executables off the UI/collector thread."""
        from .windows import inspect_file
        while not self.stop_event.is_set():
            if self.pause_event.is_set():
                self.stop_event.wait(0.25)
                continue
            try:
                process_key, file_key, path = self.metadata_requests.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                result = inspect_file(path, max_size=256 * 1024**2)
                result["metadata_status"] = "complete" if result.get("sha256") and not result.get("signature_gap") else "partial"
            except Exception as exc:
                result = {"path": path, "sha256": "", "signature": "unavailable",
                          "signer": "", "metadata_status": "unavailable",
                          "signature_gap": type(exc).__name__}
            try:
                self.enrichments.put((process_key, result, file_key), timeout=0.5)
            except queue.Full:
                self.metric_add("metadata_results_dropped")
                continue

    def sysmon_loop(self):
        reader = SysmonReader()
        while not self.stop_event.is_set():
            if self.pause_event.is_set():
                self.stop_event.wait(0.25)
                continue
            try:
                events = reader.poll()
                for event in events:
                    if "health" not in event:
                        self.metric_add("sysmon_events_received")
                    try:
                        self.sysmon_queue.put_nowait(event)
                        if "health" not in event:
                            self.metric_add("sysmon_events_enqueued")
                    except queue.Full:
                        if "health" not in event:
                            self.metric_add("sysmon_events_dropped")
                try:
                    self.sysmon_queue.put_nowait({"health": "Sysmon channel readable; completeness depends on Sysmon configuration."})
                except queue.Full:
                    pass
            except Exception as exc:
                try:
                    self.sysmon_queue.put_nowait({"health": "Sysmon gap: " + type(exc).__name__ + "; unavailable, denied, backlog overflow, or log reset. Restart after resolving source."})
                except queue.Full:
                    pass
            # Keep pause/resume responsive even though Sysmon is polled less often.
            for _ in range(50):
                if self.stop_event.is_set() or self.pause_event.is_set():
                    break
                self.stop_event.wait(0.1)

    def run(self):
        db = None
        try:
            db = Store(self.directory / "sentinel.db")
            detector = Detector(self.config)
            collector = Collector()
            intel = Reputation(db, self.config, self.directory)
            previous = {}
            flow_directions = {}
            known = set()
            metadata = {}
            file_metadata = {}
            metadata_attempted = set()
            # Reuse only retained metadata whose exact file identity still matches.
            for row in db.db.execute("SELECT payload FROM events WHERE kind='process_file_metadata' ORDER BY id DESC LIMIT 4096"):
                try:
                    saved = json.loads(row['payload'])
                    identity = saved.get('file_identity', {})
                    path = saved.get('path', '')
                    if not path or not identity or not is_local_path(path):
                        continue
                    stat = os.stat(path)
                    file_key = (os.path.normcase(os.path.abspath(path)), stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
                    if (identity.get('device'), identity.get('file_id'), identity.get('size'), identity.get('modified_ns')) == file_key[1:]:
                        file_metadata.setdefault(file_key, saved)
                except (OSError, ValueError, TypeError, KeyError):
                    continue
            last_prune = 0
            sysmon_health = "Sysmon disabled; DNS query telemetry unavailable."
            pause_published = False
            while not self.stop_event.is_set():
                if self.pause_event.is_set():
                    if not pause_published:
                        self.publish({"paused": True, "time": time.time(),
                                      "monitoring_status": "paused", "gaps": ["Collection paused by user."],
                                      "health": self.health_snapshot()})
                        pause_published = True
                    self.stop_event.wait(0.25)
                    continue
                pause_published = False
                tick = time.monotonic()
                try:
                    processes, connections, gaps = collector.snapshot()
                    now = time.time()
                    self.metric_add("snapshot_cycles")
                    self.metric_add("processes_seen", len(processes))
                    self.metric_add("connections_seen", len(connections))
                    with self.metrics_lock:
                        self.last_snapshot_at = now
                    pmap = {p.key: p for p in processes}
                    for c in connections:
                        cached_direction = flow_directions.get(c.key)
                        if cached_direction and now-cached_direction[1] <= 300:
                            c.direction, c.direction_source = cached_direction[0], "sysmon_event3_recent_match"
                    while not self.enrichments.empty():
                        item = self.enrichments.get_nowait()
                        pk, result = item[0], item[1]
                        metadata[pk] = result
                        if len(item) > 2 and item[2] is not None:
                            file_key = item[2]
                            file_metadata[file_key] = result
                            db.event("process_file_metadata", result, pk, now)
                    if len(file_metadata) > 8192:
                        file_metadata = dict(list(file_metadata.items())[-4096:])
                    metadata = {pk: v for pk, v in metadata.items() if pk in pmap}
                    for p in processes:
                        details = None
                        if p.path:
                            try:
                                if not is_local_path(p.path):
                                    raise ValueError("Network or unsupported executable path")
                                stat = os.stat(p.path)
                                p.file_size = stat.st_size
                                p.file_created = stat.st_ctime
                                p.file_modified = stat.st_mtime
                                if p.metadata_status == "not_collected":
                                    p.metadata_status = "stat_only"
                                file_key = (os.path.normcase(os.path.abspath(p.path)), stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
                                details = file_metadata.get(file_key)
                                if details is None:
                                    manual = metadata.get(p.key)
                                    image = os.path.normcase(os.path.abspath(manual.get("path", ""))) if manual else ""
                                    identity = manual.get("file_identity", {}) if manual else {}
                                    if image == file_key[0] and (identity.get("device"), identity.get("file_id"), identity.get("size"), identity.get("modified_ns")) == file_key[1:]:
                                        details = manual
                                if file_key not in metadata_attempted and file_key not in file_metadata:
                                    try:
                                        self.metadata_requests.put_nowait((p.key, file_key, p.path))
                                        metadata_attempted.add(file_key)
                                    except queue.Full:
                                        self.metric_add("metadata_jobs_dropped")
                            except (OSError, ValueError):
                                gap = "Executable metadata unavailable (file missing or access denied)"
                                if gap not in p.gaps: p.gaps.append(gap)
                        else:
                            details = metadata.get(p.key)
                        if len(metadata_attempted) > 8192:
                            metadata_attempted = set(list(metadata_attempted)[-4096:])
                        if details:
                            p.signature = details.get("signature", p.signature)
                            p.signer = details.get("signer", p.signer)
                            p.sha256 = details.get("sha256", p.sha256)
                            p.file_size = details.get("size", p.file_size)
                            p.file_created = details.get("created", p.file_created)
                            p.file_modified = details.get("modified", p.file_modified)
                            p.metadata_status = details.get("metadata_status", "complete" if p.sha256 else "partial")
                            if details.get("signature_gap"):
                                gap = "Executable signature verification unavailable: " + str(details["signature_gap"])
                                if gap not in p.gaps: p.gaps.append(gap)
                        if p.key not in known:
                            db.event("process_first_observed", asdict(p), p.key, now)
                    known = set(pmap)
                    current = {}
                    for c in connections:
                        first = previous.get(c.key, now)
                        current[c.key] = first
                        if c.key not in previous:
                            db.event("flow_first_observed", asdict(c), c.process.key, now)
                            detector.observe(c)
                    for key, first in previous.items():
                        if key not in current:
                            db.event("flow_no_longer_observed", {"socket_key": key,
                                "first_observed": first, "last_snapshot_time": now-self.config.poll_seconds,
                                "observed_duration_lower_bound_s": max(0, now-self.config.poll_seconds-first)}, key[0], now)
                    previous = current
                    dns = []
                    while not self.sysmon_queue.empty():
                        event = self.sysmon_queue.get_nowait()
                        if "health" in event:
                            sysmon_health = event["health"]
                            continue
                        self.metric_add("sysmon_events_processed")
                        fields = event.get("fields", {})
                        if not isinstance(fields, dict):
                            sysmon_health = "Sysmon event skipped: malformed fields."
                            continue
                        # ProcessGuid is preserved for investigation, but do not guess start times from PID.
                        pid = fields.get("ProcessId", "")
                        matching = next((p for p in processes if str(p.pid) == pid), None)
                        try:
                            stamp = datetime.fromisoformat(str(event.get("time", "")).replace("Z", "+00:00")).timestamp()
                        except (ValueError, TypeError, OverflowError):
                            sysmon_health = "Sysmon event skipped: invalid timestamp."
                            continue
                        pk = "guid:"+fields.get("ProcessGuid", "unknown")
                        if matching and matching.started is not None and matching.started <= stamp <= now+5 and fields.get("Image", "").casefold() == matching.path.casefold():
                            pk = matching.key
                        # Do not persist command lines / credentials from Sysmon event 1.
                        keep = {k:v for k,v in fields.items() if k in {"ProcessId", "ProcessGuid", "Image", "ParentImage", "ParentProcessGuid", "QueryName", "QueryResults", "QueryStatus", "DestinationIp", "DestinationPort", "SourceIp", "SourcePort", "Protocol", "Initiated", "UtcTime"}}
                        event["fields"] = keep
                        db.event("sysmon_"+str(event["event_id"]), event, pk, stamp)
                        if event["event_id"] == 22:
                            detector.observe_dns(pk, fields.get("QueryName", ""), stamp)
                            dns.append(event)
                        elif event["event_id"] == 3 and matching and pk == matching.key:
                            matched = attribute_sysmon_direction(connections, matching.key, fields, stamp,
                                                                 tolerance_seconds=min(300, max(15, self.config.poll_seconds * 5)))
                            direction = sysmon_direction(fields)
                            if matched and direction == "inbound":
                                detector.exclude_inbound_peer(matching.key, fields.get("SourceIp", ""))
                            if matched:
                                for socket in connections:
                                    if socket.direction_source == "sysmon_event3":
                                        flow_directions[socket.key] = (socket.direction, stamp)
                            observed_flow = sysmon_connection(fields, matching, stamp)
                            if observed_flow:
                                detector.observe(observed_flow)
                    flow_directions = {key: value for key, value in flow_directions.items()
                        if key in current and now-value[1] <= 300}
                    if len(flow_directions) > 8192:
                        flow_directions = dict(sorted(flow_directions.items(), key=lambda item: item[1][1])[-4096:])
                    detector.expire(now)
                    ranked = []
                    connection_risks = {}
                    notifications = []
                    for p in processes:
                        reps = []
                        for ip in detector.destinations.get(p.key, {}):
                            reps.append(intel.local(ip))
                            for source in ("virustotal", "abuseipdb"):
                                cached = db.cache_get(source, ip)
                                if cached:
                                    reps.append(cached)
                        result = detector.analyze(p, now, reps)
                        alert_change = db.alert(p, result, now)
                        if alert_change and alert_change.get("notify") and alert_change["level"] in {"High", "Critical"}:
                            notifications.append(alert_change)
                        ranked.append({"process": asdict(p), "process_key": p.key, **result})
                    for c in connections:
                        indicators = []
                        if c.remote_ip:
                            candidates = [intel.local(c.remote_ip)]
                            for source in ("virustotal", "abuseipdb"):
                                cached = db.cache_get(source, c.remote_ip)
                                if cached: candidates.append(cached)
                            for item in candidates:
                                if item.get("malicious") and not item.get("stale") and item.get("indicator") == c.remote_ip:
                                    indicators.append(Indicator("flagged_destination", "reputation", 40,
                                        "Destination matches an intelligence source; verify source age and shared-hosting context.",
                                        item.get("source", "local"), item,
                                        "external" if item.get("source") not in ("local", "blocklist") else "observed"))
                        connection_risks[c.key] = score(indicators)
                    if now-last_prune > 60:
                        db.prune(self.config.retention_days, self.config.max_rows)
                        last_prune = now
                    db.db.commit()
                    self.publish({"time": now, "processes": ranked,
                        "connections": [{**asdict(c), "first_observed": current[c.key],
                                          "observed_duration_s": max(0, now-current[c.key]),
                                          "connection_risk": connection_risks[c.key]} for c in connections],
                        "gaps": gaps+[sysmon_health], "dns": dns,
                        "notifications": notifications,
                        "monitoring_status": "active", "health": self.health_snapshot()})
                except Exception as exc:
                    self.metric_add("snapshot_failures")
                    log.error("collection_cycle_failed", extra={"error_type": type(exc).__name__})
                    self.publish({"error": "Collection cycle failed: "+type(exc).__name__,
                                  "health": self.health_snapshot()})
                self.refresh_event.wait(max(0.1, self.config.poll_seconds-(time.monotonic()-tick)))
                self.refresh_event.clear()
        except Exception as exc:
            self.publish({"error": str(exc) if isinstance(exc, RuntimeError) else "Collector startup failed: "+type(exc).__name__})
        finally:
            if db:
                db.close()

