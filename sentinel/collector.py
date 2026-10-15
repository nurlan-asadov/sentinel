from __future__ import annotations
import socket
import time
import psutil
from .model import Connection, Process


def read_process(proc) -> Process:
    pid = proc.pid
    values = {"pid": pid, "started": None}
    gaps = []
    for method, target in [("create_time", "started"), ("name", "name"), ("exe", "path"), ("ppid", "ppid")]:
        try:
            values[target] = getattr(proc, method)()
        except (psutil.Error, OSError):
            gaps.append(target + " unavailable (permission or exited process)")
    try:
        parent = psutil.Process(values["ppid"]) if values.get("ppid") else None
        if parent and values["started"] is not None and parent.create_time() <= values["started"]:
            values["parent"] = parent.name()
            try:
                values["parent_path"] = parent.exe() or ""
            except (psutil.Error, OSError):
                gaps.append("parent executable path unavailable")
    except (psutil.Error, OSError):
        gaps.append("parent unavailable")
    return Process(**values, gaps=gaps)


class Collector:
    def snapshot(self):
        processes = {}
        gaps = []
        for p in psutil.process_iter():
            try:
                item = read_process(p)
                processes[item.pid] = item
            except (psutil.Error, OSError):
                continue
        now = time.time()
        connections = []
        try:
            for c in psutil.net_connections(kind="inet"):
                process = processes.get(c.pid, Process(c.pid, None, gaps=["Process attribution unavailable"]))
                lip, lp = c.laddr if c.laddr else ("", 0)
                rip, rp = c.raddr if c.raddr else ("", 0)
                proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                connections.append(Connection(now, process, lip, lp, rip, rp, proto, c.status))
        except (psutil.Error, OSError) as exc:
            gaps.append("Connection snapshot unavailable: " + type(exc).__name__)
        gaps.extend(["Polling misses short-lived connections and DNS queries.",
                     "Polling cannot prove connection initiation direction; UDP usually has no remote endpoint.",
                     "Process metadata and socket snapshots are not atomic; attribution can race process exit/PID reuse."])
        return list(processes.values()), connections, gaps
