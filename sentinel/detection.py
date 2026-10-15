from __future__ import annotations
import statistics
from collections import defaultdict, deque
from pathlib import PureWindowsPath
from .model import Connection, Indicator, Process, public_ip, score


class Detector:
    MAX_STREAMS = 4096
    MAX_DESTINATIONS_PER_PROCESS = 4096
    def __init__(self, config):
        self.config = config
        self.callbacks = defaultdict(lambda: deque(maxlen=512))
        self.destinations = defaultdict(dict)
        self.dns = defaultdict(lambda: deque(maxlen=512))

    def expire(self, now):
        floor = now - self.config.window_seconds
        for key in list(self.callbacks):
            while self.callbacks[key] and self.callbacks[key][0] < floor:
                self.callbacks[key].popleft()
            if not self.callbacks[key]:
                del self.callbacks[key]
        for key in list(self.destinations):
            self.destinations[key] = {ip: t for ip, t in self.destinations[key].items() if t >= floor}
            if not self.destinations[key]:
                del self.destinations[key]
        for key in list(self.dns):
            while self.dns[key] and self.dns[key][0] < floor:
                self.dns[key].popleft()
            if not self.dns[key]:
                del self.dns[key]

    def observe(self, c: Connection):
        # Poll samples of an existing socket must never count as callbacks.
        # Only callers that established a NEW flow may invoke this method.
        if not c.remote_ip or c.process.started is None:
            return
        # Only a source that identifies initiation direction can feed outbound
        # cadence. A polling snapshot's unknown direction is not evidence.
        if c.direction == "inbound":
            return
        if c.process.key not in self.destinations and len(self.destinations) >= self.MAX_STREAMS:
            self.destinations.pop(next(iter(self.destinations)))
        targets = self.destinations[c.process.key]
        if c.remote_ip not in targets and len(targets) >= self.MAX_DESTINATIONS_PER_PROCESS:
            targets.pop(next(iter(targets)))
        targets[c.remote_ip] = c.time
        if c.direction != "outbound":
            return
        key = (c.process.key, c.remote_ip, c.remote_port, c.source)
        if key not in self.callbacks and len(self.callbacks) >= self.MAX_STREAMS:
            self.callbacks.pop(next(iter(self.callbacks)))
        queue = self.callbacks[key]
        if not queue or c.time > queue[-1]:
            queue.append(c.time)

    def observe_dns(self, process_key, domain, now):
        key = (process_key, domain.casefold().rstrip("."))
        if key not in self.dns and len(self.dns) >= self.MAX_STREAMS:
            self.dns.pop(next(iter(self.dns)))
        self.dns[key].append(now)

    def exclude_inbound_peer(self, process_key, ip):
        """Remove an initially unknown peer after a matching source proves it was inbound."""
        if any(key[0] == process_key and key[1] == ip for key in self.callbacks):
            return
        targets = self.destinations.get(process_key)
        if targets:
            targets.pop(ip, None)
            if not targets:
                self.destinations.pop(process_key, None)

    def analyze(self, p: Process, now: float, reputation: list[dict]) -> dict:
        self.expire(now)
        items: list[Indicator] = []
        if p.started is None:
            return score(items)
        remotes = self.destinations.get(p.key, {})
        for (pk, ip, port, source), times in self.callbacks.items():
            if pk != p.key or len(times) < self.config.min_beacon_observations:
                continue
            intervals = [b - a for a, b in zip(times, list(times)[1:])]
            mean = statistics.mean(intervals)
            variance = statistics.pvariance(intervals)
            cv = variance ** 0.5 / mean if mean else 99
            if mean >= self.config.min_interval_seconds and cv <= self.config.max_interval_cv:
                items.append(Indicator("periodic_connections", "cadence", 20,
                    "Repeated new flows have regular intervals; legitimate clients also beacon.", source,
                    {"remote_ip": ip, "remote_port": port, "observations": len(times),
                     "interval_mean_s": mean, "interval_variance": variance, "interval_cv": cv,
                     "first": times[0], "last": times[-1],
                     "direction_caveat": "Polling does not prove initiation direction"}))
        if remotes:
            parts = {part.casefold() for part in PureWindowsPath(p.path).parts}
            if parts & {"temp", "tmp", "downloads", "appdata", "public"}:
                items.append(Indicator("writable_location", "provenance", 15,
                    "Network-active executable resides in a commonly writable location; ACLs were not verified.",
                    "psutil_process", {"path": p.path}))
            if p.signature in {"NotSigned", "HashMismatch", "NotTrusted"}:
                items.append(Indicator("signature_concern", "provenance", 20,
                    "Signature verification reported " + p.signature, "Get-AuthenticodeSignature",
                    {"status": p.signature, "signer": p.signer}, "observed"))
            if 0 <= now - p.started <= 30:
                items.append(Indicator("early_network", "startup", 5,
                    "Newly started process has network activity; common in legitimate programs.",
                    "psutil_poll", {"seconds_since_start": now - p.started}))
            if len(remotes) >= self.config.fanout_threshold:
                items.append(Indicator("destination_fanout", "fanout", 10,
                    "Many distinct remote peers in the configured window; direction may be unknown and browsers commonly contact many endpoints.",
                    "new_flow_observations", {"unique_destinations": len(remotes)}))
        for (pk, domain), times in self.dns.items():
            if pk == p.key and len(times) >= 20:
                items.append(Indicator("repeated_dns", "cadence", 10,
                    "Repeated DNS query observations; caching and application retries affect interpretation.",
                    "sysmon_22", {"domain": domain, "observations": len(times)}))
        if p.parent.casefold() in {"winword.exe", "excel.exe", "outlook.exe"} and p.name.casefold() in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"}:
            items.append(Indicator("office_child", "ancestry", 25,
                "Office application is the observed parent of a script interpreter.", "process_parent",
                {"parent": p.parent, "child": p.name}))
        for r in reputation:
            if r.get("malicious") and not r.get("stale") and r.get("indicator") in remotes:
                items.append(Indicator("flagged_destination", "reputation", 40,
                    "Destination matches an intelligence source; verify source age and shared-hosting context.",
                    r["source"], r, "external" if r["source"] != "local" else "observed"))
        return score(items)
