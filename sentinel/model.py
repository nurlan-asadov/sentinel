from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def identity(pid: int | None, started: float | None) -> str:
    return f"{pid}:{started}"  # Never correlate by recycled PID alone.


@dataclass
class Process:
    pid: int | None
    started: float | None
    name: str = "unavailable"
    path: str = ""
    ppid: int | None = None
    parent: str = ""
    parent_path: str = ""
    signature: str = "not_collected"
    signer: str = ""
    sha256: str = ""
    file_size: int | None = None
    file_created: float | None = None
    file_modified: float | None = None
    metadata_status: str = "not_collected"
    gaps: list[str] = field(default_factory=list)

    @property
    def key(self):
        return identity(self.pid, self.started)


@dataclass
class Connection:
    time: float
    process: Process
    local_ip: str
    local_port: int
    remote_ip: str = ""
    remote_port: int = 0
    protocol: str = "TCP"
    state: str = ""
    source: str = "psutil_poll"
    direction: str = "unknown"
    direction_source: str = "unavailable"

    @property
    def key(self):
        return (self.process.key, self.protocol, self.local_ip, self.local_port,
                self.remote_ip, self.remote_port)


@dataclass
class Indicator:
    code: str
    group: str
    points: int
    explanation: str
    source: str
    evidence: dict = field(default_factory=dict)
    kind: str = "inferred"


def score(indicators: list[Indicator]) -> dict:
    # Correlated observations contribute only the strongest item per family.
    groups: dict[str, int] = {}
    for i in indicators:
        groups[i.group] = max(groups.get(i.group, 0), i.points)
    value = min(100, sum(groups.values()))
    # Critical requires reputation plus three other independent indicator families.
    if "reputation" not in groups or len(groups) < 4:
        value = min(value, 79)
    level = next(label for floor, label in [(80, "Critical"), (60, "High"),
        (40, "Medium"), (20, "Low"), (0, "Informational")] if value >= floor)
    sources = {i.source for i in indicators}
    confidence = "low"
    if len(groups) >= 2 and len(sources) >= 2:
        confidence = "moderate"
    if "reputation" in groups and len(groups) >= 4 and len(sources) >= 3:
        confidence = "high"
    return {"score": value, "level": level, "groups": groups,
            "confidence": confidence,
            "alert_severity": level if value >= 20 else None,
            "finding": "suspicious" if value >= 40 else "inconclusive",
            "indicators": [asdict(i) for i in indicators],
            "recommendation": "Verify executable signer/hash and destination context; correlate Windows logs before containment.",
            "limitations": "Heuristics are not proof of compromise. Polling misses short connections; direction may be unknown."}


def fingerprint(process_key: str, result: dict) -> str:
    evidence = []
    for item in result["indicators"]:
        details = item.get("evidence", {})
        target = details.get("remote_ip") or details.get("domain") or details.get("child") or ""
        evidence.append((item.get("code"), str(target).casefold()))
    return hashlib.sha256(json.dumps([process_key, sorted(evidence)]).encode()).hexdigest()
