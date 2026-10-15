"""Windows commands use constant scripts and environment data, never interpolated code."""
from __future__ import annotations
import base64
import hashlib
import ipaddress
import json
import os
import subprocess
from pathlib import Path
from xml.etree import ElementTree as ET


def is_local_path(path: str) -> bool:
    """Avoid automatic file inspection that could contact UNC or mapped network shares."""
    if not isinstance(path, str) or not path or "\x00" in path:
        return False
    if os.name != "nt":
        return Path(path).is_absolute()
    if path.startswith(("\\\\", "//")):
        return False
    root = Path(path).anchor
    if not root:
        return False
    try:
        import ctypes
        return ctypes.windll.kernel32.GetDriveTypeW(root) in {2, 3, 5, 6}
    except (AttributeError, OSError):
        return False


def powershell(script: str, values: dict | None = None, timeout=20) -> str:
    if os.name != "nt":
        raise OSError("Windows feature unavailable on this OS")
    env = os.environ.copy()
    env["SENTINEL_INPUT"] = json.dumps(values or {})
    # Do not inherit PowerShell 7 module paths into Windows PowerShell 5.1.
    # Restrict command discovery to the OS-shipped modules used here.
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    env["PSModulePath"] = str(system_root / "System32/WindowsPowerShell/v1.0/Modules")
    prefix = "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new();$d=$env:SENTINEL_INPUT|ConvertFrom-Json;"
    encoded = base64.b64encode((prefix+script).encode("utf-16le")).decode()
    exe = system_root / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        env=env, capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        # Do not put the full shell error, paths, or environment into application logs.
        raise OSError("Windows command failed (permission, missing source, or policy); exit " + str(result.returncode))
    return result.stdout.decode("utf-8-sig", errors="replace").strip()


def inspect_file(path: str, max_size: int = 1024**3) -> dict:
    p = Path(path)
    if not is_local_path(str(p)):
        raise ValueError("Network, relative or unsupported file path is not inspected")
    if not p.is_file():
        raise ValueError("Executable unavailable or not a regular file")
    before = p.stat()
    if before.st_size > max_size:
        raise ValueError(f"File exceeds the {max_size // (1024**2)} MiB inspection limit")
    digest = hashlib.sha256()
    with p.open("rb") as handle:
        for block in iter(lambda: handle.read(1024*1024), b""):
            digest.update(block)
    result = {"path": str(p), "sha256": digest.hexdigest(), "size": before.st_size,
              "created": before.st_ctime, "modified": before.st_mtime,
              "file_identity": {"device": before.st_dev, "file_id": before.st_ino,
                                "size": before.st_size, "modified_ns": before.st_mtime_ns},
              "signature": "unavailable", "signer": ""}
    try:
        raw = powershell("$s=Get-AuthenticodeSignature -LiteralPath $d.path;@{signature=[string]$s.Status;signer=[string]$s.SignerCertificate.Subject}|ConvertTo-Json -Compress", {"path": str(p)})
        result.update(json.loads(raw))
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        result["signature_gap"] = type(exc).__name__
    after = p.stat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
        result["sha256"] = ""
        result["signature"] = "unavailable"
        result["signature_gap"] = "File changed during investigation; repeat inspection"
    return result


def defender_scan(path):
    p = Path(path)
    if not p.is_file():
        raise ValueError("File no longer available")
    powershell("Start-MpScan -ScanType CustomScan -ScanPath $d.path", {"path": str(p)}, timeout=120)
    return {"scan_request": "Defender command completed; inspect Defender history for scan result"}


def sysmon_direction(fields: dict) -> str:
    """Sysmon Event 3 Initiated is the only current source used for direction."""
    value = str(fields.get("Initiated", "")).strip().casefold()
    if value == "true":
        return "outbound"
    if value == "false":
        return "inbound"
    return "unknown"


def attribute_sysmon_direction(connections: list, process_key: str, fields: dict, stamp: float,
                               tolerance_seconds: float = 300) -> int:
    """Attribute direction only on a same-process, exact-endpoint, recent socket match."""
    direction = sysmon_direction(fields)
    if direction == "unknown":
        return 0
    try:
        protocol = str(fields.get("Protocol", "TCP")).upper()
        source = (str(ipaddress.ip_address(str(fields["SourceIp"]).strip("[] "))), int(fields["SourcePort"]))
        destination = (str(ipaddress.ip_address(str(fields["DestinationIp"]).strip("[] "))), int(fields["DestinationPort"]))
    except (KeyError, TypeError, ValueError):
        return 0
    local, remote = (source, destination) if direction == "outbound" else (destination, source)
    matches = []
    for c in connections:
        if c.process.key != process_key or c.protocol != protocol or abs(float(c.time)-float(stamp)) > tolerance_seconds:
            continue
        try:
            endpoints = ((str(ipaddress.ip_address(str(c.local_ip).strip("[] "))), int(c.local_port)),
                         (str(ipaddress.ip_address(str(c.remote_ip).strip("[] "))), int(c.remote_port)))
        except (TypeError, ValueError):
            continue
        if endpoints == (local, remote):
            matches.append(c)
    if len(matches) != 1:
        return 0
    matches[0].direction = direction
    matches[0].direction_source = "sysmon_event3"
    return 1


def sysmon_connection(fields: dict, process, stamp: float):
    """Build an outbound behavioral flow only from a complete, explicitly oriented Sysmon event."""
    from .model import Connection
    direction = sysmon_direction(fields)
    if direction != "outbound":
        return None
    try:
        source_ip = str(ipaddress.ip_address(fields.get("SourceIp", "")))
        destination_ip = str(ipaddress.ip_address(fields.get("DestinationIp", "")))
        source_port, destination_port = int(fields["SourcePort"]), int(fields["DestinationPort"])
        protocol = str(fields.get("Protocol", "")).upper()
        if not 0 <= source_port <= 65535 or not 0 <= destination_port <= 65535 or protocol not in {"TCP", "UDP"}:
            return None
    except (KeyError, TypeError, ValueError):
        return None
    return Connection(stamp, process, source_ip, source_port, destination_ip, destination_port,
                      protocol, "EVENT", "sysmon_3", "outbound", "sysmon_event3")


def parse_sysmon(xml: str) -> list[dict]:
    if len(xml) > 16*1024*1024 or "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
        raise ValueError("Unsafe or oversized event XML")
    root = ET.fromstring(xml)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    nodes = [root] if root.tag.endswith("}Event") else list(root)
    events = []
    for node in nodes:
        system = node.find("e:System", ns)
        if system is None:
            continue
        try:
            eid = int(system.findtext("e:EventID", "0", ns))
        except (ValueError, TypeError):
            continue
        if eid not in {1, 3, 22}:
            continue
        stamp = system.find("e:TimeCreated", ns)
        fields = {e.attrib.get("Name", ""): e.text or "" for e in node.findall("e:EventData/e:Data", ns)}
        try:
            record_id = int(system.findtext("e:EventRecordID", "0", ns))
        except (ValueError, TypeError):
            continue
        events.append({"event_id": eid, "record_id": record_id,
                       "time": stamp.attrib.get("SystemTime", "") if stamp is not None else "",
                       "fields": fields, "source": "sysmon"})
    return events


class SysmonReader:
    """Incremental record cursor. Cold start at log tail; no silent historical replay."""
    def __init__(self):
        self.cursor = None

    def poll(self):
        if self.cursor is None:
            self.cursor = int(powershell("$e=Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1;$e.RecordId"))
            return []
        script = """
          $log='Microsoft-Windows-Sysmon/Operational';
          $tail=Get-WinEvent -LogName $log -MaxEvents 1;
          if($tail.RecordId -lt [long]$d.cursor){throw 'Sysmon log cleared'};
          $q='*[System[(EventID=1 or EventID=3 or EventID=22) and EventRecordID > '+[long]$d.cursor+']]';
          $ev=Get-WinEvent -LogName $log -FilterXPath $q -Oldest -MaxEvents 1000 -ErrorAction SilentlyContinue;
          '<Events>'; foreach($e in $ev){$e.ToXml()}; '</Events>'
        """
        events = parse_sysmon(powershell(script, {"cursor": self.cursor}))
        if events:
            self.cursor = max(e["record_id"] for e in events)
        return events
