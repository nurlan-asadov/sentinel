from __future__ import annotations
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from .model import public_ip, utc


def get_secret(provider):
    import keyring
    from keyring.backends.Windows import WinVaultKeyring
    backend = keyring.get_keyring()
    if not isinstance(backend, WinVaultKeyring):
        raise RuntimeError("Windows Credential Manager backend is required")
    return backend.get_password("Sentinel", provider)


def set_secret(provider, value):
    import keyring
    from keyring.backends.Windows import WinVaultKeyring
    backend = keyring.get_keyring()
    if not isinstance(backend, WinVaultKeyring):
        raise RuntimeError("Windows Credential Manager backend is required")
    if value:
        backend.set_password("Sentinel", provider, value)
    else:
        try:
            backend.delete_password("Sentinel", provider)
        except keyring.errors.PasswordDeleteError:
            pass


def request_json(url, headers=None, body=None):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("HTTPS is required")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise ValueError("Redirect refused to protect credentials")
    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, data=body, headers=headers or {})
    with opener.open(req, timeout=12) as response:
        data = response.read(2*1024*1024+1)
        if len(data) > 2*1024*1024:
            raise ValueError("Intelligence response exceeded size limit")
        return json.loads(data)


class Reputation:
    def __init__(self, store, config, directory: Path, fetch=request_json, secret=get_secret):
        self.store, self.config, self.directory = store, config, directory
        self.fetch, self.secret = fetch, secret
        self.next_request = {}

    def local(self, ip):
        addr = ipaddress.ip_address(ip)
        # Allowlist wins locally, but is not a declaration of safety.
        for filename, flagged in [("allowlist.txt", False), ("blocklist.txt", True)]:
            path = self.directory / filename
            if not path.exists():
                continue
            if path.stat().st_size > 8*1024*1024:
                raise ValueError("Local indicator list exceeds 8 MiB")
            for line in path.read_text(encoding="utf-8").splitlines():
                entry = line.split("#", 1)[0].strip()
                if not entry:
                    continue
                try:
                    match = addr in ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                if match:
                    return {"source": "local", "indicator": ip, "malicious": flagged,
                            "matched": entry, "checked_at": utc(), "stale": False,
                            "note": "User-managed indicator; not independent proof"}
        return {"source": "local", "indicator": ip, "malicious": False,
                "checked_at": utc(), "stale": False, "note": "No local match; safety unknown"}

    def lookup(self, ip):
        ipaddress.ip_address(ip)
        results = [self.local(ip)]
        if not self.config.external_enabled or not public_ip(ip):
            return results
        for source, enabled in [("virustotal", self.config.vt_enabled), ("abuseipdb", self.config.abuse_enabled)]:
            if not enabled:
                continue
            cached = self.store.cache_get(source, ip)
            if cached and not cached["stale"]:
                results.append(cached)
                continue
            # Reserve a persisted provider slot, shared by all lookup workers and restarts.
            self.store.db.commit()
            self.store.db.execute("BEGIN IMMEDIATE")
            row = self.store.db.execute("SELECT value FROM meta WHERE key=?", ("rate:"+source,)).fetchone()
            available = float(row[0]) if row else 0
            now = time.time()
            if now < available:
                self.store.db.commit()
                results.append({"source": source, "indicator": ip, "error": "Local rate limiter; retry later", "stale": True})
                continue
            self.store.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", ("rate:"+source, str(now+(16 if source == "virustotal" else 2))))
            self.store.db.commit()
            try:
                key = self.secret(source)
                if not key:
                    raise ValueError("API key missing in Credential Manager")
                if source == "virustotal":
                    data = self.fetch("https://www.virustotal.com/api/v3/ip_addresses/"+ip, {"x-apikey": key})
                    stats = data["data"]["attributes"].get("last_analysis_stats", {})
                    details = {"malicious_engines": int(stats.get("malicious", 0)), "suspicious_engines": int(stats.get("suspicious", 0))}
                    malicious = details["malicious_engines"] >= 3
                else:
                    data = self.fetch("https://api.abuseipdb.com/api/v2/check?"+urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 30}), {"Key": key, "Accept": "application/json"})
                    details = {"abuse_confidence": int(data["data"]["abuseConfidenceScore"]), "reports": int(data["data"]["totalReports"])}
                    malicious = details["abuse_confidence"] >= 80 and details["reports"] >= 3
                result = {"source": source, "indicator": ip, "checked_at": utc(),
                          "malicious": malicious, "stale": False, "details": details,
                          "note": "Vendor reports can be wrong or stale; shared hosting needs context. No detection is not proof of safety."}
                self.store.cache_put(source, ip, result)
                results.append(result)
            except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
                if isinstance(exc, urllib.error.HTTPError) and exc.code == 429:
                    self.store.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", ("rate:"+source, str(time.time()+3600)))
                results.append({"source": source, "indicator": ip, "error": type(exc).__name__, "stale": True,
                                "cached_result": cached, "note": "Lookup unavailable; stale intelligence does not affect score"})
        return results
