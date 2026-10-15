# Sentinel - Windows Endpoint Investigator

Sentinel 0.1 is a working local-first defensive investigation application for Windows 11 x64. It correlates socket snapshots with processes, records local history, explains behavioral risk, and supports deliberate investigation and export. MIT-licensed source; no paid API is needed. This is an initial engineering release, **not a production-certified EDR** or a malware verdict engine. See [validation](docs/VALIDATION.md) for what was actually tested.

The current UI has seven main sections: Overview, Network Connections, DNS Activity, Security Alerts, Threat Analysis, Reports and Settings. Network **Export All** writes every current collector connection as CSV/JSON by default; filters apply only when explicitly requested. DNS has separate time/domain controls and complete retained-record CSV/JSON export. See [UI and export guide](docs/UI_REDESIGN.md) for scope, source limitations and preserved advanced tools.

## Install and run

Install Python **3.12 x64** from https://www.python.org/downloads/windows/ with the Python launcher. Extract the complete source ZIP to a writable folder. In PowerShell, from that folder:

```powershell
.\Install.ps1
```

If the current policy prevents running a locally reviewed script, use Python directly:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m sentinel
```

Next launches: `./Launch.ps1`. No machine-wide execution policy change is required. To use a separate data folder: `python -m sentinel --data-dir C:\Users\YourName\SentinelData`. Default data lives in `%LOCALAPPDATA%\Sentinel`. One instance per data directory is allowed.

## A practical investigation

1. **Overview** shows current remote connections, observed recent DNS, open alerts and monitoring freshness. Monitoring activity is not a safe-endpoint verdict.
2. **Network Connections** is the complete latest socket snapshot, including listeners and UDP endpoints. Search/filter/sort or select a row for full details. Refresh requests collection on the worker thread. **Export All** opens a standard CSV/JSON Save dialog and exports all collector rows unless you explicitly select **Filtered results only**. Each export records collection/export time and remains frozen while the Save dialog is open.
3. **DNS Activity** searches domains and filters a time range. Export DNS includes every retained Sysmon DNS event in that range, even beyond the displayed 2,000 records; domain search applies only under **Filtered domains only**. Missing query type/process/response data remain unavailable. No complete DNS-capture claim is made.
4. **Security Alerts** contains existing engine findings for triage, not a copy of every normal connection. Use severity/status filters, Mark reviewed, or More for false-positive feedback and 24-hour process-identity suppression. Investigate opens deep historical evidence in Threat Analysis.
5. **Threat Analysis** preserves Findings, Processes and Reputation. Newly observed local executable files are SHA-256 hashed and Authenticode-checked on a bounded background worker (automatic limit 256 MiB per file, cached by normalized path, Windows file ID, size and modified time). UNC and mapped network paths are not opened. Matching metadata survives restart within local-history retention; changed files are inspected again. Larger files, access failures and files changing during inspection show unavailable or partial metadata. Inspect file remains available for a manual check up to 1 GiB, without executing the file. Command lines are not collected or retained. Process actions include opening the containing directory and a confirmed Defender custom scan request; Defender may remediate according to its existing policy. Reputation remains deliberate and consented per IP.
6. **Reports** preserves full JSON/CSV/HTML/Markdown investigation exports with date range and selected-alert scope. Network quick export is a current snapshot; DNS quick export uses the report date range. Event history and optional redacted AI remain in their own secondary tabs. Reports can contain sensitive endpoint/process data.
7. **Settings** preserves Monitoring, retention, Privacy/providers, Credential Manager keys and Advanced JSON. Desktop behavior includes minimize-to-tray, optional close-to-tray, and high/critical native notifications. Save and restart to apply; existing monitoring continues with its running configuration.

Sentinel's notification-area menu can reopen the window, show its monitoring status and up to five open alerts, request a refresh, pause/resume monitoring, open notification settings, or exit. Selecting an alert opens that alert's details. Minimizing hides the window when a tray is available; closing exits by default. Close-to-tray is opt-in. New or severity-escalated High/Critical alerts trigger native notifications when enabled; repeated observations of the same alert do not. Clicking a notification opens its associated alert. Notifications are grouped and rate-limited to one per minute, with a higher-severity alert allowed through. Monitoring details show run-cumulative successful snapshots, snapshot failures, source event counts, queue pressure, and worker restarts where available. These counters report app-side observations; zero app-side drops do not prove that the source recorded every event. The tooltip follows collector freshness and reports delayed or failed monitoring. A UI-thread watchdog restarts unexpectedly stopped collector, Sysmon, or metadata workers with a bounded 1-to-60-second exponential backoff. Pausing stops new collection and background metadata/Sysmon polling while retaining the last collected view; resuming wakes the collector immediately. Exiting stops those workers, then waits asynchronously for active local tasks before closing SQLite. If no notification area is available, tray controls are disabled and normal window close exits the application.

Ctrl+F focuses the current search, F5 refreshes the current view, Ctrl+C copies a selected cell, and Esc closes details. The narrow-window detail view has Back to list. No automatic firewall modification, file deletion, process termination or executable upload is performed.

## Data sources and optional configuration

Settings contains validated JSON and provider key controls. Save and **restart** to apply any setting. API keys go exclusively to Windows Credential Manager via the Windows keyring backend; they are not placed in config, logs, SQLite, exports, or the build. Clear the key field and save to delete the selected provider key. Current-user malware could still access current-user secrets; this is not a secret vault against an already compromised account.

- **Local IP lists:** create `allowlist.txt` and `blocklist.txt` in the data folder. One IP/CIDR per line, optional `# comment`. Exact allowlist matches take precedence within local lists. They do not override external results or prove safety. Example: `203.0.113.25/32`. Only IP/CIDR matching is implemented; domain-feed integration is future work. Malformed lines are ignored. Each list is limited to 8 MiB.
- **VirusTotal:** set `external_enabled` and `vt_enabled` true and store a `virustotal` key. A user-confirmed lookup sends one selected **public IP**, key, and standard HTTP request metadata to `https://www.virustotal.com/api/v3/ip_addresses/{ip}`. Three or more malicious-engine reports add an intelligence indicator. Never uploads files. Free/public API use is governed by the provider's current terms and account quotas.
- **AbuseIPDB:** set `external_enabled` and `abuse_enabled`, store an `abuseipdb` key. Sends selected public IP with `maxAgeInDays=30` to `https://api.abuseipdb.com/api/v2/check`. An indicator requires confidence at least 80 and at least three reports. This is an abuse report signal, not a malware classification.
- External lookups are **manual per IP**, even after enabling providers. Successful results cache for 24 hours. Per-provider requests are persisted and throttled (VT at least 16 seconds; AbuseIPDB at least 2 seconds); HTTP 429 imposes a conservative 1-hour cooldown. Users must respect stricter account-specific quotas. Timeouts and errors produce unavailable results. Stale results are excluded from scoring. Clean/no-match results never prove safety. No DNS reverse lookups or automatic third-party requests occur in the collector.
- **Sysmon:** set `sysmon_enabled` true only if already installed. Sentinel reads existing local `Microsoft-Windows-Sysmon/Operational` events 1, 3 and 22. It does not install or reconfigure Sysmon. Event 3 needs configuration. Cold start begins at log tail; subsequent reads fetch oldest unread relevant records, batches of at most 1,000. Events are stored with ProcessGuid. They are linked to a current polled process only when PID, matching image and event time fit its lifetime; this best-effort match still has race limitations. `Initiated` supplies direction only when a recent Event 3 matches the same process identity, protocol and exact live socket endpoints. All unmatched or polling-only sockets remain `Unknown`. Missing source, denied access, overflow, or log reset is visible. Restart after log reset. DNS remains unavailable without readable event 22 telemetry. Parent name and executable path are collected from live process snapshots where accessible. No direct ETW/WFP reader, Security-auditing setup or system-wide audit changes are implemented.
- **AI:** disabled by default. For an OpenAI-compatible chat-completions provider, set `ai_enabled`, complete HTTPS `ai_endpoint` including its request path, `ai_model`, and an `ai` key. Generate a preview, then explicitly confirm sending. The payload contains only risk score, level, indicator codes and generic limitations; paths, identities, endpoints and raw evidence are omitted by an allowlist. Request also sends model name, fixed instruction messages, `max_tokens=1000`, API key and normal HTTP metadata. Preview is the data payload; a send uses that exact saved preview. AI output is untrusted advisory text. Core monitoring does not depend on AI. Manual report export for ChatGPT is available without any API.

URLhaus/Spamhaus downloads are not implemented: feed licenses, distribution terms, authentication and update validity require dedicated work. You may curate permitted IP indicators into local lists. No service is queried automatically for a whole history.

## Architecture and risk model

`Collector` -> background `Engine` -> `Detector` + SQLite -> Qt signal -> GUI tables. A separate Sysmon thread has a bounded event queue. A single bounded metadata worker hashes and verifies newly seen executable files; exact file identity and metadata are reused from retained events after restart. The two-worker UI pool handles manual file inspection, reputation, scans, history refresh and exports. Each thread owns its SQLite connection; WAL mode supports readers, and an event-kind index supports metadata-cache reads. The UI never performs network, hashing, scans or report generation. Alert review writes are small SQLite transactions; abnormal write contention can delay them up to the lock timeout. Collection can still be delayed by slow OS enumeration or large user lists, so this is not a real-time kernel sensor.

PID + process start time is the polling identity. New flow keys include local socket and process identity. Re-observing a persistent socket does not count as a callback. Poll-only sockets have unknown direction and do not count as outbound cadence; source-confirmed Sysmon events use their own time stream. On restart the behavioral window resets. Flow cessation stores an observed duration lower bound, not exact wire lifetime.

Score is the sum of the strongest indicator in each family, capped at 100. Families: cadence 20, provenance 20 (writable location 15 and signature concern 20 do not stack), startup 5, destination fanout 10, ancestry 25, reputation 40. DNS repetition shares the cadence family. Levels: 0-19 Informational, 20-39 Low, 40-59 Medium, 60-79 High, 80-100 Critical. Critical requires reputation plus at least three other independent families. Confidence is separate from severity: multiple families and distinct sources are required for moderate/high confidence; one reputation match remains low confidence. Alerts are retained at score >=20; weaker items remain in process analysis. Process risk summarizes process activity; a connection's separate risk is tied only to that exact destination and currently uses matching fresh/local reputation evidence. No heuristic alert is automatically called confirmed. Group weights are code constants; cadence/fanout/window/retention thresholds are configurable. No country, cloud provider, unsigned status alone, or unfamiliar IP produces Critical.

Evidence items distinguish observed, inferred and external origins; missing process fields have explicit gaps. Publisher means Authenticode signer after inspection, not a generic version-resource company name. There is no signature-based expected-publisher baseline.

## Automated Windows executable releases

Each successful push to the private repository's `main` branch runs the locked test suite on a GitHub-hosted Windows runner, builds the single-file Windows GUI executable, starts it for a five-second diagnostic session, and checks that it creates its local database and shuts down cleanly. Only then does the workflow publish a commit-specific prerelease containing `Sentinel.exe`. Download the latest successful prerelease from [GitHub Releases](https://github.com/nurlan-asadov/Sentinel/releases). No Python, dependency installation, PowerShell launch command, or source ZIP is required on the target PC.

The release uses one-file PyInstaller packaging so Qt, its Windows platform plugin, and Python dependencies are inside the executable. This avoids a separate runtime folder; the first startup can take longer while the one-file bundle extracts. Releases are unsigned unless a signing certificate is configured separately. The workflow does not publish if tests or packaged startup/shutdown checks fail.

## Local developer tests and optional build

```powershell
.\Install.ps1 -Build -NoLaunch
```

This runs tests before building. Or install `requirements-dev.txt`, run `python -m pytest -q`, then `python -m PyInstaller --noconfirm Sentinel.spec`. Distribute **the whole `dist\Sentinel` folder**, not just its EXE. The build is a windowed, least-privilege one-folder app. Qt Essentials avoids WebEngine; PySide6 uses LGPL/commercial upstream licensing-retain upstream license files from the PyInstaller distribution and `docs/licenses`. Application code is MIT. Review all third-party redistribution licenses. Builds are unsigned unless you sign them separately. The spec deliberately excludes an unrelated ICU DLL that can be found on a build machine's PATH; Qt uses Windows 11's built-in ICU API. `--diagnostic-seconds 5` performs normal monitoring then closes automatically, useful for packaged startup diagnostics with a separate `--data-dir`.

`python tools/sample_report.py` creates clearly marked synthetic reports under `samples`. It is never loaded in production mode.

## Permissions, troubleshooting and recovery

- Standard user is the default. Protected processes and Event Log ACLs may prevent collection; run elevated only when needed and authorized. Missing image path/start time prevents reliable attribution rather than generating a clean result.
- Empty DNS page: confirm Sysmon exists, event 22 is configured/readable, then restart Sentinel. Polling cannot substitute for DNS telemetry. Encrypted/app-specific DNS and source configuration affect coverage.
- Missing connection: a short-lived socket may occur between polls. Reduce the interval within configured bounds or use configured Sysmon event 3. Sampling cannot guarantee capture.
- Missing key: save it under the correct provider; only the Windows Credential Manager backend is accepted. Credentials are optional.
- Reputation failure: see lookup details and timeline; verify credentials, quotas and connectivity. HTTP redirects are refused to protect credentials. No failed lookup is a clean verdict.
- Corrupt cache payload JSON is discarded for that entry. A damaged SQLite database is **never silently deleted**: close Sentinel, preserve `sentinel.db`, `sentinel.db-wal`, `sentinel.db-shm` together as evidence, then move the set aside in the data folder and restart with a new DB. Do not repair by overwriting evidence.
- Retention prunes each history/cache/audit table to configured age and row count once per minute. SQLite reuses freed pages; allocated size may retain a high-water mark. Superseded alert evidence uses the same alert ID. Suppression rows expire automatically. Behavioral queues are capped per endpoint and expire by window. A hostile event/endpoint volume can still stress memory; no enterprise scale guarantee is made.
- Graceful shutdown waits for workers; a Defender task can take up to 120 seconds before the subprocess timeout. OS scan activity can continue after a client timeout; check Defender history. Do not infer scan completion from app shutdown.

## Uninstall and data removal

Close Sentinel. Delete the extracted application folder or project `.venv`; there is no service, scheduled task or startup registration. To remove history/config/logs/lists, delete `%LOCALAPPDATA%\Sentinel` (or your `--data-dir`) **after preserving any evidence you need**. Delete provider keys in the Settings page before removing the app or in Windows Credential Manager (Sentinel service entries). Exported reports remain wherever you saved them. Sentinel creates no firewall rules; remove any rules you manually created using the procedure below. No security service is disabled.

## Source tree

```text
sentinel/        config, models, collection, detection, intelligence, storage,
                 native Windows helpers, reports, engine, Qt GUI and entry point
tests/           behavioral/storage/privacy/export/parser/native/GUI tests
tests/datasets/  labeled synthetic connection patterns
tools/           explicit sample-report generator
samples/         generated JSON/CSV/HTML/Markdown synthetic reports
docs/            feature matrix, firewall fallback and validation results
Install.ps1      install, optional test/build and launch
Launch.ps1       local virtual-environment launcher
Sentinel.spec    PyInstaller one-folder configuration
```

Documented API references: [psutil](https://psutil.readthedocs.io/stable/), [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Authenticode](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature), [Defender scan](https://learn.microsoft.com/en-us/powershell/module/defender/start-mpscan), [VirusTotal IP report](https://docs.virustotal.com/reference/ip-info), [AbuseIPDB](https://docs.abuseipdb.com/), [Windows Firewall](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule).

