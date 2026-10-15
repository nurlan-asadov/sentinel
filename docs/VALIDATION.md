# Validation - Sentinel security-engine update, 2026-10-15

Environment: Windows 11 x64, CPython 3.12.10 and the existing PySide6/SQLite/psutil stack. No third-party dependency, application framework, config schema or event-table-column migration was added. One additive `(kind,id)` SQLite index supports retained process-metadata lookups.

## Automated verification

**79 tests passed in 29.73 seconds**, with no warnings. `compileall` succeeded and `pip check` reported no broken requirements.

Coverage includes process hash/signature background enrichment, persistent cache reuse after restart and invalidation after file changes; SHA-256/AuthentiCode handling; refusal of UNC and relative executable paths; Sysmon direction values and exact IPv4/IPv6 socket matching; malformed network field handling; unknown-direction cadence exclusion; scoring thresholds, separate confidence/severity, per-target alert identity; bounded history indexes; time-limited same-process DNS correlations; distinct process/connection risk; and the existing UI, storage, privacy, export, report, reputation, and refresh behavior.

The Network Refresh test uses a 300-second polling interval and verifies that a user refresh wakes the collector worker. Hash/signature operations remain outside the UI thread. Telemetry/event parsing and direction logic use synthetic fixtures; these tests do not imply an installed/configured Sysmon source.

## Collector snapshot export

A read-only native Windows socket snapshot with **124 records** was passed through the current CSV/JSON export implementation. Both file counts and PID, IP and port values matched the source data. These outputs contain private host telemetry and are excluded from the deliverable.

## UI layout review

All seven main screens were rendered using explicitly synthetic records at 1,024x768, 1,280x800, 1,500x940 and 1,920x1,080 logical pixels at 100% and 150% scaling: **56 cases**, with each requested window size preserved. The process, reputation and event-history secondary tools also opened. No screenshot or synthetic finding is included as production evidence.

## Packaged Windows application

PyInstaller created the windowed one-folder build. The final executable smoke test returned exit code **0**, emitted **0 stderr bytes**, collected **2521 local events**, and reported SQLite `quick_check = ok`. The app bundle, matching source, tests and documentation are included; the diagnostic database is not.

## Coverage limits

- The base network collector remains `psutil` polling. It misses short-lived sockets. Direction stays unknown unless a recent Sysmon Event 3 matches the same process identity and exact protocol/endpoints. That evidence is retained for up to five minutes; unmatched and poll-only flows never count as outbound cadence.
- Sysmon Event 22 is still the optional DNS source. No live configured Sysmon deployment was present for end-to-end verification. Encrypted/application-specific DNS, source configuration, event loss and permissions reduce visibility. DNS correlation is only an observed process/IP match within five minutes; shared IPs, caches, CDNs and proxies remain ambiguous.
- WFP, ETW and Windows Security auditing are not implemented or activated. Sentinel does not install Sysmon or change audit policy. No kernel driver, packet capture or packet interception was added.
- Automatic file hashing/signature inspection is bounded to 256 MiB and may lag queue pressure. It refuses network paths and uses Windows Authenticode through PowerShell. Command lines and Windows service association are not collected. Protected files and policy restrictions can leave metadata unavailable.
- Scores remain behavioral indicators, not proof. Critical needs fresh reputation plus three other independent indicator families. External provider calls, Defender scans, Credential Manager writes and firewall changes were not exercised in this validation.
- No independent security review, long-running enterprise load test, signing, installer test, or accessibility certification was performed.

See `UI_REDESIGN.md`, `FEATURES.md` and `README.md` for implementation details and supported-source boundaries.
