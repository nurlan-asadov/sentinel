# Sentinel - seven-section UI and snapshot export

The current interface has exactly seven main destinations: **Overview, Network Connections, DNS Activity, Security Alerts, Threat Analysis, Reports, Settings**. The application remains Python/PySide6 Qt Widgets. No new dependency or replacement collection method was introduced.

The earlier process, reputation and event-history tools are preserved as secondary views: Threat Analysis contains Findings, Processes and Reputation; Reports contains the existing export/AI controls and Event history. This keeps advanced tools available without expanding the sidebar. There are no appearance or export-preference switches with unimplemented behavior.

The tray menu exposes current monitoring status, recent open alerts, refresh, pause/resume, notification settings and exit. Pausing suppresses collector, Sysmon and metadata polling while preserving the latest snapshot in the UI; resume wakes collection immediately. Native notifications open the matching alert when clicked, and are grouped/rate-limited to reduce repeated prompts. A UI-thread watchdog retries stopped workers with bounded exponential backoff.

Overview monitoring details include run-cumulative snapshot successes/failures, process/socket observation counts, Sysmon received/enqueued/processed/dropped counts, metadata queue drops, queue depth/capacity and worker restarts. Queue-drop counts are application-side and do not establish source completeness. Sysmon configuration, OS permissions, short-lived traffic and upstream event loss can still limit visibility.

Design references were reviewed at [Portmaster](https://safing.io/) and [GlassWire](https://www.glasswire.com/features/). The design borrows the priorities of visible application/network relationships and approachable monitoring; it does not copy either product's interface or claim its collection/blocking features. There are no decorative graphs or generated production metrics.

## Source changes

| File | Current responsibility |
|---|---|
| `ui_window.py` | Seven-section composition, compact overview, filters, triage/deep-analysis separation, DNS history reads and real-data display |
| `ui_components.py` | Compact seven-item sidebar, copyable tables, detail view and triage summary |
| `ui_theme.py` | Restrained charcoal theme, smaller titles, consistent spacing, Windows fonts and idempotent application styling |
| `ui_snapshot_actions.py` | Native CSV/JSON save dialogs, explicit all/filtered scope, frozen source data, background exports and inline results |
| `snapshots.py` | Typed network/DNS adapters, existing-indicator association, exact filters, complete DNS reads and atomic CSV/JSON writers |
| `collector.py` | Parent executable path where accessible; existing PID plus start-time process identity retained |
| `engine.py` | Bounded background hash/signature queue, exact recent Sysmon Event 3 direction matching, separate per-endpoint risk and existing collector refresh wake-up |
| `model.py`, `detection.py`, `storage.py` | Separate confidence and severity fields, revised 0-19/20-39/40-59/60-79/80-100 levels, outbound-only cadence evidence and alerts starting at 20 points |
| `storage.py` | Persistent metadata cache remains inside retained events; a `(kind,id)` index supports bounded cache reads without changing event table columns |
| `windows.py` | Existing PowerShell Authenticode call plus hash metadata and careful `Initiated` direction mapping; no auditing changes |
| `snapshots.py` | Process-vs-connection risk fields and time-limited, process-specific DNS evidence in snapshots |

No dependency, configuration-schema, database-schema or build-spec changes were required. The collector and detection path were updated without replacing psutil or the existing Sysmon reader. Existing retention, manual reputation, Defender consent, reports, settings and UI features remain in place.

## Everyday use

- **Overview:** current remote connection count (with total socket count explained), observed DNS queries in the last 15 minutes, open alerts, and collector freshness. Below are at most three recent alerts and three current network observations; panels shrink to their content.
- **Network Connections:** search application/IP/hostname; filter protocol, state and socket scope; sort; select a row for details; request Refresh. The timestamp identifies the latest completed collector snapshot. Refresh wakes the background collector, rather than merely repainting the table.
- **DNS Activity:** domain search and Last 15 minutes / Last hour / Last 24 hours / All retained time ranges. The view shows at most 2,000 matching DNS records and reports its total. Export is not constrained by this display cap. Refresh reads already-collected local DNS history; the existing Sysmon source continues polling separately.
- **Security Alerts:** only the existing engine's recorded alerts appear. Severity/status filters, Mark reviewed, false-positive feedback and 24-hour suppression remain available. Triage shows affected item, remote IP when supported, concise reason and time. Investigate opens the complete historical evidence in Threat Analysis, without requiring the process to remain alive.
- **Threat Analysis:** existing finding, severity, confidence, reasons, evidence, source and next steps. Process investigation/hash/signature, folder opening, confirmed Defender requests and manual reputation are preserved. Heuristic indicators remain suspicious or inconclusive, never automatically confirmed malware.
- **Reports:** existing JSON/CSV/HTML/Markdown investigation reports retain date-range and selected-alert scope. Quick snapshot exports delegate to the same network/DNS exporters. A network snapshot is current data and ignores the report date range; DNS quick export uses the report date range. Event history and optional consented AI remain available.
- **Settings:** Monitoring (including analysis thresholds and retention), Privacy and providers, and Advanced JSON retain the same schema, validation, credential storage and restart-to-apply behavior. No security software is disabled.

## Network Export All

1. **All collected connections** is the default, even while search/state/protocol filters hide rows. It uses the complete `state.connections` emitted by the collector, not selected records, table widgets, sorting, a viewport, or any page of rendered rows.
2. Only explicitly choosing **Filtered results only** applies the active application/IP/hostname search, protocol, state and socket filters. The JSON metadata records that scope and filter values.
3. Source data and scope are captured before the native Save dialog opens. Live updates while that dialog is open do not change the chosen snapshot. The default filename is `sentinel_connections_YYYY-MM-DD_HH-mm.csv`; CSV and JSON are available.
4. Serialization and disk writing run in the background. The final file is installed atomically; failures produce an error rather than a partial success. The UI reports the record count and destination.
5. Metadata includes collection timestamp, export timestamp, scope, record count and visibility limits. Technical fields include exact PID, process start identity, executable path, local/remote IP and separate numeric ports, protocol/state, observed times, signature/hash when collected, source, process risk and evidence. JSON preserves numeric/null types; CSV preserves their textual values and guards against spreadsheet formula injection.
6. CSV repeats metadata columns on each data record. For a zero-record export, one row explicitly marked `empty_snapshot_metadata` retains the timestamps/limitations; it is **not a connection**. JSON has an empty connection list and a zero record count. CSV readers should use `record_type` to distinguish this case.

This is a snapshot of the last collected sockets, not every connection that ever existed. Polling can miss short-lived traffic; UDP often has no remote endpoint; direction stays unknown unless a recent Sysmon Event 3 matches process lifetime, protocol and exact endpoint tuple. A hostname is shown only when an observed DNS result matches the same process-lifetime identity and IP within five minutes. It is limited evidence, not verified remote-server identity. No automatic reverse DNS lookup is performed. Familiar/unfamiliar addresses do not change the detection rules.

## DNS collection and exports

The existing source remains **Sysmon Event 22** through the existing Windows Event Log reader. Sentinel does not install/reconfigure Sysmon or silently substitute a DNS-cache view. Cold start tails the configured source; events must be readable and actually recorded. Encrypted/application-specific DNS, event loss, missing permissions, source configuration and attribution races can reduce visibility. An empty DNS page is not proof of no DNS activity. Sysmon Event 3 can provide direction only when its `Initiated` value, PID/image lifetime and exact current socket endpoints match; polling direction remains unknown otherwise.

The raw QueryName, QueryResults and QueryStatus are retained. The current engine projection has no reliable query-type field: the UI shows a dash and JSON uses null, rather than guessing A/AAAA/TXT from returned addresses. Raw status is preserved in export (the UI renders status 0 as Success (0)). A process name is shown only from the event image or an exact already-attributed process-lifetime match. An unfamiliar domain is never a verdict. Existing repeated-DNS heuristic evidence can be associated with that exact process/domain and is labeled heuristic; no new detection rule is introduced.

**Export DNS** defaults to every retained event in the chosen time range, regardless of domain search. Explicit **Filtered domains only** also applies the domain search. A parameterized SQLite read selects all matching `sysmon_22` rows, independent of the 2,000-row view or the general event timeline cap. The export freezes the last loaded maximum event ID so late-arriving events cannot silently change its scope during the Save dialog. Record time, history-read time, export time, source, range and limitations distinguish an observation history from a complete DNS capture.

## Process and connection evidence

For each newly observed local executable path, one bounded worker calculates SHA-256 and asks Windows PowerShell's `Get-AuthenticodeSignature` for its status and signer. Automatic inspection skips files larger than 256 MiB; manual Inspect file retains its 1 GiB limit. UNC and mapped network paths are refused to avoid unexpected remote file access. The queue is bounded, results are cached by normalized path, Windows file ID, size and modified timestamp, and matching metadata is reused from retained local events after restart. File changes during hashing invalidate the result. A successful signature/hash does not mean the program is safe. Command lines are intentionally not collected or persisted; Windows service associations are not implemented. Protected files, queue pressure, policy restrictions and transient paths can leave metadata unavailable.

Process risk summarizes the process's evidence across its observed activity. Connection risk is a separate field tied to that exact remote IP and currently only reflects matching fresh/local reputation evidence. Severity uses the 0-19 informational, 20-39 low, 40-59 medium, 60-79 high and 80-100 critical bands. Critical needs one reputation family plus three other independent indicator families. Confidence is independent from severity and stays low for a single indicator/source. Unknown-direction sockets do not contribute to outbound cadence detections. WFP, ETW and Windows Security-auditing collectors are not implemented; no audit policy is changed automatically.

## Verification boundary

Tests cover the seven sections, preserved secondary tools, current data/details, protocol/state/search filters, exact all/filtered exports, partial table rendering, a live update during the Save dialog, DNS beyond the view limit, time/domain filters, null query types, copy/selection, triage/status, full analysis, settings, errors, asynchronous responsiveness and actual collector refresh wake-up. Native socket enumeration and real JSON/CSV output are checked separately without shipping host telemetry. Final suite/build/smoke results are in VALIDATION.md. External keyed services and a configured live Sysmon source remain dependent on the user's environment; no complete DNS capture or perfect malware detection is claimed.

