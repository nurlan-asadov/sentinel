# Implemented scope and remaining work

| Area | Implemented | Limits / next improvement |
|---|---|---|
| Live network | TCP/UDP endpoints, listener states, process and parent-path association, first/last observed transitions, exact recent Sysmon Event 3 direction where socket tuple matches | Polling misses short flows; unmatched direction stays unknown; UDP remote endpoint often unavailable |
| Processes | Name/PID/start time/path/parent and parent path; bounded background SHA-256, file stat, Authenticode signer/status for newly observed local executables; cache reuse keyed by Windows file ID, size and modified time | UNC/mapped network paths are refused; queue may lag, files over 256 MiB are skipped automatically; protected-process access, process snapshot races; no command line/service association |
| File investigation | Automatic bounded metadata collection plus manual SHA-256/stat/AuthentiCode check and evidence record | Manual checks up to 1 GiB; no expected-publisher baseline |
| DNS and event telemetry | Optional existing Sysmon 1/3/22 incremental reader, XML parser, five-minute same-process/IP DNS correlation, run-cumulative source queue receive/enqueue/process/drop counters | Requires installed/configured/readable source; app counters do not prove source completeness; no direct ETW/WFP or Security audit reader; no guaranteed complete capture |
| Behaviors | Periodic new flows, variance/CV/count, fanout, writable path, signature, early network, Office/interpreter ancestry, repeated DNS | Heuristics only; no payload inspection or trained anomaly model |
| Risk | Separate process and exact-connection risk, family deduplication, 0-19/20-39/40-59/60-79/80-100 severity bands, independent low/moderate/high confidence, evidence/recommendation, reputation-plus-three-family critical gate | Weights fixed in code; no automatic confirmed compromise; one signal stays low confidence |
| Intelligence | Modular local CIDR lists, VT, AbuseIPDB; TTL cache, persisted rate limit, manual consent per public IP | Keyed providers need keys; live providers need user verification; no automatic public-feed downloads or domain feeds |
| Alerts | Stable dedup ID, acknowledgement, false-positive record, expiring process suppression | Suppression scoped to one process lifetime; no GUI revoke before expiry yet |
| UI | 7 main sections, preserved secondary tools, search/sort/tables/evidence, source/privacy config | No charts; most evidence is tables; no localization |
| Reports | JSON/CSV/HTML/Markdown, time range, selected alerts, escaped data | UI history capped; exports can be large; selected report also includes in-range reputation/audit context |
| AI | Off by default, manual compatible endpoint, redacted preview, explicit consent, Credential Manager key | No live provider test without credentials; provider output is advisory |
| Safe actions | Open containing folder, copy evidence, file hash evidence, Event Viewer, confirmed custom Defender request | Defender can remediate under its own configured policy; privileged scan not run in validation |
| Firewall | Narrow reviewed manual procedure including preview/review/removal | No automated firewall module; manual actions are not app-audited |
| Engineering | Worker isolation, bounded exponential worker restart watchdog, SQLite WAL, bounded queues/log rotation/retention, app-side collector and queue health details, unit + integration smoke tests | No independent penetration review, installer signing, long-run load or enterprise validation |

Behavioral memory guardrails: at most 4,096 callback streams, DNS streams and process destination maps; at most 512 timestamps per stream and 4,096 destinations per process. Oldest-inserted streams are evicted at saturation, reducing detection coverage during extreme churn. Sysmon queue is 2,048 items; overflow is reported as a telemetry gap.

Future priorities: subscription-based ETW/WFP telemetry with tested source-loss accounting; durable Sysmon bookmarks; safe policy-owned firewall module; verified licensed feed adapters/domain matching; rate-quota accounting per provider plan; baseline process destination profiles; suppression management UI; robust record provenance and signed reports; long-running load, Windows version matrix, packaging/code signing and accessibility tests.

Current additions: Network Export All and DNS CSV/JSON export use complete source data with explicit all/filtered scope, timestamps, atomic writes and source limitations. Automatic metadata uses a bounded background worker; direction is only taken from a recent exact Sysmon Event 3 match; DNS links are limited to same-process observations within five minutes; and process risk is not copied to every connection. See UI_REDESIGN.md.

