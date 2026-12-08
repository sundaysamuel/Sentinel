# SIEM foundation (SOC Edition, Phase 3 start)

What this is: a small log-collection, search, detection and alerting layer inside Cyber Suite. What it is not: a replacement for Wazuh, Splunk, Elastic or a commercial SIEM. Read "Limits" before relying on it.

## How events get in

```
log source --HTTPS--> POST /api/siem/ingest  (Authorization: Bearer <source token>)
syslog UDP/TCP -----> backend/syslog-forwarder.ps1 --HTTP(S)--> POST /api/siem/ingest
```

1. Sign in as a Super Administrator or SOC Manager, open **SOC monitoring**, and create a log source. Choose its format (JSON, syslog, CEF or plain text). The token (`csi_...`) is shown once and stored only as a hash. Revoke a source to stop it at once.
2. Send `{"events": [ ... ]}`. For syslog, CEF and text each event is a string; for JSON each event is an object. At most 500 events and 64 KB per request, and 120 requests per minute per source.
3. Reply `202` with `{accepted, rejected, parseErrors, droppedForCap}`. One malformed event never blocks the others in the batch.

```bash
curl -X POST https://soc.example/api/siem/ingest \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"events":["<38>Nov 24 10:50:01 web01 sshd[99]: Failed password for root from 203.0.113.9 port 5555 ssh2"]}'
```

`scripts/send-sample-events.ps1` sends clearly labelled sample events (tag `sample`, shown as a "sample data" badge) so the page can be demonstrated. Real and sample data are never mixed silently.

## Parsers and normalisation

| Format | Handled |
|---|---|
| JSON | Common field aliases (`src_ip`, `user`, `EventID`, `CommandLine`, `url`, `user_agent`, ...); Windows event ids 4624, 4625, 4634, 4647, 4672, 4688, 4720, 4722, 4724, 4726, 4728, 4732, 4756, 1102, 104, 7045 are mapped to categories and actions |
| syslog | RFC 3164 and RFC 5424 headers; sshd failed/accepted/invalid-user lines are extracted |
| CEF | Header and extension keys `src dst spt dpt suser duser act outcome msg rt request dvchost` |
| text | The line becomes `message`; no fields are guessed |

Events are stored with flat, ECS-like fields: `timestamp, ingested, log.source, log.format, event.category, event.action, event.outcome, event.code, host.name, source.ip, source.port, destination.ip, destination.port, user.name, process.name, process.command_line, url.original, http.method, http.status, http.user_agent, message, raw, tags`. Invalid IPs are dropped and tagged, control characters are removed, long values are cut. If an event has no usable timestamp it gets the arrival time and the tag `time-from-ingest`. Syslog 3164 timestamps carry no year or zone: they are read as UTC.

## Detection rules

Rules are data (conditions, group, window, threshold), listed on the SOC page with their MITRE ATT&CK tactic and technique. Types: `match`, `threshold`, `distinct`, `failure_then_success`.

| Id | Detects | ATT&CK |
|---|---|---|
| CS-AUTH-001 | 8+ failed logons from one source in 5 min | T1110 |
| CS-AUTH-002 | One source failing as 5+ different accounts in 10 min | T1110.003 |
| CS-AUTH-003 | Success after 5+ failures from the same source (critical) | T1078 |
| CS-WIN-001 | Audit log cleared (1102/104) | T1070.001 |
| CS-WIN-002 | Local account created (4720) | T1136.001 |
| CS-WIN-003 | Member added to a security group (4728/4732/4756) | T1098 |
| CS-PROC-001 | PowerShell with an encoded command | T1059.001 |
| CS-NET-001 | 20+ distinct destination ports from one source in 1 min | T1046 |
| CS-WEB-001 | SQL injection pattern in a URL | T1190 |
| CS-WEB-002 | Path traversal pattern in a URL | T1190 |
| CS-WEB-003 | Known scanner user agent | T1595 |
| CS-IDS-001 | Network sensor raised an intrusion alert (Suricata) | T1190 (coarse default) |

Alerts with the same rule and entity merge into one (counted in `occurrences`) for one hour. Analysts set status (new, investigating, resolved, false positive) and add notes (L1 and above); assigning needs `alert.manage`. Every creation, status change and note is in the audit log. Rules can be disabled (Super Administrator, SOC Manager, L3). Extra rules go in `data/siem/rules.custom.json` in the same shape; invalid or duplicate rules are skipped and logged. Rule ids must look like `CUS-AUTH-001`.

## Storage, retention and search

* Events: `data/siem/events-YYYYMMDD.jsonl`, append-only. Whole days older than `siem.retentionDays` (default 30) are deleted at start-up. Daily cap `siem.maxEventsPerDay` (default 200,000); events over the cap are refused and an audit record is written.
* Alerts: `data/siem/alerts.json` (closed alerts beyond 5,000 move to a monthly archive file). Sources: `data/siem/sources.json` (hashes only).
* Search covers the newest 5,000 events held in memory by default. Ticking "Search stored files" scans up to 50,000 lines newest-first and says when it stopped early.
* Dashboard numbers are counted from stored events and alerts. With no sources it shows zeros.

## Limits (read these)

* **Throughput.** The HTTP server is single-threaded. Plan for tens of events per second. No benchmark has been run on your hardware; do that before choosing a retention or volume. For hundreds or thousands per second use Wazuh/Elastic/Splunk and forward only alerts here.
* **Windows of time.** Correlation windows use arrival time. Correlation state is in memory and resets on restart.
* **Search** is a substring scan, not an indexed query language. There is no field syntax beyond the filter boxes.
* **Rules** are starting points, tested on synthetic events only. Expect false positives and tune them. No rule has been validated against real attack traffic.
* **No agent.** Windows collection means forwarding events as JSON (for example from a log shipper) or integrating Wazuh/Sysmon; this project does not include an endpoint agent.
* **Syslog forwarder.** Plain UDP/TCP, newline framing, no TLS listener, no authentication of senders. Keep it on a trusted segment or behind a TLS relay. UDP can lose messages.
* **Storage** is flat files, not a database. Event files are not encrypted or signed (unlike the audit log, which is hash-chained). Protect the data directory.
* Detection does not block, disable or isolate anything. Response actions are a later phase and will require approval.
