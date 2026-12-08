# API

All routes are on `http://localhost:8090`. JSON in, JSON out. Errors look like
`{"error":{"code":"non_public_ip","message":"..."}}`. All POSTs need `Content-Type: application/json` and the header `X-CSRF-Token` (value from `/api/session` or `/api/login`).

| Method & path | Auth | Purpose |
|---|---|---|
| `GET /api/session` | no | `{authenticated, username, csrf}` |
| `POST /api/login` `{username,password}` | no | Sets the `cs_session` cookie (HttpOnly, SameSite=Strict). 401 on bad credentials; 429 after 5 failures (lock doubles up to 15 min) |
| `POST /api/logout` | yes | Destroys the session |
| `GET /api/health` | yes | Version, uptime, key configured?, provider health (calls, failures, last error, quota) |
| `GET /api/dashboard` | yes | Aggregated statistics from stored investigations |
| `GET /api/state` | yes | Investigations |
| `GET /api/investigations?ip=&type=` | yes | Filtered investigations |
| `POST /api/analyze` `{ip}` | yes, rate-limited | Reputation investigation |
| `POST /api/scan` `{target, profile:"quick"|"standard"|"deep"}` | yes, rate-limited | Passive exposure investigation |
| `GET /api/feeds?refresh=1` | yes | Indicators + per-source status |
| `POST /api/reports` `{ip}` or `{investigationId}` | yes | Creates and saves a report |
| `GET /api/reports` | yes | Saved reports |
| `GET /api/reports/{id}?format=json|txt|html&download=1` | yes | A saved report |
| `POST /api/reset` `{confirm:"RESET"}` | yes | Backs up then clears investigations |
| `POST /api/siem/ingest` `{events:[...]}` | source token (`Authorization: Bearer csi_...`) | Log ingestion. 202 `{accepted,rejected,parseErrors,droppedForCap}`; 401 bad/revoked token; 413 batch over 500; 429 source over 120 requests/min. No cookie or CSRF header |
| `GET /api/ioc?type&status&source&q&limit&offset` | `ioc.read` | Indicator list, newest first, with `total` |
| `GET /api/ioc/stats` | `ioc.read` | Counts by status, type and source; added in 24 h; matches |
| `GET /api/ioc/lookup?value=` | `ioc.read` | Local store only (no network): exact and parent-domain matches |
| `GET /api/ioc/export?format=stix\|csv\|json&status=` | `ioc.read` | Download; audited |
| `POST /api/ioc` `{value,confidence?,severity?,tlp?,tags?,description?,ttlDays?,status?}` | `ioc.write` | Add one (status active or allowlisted); 409 if present |
| `POST /api/ioc/import` `{text,format?,confidence?,severity?,tlp?,tags?,ttlDays?}` | `ioc.write` | Paste list, CSV or STIX; returns counts and retro-hunt result; max 60 KB and 20,000 indicators |
| `POST /api/ioc/update` `{id,status?,confidence?,severity?,tlp?,tags?,description?,note?}` | `ioc.write` | Lifecycle change or edit |
| `GET /api/ioc/feeds` | `ioc.read` | Feeds with last result |
| `POST /api/ioc/feeds` `{name,kind,url,confidence?,ttlDays?,intervalHours?,allowPrivate?}` | `feed.manage` | Add (off until enabled); 400 `unsafe_url` for http, credentials, private targets |
| `POST /api/ioc/feeds/update` `{id,enabled?,intervalHours?}` | `feed.manage` | Enable, disable, interval |
| `POST /api/ioc/feeds/delete` `{id}` | `feed.manage` | Custom feeds only |
| `POST /api/ioc/feeds/refresh` `{id}` | `ioc.write` | Run now; 502 with the reason if the feed failed (store untouched) |
| `GET /api/siem/summary` | `siem.read` | Counters from stored events and alerts |
| `GET /api/siem/events?q&sourceIp&user&host&category&outcome&from&to&limit&offset&archive=1` | `siem.read` | Search; `archive=1` scans stored files (bounded) |
| `GET /api/siem/alerts?status&severity` | `alert.read` | Alerts, newest activity first |
| `POST /api/siem/alerts/update` `{id,status?,assignee?,note?}` | `alert.triage` (`alert.manage` to assign) | Triage |
| `GET /api/siem/rules` / `POST /api/siem/rules/toggle` `{id,enabled}` | `rule.read` / `rule.manage` | Detection rules |
| `GET /api/siem/sources` / `POST /api/siem/sources` `{name,format}` / `POST /api/siem/sources/revoke` `{id}` | `siem.manage` | Log sources; the token is returned once on create |
| `GET /api/assets?status&criticality&q` / `POST /api/assets` `{name,ips?,criticality?,owner?,internetFacing?}` / `POST /api/assets/update` `{id,...}` | `asset.read` / `asset.write` | Asset inventory |
| `POST /api/assets/import-nmap` `{text}` | `asset.write` | Nmap XML (DTD refused) |
| `GET /api/vulns?status&priority&assetId&overdue=1&kev=1&q` / `GET /api/vulns/summary` / `GET /api/vulns/export?status=` | `vuln.read` | Findings, counts, CSV (audited) |
| `POST /api/vulns` / `POST /api/vulns/import` `{text}` / `POST /api/vulns/enrich` `{id}` | `vuln.write` | Manual finding, CSV import, CVE enrichment |
| `POST /api/vulns/update` `{id,status?,note?,acceptReason?,acceptUntil?}` | `vuln.write` (`vuln.accept` to accept a risk) | Status changes need a note; acceptance needs reason and end date within 1 year |
| `GET /api/cases?status&severity&assignee&q` / `GET /api/cases/detail?id` / `GET /api/cases/metrics` / `GET /api/cases/report?id` | `case.read` | Cases, detail with timeline and evidence, metrics, HTML report (audited) |
| `POST /api/cases` `{title,severity?,description?}` / `POST /api/cases/update` `{id,status?,note?,severity?,assignee?,linkKind?,linkRef?,resolutionSummary?,rootCause?,lessons?}` / `POST /api/cases/escalate` `{id,reason,assignee?}` | `case.write` (`case.close` for resolved/closed) | |
| `POST /api/cases/evidence/start` `{caseId,name,size,description?}` / `.../chunk` `{uploadId,index,data(base64)}` / `.../finish` `{uploadId,sha256?}` / `.../cancel` | `evidence.write` | Chunked upload; hash checked on receipt |
| `GET /api/cases/evidence/download?caseId&id` | `evidence.read` | Re-verifies the hash; 5xx integrity error if altered |
| `GET /api/soar/playbooks` / `runs` / `approvals?status` / `notifications` / `settings` | `soar.read` (`settings`: `soar.manage`) | |
| `POST /api/soar/playbooks/toggle` `{id,enabled}` / `POST /api/soar/settings` / `POST /api/soar/test-notify` | `soar.manage` | Playbooks start disabled |
| `POST /api/soar/preview` / `POST /api/soar/run` `{playbookId,alertId}` | `soar.run` | Dry run / run by hand |
| `POST /api/soar/approvals/decide` `{id,decision:approve\|reject,note?}` / `POST /api/soar/approvals/confirm` `{id,note?}` | `soar.approve` | Approver must differ from requester |
| `GET /api/attack/coverage` | `hunt.read` | Rule coverage of the curated ATT&CK subset |
| `GET /api/hunts` / `POST /api/hunts/search` `{query,archive?}` / `POST /api/hunts/run` `{id}` | `hunt.read` | |
| `POST /api/hunts` `{name,technique?,query}` / `POST /api/hunts/delete` `{id}` / `POST /api/hunts/tocase` `{caseId,title,query}` | `hunt.write` | |
| `POST /api/siem/rules/import-sigma` `{yaml}` | `rule.manage` | Sigma subset; per-rule unsupported reasons |
| `GET /api/soc/overview` / `GET /api/soc/overview/report` | `siem.read` | Counted figures; HTML download |

Status codes: 400 validation, 401 not signed in, 403 CSRF/Host/Origin, 404, 405 (only GET/POST), 408 slow client, 413 body > 64 KB, 415 wrong content type, 429 rate limit/lockout, 431 headers > 16 KB, 500 unexpected (with `errorId`).
Rate limit: 30 analyses/scans per minute per session.
