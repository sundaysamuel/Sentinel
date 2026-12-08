# SOC Edition final report (all nine phases built under Option A; not production-ready)

Runtime decision (yours): **stay on PowerShell**, deploy on **Linux with Docker**. Windows PowerShell 5.1 compatibility was declared unimportant, so it was not verified. Several items in the specification cannot be met honestly on this runtime; they are listed in section 6.

## 1. Implemented
**Phase 1, security hardening (audit findings in `docs/SOC-AUDIT-PHASE1.md`)**
* Multi-user accounts and 8 roles with a deny-by-default route permission table, checked on every request against the user's current role.
* Password hashing PBKDF2-SHA256 at 600,000 iterations with silent upgrade at login; SHA-1 fallback removed.
* TOTP MFA (RFC 6238, replay-protected, 8 hashed recovery codes), admin-issued one-time reset tokens, forced password change, session list and revocation, login history.
* Lockout per account and source address, per-IP request budget, per-user rate limits that survive re-login.
* Hash-chained audit log with verification, retention, CSV/JSON export (formula-injection safe).
* Active-scan scopes (approved CIDRs, written reason, authorised flag); investigations over the cap are archived instead of dropped.
* Secrets from environment or `_FILE`; secret scanner, release script that refuses to package on a hit, CI workflow.
* Network mode: allowed hosts, trusted proxy client address, `__Host-` Secure cookie and HSTS behind TLS, request ids.
* Docker image, Compose with Caddy TLS proxy, deployment guide.

**Phase 3, SIEM foundation (`docs/SIEM.md`)**
* Log sources with per-source tokens, ingestion API, JSON/syslog/CEF/text parsers, normalisation, daily append-only storage with retention and a daily cap, search, separate syslog UDP/TCP forwarder.
* 11 declarative detection rules with ATT&CK ids, four rule types, custom rule file, enable/disable.
* Alerts with de-duplication, status, assignee, notes; SOC monitoring page; everything audited.

**Phase 4, threat intelligence (`docs/THREAT-INTEL.md`)**
* Indicator store (IP, domain, URL, hashes, e-mail) with lifecycle active / expired / revoked / allowlisted; analyst decisions are never overridden by feeds; expiry by time to live; capacity limit reported, never silent.
* Feed manager: Feodo, Emerging Threats, URLhaus (all off until enabled), custom list/CSV/STIX feeds with https-only, public-address-only fetching, and a MISP connector. A failing feed is shown as failed and leaves the store untouched.
* Every ingested event is matched before storage; matches tag the event and raise one de-duplicated alert (CS-TI-001, ATT&CK T1071) with severity from the indicator; new indicators are retro-hunted against recent events; confidence threshold and allowlist suppress noise.
* STIX 2.1, CSV and JSON export (audited); STIX and CSV import; "Indicators and feeds" page; new permissions `ioc.read`, `ioc.write`, `feed.manage`.

**Phase 5, vulnerability and asset management (`docs/VULNERABILITY-MANAGEMENT.md`)**
* Asset inventory; findings from CSV (Greenbone, Nessus, generic) and Nmap XML (DTD refused); merge on re-import; reopen on regression; visible risk score, P1 to P4, SLA deadlines, overdue flag; risk acceptance with reason and expiry (`vuln.accept`); CVE enrichment; CSV export; page "Assets and vulnerabilities". **No scanning is performed by the application.**

**Phase 6, cases and evidence (`docs/CASES-AND-RESPONSE.md`)**
* Cases with append-only timeline, links to alerts, indicators, assets and findings, tiers and escalation, required resolution, metrics, HTML report; chunked evidence upload with SHA-256 on receipt, re-verification on every download, chain-of-custody log, refusal on integrity failure.

**Phase 7, response workflows (SOAR)**
* Three playbooks, all disabled by default. Automatic steps: enrich, open case, note, notify (in-app, webhook, SMTP). Containment steps (block IP/domain, disable account, isolate host) exist only behind a global switch plus approval by a different person with expiry, target validation, preview, and a ticket (default) or webhook executor. No automatic blocking, disabling or isolation.

**Phase 8, ATT&CK, hunting, sensors (`docs/HUNTING.md`)**
* Coverage view over a **curated 107-technique subset**; hunts (search, save, run, add to case); Sigma **subset** importer; Zeek, Suricata and Wazuh JSON normalisation; rule CS-IDS-001.

**Phase 9, readiness work**
* `scripts/backup.ps1` / `restore.ps1` (SHA-256 manifest, optional AES-256-GCM), `scripts/load-test.ps1` with a measured result, `docs/RUNBOOKS.md`, `docs/PRODUCTION-CHECKLIST.md`, SOC overview page and report.

## 2. Files
Created: `backend/lib/73-assets, 74-cases, 75-soar, 76-attack, 77-overview, 84-assets-routes, 85-cases-routes, 86-soar-routes, 87-attack-routes .ps1`; pages `assets, cases, response, hunt, overview .html` with matching `web/js/*.js`; `scripts/backup.ps1, restore.ps1, load-test.ps1`; docs `VULNERABILITY-MANAGEMENT, CASES-AND-RESPONSE, HUNTING, RUNBOOKS, PRODUCTION-CHECKLIST`.
Modified: `26-rbac` (new permissions), `68-siem` (formats, filters), `69-detection` (CS-IDS-001, response hook), `80-routes`, `server.ps1`, `core.js` (navigation), tests, README, API, SECURITY, TESTING, SIEM, DEPLOYMENT.

## 3. Security improvements
Everything in earlier phases plus: XXE-safe XML import, second-person approval, evidence integrity verification, SSRF-checked webhooks, secrets only from the environment, encrypted backups, restricted YAML parser, new permissions enforced server-side and tested per role.

## 4. Tests (all run, all passed)
PowerShell **328/328** (including server tests), JavaScript **24/24**, browser **162/162**, secret scan passed. New tests cover scoring and SLA, imports including an XXE attempt, risk acceptance rules, regression reopen, case rules, evidence chunking, hash mismatch and tamper detection, report escaping, playbooks disabled by default, approval rules (self-approval refused, expiry, target validation, webhook payload), settings validation, ATT&CK states, hunts, Sigma supported and unsupported inputs, sensor formats, overview, backup/restore round trip and tamper refusal, and role/CSRF checks on every new route. Browser tests drive the five new pages including a real file upload and download.
Measured once: **about 214 events/s** ingest, median batch latency 344 ms (shared sandbox, loopback).

## 5. Known limitations (stated, not hidden)
* Windows PowerShell 5.1 was not tested. Real providers, feeds, SMTP, Slack, MISP, firewalls, Wazuh, Zeek and Suricata were **never contacted**: mocks and sample records only.
* The Docker image and Compose were **not built or run**; CI has not run on GitHub.
* PBKDF2 instead of Argon2id; no SSO; TOTP secrets and evidence are stored unencrypted on disk; the audit log is tamper-evident, not tamper-proof.
* The ATT&CK dataset is a hand-typed curated subset. Sigma import is a subset. Zeek/Suricata/Wazuh support is for JSON logs only; the application is not a sensor or an agent.
* Risk-score weights are a judgement, not a standard. Rules are untuned and tested on synthetic events.
* Throughput is limited (single thread, about 200 events/s here); correlation state is lost on restart; data is JSON files in memory, not a database.
* The evidence feature proves integrity since receipt only; it is not a forensic or legal chain-of-custody certification.
* No independent penetration test. **This is not production-ready.**

## 6. Not possible on this runtime
OIDC/SAML SSO; Argon2id; PostgreSQL and real migrations; worker isolation and true concurrency; high-volume ingestion; an endpoint agent; encrypted-at-rest secrets without an external key store.

## 7. How to run
`pwsh backend/server.ps1` (local) or `docker compose up -d --build` (see `docs/DEPLOYMENT.md`). Tests: `pwsh tests/run-tests.ps1`, `node --test tests/js/*.test.js`, `python3 tests/e2e/run_e2e.py`.

## 8. Needed from you
* **Add your AbuseIPDB key yourself** (`"abuseipdbKey"` in `config.json`, or `CYBERSUITE_ABUSEIPDB_KEY`). It is not in the repository or the zip. **Rotate the key that was pasted into chat.**
* Build and run the Docker image on the Linux server, run the full test suites there, and tune the rules on your real logs.
* Decide whether to commission an independent security review before anyone depends on this.
