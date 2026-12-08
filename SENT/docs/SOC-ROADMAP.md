# Cyber Suite SOC Edition - implementation plan

Companion to `docs/SOC-AUDIT-PHASE1.md`. Finding ids (F-xx) refer to that report.

## 1. Honest scope statement

The specification describes a SIEM, SOAR, vulnerability manager, case manager, threat-intelligence platform and hunting workspace in one product. Mature projects already do each of these (Wazuh, Security Onion, TheHive, Shuffle, OpenCTI, MISP, Greenbone), and each has had years of work by teams. This plan therefore follows the specification's own rule 5: **integrate established components for the heavy parts and build what is unique**.

What is unique here, and worth building: Nigeria-focused intelligence and alerting, one analyst workflow across intelligence, events, vulnerabilities and incidents, and the existing evidence-based scoring with its "failed is never clean" contract.

What I will not do: claim any phase is complete before its tests pass, show simulated operational data outside a labelled demo mode, or call the result production-ready. Production readiness needs the independent assessment in Phase 9.

## 2. Decision needed before Phase 2: runtime for the SOC core

| Option | What it means | For | Against |
|---|---|---|---|
| **A. Stay on PowerShell** | Extend the current server for everything | No rewrite; one language | Single-threaded loop (F-06) cannot ingest events and serve analysts together; no TLS, Argon2id, TOTP, OIDC or PostgreSQL driver without bundling native DLLs; hand-written HTTP stack would need to be security-reviewed forever |
| **B. Keep PowerShell app as "Cyber Suite Lite"; build the SOC core on Python 3.12 + FastAPI + PostgreSQL (recommended)** | Lite stays working and supported for single-user local use. The SOC core is a new service. The existing frontend, provider logic, scoring rules, Threat Watch and all test cases are ported, with the current 189/24/114 tests acting as the behavioural specification | Mature libraries for every requirement (argon2-cffi, pyotp, Authlib/OIDC, SQLAlchemy + Alembic, asyncio workers, OpenAPI generated automatically, syslog/TLS servers); real concurrency; large security-tooling ecosystem (Sigma, STIX, MISP, TheHive clients) | Two codebases for a period; a port to verify; you would need to be comfortable maintaining Python |
| **C. Rewrite the core in C#/.NET** | Same shape as B on the .NET stack | Best fit if the organisation is Windows-only; Argon2id via a NuGet package; good async and Windows Event Log support | Fewer security/CTI libraries than Python; larger switch from your current skills |

My recommendation is **B**. This does conflict with the instruction not to replace the application, so I want your approval rather than assuming it: Option B preserves the working app and everything in it, but the SOC core is a new project. If you prefer A, I will do it, but I will say plainly which spec items it cannot honestly meet.

Also needed from you: which deployment is realistic for the Nigerian organisation (one server, Windows or Linux, how many analysts, can they run Docker), because that decides how much of Part 16 is worth building.

## 3. Phase 1 - audit and hardening (this phase)

### 3a. Done in this step
* Complete audit (`SOC-AUDIT-PHASE1.md`), verified by code reading and runtime probes.
* Repository, git history and release archive scanned for the AbuseIPDB key: none present.
* `SECURITY.md` corrected (F-14).

### 3b. Runtime-independent work, in this order
Each item ends with the test that must pass before the next starts. All existing tests must stay green.

1. **Lockout keyed per account and per source (F-02).** Counters per username and per remote address; an unknown username must not lock a real account. Test: five failures as a different username leave the owner able to sign in.
2. **Structured audit log v1 (F-03).** JSON-lines file separate from the server log. Fields: timestamp, user, source IP, action, resource, result, severity, correlation id (also returned in an `X-Request-Id` header). Hash chain (each record carries the hash of the previous) so edits and deletions are detectable, plus a verify command. Rotation to dated archives with a configurable retention instead of overwriting. Events: login, logout, failure, password change, investigation, scan, report create and download, config and key changes, reset. Test: tampering with one line is detected; failed logins record the attempted username and address; no event contains a secret.
3. **Stop silent data loss (F-07).** Remove the hard cap or turn it into a configured archive that is never discarded without a visible notice. Test: 200 investigations are all retrievable.
4. **Password hashing (F-04).** Raise PBKDF2-SHA256 to 600,000 iterations; rehash transparently on next successful login; remove the silent SHA-1 fallback (fail loudly instead). Argon2id is deferred to the SOC core because it needs an external library. Test: old hashes still verify and are upgraded.
5. **Active-scan authorisation (F-09).** Config-defined allow-listed scopes (CIDR lists); anything outside is refused whatever the flag says; the request must carry a reason; every scan writes an audit event and a scan record; private ranges are no longer implicitly allowed. Test: out-of-scope target refused with the flag set.
6. **Rate limits that survive re-login (F-10).** Counters keyed by user and by source address. Test: logging out and in does not reset a limit.
7. **Secrets (F-11).** `CYBERSUITE_ABUSEIPDB_KEY` environment variable takes precedence over `config.json`; provider credentials become a named list rather than one hard-coded field; redaction also covers the key's common transformed forms and the Authorization/Key header names; safe `config.example.json` (already present) plus an env example file. Test: the key never appears in log, API response, report, or error text with env or file configuration.
8. **Secret scanning and CI (F-15).** `scripts/scan-secrets.ps1` (pattern and exact-value scan of tree, history and archives) wired into a release script that refuses to build a package on any hit; a CI workflow running the three suites, PSScriptAnalyzer and gitleaks. Test: a planted dummy key makes the packaging step fail.
9. **Docs.** Security, architecture, API, testing, and a changelog for the phase.

### 3c. Runtime-dependent Phase 1 items
Multi-user accounts, RBAC with the eight roles, TOTP, password reset, session list and revocation, login history, optional OIDC, TLS and `Secure` cookies (F-01, F-05, F-12, F-17) are designed in the audit but **not started**. Under option B they are built once, properly, in the SOC core in Phase 2, not twice. A role and permission matrix will be written first and reviewed by you.

### 3d. Your actions
* **Rotate the AbuseIPDB key** at AbuseIPDB (Account, API) and put the new one in `config.json` or the environment variable. The old key was pasted into chat and must be considered exposed. I cannot do this for you.
* Keep the PRIVATE zip off shared drives; give your HOD only the submission zip.

### 3e. Exit criteria
All three existing suites plus the new tests green; audit and docs updated; findings F-02, F-03, F-04 (partly), F-07, F-09, F-10, F-11, F-14, F-15 closed with evidence; the rest listed as open with the phase that closes them. Deliverable: hardened Cyber Suite Lite.

## 4. Later phases

Sizes are relative effort: S under a week, M weeks, L months, XL many months. They assume one developer and are estimates, not commitments.

| Phase | Core deliverable | Size | Key decisions and honest limits |
|---|---|---|---|
| 2. Database and architecture | PostgreSQL schema and migrations, worker process, versioned REST API with OpenAPI, users/roles/sessions/audit tables, TLS behind a reverse proxy, importer from `state.json` | L | Redis or RabbitMQ only if a Postgres-backed queue proves insufficient (spec: no infrastructure for show). SQLite profile for demo. |
| 3. SIEM | Ingestion API + syslog (UDP/TCP/TLS) + JSON, normalisation to an ECS subset, storage and search, 10-15 tested detection rules with ATT&CK tags, simple correlation, SIEM dashboard from real counters | XL | Throughput target is set only after benchmarking on your hardware. Windows Event Forwarding and agent collection are done by integrating Wazuh/Sysmon, not by writing an agent. CEF/LEEF parsers are included; full "every device" coverage is not realistic. |
| 4. Threat intelligence | IOC store with lifecycle, feed manager, enrichment of events, STIX 2.1 export, one of MISP/OpenCTI connectors | L | Only providers whose licence permits your use (ip-api, InternetDB and CVEDB are non-commercial). Each new provider needs a key you own. |
| 5. Vulnerability management | Asset inventory, imports, Nmap/Greenbone integration with scope enforcement, risk prioritisation (CVSS, EPSS, KEV, criticality), remediation workflow | L | Version-match results are labelled "inferred", never "confirmed". Active scanning only inside allow-listed scopes. |
| 6. Incidents and cases | Incidents from alerts, case workspace, evidence with SHA-256 and chain of custody, timelines, escalation L1 to L3, case reports | L | Evidence storage needs a decision on location and backup. |
| 7. SOAR | Playbooks A-C from the spec, approval queue, execution history, notification integrations | L | No automatic blocking, account disabling or isolation. Those actions ship disabled, behind approval and role checks, with a preview and rollback where the target system supports it. |
| 8. Advanced SOC | ATT&CK matrix and coverage, hunting workspace, Wazuh/Zeek/Suricata ingestion, Sigma import | XL | Network features are metadata, not packet capture, and are labelled so. Endpoint process data is shown only where telemetry exists. |
| 9. Production readiness | Pen test (independent), load and backup/restore tests, hardened deployment profiles, runbooks, user acceptance | L | Needs people and environments outside this tool. |

Parts 12 (alerting and notifications), 13 (reporting), 14 (dashboards), 15 (administration) and 18 (UX) are built incrementally inside the phase that produces their data, not as separate phases.

## 5. Working rules for every phase

* A git tag and a package checkpoint before each phase; migrations, never destructive changes.
* Tests first for each control; existing suites must pass before moving on.
* Every statistic comes from stored data; demo data lives in a separate, labelled dataset.
* End of phase report: implemented, files created and modified, security improvements, tests run (passed/failed), known limitations, remaining tasks, how to run.
* Nothing is marked done unless it was run and passed.

## 6. What I need from you

1. Option A, B or C for the SOC core (section 2). Without an answer I will do only section 3b, which is safe under every option.
2. Realistic deployment target: operating system, number of analysts, whether Docker is acceptable.
3. Confirmation that you have rotated the AbuseIPDB key.

## 7. Status
All phases were built under Option A (PowerShell, Linux with Docker). See `docs/SOC-PROGRESS.md` for what is done, what is limited and what is not production-ready.
