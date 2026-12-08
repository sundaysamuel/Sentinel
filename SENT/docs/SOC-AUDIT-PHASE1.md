# Cyber Suite SOC Edition - Phase 1 audit

Date: 2026-11-24. Scope: the whole repository at commit 69b2908 (backend 3,296 lines of PowerShell, frontend 1,693 lines of JS, 3 test suites). Method: every backend module read in full, plus runtime probes against a live server on a scratch config. Anything marked **(measured)** was reproduced; anything marked **(from code)** was read but not run.

This audit is written against the SOC Edition specification, not against the current "local analysis tool" purpose. Several findings are harmless for a single user on localhost and become serious the moment the platform is multi-user or reachable over a network.

## 1. What exists today

| Area | Implementation | Verdict |
|---|---|---|
| HTTP server | Hand-written non-blocking TcpListener loop, loopback only, GET/POST only, 16 KB headers, 64 KB body, 10 s read timeout, 64 connections (`40-http.ps1`) | Careful for its purpose. Not a base for a networked, multi-user, high-volume platform (see A-1). |
| Auth | One account in `config.json`; PBKDF2 hash; in-memory sessions; CSRF token on every POST (`30-auth.ps1`) | Sound single-user design. No users, roles, MFA, reset, session list. |
| Storage | `data/state.json` rewritten whole after each change, atomic replace + `.bak`, corrupt-file quarantine, v1 to v2 migration (`20-store.ps1`) | Safe against crashes. Not queryable, not concurrent, capped at 150 records. |
| Providers | AbuseIPDB, ip-api, Shodan InternetDB and CVEDB, Feodo (with fallback chain), Emerging Threats, CISA KEV, EPSS; one choke point `Invoke-HttpRaw`; cache, backoff, health, "failed is never clean" (`50-providers.ps1`) | Good. Keep and extend. |
| Scoring and analysis | Evidence-based scoring with confidence and priority (`60-scoring.ps1`, `65-analysis.ps1`) | Good. The rules and their tests are the specification to port. |
| Active check | TCP connect check, bounded, public targets need a flag (`66-active.ps1`) | Safe technique. Authorisation model is too weak for the spec (F-09). |
| Threat Watch | KEV, ransomware.live, Nigerian news RSS, Nigerian IOCs; sector and state inference labelled as inferred (`67-watch.ps1`) | Good and genuinely Nigeria-specific. Keep. |
| Reports | JSON, TXT, HTML, PDF (client-side) for IPs and CVEs (`70-reports.ps1`) | Works. Loose files, no ownership. |
| Frontend | 11 pages, strict CSP (`script-src 'self'`), no inline scripts, escaped output, offline Nigeria map | Keep. Most reusable asset for SOC Edition. |
| Tests | 189 PowerShell, 24 JS, 114 browser checks, all mocked (no internet, no real key) | Strong regression net. Not a security test. |

Not present at all: users and roles, MFA, TLS, database, background workers, log ingestion, event normalisation, detection rules, correlation, incidents, cases, evidence, playbooks, asset inventory, ATT&CK, CI, secret scanning.

## 2. Findings

Severity is for the SOC Edition target (multi-user, networked). "Today" says whether it matters in the current localhost tool.

| ID | Finding | Severity | Today | Evidence |
|---|---|---|---|---|
| F-01 | **Single account, no identity on records.** No users, roles or per-user ownership. Investigations and reports belong to nobody, so there is nothing for RBAC or IDOR checks to protect yet. | Critical | Low | `30-auth.ps1` (one `auth` entry in config), `20-store.ps1` (no owner field) |
| F-02 | **Login lockout is global, not per account or source.** Five failed logins with a wrong username lock the real owner out for 60 s, doubling to 15 min. Anyone who can reach the port can keep the owner locked out. **(measured)**: 5 attempts as "attacker", then the owner's correct password returned `login_locked`. | High | Low | `30-auth.ps1` 14-16, 242-267 (`$script:LoginFailures` is one counter) |
| F-03 | **No real audit trail.** The only record is `server.log`: no username, no source IP, no correlation id, no resource or result fields. A successful login logs "login ok" with no name. Rotation at 1 MB keeps one `.1` file and overwrites it, so older events are silently discarded. The log is plain text, writable, and not tamper-evident. **(measured)**: failed-login lines carry only "failed login attempt (N in a row)". | High | Medium | `00-core.ps1` 47-59, `30-auth.ps1` 259, 265 |
| F-04 | **Password hashing below current guidance.** PBKDF2-SHA256 at 120,000 iterations (OWASP currently recommends 600,000 for this algorithm). If SHA-256 is unavailable it silently falls back to SHA-1. Argon2id, as the spec asks, is not in .NET's built-in library, so it needs an external component. | Medium | Low | `30-auth.ps1` 17, 46-54 |
| F-05 | **Not deployable on a network.** No TLS, session cookie has no `Secure` flag, no HSTS **(measured)**: response is `HttpOnly; SameSite=Strict; Max-Age=28800` only. The Host allow-list is hard-coded to localhost. Both are correct for loopback and must change together before any network use. | High | None | `40-http.ps1` 158-169, `80-routes.ps1` 234, 240 |
| F-06 | **One slow call stalls everyone.** The server is a single loop. Provider fetches (`Invoke-HttpRaw`, timeouts up to 25 s) and active scans (`Start-Sleep` polling inside the loop, several seconds for the deep profile) run on that same loop, and the Threat Watch idle task also fetches there. With more than one user, or with log ingestion, this is a denial-of-service by design. **(from code)**; I did not time it. | High | Low | `40-http.ps1` 197-233, `50-providers.ps1` 37-75, `66-active.ps1` 98-122 |
| F-07 | **Silent data loss.** `Add-Investigation` drops the oldest records beyond 150. For a case or evidence system that is unacceptable, and nothing tells the user. | High | Medium | `20-store.ps1` 12, 121-128 |
| F-08 | **Storage cannot support the spec.** The whole state is serialised and rewritten per change; four separate stores (state, config, reports, watch) with no cross-file transaction; no indexes, queries or retention policy. | High | Low | `20-store.ps1` 114-117, `70-reports.ps1`, `67-watch.ps1` |
| F-09 | **Active-scan authorisation is a checkbox.** `authorized: true` in the request body is the whole control. Loopback and private addresses need no authorisation at all, so a logged-in user can probe any internal host one address at a time. No allow-listed scopes, no approver, no reason recorded, no per-scan record of who ran it. The spec (6.2) requires approved scopes, recorded configuration and audit. | High | Medium | `66-active.ps1` 62-70, `80-routes.ps1` 119-125 |
| F-10 | **Rate limits are per session and in memory.** Logging in again creates a fresh session and fresh counters. No per-IP or global limit. | Medium | Low | `30-auth.ps1` 227-233, 271-281 |
| F-11 | **Secrets handling is minimal.** The AbuseIPDB key is plaintext in `config.json`; no environment variable or secrets-store option; one provider key only. Redaction is exact-string replacement of registered values, so it misses a transformed or truncated key and ignores secrets shorter than 6 characters. | Medium | Low | `30-auth.ps1` 109, 184-195, `00-core.ps1` 35-45 |
| F-12 | **Report and investigation access has no ownership check.** Fine with one user; it becomes an insecure-direct-object-reference class of bug the moment there are two. | High (future) | None | `80-routes.ps1` 185-193 |
| F-13 | **Third-party mirrors for Feodo data.** When the primary fails, the fallback chain trusts a GitHub Pages and a pages.dev mirror. The UI labels it "via mirror", but the mirror can serve altered data. | Low | Low | `50-providers.ps1` 419-422 |
| F-14 | **Documentation drift.** `SECURITY.md` still says a random password is generated and printed on first run. That was replaced in October by choose-your-own-password. Corrected in this change. | Low | Low | `docs/SECURITY.md` |
| F-15 | **No CI, no secret scanning, no static analysis, no dependency inventory.** There is no `.github` directory and nothing prevents a secret reaching a release archive except my manual packaging step. | Medium | Medium | repository root |
| F-16 | **CSP allows inline styles.** `style-src 'unsafe-inline'` (needed by the map library and inline style attributes). Script injection is still blocked. | Low | Low | `40-http.ps1` 28 |
| F-17 | **Sessions are in memory only.** Restart signs everyone out, and there is no session list or remote revoke. | Low | Low | `30-auth.ps1` 11 |

### Checked and found sound

* **Secret exposure in the repository:** the current AbuseIPDB key appears in **0** working-tree files, **0** of all git commits, and **0** files in the delivered submission zip. History only contains test placeholders such as `MOCK-KEY-123456`. There is nothing to rewrite out of history.
* **Path traversal:** static files reject `..`, backslashes, NULs, dot-segments, unknown extensions, and re-check the resolved path is under `web/`. Report ids are `[A-Za-z0-9-]{3,40}`.
* **Request parsing:** header and body size limits, `Transfer-Encoding` refused, `Content-Length` validated, header injection in responses blocked, malformed requests answered 4xx.
* **CSRF:** every POST requires the per-session token; GET handlers do not change state.
* **XSS:** no inline scripts, strict script CSP, escaped output, tested with hostile provider strings.
* **SSRF:** outbound requests go to fixed provider URLs; the only user-controlled part is a validated IP or CVE id interpolated into the path. There is no user-supplied URL fetch today. This must be re-examined for webhooks, STIX/TAXII and integrations in later phases.
* **Constant-time hash comparison, secure randomness** for tokens and salts.
* **Error handling:** clients get generic messages with an error id; stack traces stay in the log.
* **"Failed is never clean":** provider failures are carried as `failed`, not as a clean verdict.

### Not verified

* Windows PowerShell 5.1: all tests ran on PowerShell 7.4.6.
* Real provider responses: all provider tests use mocks.
* No penetration test, fuzzing, dependency scan or static analysis has been run. Nothing here replaces the independent assessment the specification requires in Phase 9.
* The key rotation at AbuseIPDB: I cannot do it. The key was pasted into chat earlier, so it must be treated as exposed and replaced by you.

## 3. Retain, improve, redesign

* **Retain unchanged:** provider layer and its "failed is never clean" contract, scoring rules and their tests, Threat Watch with Nigerian focus and its inference labelling, the offline Nigeria state map, the frontend pages and CSP discipline, the three test suites as the regression baseline.
* **Improve in place:** audit logging, lockout, password hashing parameters, active-scan authorisation, secrets handling, packaging checks, docs.
* **Redesign:** identity and sessions (multi-user, RBAC, MFA), persistence (database), execution model (workers separate from the request path), transport security (TLS), and everything in spec Parts 4, 6.1, 7, 8, 9, 10, 11 that does not exist yet.

## 4. The architecture question that blocks the rest of Phase 1

The redesign items (F-01, F-04 as specified, F-05, F-06, F-08, F-12, F-17) cannot be completed well on the current runtime. The specification asks for Argon2id, TOTP, OIDC, PostgreSQL, background workers, TLS and a message queue. In this codebase each of those would mean adding a native library or hand-writing a protocol inside a single-threaded PowerShell loop. See `docs/SOC-ROADMAP.md`, section 2, for the options and my recommendation. I have not started any of that work and I need your decision first.

## 5. Phase 1 work that is safe to do now

These are independent of the runtime decision and each is worth doing whichever option you choose. See the roadmap for the ordered list and acceptance tests.

F-02 per-account and per-source lockout, F-03 structured tamper-evident audit log, F-04 iteration count and fallback, F-07 stop silent data loss, F-09 scan scope allow-list and scan records, F-10 limits that survive re-login, F-11 environment-variable secrets and stronger redaction, F-14 docs, F-15 CI with secret scanning and a release script that refuses to package a secret.
