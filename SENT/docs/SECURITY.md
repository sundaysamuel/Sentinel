# Security

Scope: a **localhost-only** analysis tool. It is not designed or hardened for exposure on a network.

## Controls

| Area | Control |
|---|---|
| Network exposure | Binds to `127.0.0.1` only. Requests whose `Host` header is not `localhost`/`127.0.0.1`/`[::1]` on the right port are refused (DNS-rebinding defence); a foreign `Origin` is refused. No CORS headers are sent. |
| Authentication | Server-side. PBKDF2-SHA256 (120 000 iterations, random salt) hash in `config.json`; constant-time compare. On first open the user chooses a username and password in the browser (nothing is generated or printed); only the hash is stored. Credentials are not stored in JavaScript. |
| Sessions | 256-bit random id in an `HttpOnly; SameSite=Strict` cookie; 60 min idle / 8 h absolute expiry; logout destroys it server-side. |
| CSRF | Every POST needs a per-session `X-CSRF-Token`, plus `SameSite=Strict`, JSON-only content type and Origin check. |
| Brute force | 5 failed logins lock the account for 60 s, doubling to 15 min. 30 analyses/min per session. |
| Input | Strict IPv4/IPv6 validation; private/reserved addresses are never sent to providers; enum/range checks; 64 KB body, 16 KB header limits; GET/POST only; chunked bodies refused. |
| Slow-client DoS | Non-blocking server; incomplete requests dropped after 10 s; max 64 open connections. (The original server froze on one idle socket.) |
| XSS | `script-src 'self'` CSP with no inline scripts; all dynamic text escaped; tested with hostile provider data. CSP also sets `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'none'`. Also `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, COOP/CORP. |
| Files | Static server serves only `web/`, refuses dot-segments, `..`, backslashes and unknown extensions; `config.json`, `data/`, `backend/` are not reachable. Report ids are `[A-Za-z0-9-]` only. |
| Secrets | API key and password hash live only in `config.json`; they are registered for **log redaction**, never returned by the API, never in reports. `.gitignore` excludes `config.json`, `data/`, `reports/`. |
| Data integrity | Atomic writes, `.bak`, corrupt-file quarantine, backups before reset (reset needs explicit `confirm:"RESET"`). |
| Errors | Clients get generic messages with an error id; stack details only in `data/logs/server.log`. |
| Supply chain | No packages. Leaflet 1.9.4 is vendored (BSD-2) with a README; no CDN scripts. |

## Known gaps / not done

A full audit against the SOC Edition requirements is in [SOC-AUDIT-PHASE1.md](SOC-AUDIT-PHASE1.md); the plan to close each finding is in [SOC-ROADMAP.md](SOC-ROADMAP.md).

* Plain HTTP on loopback (no TLS). Fine for localhost; **do not expose it**.
* One built-in user; no roles. Session store is in memory (restart signs everyone out).
* Provider responses are validated for shape, but the providers themselves are trusted for content (which is escaped for display).
* Logging records method, path, status and timing only (no bodies, headers or keys) but there is no audit trail beyond that.
* The tests prove these controls against known cases; they are **not** a penetration test.

## If a key is exposed

Rotate it at AbuseIPDB (Account → API), put the new one in `config.json`, restart. Anyone who has seen a key should be assumed to be able to use it.


## Threat-intelligence controls (Phase 4)

* Custom feed URLs: https only, standard port, no embedded credentials, public addresses only (checked before every fetch), redirects not followed. Residual risk: DNS rebinding. Feed management is limited to `feed.manage` roles and audited.
* The MISP API key is read from `CYBERSUITE_MISP_KEY[_FILE]` only; it is registered for log redaction and never written to config, store, audit log or API output (tested).
* Feed content is untrusted: values are normalised and validated, descriptions and tags are length-limited, the page escapes everything, CSV export neutralises formulas.
* Feeds cannot override an analyst's revoke or allowlist decision. A failed feed cannot clear or shorten indicators.
* No automatic response: a match creates an alert only.

## Vulnerability, case and response controls (Phases 5 to 7)

* Nmap XML with a DTD is refused (no external entities). Imports are size- and rate-limited; imported findings are labelled `reported` or `inferred`.
* Risk acceptance needs `vuln.accept`, a reason and an end date within a year; it expires on its own.
* Evidence: SHA-256 on receipt and on every download, custody log, upload limits (5 MB per file, 25 per case, sessions expire), file names reduced to a safe name, stored under generated ids. Integrity failure refuses the download.
* Response: all playbooks disabled by default; containment steps need a global switch **and** a different person's approval; targets are validated (public, not allowlisted); executors are a ticket or a webhook you own (https, public address, no redirects). The application has no credentials for firewalls, directories or hosts.
* SMTP password only from the environment; never stored, returned or logged. Webhook URLs are validated like feed URLs.
* Sigma/YAML parsing is a restricted subset parser (no anchors, tags, multi-line blocks); regexes carry a 200 ms timeout.
* Backups contain secrets; `scripts/backup.ps1` can encrypt (AES-256-GCM, PBKDF2 600,000). Restore verifies a SHA-256 manifest before writing.
