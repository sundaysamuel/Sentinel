# Production readiness checklist

This application is **not declared production-ready.** Use this list to decide for yourselves whether it is acceptable for your risk. Unchecked items are open.

## Done in the code (with tests)
- [x] Accounts, roles (deny-by-default), MFA (TOTP), lockout, session control, audit hash chain
- [x] Secrets from environment/_FILE, secret scanner, release packaging refuses secrets
- [x] TLS-ready deployment pattern (reverse proxy), secure cookies behind TLS, CSP, CSRF
- [x] Backup with manifest and optional encryption; restore with verification (tested)
- [x] Load test script and measured throughput (see below)

## Not done / needs you
- [ ] Docker image built and run on your server (never built here); CI run on GitHub
- [ ] Independent penetration test or code review
- [ ] Windows PowerShell 5.1 verification (not tested; Linux PowerShell 7 was)
- [ ] SSO (OIDC/SAML) is not available on this runtime; MFA is TOTP only
- [ ] TOTP secrets and evidence are stored unencrypted on disk (file permissions only): use disk encryption
- [ ] Password hashing is PBKDF2-SHA256 (600,000), not Argon2id
- [ ] Real feeds, SMTP, Slack, MISP, firewalls, Wazuh, Zeek, Suricata never connected during development
- [ ] Tune rules on your real logs; the 13 built-in rules were tested only on synthetic events
- [ ] Off-server backup schedule and a rehearsed restore
- [ ] Log retention and legal/privacy review for data you store (case evidence, user names, addresses)
- [ ] Monitoring of the server itself (disk space, process, certificate expiry)

## Measured throughput (one run, shared sandbox VM, PowerShell 7.4, loopback)
`scripts/load-test.ps1`: 3,000 events in batches of 100 accepted at about **214 events/s**; request latency median 344 ms, p95 1.26 s. Your hardware will differ. The server is single-threaded: a long request delays all others. For sustained volumes above a few hundred events per second use a collector (Wazuh, Vector, syslog-ng) in front and forward filtered events, or choose a different runtime.
