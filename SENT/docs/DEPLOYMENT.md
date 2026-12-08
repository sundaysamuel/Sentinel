# Deployment

Status of each path, stated plainly:

| Path | Tested here? |
|---|---|
| Local, single user, PowerShell 7 on Linux (`pwsh backend/server.ps1`) | Yes: all suites run this way |
| Windows PowerShell 5.1 / Windows | **No** (only PowerShell 7.4 on Linux was available). Run the test script on the target machine first |
| Network mode (non-loopback bind, allowed hosts, secure cookies, trusted proxy) | Yes, manually and in unit tests, without TLS |
| Docker image build and `docker compose up` | **Not built or run** (no Docker daemon in the build environment). The files were written carefully and `docker compose config` accepts them, but treat first run as a test |
| TLS | Provided by the Caddy container in the compose file (untested here), or by your own reverse proxy |

Nothing here is a production certification. See the "Honest limitations" in `docs/SECURITY.md`.

## Profiles

* **Local development / demo (one machine).** `pwsh backend/server.ps1`, browse to `http://127.0.0.1:8090`. First visit creates the first Super Administrator. Do not expose it.
* **Small SOC (one Linux server, a few analysts).** Docker Compose below, TLS by Caddy, accounts per analyst, MFA on for everyone, log sources send to `/api/siem/ingest` over HTTPS.
* **Larger SOC.** Not recommended on this runtime. The server is single-threaded and storage is flat files. Use it for the analyst workflow and send only filtered events or alerts from a real SIEM.

## Small SOC with Docker Compose

1. Install Docker Engine and the compose plugin. Open ports 80 and 443 to analysts only.
2. `cp .env.example .env` and set `SOC_HOST` to the DNS name analysts will type (a public name gets a Let's Encrypt certificate automatically; for a closed network use an internal name and install Caddy's internal root certificate on each analyst's machine). Optional: `SCAN_SCOPES` (CIDR list that active checks may touch).
3. Optional AbuseIPDB key: `mkdir -p secrets && printf '%s' 'YOUR_KEY' > secrets/abuseipdb_key && chmod 600 secrets/abuseipdb_key`. It is read from a file mounted as a secret, never from the image or compose file. Never commit `secrets/` or `.env` (both are in `.gitignore`).
4. `docker compose up -d --build`, then open `https://SOC_HOST`. Create the first account at once, enable MFA under **Account and settings**.
5. The application container publishes no ports; only Caddy reaches it (fixed addresses `172.30.0.2/3`, which are what `CYBERSUITE_TRUSTED_PROXIES` trusts for the client address). The container runs read-only with all capabilities dropped; data is in the named volumes `cs_data`, `cs_reports`, `cs_config`.

Network settings (environment or `config.json` `network`): `CYBERSUITE_BIND`, `CYBERSUITE_ALLOWED_HOSTS`, `CYBERSUITE_TRUSTED_PROXIES`, `CYBERSUITE_SECURE_COOKIES`, `CYBERSUITE_ALLOW_INSECURE`. The server refuses to listen on a non-loopback address unless allowed hosts and secure cookies are set (or you pass the explicit insecure override, for isolated test networks only).

## Health checks

`docker/healthcheck.ps1` is used by the container health check. From outside: the sign-in page returns 200 at `https://SOC_HOST/login.html`. Inside the app, **Audit log → Verify integrity** checks the audit chain.

## Backup and recovery

Back up the three volumes (or the `data`, `reports` and config directories) together while the app is stopped or idle: `config.json` (accounts, hashes, MFA secrets: protect it like a password vault), `data/state.json`, `data/audit/`, `data/siem/`, `data/watch*`. Restore by stopping the app, replacing the files, and starting it. After a restore run **Verify integrity** on the audit log. Restore has been tested only as plain file copy on the local profile. Keep audit exports (`Export CSV/JSON`) somewhere write-once for stronger tamper protection.

## Upgrade

Take a backup, `git pull` (or unpack the new release over the old tree, keeping `config.json` and `data/`), `docker compose up -d --build`. Old password hashes are upgraded at next sign-in; old data files migrate on start. Run the three test suites on a copy first if the change is large.

## Backup and restore

`scripts/backup.ps1` and `scripts/restore.ps1` (manifest-verified, optional encryption); procedure in `docs/RUNBOOKS.md`. Readiness list: `docs/PRODUCTION-CHECKLIST.md`. Throughput check: `scripts/load-test.ps1`.

## Release packaging

`scripts/package-release.sh` exports the committed tree, runs `scripts/scan-secrets.ps1` and refuses to create the zip when a secret-shaped value is found. It never includes `config.json`, `data/` or `reports/`. CI (`.github/workflows/ci.yml`) runs the test suites and the secret scan; the workflow has not been run on GitHub from here.
