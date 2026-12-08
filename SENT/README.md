# Cyber Suite

A local **cyber threat intelligence and passive exposure analysis** workbench for public IP addresses.
Backend in **PowerShell** (no frameworks, no dependencies), frontend in plain **HTML/CSS/JavaScript**.
It runs on your own computer and listens on `localhost` only.

![Dashboard](docs/screenshots/07-dashboard.png)

## What it does

| Module | What you get |
|---|---|
| **IP Lab** | Reputation analysis of any public IPv4/IPv6 address from AbuseIPDB, Feodo Tracker and Emerging Threats, plus geolocation. Every source is reported separately. |
| **Exposure Analysis (passive)** | Ports, inferred services and CVEs that Shodan InternetDB already knows for an IP, enriched with CVSS, EPSS and CISA KEV. **No packets are sent to the target.** Also hosts the opt-in **Live port check** (the only active feature: real TCP connects to targets you own or are authorized to test; see `docs/ACTIVE-CHECK.md`). Also a CVE lookup with popular names and reference links. |
| **Threat Intelligence** | Live indicators from Feodo Tracker, Emerging Threats and the AbuseIPDB blacklist on a Nigeria map showing all 36 states and the FCT (offline state outlines from Natural Earth; street tiles optional). |
| **Live Monitoring** | Re-reads the feeds every minute and flags indicators the first time they appear. |
| **Reports** | JSON, TXT, HTML and PDF for an address, generated from stored investigations. |
| **Indicators and feeds** | Phase 4: IOC store with lifecycle (active, expired, revoked, allowlisted), feed manager (Feodo, Emerging Threats, URLhaus, custom list/CSV/STIX, MISP connector), matching of every SIEM event, retro-hunt, STIX 2.1 export. See `docs/THREAT-INTEL.md`. |
| **SOC overview** | One page of counted figures across alerts, cases, vulnerabilities, indicators, response workflows and detection coverage; downloadable HTML. |
| **Cases** | Phase 6: case lifecycle with append-only timeline, tiers, resolution, hash-verified chunked evidence with chain of custody, HTML report (`docs/CASES-AND-RESPONSE.md`). |
| **Assets and vulnerabilities** | Phase 5: inventory, CSV and Nmap XML import, transparent risk score, deadlines, risk acceptance. No scanning (`docs/VULNERABILITY-MANAGEMENT.md`). |
| **Response workflows** | Phase 7: playbooks (off by default), approvals by a second person, ticket or webhook executor. Nothing blocks automatically. |
| **Hunting and ATT&CK** | Phase 8: coverage of a curated ATT&CK subset, saved hunts, Sigma subset import, Zeek/Suricata/Wazuh JSON formats (`docs/HUNTING.md`). |
| **SOC monitoring** | SIEM foundation: log sources with tokens, JSON/syslog/CEF/text ingestion, search, 13 ATT&CK-tagged detection rules, alert triage. Modest volumes only, see `docs/SIEM.md`. |
| **Dashboard** | Real statistics only, provider health, high-priority indicators. |

Design principles (see `docs/SCORING.md` and `docs/SECURITY.md`):

* **A failed lookup is never shown as clean.** It is shown as `FAILED` / `UNKNOWN` with "needs retry".
* **Scores are explainable.** Each point is traced to a named source and reason; severity, confidence and priority are separate.
* **Passive means passive.** The analysis reads third-party data and says so. The one active feature, the Live port check, is opt-in, guarded (public targets need confirmation) and labelled ACTIVE.
* **No secrets in the browser.** Login is server-side; the API key never leaves the server.

## Quick start (Windows)

1. Copy `config.example.json` to `config.json` and paste your AbuseIPDB key (free at <https://www.abuseipdb.com/>). Without a key the app still runs and reports that source as *not configured*.
2. Double-click **`start-server.bat`**, then open `http://localhost:8090/`.
3. First time only: the page asks you to **choose your own username and password** (at least 10 characters). Only a salted hash is stored. Nothing is printed in the console.
4. Change the password any time in **Settings > Change password**. (`set-password.bat` still exists as a command-line fallback.)

Note: until you create the account, anyone who can open `localhost:8090` on this computer could create it first. Do it right after starting the server.

Requirements: Windows PowerShell 5.1 (built into Windows 10/11) or PowerShell 7. Internet access to the provider hosts. Nothing to install.

## Nigeria Threat Watch

Threat Intelligence opens on Nigeria: a state-by-state Nigeria map (click a state to filter), Nigerian malicious addresses, ransomware groups naming Nigerian organisations, Nigerian cyber-security news, and newly exploited vulnerabilities worldwide, with an **Alerts** page and a counter in the menu when something new appears. Details, sources and limits: [docs/NIGERIA-WATCH.md](docs/NIGERIA-WATCH.md).

## Folder layout

```
backend/server.ps1      entry point
backend/lib/*.ps1       modules, loaded in file-name order (core, validate, store, auth, http, providers, scoring, analysis, reports, routes)
web/                    HTML pages, js/ (page scripts, pdf.js), vendor/leaflet (local copy), styles.css
tests/                  run-tests.ps1 (PowerShell), js/ (node:test), e2e/ (Playwright), mock-providers.ps1
docs/                   architecture, API, scoring, security, testing, learning guide, troubleshooting
data/                   state.json, backups/, corrupt/, logs/   (created at runtime, not committed)
reports/                saved reports                          (created at runtime, not committed)
config.json             your key + password hash               (never commit or share)
```

## Tests

```
powershell -ExecutionPolicy Bypass -File tests\run-tests.ps1     # 189 PowerShell tests, mocked network
node --test tests/js/*.test.js                                   # 20 JavaScript unit tests
python3 tests/e2e/run_e2e.py                                     # 114 browser checks (Chromium + Playwright)
```

See `docs/TESTING.md` for what is and is not covered.

## Honest limitations

* Results depend on third-party services. Free tiers have quotas (AbuseIPDB: 1000 checks/day; ip-api.com: 45/min).
* **ip-api.com (free) and Shodan InternetDB/CVEDB are licensed for non-commercial use.** Check terms before any commercial use.
* Shodan InternetDB IPv6 coverage is undocumented; when it has nothing the app reports "unsupported / unknown", not "clean".
* Passive exposure data can be days old and CVE matches are version-based hints, not confirmed vulnerabilities.
* The server is single-threaded: while it waits on a slow provider, other requests queue (timeouts are 6-12 s per call).
* This is a learning/analysis tool, **not** a production security product. It is not hardened for exposure beyond localhost and must not be put on a public network.

## Documentation

* [Threat intelligence](docs/THREAT-INTEL.md) · [SIEM foundation](docs/SIEM.md) · [SOC roadmap](docs/SOC-ROADMAP.md) · [Phase 1 audit](docs/SOC-AUDIT-PHASE1.md) · [Progress report](docs/SOC-PROGRESS.md)
* [Architecture](docs/ARCHITECTURE.md) · [API](docs/API.md) · [Scoring](docs/SCORING.md) · [Security](docs/SECURITY.md)
* [Testing](docs/TESTING.md) · [Learning guide](docs/LEARNING-GUIDE.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)
* [Audit findings and how each was fixed](docs/AUDIT-AND-FIXES.md)


## Hosting it at a URL
Cyber Suite needs a host that runs Docker (Render, Railway, Fly.io, a VPS). It cannot run on Vercel or Netlify. Step by step: `docs/HOSTING.md`; one-click Render blueprint: `render.yaml`. Set `CYBERSUITE_SETUP_TOKEN` so only you can create the first administrator account.

## Requirements
PowerShell 7 or newer (`winget install --id Microsoft.PowerShell -e`). The `.bat` launchers use it automatically.
