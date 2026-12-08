# Threat intelligence: indicators and feeds (SOC Edition, Phase 4)

What this is: an indicator store (IOCs) with a lifecycle, a feed manager, automatic matching of SIEM events, a retro-hunt over recent events, and STIX 2.1 / CSV / JSON export. What it is not: a replacement for MISP or OpenCTI. It is the part of the workflow that connects intelligence to your own events, plus a connector so MISP can remain the system of record.

## Indicators

Types: `ipv4`, `ipv6`, `domain`, `url`, `sha256`, `sha1`, `md5`, `email`. Input is normalised (lower-case host names, defanged text such as `hxxp://evil[.]example` accepted, IPv6 canonicalised, bad values rejected and counted).

Each indicator has: confidence 0-100, severity, TLP (clear, green, amber, red), tags, description, sources (which feed or analyst added it), first seen, last seen, expiry, number of event matches, notes.

### Lifecycle

| Status | Meaning | Alerts? | Can a feed change it? |
|---|---|---|---|
| active | Currently believed bad | Yes, if confidence is at or above the configured minimum (default 50) | Refreshes it |
| expired | Time to live passed | No | A feed listing it again reactivates it |
| revoked | An analyst says it is wrong | No | **Never** |
| allowlisted | Known good (your own range, a public DNS server) | No, and it suppresses lower-priority matches on the same event | **Never** |

Expired indicators are deleted after `intel.expiredKeepDays` (default 90). Feed indicators expire `ttlDays` after a feed last listed them, so a feed that stops listing something ages it out without any special removal logic. A feed that **fails** never removes or shortens anything.

## Matching

* **On ingest:** every event is checked before it is stored. Observables: `source.ip`, `destination.ip`, the URL (and the URL's host), `dns.question.name`, `url.domain`, `file.hash.sha256|sha1|md5`. Domains also match their parent domains (an indicator for `evil.example` matches `a.b.evil.example`).
* A match adds `threat.indicator.*` fields and the tag `ioc-match` to the stored event, raises one alert under rule **CS-TI-001** (ATT&CK T1071), de-duplicated per indicator, with the alert severity taken from the indicator.
* **Retro-hunt:** when new indicators arrive, the events still in memory (the newest 5,000) are checked. The stored event files are not rewritten; the match is visible on the alert and in the in-memory window.
* Low-confidence matches are tagged but do not alert.
* Allowlisted values never alert.

## Feeds

| Feed | Kind | Default | Licence note |
|---|---|---|---|
| Feodo Tracker (abuse.ch) | botnet C2 IPs, reuses the Threat Watch loader and its mirrors | off | CC0 |
| Emerging Threats compromised IPs | IPv4 list | off | Proofpoint ET open ruleset terms |
| URLhaus recent URLs (abuse.ch) | URL list | off | CC0 |
| Custom | plain list, CSV, STIX 2.1 bundle | off until you enable | your responsibility |
| MISP | REST `attributes/restSearch` | off | your MISP's terms |

Built-in feeds start **off** because enabling one makes this server contact the provider. Check licences before enabling; several sources used elsewhere in Cyber Suite (ip-api, InternetDB, CVEDB) are non-commercial.

Each feed shows its last result: `ok` with counts, `failed` with the reason, or `never run`. Refresh runs when the server is idle, at most one feed per idle moment, every `intervalHours` (retry hourly after a failure). A refresh also happens on demand ("Refresh now").

### Custom feed safety

* https only, standard port, no user name or password in the URL, redirects are **not** followed.
* The host must resolve only to public addresses (checked before every fetch). IP-literal hosts are checked directly.
* Only roles with `feed.manage` (SOC Manager, Threat Intelligence Analyst, Super Administrator) can add feeds. Adding, enabling, refreshing and deleting are audited.
* **Limit:** DNS is checked just before the connection, so a hostile DNS server could in principle answer differently for the actual connection (rebinding). Do not give feed-management rights to people you would not trust to add a URL.
* An internal MISP server needs the explicit "allow private address" flag, which is only accepted for the MISP kind.

### MISP connector

Pulls `to_ids` attributes from the last 7 days (types: ip-src, ip-dst, domain, hostname, url, sha256, sha1, md5, email-src; composite types such as `ip-src|port` are skipped and counted). The API key comes from `CYBERSUITE_MISP_KEY` (or `CYBERSUITE_MISP_KEY_FILE`); it is never stored in `config.json`, never logged, and never returned by the API (the page only shows "API key configured"). **The connector was written to MISP's documented API and tested against a mock only. It has not been run against a real MISP server.**

## Export

`GET /api/ioc/export?format=stix|csv|json&status=active|all`. The STIX 2.1 bundle contains one `indicator` per record (single-comparison patterns such as `[ipv4-addr:value = '203.0.113.5']`, `[file:hashes.'SHA-256' = '...']`), the TLP marking definitions used, and a Cyber Suite identity. CSV neutralises spreadsheet formulas. Every export is audited. STIX import accepts only single-comparison patterns; compound patterns are skipped and counted. The bundle has been checked for structure by tests; it has not been validated with the OASIS stix2-validator.

## Roles

`ioc.read`: all analyst roles and the auditor. `ioc.write` (add, import, update status, refresh a feed): SOC Manager, L2, L3, Threat Intelligence Analyst. `feed.manage` (add, enable, delete feeds): SOC Manager, Threat Intelligence Analyst. Super Administrator has everything.

## Limits (stated, not hidden)

* In-memory store written as one JSON file. Measured on the build machine (PowerShell 7.4, Linux): 20,000 indicators import and save in about 7 s and reload in about 8 s at start-up; 2,000 event lookups in about 0.5 s. The default capacity is 50,000; expect start-up to take proportionally longer. It is not built for millions of indicators.
* Feed refresh runs on the same single thread as the web server, so a slow provider can delay requests for up to its 30-second timeout.
* Matching is exact (plus parent domains). There is no fuzzy matching, CIDR indicator support or wildcard support.
* No automatic blocking: a match raises an alert for an analyst. Nothing is blocked, disabled or isolated.
* Not implemented: OpenCTI connector, TAXII server/client, sighting sharing back to MISP, indicator relationships and campaign objects.
* Real providers were not called during development; all feed tests use a mocked network.
