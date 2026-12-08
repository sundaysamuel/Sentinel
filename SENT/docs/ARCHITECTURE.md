# Architecture

```
Browser (HTML/JS)  ──HTTP, cookie + CSRF──▶  40-http.ps1  ──▶  80-routes.ps1
                                                                   │
              ┌──────────────┬─────────────────┬───────────────────┤
              ▼              ▼                 ▼                   ▼
        30-auth.ps1    20-store.ps1     65-analysis.ps1      70-reports.ps1
        sessions,      state.json,      orchestration         TXT/HTML/JSON
        password       atomic writes,        │
        hashes         backups               ▼
                                       50-providers.ps1  ──▶ Invoke-HttpRaw ──▶ internet
                                       60-scoring.ps1 (pure functions)
```

## Modules (`backend/lib`, loaded alphabetically by `server.ps1`)

| File | Responsibility |
|---|---|
| `00-core.ps1` | Error helper (`Throw-ApiError`), secret-redacting logger, random ids, JSON helpers that behave the same in Windows PowerShell 5.1 and PowerShell 7 |
| `10-validate.ps1` | Strict IPv4/IPv6 parsing, public-address check, profile/count/id validation |
| `20-store.ps1` | State in memory, written atomically (temp file → replace, previous kept as `.bak`); quarantine of a corrupt file; v1 → v2 migration; backups before reset |
| `30-auth.ps1` | `config.json`, PBKDF2 password hashes, first-run password, server-side sessions, login throttling, per-session rate limit |
| `40-http.ps1` | Non-blocking HTTP server on loopback, request parser, size/time limits, security headers, Host/Origin check, central error → JSON |
| `50-providers.ps1` | Every external source. One network function (`Invoke-HttpRaw`), uniform result shape, caching of successes only, backoff, health tracking |
| `60-scoring.ps1` | Pure scoring functions (reputation and exposure), easy to unit test |
| `65-analysis.ps1` | Runs providers, scores, stores investigations; feed bundle for the map |
| `70-reports.ps1` | Report model + TXT/HTML renderers, report files |
| `80-routes.ps1` | Authentication gate, API handlers, static file serving, dashboard summary |

## Request life-cycle

1. `Start-HttpServer` polls `listener.Pending()`, accepts connections and reads whatever bytes are available **without blocking**. A request is parsed only when complete (headers + `Content-Length` body). Idle or half-sent connections are dropped after 10 s.
2. `Invoke-RequestHandler` checks Host/Origin, then public vs. protected routes, then session + CSRF for POSTs.
3. A handler validates input, calls analysis/store functions and returns a response object. Any exception is turned into JSON by `ConvertTo-ErrorResponse`: expected errors keep their message; unexpected ones become a generic 500 with an error id (details only in `data/logs/server.log`).

## Provider result contract

Every provider returns the same shape:

```
{ provider, label, status: ok | no_data | failed | unsupported | not_configured,
  verdict: malicious_evidence | no_malicious_evidence | unknown | n/a,
  observedAt, fetchedAt, summary, evidence[], data{}, error, cached }
```

`failed`, `unsupported` and `not_configured` always carry `verdict: unknown`: the scoring layer treats them as missing information, never as a clean result.

## Data model (`data/state.json`, schema 2)

```
{ schemaVersion: 2, createdAt, updatedAt, legacyNote,
  investigations: [ { id, type: reputation|exposure, ip, createdAt,
                      severity, score, confidence, priority, result{...} } ] }   # max 150, newest first
```

JSON files were chosen over SQLite to keep the project dependency-free; the store module is the only code that touches the file, so swapping the storage is a one-file change.

## Frontend

`web/js/core.js` (escaping, API client with CSRF, session guard, shared renderers) is used by every page; each page has one small script. There are **no inline scripts** (the CSP forbids them) and no CDN: Leaflet is vendored in `web/vendor/leaflet`. All server/provider text goes through `CS.esc()` before it reaches `innerHTML`; unit and browser tests feed hostile strings through every renderer.
