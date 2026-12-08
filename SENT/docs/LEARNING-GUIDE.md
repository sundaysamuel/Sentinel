# Learning guide: how Cyber Suite works and why

A tour for someone who has to explain, defend and extend the project.

## 1. The problem it solves
Given a public IP, answer two questions: *"is there evidence this address is malicious?"* (reputation) and *"what does the internet already know about what it exposes?"* (passive exposure). Plus: show live public threat feeds. The hard part is not calling APIs: it is **being honest when APIs fail, disagree or have no data**.

## 2. Read the code in this order
1. `backend/server.ps1` – 60 lines: loads modules, starts the server.
2. `40-http.ps1` – why a hand-written server? PowerShell has no built-in web framework that works on both 5.1 and 7. Study `Start-HttpServer`: it **polls** sockets instead of blocking, so one idle client cannot freeze it.
3. `80-routes.ps1` – the gate: Host check → public/protected → session → CSRF → handler.
4. `50-providers.ps1` – `Invoke-Provider`: cache successes only, back off on 429, normalise errors, record health.
5. `60-scoring.ps1` – pure functions; read next to `docs/SCORING.md` and the scoring tests.
6. `20-store.ps1` – atomic write (write temp, replace) and why it prevents half-written files.
7. `web/js/core.js` – `esc()`, the API client, and the renderers.

## 3. Key ideas worth being able to explain
* **Unknown ≠ clean.** A provider result has a status; `failed`, `unsupported`, `not_configured` always mean *verdict unknown*. The scoring code refuses to produce a severity from missing data. (Tests: "abuse failed but lists clean → unknown".)
* **Severity vs confidence vs priority.** "Low severity, low confidence" is a very different situation from "low severity, high confidence".
* **Diminishing returns.** `p1 + 0.5·p2 + 0.25·rest`, so many weak signals do not masquerade as a strong one.
* **Why a single `Invoke-HttpRaw`.** Every byte leaving the machine passes one function. That makes testing with mocks trivial and makes it auditable (nothing is sent to scanned targets).
* **Server-side sessions.** The browser holds only an opaque random cookie; the secret (password hash) never leaves the server. CSRF tokens stop other websites from making the browser call the API.
* **Content-Security-Policy.** `script-src 'self'` means even a successful HTML injection cannot run script. That is why there are no inline scripts.
* **PowerShell 5.1 vs 7 pitfalls** handled in `00-core.ps1`: `ConvertFrom-Json` returns different types; functions unroll arrays (`return ,$x`); one-element arrays collapse; `-AsHashtable` is 7-only.

## 4. Exercises
1. Add a provider (e.g. another blocklist): write `Get-XResult` returning the standard shape, add it to `Invoke-ReputationInvestigation`, add its weight in `Get-ReputationAssessment`, add a mock + tests.
2. Change the severity thresholds and watch which tests fail; decide whether the tests or the thresholds are wrong.
3. Add a failing provider to the mock and verify the UI shows FAILED, not a score.
4. Replace `state.json` with SQLite: only `20-store.ps1` should need to change.

## 5. Questions you may be asked
* *Is this a scanner?* No: passive lookups only; nothing is sent to the target.
* *Is the score accurate?* It is an explainable estimate from third-party data; see limits in `SCORING.md`.
* *Could it be hosted publicly?* Not as is: HTTP only, one user, in-memory sessions, no TLS, no audit trail.
* *What did you not test?* Real provider behaviour over time; Windows PowerShell 5.1 on your machine (run `run-tests.bat`); no penetration test.
