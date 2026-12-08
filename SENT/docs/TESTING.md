# Testing

| Suite | Command | What it covers |
|---|---|---|
| PowerShell (328) | `powershell -ExecutionPolicy Bypass -File tests\run-tests.ps1` | Validation, JSON helpers, store (atomic write, corruption recovery, migration, caps), auth (hashing, lockout, expiry, CSRF), HTTP parser limits, provider normalisation with **mocked network** (429, timeout, malformed JSON, wrong shape, bad key, IPv6 unsupported), scoring (thresholds, conflicts, failed ≠ clean), reports (no secrets, HTML escaping), request handler, and the **real server over TCP** (idle socket doesn't freeze it, 408/413/405/403, loopback-only) |
| JavaScript (24) | `node --test tests/js/*.test.js` | Escaping of hostile data in every renderer, honest rendering of failures, map coordinates, PDF structure (xref offsets, stream lengths, pagination, text escaping) |
| Browser (162) | `python3 tests/e2e/run_e2e.py` (needs Python `playwright` + Chromium) | Login/logout/redirects, cookie flags, every page, failed provider → UNKNOWN, conflicting sources, IPv6, hostile strings do not execute (and a CSP that forbids `eval` is active), PDF/JSON/TXT/HTML downloads (PDF checked with `qpdf` and `pdftotext`), map markers, reset + backup, no console errors, no horizontal overflow at 390 px |

No test touches the real internet or needs an API key: `tests/mock-providers.ps1` replaces the single network function. Magic addresses: `1.1.1.1` clean, `8.8.4.4` abuse 87 % + CVEs, `9.9.9.9` Feodo-listed with a low abuse score (conflict), `5.5.5.5` rate-limited, `6.6.6.6` connection failure, `7.7.7.7` malformed JSON, `4.4.4.4` hostile strings, `2606:4700:4700::1111` IPv6.

## What the tests do **not** prove

* Behaviour of the **real** providers (formats can change). Run the app with a real key and look.
* Windows PowerShell 5.1 specifically: the suites were run on PowerShell 7.4 on Linux. The code avoids PS7-only syntax and was written for 5.1, but run `run-tests.bat` on the target machine to confirm.
* Security beyond the listed cases; no external review or fuzzing was done.
* Real browsers other than Chromium; real-world load.
