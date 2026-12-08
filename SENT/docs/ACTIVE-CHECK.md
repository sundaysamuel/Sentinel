# Live port check (active)

Everything else in Cyber Suite is **passive**: it asks third-party sources what they know and sends nothing to the target. The live port check is the one exception, and it is opt-in and labelled ACTIVE everywhere it appears.

**What it does:** opens plain TCP connections from this computer to a list of common ports (20 / ~60 / ~150 depending on the profile), records which accept, and reads the first bytes a service announces (for HTTP-like ports it sends a single `HEAD /`). Results: open / refused / no answer per port, service names (from the banner when there is one, otherwise inferred from the port number), and an explainable score for risky open services.

**What it never does:** exploit anything, send payloads, guess passwords, scan UDP, or accept host names.

**Guard rails (enforced on the server, not just in the page):**
- Loopback and private (LAN) addresses are allowed directly.
- A public address needs an explicit authorization flag (the checkbox); the flag must be the JSON boolean `true`.
- Unspecified, link-local (including 169.254.169.254), multicast and reserved addresses are always refused.
- 10 checks per minute per session (separate from the lookup limit), at most 64 simultaneous connection attempts, short time-outs.
- Every check is written to `data/cybersuite.log` with target, scope and profile.

**Reading the result honestly:** "no answer" means filtered or down, not safe. If every port gives no answer the result is UNKNOWN with no score, never a clean LOW. Only use it on systems you own or have written permission to test.
