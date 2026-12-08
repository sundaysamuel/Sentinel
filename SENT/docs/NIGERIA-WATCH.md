# Nigeria Threat Watch

Threat Intelligence opens on **Nigeria**. A switch at the top changes it to **Worldwide**.

## What it collects (every 30 minutes while the server runs)

| Source | What it adds | Where it comes from |
|---|---|---|
| CISA exploited vulnerabilities | CVEs attackers are using right now (last 45 days), worldwide | CISA Known Exploited Vulnerabilities JSON |
| ransomware.live (Nigeria) | Nigerian organisations named on ransomware leak sites | api.ransomware.live (country list, then recent victims filtered to Nigeria) |
| Nigerian cyber news | Headlines about ngCERT / NCC-CSIRT advisories and incidents at banks, universities, government, telecoms | techeconomy.ng tag feeds and a Google News search for Nigeria + cyber terms |
| Nigerian addresses in the live feeds | Malicious IPs the Feodo, Emerging Threats and AbuseIPDB lists place in Nigeria | the existing feeds, filtered to country NG |

New items raise an **alert**: a number next to "Alerts" in the menu, optional desktop notifications (Alerts page, "Turn on desktop notifications"), and a printable brief (Alerts page, "Open printable brief"; print it to PDF from the browser).

The first successful load of each source is a quiet baseline, so the bell does not start with hundreds of "new" items.

## Limits you should know (the app says the same on screen)

* **Sectors are guesses.** "Bank", "school" and so on are inferred from words in a name or headline. Nothing is verified.
* **Ransomware entries are criminals' claims**, not confirmed breaches.
* **No public feed lists every attack on Nigerian organisations.** An empty list does not mean nothing happened.
* **The map is Nigeria only (37 state outlines, bundled offline).** Malicious addresses are placed in a state by their IP-geolocation coordinates (can be off by tens of km). Incidents are placed only when their text names a state or a well-known city; the state is a guess and is labelled as inferred. Items naming no state are listed but not shaded.
* **Alerts page:** one compact row per item, grouped by day; click a row for the summary, tags and links. Opening an unread row marks it read.
* There is no official ngCERT feed that this tool can read. ngCERT / NCC-CSIRT advisories appear only through news coverage.
* Notifications only work while the server is running and (for desktop pop-ups) a Cyber Suite page is open in the browser.
* The sources were tested with recorded-style mock data, not against the live services. If one is unreachable on your network, its badge turns red and says why (Settings also lists them).

## Settings

In `config.json` (optional):

```json
"watch": { "enabled": true, "intervalMinutes": 30 }
```

Set `enabled` to `false` to switch background collection off. Collected items are stored in `data/watch.json`.
