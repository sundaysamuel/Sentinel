# Troubleshooting

Run `diagnose.bat` first. It changes nothing and prints a plain report: PowerShell/.NET versions, whether the password file is valid, whether port 8090 is free, and a line for every threat-intelligence source saying exactly why it failed (DNS blocked, connection refused, certificate problem, or a web filter's block page).

## I cannot sign in
- The login name is `admin` unless you chose another one (not case-sensitive). The password is case-sensitive.
- First run: open http://localhost:8090/ and choose your own username and password on the page that appears. Forgot it later? Run `set-password.bat`, or delete the `auth` block from config.json to see the setup page again.
- A password changed with `set-password.bat` is picked up automatically within seconds. If it still fails, an **old** server window may still be running and holding port 8090; close every Cyber Suite window and start again.
- Five wrong attempts lock the login for a minute (the message says how long).
- Last resort: delete `config.json` (keep a copy of your AbuseIPDB key) and start the server; a new password is printed.

## A source shows "unavailable"
The page says why. Typical reasons:
- **"access blocked" / HTTP 403**: the site or a network filter refused the request. Feodo Tracker (abuse.ch) is blocked by some networks and security products. The app then tries the official text list and two public mirrors automatically and labels the badge "via mirror" (mirror entries have no malware family or online status).
- **DNS lookup failed / connection refused / timed out**: offline, or a firewall, antivirus web shield or DNS filter is blocking it. Try another network (a phone hotspot) or allow the domain.
- **Certificate not trusted**: a proxy or antivirus is intercepting HTTPS.
- **Web page instead of data**: a captcha or filter page; the first words of that page are shown.
A failed source is never counted as "clean": the score becomes UNKNOWN where the evidence is missing.

## The map
The map draws country outlines that ship with the app, so it works offline. Dots come from the locations providers return for each address. Street tiles are an optional extra loaded from openstreetmap.org; that site may refuse requests from `localhost` ("Access blocked"), which does not affect the rest of the map.
