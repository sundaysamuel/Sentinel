# ATT&CK coverage, hunting, Sigma and sensor formats (Phase 8)

## ATT&CK coverage
The coverage view maps your detection rules to the 14 enterprise tactics.
* The technique list is a **curated subset** (about 110 commonly referenced techniques and sub-techniques) that was typed in; it was **not** downloaded from MITRE (the download was blocked in the build environment). Check names against attack.mitre.org. Rules that reference other techniques appear under "other techniques". ATT&CK is a trademark of The MITRE Corporation.
* States: **covered** (an enabled rule), **partial** (only a sub-technique rule), **disabled**, **gap**. "Covered" means a rule exists, not that all procedures are detected. Counts of alerts in the last 30 days come from stored alerts.

## Hunting
Search recent events (in memory window) or the archive (bounded file scan) by text, source address, user, host, category, outcome, action, tag, source and time range. Results show top addresses, users and hosts. A hunt can be saved (name, optional ATT&CK id), run again (last run and count are kept), deleted, and its summary added to a case timeline. Searches are audited.

## Sigma import (subset)
Supported: one `selection` or selections joined by `and`; field names with modifiers `contains`, `startswith`, `endswith`, `re`, `all`; value lists (OR); `level` to severity; an `attack.tNNNN` tag is **required** to attach a technique. Not supported (reported per rule, never guessed): `or`, `not`, `1 of`, `count`, `near`, parentheses, aggregations, multi-line YAML blocks, anchors, unmapped field names, list-of-maps selections. Imported rules are saved as custom rules `CUS-SIG-NNN`. A Sigma rule written for another log source will not fire until your events contain the mapped fields; check the description note.
Field mapping is small (CommandLine, Image, User, IpAddress, EventID, DestinationIp ...). The importer is not the full Sigma toolchain (pySigma).

## Zeek, Suricata, Wazuh
Create a log source with format `zeek`, `suricata` or `wazuh` and send JSON log lines (see `docs/SIEM.md` for tokens). Normalised fields include addresses, ports, DNS names, HTTP request data, IDS signature name/id/severity and Wazuh rule, level, groups, agent, MITRE ids (as tags).
* Suricata alerts raise rule **CS-IDS-001** (technique T1190 is a coarse default; read the signature name).
* This application does **not** run sensors, capture packets or deploy agents. Wazuh level to severity: 14+ critical, 12+ high, 7+ medium, else low.
* Tested with sample records written from the public log formats, **not** with a live Zeek, Suricata or Wazuh installation.
