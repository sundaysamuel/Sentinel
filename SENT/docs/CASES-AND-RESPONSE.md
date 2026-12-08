# Cases, evidence and response workflows (Phases 6 and 7)

## Cases (Phase 6)
* Case ids `CASE-0001...`; statuses open, investigating, contained, resolved, closed; severity maps to priority P1 to P4; tier 1 to 3 with a required reason to escalate.
* Link alerts, indicators, assets and findings; the **timeline is append-only** (notes, status, severity, assignment, escalation, evidence, hunts, playbook runs).
* Resolving or closing needs a written resolution summary (10+ characters); root cause and lessons are optional. Closing needs `case.close`.
* HTML case report (all content escaped) including the timeline and the custody log.

### Evidence
* Upload in chunks (30,000 raw bytes per request, 5 MB per file, 25 files per case, upload session expires after 30 minutes).
* SHA-256 is computed on receipt; the browser also sends its own hash and a mismatch **rejects** the upload.
* **Every download re-hashes the stored file.** If it no longer matches, the download is refused and an `integrity-failure` entry is added to the custody log.
* Chain of custody: received, downloaded, integrity-failure, each with person and time.
* This proves the file is unchanged **since it reached this server**. It does not prove where it came from, and it is not a substitute for forensic tooling or legal advice about admissibility. Evidence lives unencrypted in `data/cases/evidence`; protect the volume and back it up with `scripts/backup.ps1`.

## Response workflows (Phase 7)
Three playbooks ship **disabled**: PB-A brute-force triage, PB-B threat-intelligence match, PB-C account or privilege change.
* **Automatic when a playbook is enabled:** enrich the indicator (local store), open a case, add a note, notify.
* **Never automatic:** `block_ip`, `block_domain`, `disable_account`, `isolate_host`. They are skipped unless an administrator turns on *response actions*, and even then each one becomes an **approval request**: a person with `soar.approve` who is **not the requester** approves or rejects; requests expire after 24 hours; private, allowlisted or malformed targets are never requested.
* **Executor `ticket` (default):** approval changes nothing on your network. A human carries the action out and confirms it, which is recorded. **Executor `webhook`:** after approval, the exact previewed payload is posted to a URL you own (https, public address, no redirects). The application never talks to a firewall or directory itself.
* Preview (dry run) shows what a run would do, changes nothing.
* Notifications: in-app, webhook, and SMTP. The SMTP password is read only from `CYBERSUITE_SMTP_PASSWORD` (or `_FILE`) and is never stored or returned.
* Settings: `soar.manage`; running a playbook by hand: `soar.run`; deciding approvals: `soar.approve` (SOC level 3 and managers).
* Real Slack, SMTP servers, firewalls and webhooks were **never contacted** during development; delivery was tested with mock senders only.
