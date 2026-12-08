# Runbooks

## Back up and restore
1. Stop the server for a consistent copy (a running server is copied as-is).
2. `CYBERSUITE_BACKUP_PASSPHRASE=... pwsh scripts/backup.ps1 -OutDir /backups` (omit the passphrase to get an unencrypted zip). The zip holds config.json (password hashes, MFA secrets, API keys): treat it as a secret and store it off the server.
3. Before you need it: `pwsh scripts/restore.ps1 -Backup <file> -VerifyOnly` and, on a spare machine, a real restore.
4. Restore: stop the server, `pwsh scripts/restore.ps1 -Backup <file>` (add `-Force` to move existing folders aside), start the server, sign in, open the Audit page and verify the chain.
Every file is checked against a SHA-256 manifest **before** anything is written; one mismatch aborts. A wrong passphrase or altered encrypted file fails to decrypt.
In Docker, run the scripts against the mounted volume paths.

## A bad deployment or corrupted file
The store keeps `.bak` copies and quarantines unreadable JSON (look for `*.corrupt-*`). Restore the folder from the latest backup rather than editing JSON by hand.

## Lost administrator access
Another user with `users.manage` resets the password (one-time token). If no administrator can sign in: stop the server, restore a backup, or remove the account entry from `config.json` and restart to run setup again (this loses nothing else, but is audited only from then on).

## Alert flood
Disable the noisy rule (Rules, needs `rule.manage`), or tighten the source. Daily ingest cap and per-token rate limits protect disk. Check source health on the SOC page.

## Suspected evidence tampering
A download that refuses with an integrity error means the stored file differs from its recorded hash. Preserve the volume, do not repair in place, note the custody log entry, restore from backup into a separate location and compare.

## Revoking a leaked ingest token or API key
SOC page: revoke the source and create another. Provider keys: rotate at the provider, update the environment or `config.json`, restart. Anything pasted into chat or a ticket counts as leaked.

## Approval queue stuck
Requests expire after 24 hours. Nothing runs on expiry. Re-run the playbook from the alert if it is still relevant.
