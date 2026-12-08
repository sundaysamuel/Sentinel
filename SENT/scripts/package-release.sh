#!/usr/bin/env bash
# Builds the distributable zip from a CLEAN export of the committed tree, scans it for secrets and
# refuses to produce an archive when anything is found. Never copies config.json, data/ or reports/.
set -euo pipefail
OUT="${1:-cyber-suite-release.zip}"
OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"      # absolute, so the cd below cannot break it
PWSH="${PWSH:-pwsh}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
git archive --format=tar --prefix=cyber-suite/ HEAD | tar -x -C "$tmp"
"$PWSH" -NoProfile -File "$(dirname "$0")/scan-secrets.ps1" -Path "$tmp/cyber-suite"
( cd "$tmp" && zip -qr "$OUT" cyber-suite )
echo "created $OUT (secret scan passed)"
