<#
 scan-secrets.ps1 - fail (exit 1) if a credential could be shipped.

 Checks, in order:
   1. A tracked/packaged tree for known-secret patterns (API keys, private keys, bearer tokens,
      long hex/base64 values assigned to key-like names, password hashes, TOTP secrets).
   2. Any file named config.json, .env, *.pem, *.key, users.json under the tree.
   3. Optionally an EXACT secret value (from the environment variable named by -ValueFromEnv),
      searched in the tree and, with -History, in every git commit. The value is never printed.
 Usage:  pwsh scripts/scan-secrets.ps1 -Path .            (CI and release)
         pwsh scripts/scan-secrets.ps1 -Path . -History -ValueFromEnv CYBERSUITE_ABUSEIPDB_KEY
#>
param([string]$Path = ".", [switch]$History, [string]$ValueFromEnv = "")
$ErrorActionPreference = "Stop"
$root = (Resolve-Path -LiteralPath $Path).Path
$skipDirs = @(".git", "node_modules", "vendor", "screenshots")
$textExt = @(".ps1", ".psm1", ".json", ".js", ".html", ".css", ".md", ".txt", ".bat", ".yml", ".yaml", ".py", ".sh", ".example", ".env", ".conf", ".toml", ".ini", "")
$allowFiles = @("config.example.json", ".env.example")   # documented placeholders
$patterns = [ordered]@{
  "private key block"            = '-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----'
  "AWS access key id"            = '\bAKIA[0-9A-Z]{16}\b'
  "GitHub token"                 = '\bgh[pousr]_[A-Za-z0-9]{36,}\b'
  "Slack token"                  = '\bxox[abprs]-[A-Za-z0-9-]{10,}\b'
  "Authorization bearer token"   = '(?i)authorization["'']?\s*[:=]\s*["'']?bearer\s+[A-Za-z0-9._\-]{20,}'
  "key-like name with long value" = '(?i)["'']?(api[_-]?key|apikey|secret|token|passwd|password)["'']?\s*[:=]\s*["''][A-Za-z0-9_\-+/=]{32,}["'']'
  "AbuseIPDB-style key (80 hex)" = '(?i)\b[a-f0-9]{80}\b'
  "stored password hash"         = 'pbkdf2-sha(1|256)\$\d+\$[0-9a-f]{16,}\$[0-9a-f]{32,}'
  "TOTP shared secret"           = '(?i)"secret"\s*:\s*"[A-Z2-7]{16,}"'
}
$findings = New-Object System.Collections.ArrayList
$files = Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object {
  $rel = $_.FullName.Substring($root.Length)
  -not ($skipDirs | Where-Object { $rel -match "[\\/]$([regex]::Escape($_))[\\/]" })
}
foreach ($f in $files) {
  $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
  if ($f.Name -in @("config.json", "users.json", ".env") -or $f.Extension -in @(".pem", ".key", ".pfx", ".p12")) {
    [void]$findings.Add("$rel : file that normally holds secrets must not be shipped"); continue
  }
  if ($f.Name -in $allowFiles -or $f.Length -gt 2MB -or $f.Extension -notin $textExt) { continue }
  $text = [System.IO.File]::ReadAllText($f.FullName)
  foreach ($name in $patterns.Keys) {
    if ($rel -like "tests*" -and $name -in @("stored password hash", "key-like name with long value")) { continue }   # fixtures use fake values
    if ($text -match $patterns[$name]) { [void]$findings.Add("$rel : looks like a $name") }
  }
}
if ($ValueFromEnv) {
  $needle = [Environment]::GetEnvironmentVariable($ValueFromEnv)
  if ($needle) {
    foreach ($f in $files) { if ($f.Length -lt 5MB -and [System.IO.File]::ReadAllText($f.FullName).Contains($needle)) { [void]$findings.Add("$($f.FullName.Substring($root.Length).TrimStart('\','/')) : contains the secret value from `$$ValueFromEnv") } }
    if ($History -and (Test-Path (Join-Path $root ".git"))) {
      Push-Location $root
      try { foreach ($c in (git rev-list --all)) { if ((git grep -IlF -e $needle $c 2>$null)) { [void]$findings.Add("git commit $($c.Substring(0,8)) contains the secret value from `$$ValueFromEnv") } } } finally { Pop-Location }
    }
  } else { Write-Host "note: `$$ValueFromEnv is not set; exact-value check skipped" }
}
if ($findings.Count -gt 0) { Write-Host "SECRET SCAN FAILED:" -ForegroundColor Red; $findings | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }; exit 1 }
Write-Host "secret scan passed ($($files.Count) files checked)" -ForegroundColor Green
exit 0
