<#
  Restores a backup made by scripts/backup.ps1. STOP THE SERVER FIRST.
  Every file is checked against the SHA-256 manifest BEFORE anything is written; any mismatch aborts.
  Existing target folders must be empty unless -Force is given (then existing files are moved to <target>.before-restore-<time>).

    pwsh scripts/restore.ps1 -Backup cybersuite-backup-....zip -VerifyOnly
    pwsh scripts/restore.ps1 -Backup cybersuite-backup-....zip -DataDir ./data -ReportsDir ./reports -ConfigPath ./config.json
  Encrypted backups (.enc) need CYBERSUITE_BACKUP_PASSPHRASE.
#>
param([Parameter(Mandatory)][string]$Backup, [string]$DataDir, [string]$ConfigPath, [string]$ReportsDir, [switch]$VerifyOnly, [switch]$Force)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $DataDir) { $DataDir = Join-Path $root "data" }; if (-not $ConfigPath) { $ConfigPath = Join-Path $root "config.json" }; if (-not $ReportsDir) { $ReportsDir = Join-Path $root "reports" }
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$raw = [IO.File]::ReadAllBytes($Backup)
if ([Text.Encoding]::ASCII.GetString($raw, 0, [Math]::Min(5, $raw.Length)) -eq "CSBK1") {
  if (-not $env:CYBERSUITE_BACKUP_PASSPHRASE) { Write-Error "This backup is encrypted: set CYBERSUITE_BACKUP_PASSPHRASE."; exit 1 }
  $salt = $raw[5..20]; $nonce = $raw[21..32]; $tag = $raw[33..48]; $cipher = $raw[49..($raw.Length - 1)]
  $key = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($env:CYBERSUITE_BACKUP_PASSPHRASE, [byte[]]$salt, 600000, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
  $plain = New-Object byte[] $cipher.Length; try { $aes = [Security.Cryptography.AesGcm]::new($key, 16); $aes.Decrypt([byte[]]$nonce, [byte[]]$cipher, [byte[]]$tag, $plain); $aes.Dispose() } catch { Write-Error "Wrong passphrase or the backup was altered."; exit 1 }
  $raw = $plain
}
$zip = [IO.Compression.ZipArchive]::new((New-Object IO.MemoryStream (, $raw)), "Read")
try {
  $me = $zip.GetEntry("MANIFEST.json"); if (-not $me) { Write-Error "No manifest: not a Cyber Suite backup."; exit 1 }
  $sr = New-Object IO.StreamReader($me.Open()); $manifest = $sr.ReadToEnd() | ConvertFrom-Json; $sr.Dispose()
  $contents = @{}
  foreach ($f in $manifest.files) {
    if ($f.path -match '(^/|\.\.|:)') { Write-Error "Unsafe path in manifest: $($f.path)"; exit 1 }
    $en = $zip.GetEntry($f.path); if (-not $en) { Write-Error "Missing from backup: $($f.path)"; exit 1 }
    $ms = New-Object IO.MemoryStream; $s = $en.Open(); $s.CopyTo($ms); $s.Dispose(); $b = $ms.ToArray()
    $h = ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($b)) -replace "-", "").ToLowerInvariant()
    if ($h -ne $f.sha256 -or $b.Length -ne $f.size) { Write-Error "Integrity check FAILED for $($f.path). Nothing was restored."; exit 1 }
    $contents[$f.path] = $b
  }
  Write-Host "Verified $($manifest.files.Count) files against the manifest (backup made $($manifest.createdUtc))."
  if ($VerifyOnly) { exit 0 }
  $stamp = [DateTime]::UtcNow.ToString("yyyyMMdd-HHmmss")
  foreach ($t in @($DataDir, $ReportsDir)) { if ((Test-Path -LiteralPath $t) -and @(Get-ChildItem -LiteralPath $t -Force).Count -gt 0) { if (-not $Force) { Write-Error "$t is not empty. Use -Force to move it aside first."; exit 1 }; Move-Item -LiteralPath $t -Destination "$t.before-restore-$stamp" } }
  if ((Test-Path -LiteralPath $ConfigPath) -and -not $Force) { Write-Error "$ConfigPath exists. Use -Force."; exit 1 }; if (Test-Path -LiteralPath $ConfigPath) { Move-Item -LiteralPath $ConfigPath -Destination "$ConfigPath.before-restore-$stamp" }
  foreach ($p in $contents.Keys) {
    $dest = if ($p -eq "config.json") { $ConfigPath } elseif ($p.StartsWith("data/")) { Join-Path $DataDir $p.Substring(5) } else { Join-Path $ReportsDir $p.Substring(8) }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null; [IO.File]::WriteAllBytes($dest, $contents[$p])
  }
  Write-Host "Restored. Start the server, sign in and check the audit log chain (Audit page) before relying on the data."
} finally { $zip.Dispose() }
