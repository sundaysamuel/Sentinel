<#
  Backs up the data folder (events, alerts, cases, evidence, indicators, audit log), the reports folder and config.json
  into ONE zip with a SHA-256 manifest. Stop the server first for a fully consistent copy; a running server is
  copied as-is and the manifest will still match what was copied.

  config.json holds user password hashes, MFA secrets and API keys, so the zip is as sensitive as the live
  server. Set CYBERSUITE_BACKUP_PASSPHRASE to also encrypt it (AES-256-GCM, PBKDF2-SHA256 600000 rounds, file ends .enc).
  Store backups off the server. Test a restore (scripts/restore.ps1 -VerifyOnly) before you need it.

    pwsh scripts/backup.ps1 -OutDir /backups
#>
param([string]$DataDir, [string]$ConfigPath, [string]$ReportsDir, [Parameter(Mandatory)][string]$OutDir)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $DataDir) { $DataDir = Join-Path $root "data" }; if (-not $ConfigPath) { $ConfigPath = Join-Path $root "config.json" }; if (-not $ReportsDir) { $ReportsDir = Join-Path $root "reports" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$stamp = [DateTime]::UtcNow.ToString("yyyyMMdd-HHmmss"); $zipPath = Join-Path $OutDir "cybersuite-backup-$stamp.zip"
$files = New-Object System.Collections.ArrayList
function Add-Tree([string]$Dir, [string]$Prefix) { if (Test-Path -LiteralPath $Dir) { $base = (Resolve-Path -LiteralPath $Dir).Path; foreach ($f in Get-ChildItem -LiteralPath $Dir -Recurse -File) { if ($f.Name -like "*.tmp") { continue }; [void]$files.Add(@{ path = $f.FullName; entry = ($Prefix + "/" + $f.FullName.Substring($base.Length).TrimStart('\', '/').Replace('\', '/')) }) } } }
Add-Tree $DataDir "data"; Add-Tree $ReportsDir "reports"; if (Test-Path -LiteralPath $ConfigPath) { [void]$files.Add(@{ path = (Resolve-Path -LiteralPath $ConfigPath).Path; entry = "config.json" }) }
if ($files.Count -eq 0) { Write-Error "Nothing to back up: no data, reports or config found."; exit 1 }
$manifest = @{ format = 1; createdUtc = [DateTime]::UtcNow.ToString("o"); files = @() }
$zip = [IO.Compression.ZipFile]::Open($zipPath, "Create")
try {
  foreach ($f in $files) {
    $bytes = [IO.File]::ReadAllBytes($f.path); $hash = ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($bytes)) -replace "-", "").ToLowerInvariant()
    $manifest.files += @{ path = $f.entry; size = $bytes.Length; sha256 = $hash }
    $en = $zip.CreateEntry($f.entry, "Optimal"); $st = $en.Open(); try { $st.Write($bytes, 0, $bytes.Length) } finally { $st.Dispose() }
  }
  $mb = [Text.Encoding]::UTF8.GetBytes(($manifest | ConvertTo-Json -Depth 5)); $en = $zip.CreateEntry("MANIFEST.json"); $st = $en.Open(); try { $st.Write($mb, 0, $mb.Length) } finally { $st.Dispose() }
} finally { $zip.Dispose() }
$out = $zipPath
if ($env:CYBERSUITE_BACKUP_PASSPHRASE) {
  $plain = [IO.File]::ReadAllBytes($zipPath); $salt = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16); $nonce = [Security.Cryptography.RandomNumberGenerator]::GetBytes(12)
  $key = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($env:CYBERSUITE_BACKUP_PASSPHRASE, $salt, 600000, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
  $cipher = New-Object byte[] $plain.Length; $tag = New-Object byte[] 16; $aes = [Security.Cryptography.AesGcm]::new($key, 16); $aes.Encrypt($nonce, $plain, $cipher, $tag); $aes.Dispose()
  $out = "$zipPath.enc"; $ms = New-Object IO.MemoryStream; $ms.Write([Text.Encoding]::ASCII.GetBytes("CSBK1"), 0, 5); $ms.Write($salt, 0, 16); $ms.Write($nonce, 0, 12); $ms.Write($tag, 0, 16); $ms.Write($cipher, 0, $cipher.Length)
  [IO.File]::WriteAllBytes($out, $ms.ToArray()); Remove-Item -LiteralPath $zipPath
}
Write-Host "Backup written: $out ($($files.Count) files). It contains secrets; keep it off the server and access-controlled."
