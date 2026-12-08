# Saves your AbuseIPDB key into config.json safely. Run it with set-key.bat (double-click).
# The key is typed hidden, is not shown or logged, and nothing is sent anywhere.
$cfgPath = Join-Path $PSScriptRoot "config.json"
$secure = Read-Host "Paste your AbuseIPDB key and press Enter (it will not be shown)" -AsSecureString
$key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)).Trim()
if ($key.Length -lt 20) { Write-Host "That does not look like a key (too short). Nothing was changed." -ForegroundColor Red; exit 1 }
if (Test-Path -LiteralPath $cfgPath) {
  try { $cfg = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json } catch { Write-Host "config.json is damaged. Rename it to config.broken.json, start Cyber Suite once, then run this again." -ForegroundColor Red; exit 1 }
  Copy-Item -LiteralPath $cfgPath -Destination "$cfgPath.before-key.bak" -Force
} else { $cfg = [pscustomobject]@{} }
if ($cfg.PSObject.Properties.Name -contains "abuseipdbKey") { $cfg.abuseipdbKey = $key } else { $cfg | Add-Member -NotePropertyName abuseipdbKey -NotePropertyValue $key }
[IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json -Depth 20), (New-Object Text.UTF8Encoding($false)))
Write-Host "Saved. Start Cyber Suite normally." -ForegroundColor Green
