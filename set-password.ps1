<# Changes the Cyber Suite login password. Run via set-password.bat #>
param([string]$ConfigPath)
$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
if (-not $ConfigPath) { $ConfigPath = Join-Path $ProjectRoot "config.json" }
foreach ($lib in @("00-core.ps1", "20-store.ps1", "30-auth.ps1")) { . (Join-Path (Join-Path $PSScriptRoot "lib") $lib) }
function Read-Secret([string]$Prompt) {
  $s = Read-Host -Prompt $Prompt -AsSecureString
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
  try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
$null = Initialize-Config $ConfigPath
$p1 = Read-Secret "New password (min 10 characters)"
if ($p1.Length -lt 10) { Write-Host "Too short." -ForegroundColor Red; exit 1 }
$p2 = Read-Secret "Repeat password"
if ($p1 -ne $p2) { Write-Host "Passwords do not match." -ForegroundColor Red; exit 1 }
$script:Config["auth"]["passwordHash"] = New-PasswordHash $p1
Save-Config
Write-Host "Password updated. Restart the server to apply." -ForegroundColor Green
