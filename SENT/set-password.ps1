# Changes the Cyber Suite login password. Only a salted PBKDF2 hash is stored in config.json.
param(
  [string]$ConfigPath,
  [string]$Username,
  [string]$NewPassword   # for automated tests only; normally you are prompted (input hidden)
)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
if (-not $ConfigPath) { $ConfigPath = Join-Path $root "config.json" }
$optConfig = $ConfigPath; $optUser = $Username; $optPass = $NewPassword
. (Join-Path (Join-Path (Join-Path $root "backend") "lib") "00-core.ps1")
. (Join-Path (Join-Path (Join-Path $root "backend") "lib") "20-store.ps1")
. (Join-Path (Join-Path (Join-Path $root "backend") "lib") "30-auth.ps1")

function ConvertFrom-Secure([System.Security.SecureString]$s) {
  $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
  try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}

$config = @{}
if (Test-Path -LiteralPath $optConfig) { $config = ConvertFrom-JsonText ([System.IO.File]::ReadAllText($optConfig)) }
if ($config -isnot [System.Collections.IDictionary]) { $config = @{} }
$currentUser = if ($config["auth"] -is [System.Collections.IDictionary] -and $config["auth"]["username"]) { [string]$config["auth"]["username"] } else { "admin" }
if (-not $optUser) { $optUser = $currentUser }

if ($optPass) { $pw1 = $optPass; $pw2 = $optPass }
else {
  Write-Host "Set the Cyber Suite password for user '$optUser' (at least 10 characters)." -ForegroundColor Cyan
  $pw1 = ConvertFrom-Secure (Read-Host "New password" -AsSecureString)
  $pw2 = ConvertFrom-Secure (Read-Host "Repeat password" -AsSecureString)
}
if ($pw1 -ne $pw2) { Write-Host "The passwords do not match. Nothing was changed." -ForegroundColor Red; exit 1 }
if ($pw1.Length -lt 10) { Write-Host "Too short: use at least 10 characters. Nothing was changed." -ForegroundColor Red; exit 1 }

$config["auth"] = @{ username = $optUser; passwordHash = (New-PasswordHash $pw1) }
$script:ConfigPath = $optConfig
$script:Config = $config
Save-Config
Write-Host "Password updated for '$optUser'. Restart the server for it to take effect." -ForegroundColor Green
