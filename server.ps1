# ==============================================================================
# Cyber Suite server  -  entry point
#
#   powershell -ExecutionPolicy Bypass -File backend\server.ps1
#
# Listens on http://localhost:8090/ (loopback only). Code lives in backend\lib\*.ps1
# and is loaded in file-name order. See docs\ARCHITECTURE.md.
# Works on Windows PowerShell 5.1 and PowerShell 7+.
# ==============================================================================
param(
  [int]$Port = 8090,
  [string]$DataDir,
  [string]$ConfigPath,
  [string]$ReportsDir,
  [string]$BindAddress,       # default 127.0.0.1; CYBERSUITE_BIND or this switch for a network deployment (see docs/DEPLOYMENT.md)
  [string]$TestHook,          # tests only: script dot-sourced after the modules (mock network)
  [switch]$Quiet
)
$ErrorActionPreference = "Stop"
if ($PSVersionTable.PSVersion.Major -lt 7) {
  Write-Host ""
  Write-Host "Cyber Suite needs PowerShell 7 or newer. This window is running $($PSVersionTable.PSVersion)." -ForegroundColor Yellow
  Write-Host "Install it once with:  winget install --id Microsoft.PowerShell -e" -ForegroundColor Yellow
  Write-Host "then start again with start-server.bat." -ForegroundColor Yellow
  exit 1
}

# The modules use $script:DataDir / $script:ConfigPath internally, which would
# overwrite same-named parameters, so the parameters are copied to unique names first.
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$optPort    = $Port
if (-not $PSBoundParameters.ContainsKey("Port") -and $env:PORT -match '^\d{2,5}$') { $optPort = [int]$env:PORT }   # Render, Railway, Heroku-style hosts pass the port in PORT

# Hosting platforms put an https proxy in front of the container and give the app a public name.
# When one is detected the safe settings are switched on automatically, unless already set.
$platformHost = $null
if ($env:RENDER_EXTERNAL_HOSTNAME) { $platformHost = $env:RENDER_EXTERNAL_HOSTNAME }
elseif ($env:RAILWAY_PUBLIC_DOMAIN) { $platformHost = $env:RAILWAY_PUBLIC_DOMAIN }
elseif ($env:FLY_APP_NAME) { $platformHost = "$($env:FLY_APP_NAME).fly.dev" }
if ($platformHost) {
  if (-not $env:CYBERSUITE_BIND) { $env:CYBERSUITE_BIND = "0.0.0.0" }
  if (-not $env:CYBERSUITE_ALLOWED_HOSTS) { $env:CYBERSUITE_ALLOWED_HOSTS = $platformHost }
  if (-not $env:CYBERSUITE_SECURE_COOKIES) { $env:CYBERSUITE_SECURE_COOKIES = "1" }
  if (-not $env:CYBERSUITE_TRUSTED_PROXIES) { $env:CYBERSUITE_TRUSTED_PROXIES = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7,fdaa::/16" }
}
$optData    = if ($DataDir)    { $DataDir }    else { Join-Path $ProjectRoot "data" }
$optConfig  = if ($ConfigPath) { $ConfigPath } else { Join-Path $ProjectRoot "config.json" }
$optReports = if ($ReportsDir) { $ReportsDir } else { Join-Path $ProjectRoot "reports" }
$optHook    = $TestHook
$optQuiet   = [bool]$Quiet
$optBind    = if ($BindAddress) { $BindAddress } elseif ($env:CYBERSUITE_BIND) { $env:CYBERSUITE_BIND } else { "127.0.0.1" }

foreach ($lib in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot "lib") -Filter "*.ps1" | Sort-Object Name)) { . $lib.FullName }
if ($optHook) { . $optHook }

$script:WebRoot = Join-Path $ProjectRoot "web"
$script:LogPath = Join-Path (Join-Path $optData "logs") "server.log"

try {
  $first = Initialize-Config $optConfig
  Initialize-Store $optData
  Initialize-Audit $optData $script:Config
  Initialize-Siem $optData $script:Config
  Initialize-Ioc $optData $script:Config
  Initialize-Assets $optData $script:Config
  Initialize-Cases $optData
  Initialize-Soar $optData
  Initialize-Hunts $optData
  Initialize-Reports $optReports
  Initialize-Watch $optData $script:Config
} catch {
  Write-Host "Startup problem: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}

if (-not $optQuiet) {
  Write-Host ""
  Write-Host "  Cyber Suite $($script:AppVersion)" -ForegroundColor Cyan
  Write-Host "  Open: http://localhost:$optPort/" -ForegroundColor Green
  if ($first.firstRun) {
    Write-Host ""
    Write-Host "  FIRST RUN: open the address above and choose your own username and password." -ForegroundColor Yellow
  }
  if (-not (Get-AbuseKey)) {
    Write-Host ""
    Write-Host "  No AbuseIPDB key in config.json: reputation checks will report 'not configured'." -ForegroundColor Yellow
  }
  Write-Host ""
  Write-Host "  Press Ctrl+C to stop." -ForegroundColor DarkGray
}
Write-Log "INFO" "Cyber Suite $($script:AppVersion) starting on port $optPort"

# A server reachable from other machines must know its public name(s) and be behind TLS.
if ($optBind -notin @("127.0.0.1", "::1", "localhost")) {
  $problems = @()
  if ((Get-NetworkList "allowedHosts").Count -eq 0) { $problems += "set CYBERSUITE_ALLOWED_HOSTS to the host name(s) users will type (for example soc.example.org)" }
  if (-not (Test-SecureDeployment) -and $env:CYBERSUITE_ALLOW_INSECURE -ne "1") { $problems += "set CYBERSUITE_SECURE_COOKIES=1 and put a TLS reverse proxy in front (or CYBERSUITE_ALLOW_INSECURE=1 for a closed test network ONLY)" }
  if ($problems.Count -gt 0) { Write-Host "Refusing to listen on ${optBind}:" -ForegroundColor Red; $problems | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }; exit 1 }
}
if ($optBind -notin @("127.0.0.1", "::1", "localhost")) { $script:NetworkMode = $true }
if (Test-SecureDeployment) { $script:CookieName = "__Host-cs_session" }
$script:IdleHook = { Invoke-WatchIdle; Invoke-IocIdle; Invoke-PlatformIdle }
$watchCfg = $script:Config["watch"]
if (-not ($watchCfg -is [System.Collections.IDictionary] -and $watchCfg["enabled"] -eq $false)) { Start-Watch }

try { Start-HttpServer -Port $optPort -HandlerName "Invoke-RequestHandler" -BindAddress $optBind }
catch { Write-Host $_.Exception.Message -ForegroundColor Red; Write-Log "ERROR" $_.Exception.Message; exit 1 }
