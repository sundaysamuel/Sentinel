# Cyber Suite - connection and login diagnostics. Safe to run any time; it changes nothing.
# Prints a plain report you can read yourself or paste to someone who is helping you.
$ErrorActionPreference = "Continue"
$root = $PSScriptRoot
$cfgPath = Join-Path $root "config.json"
function Line($ok, $text) { $c = if ($ok -eq $true) { "Green" } elseif ($ok -eq $false) { "Red" } else { "Yellow" }; $tag = if ($ok -eq $true) { "[ OK ]" } elseif ($ok -eq $false) { "[FAIL]" } else { "[ !! ]" }; Write-Host "$tag $text" -ForegroundColor $c }

Write-Host "`n=== Cyber Suite diagnostics ===`n" -ForegroundColor Cyan
Line $true "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString)"
try { $rel = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" -ErrorAction Stop).Release; Line ($rel -ge 461808) ".NET Framework release $rel (4.7.2 or newer is best; 461808+)" } catch { Line $null ".NET Framework version not readable here (fine on PowerShell 7)" }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Line $true "TLS 1.2 enabled for outgoing HTTPS" } catch { Line $false "Could not enable TLS 1.2: $($_.Exception.Message)" }

Write-Host "`n--- Login ---" -ForegroundColor Cyan
if (-not (Test-Path -LiteralPath $cfgPath)) { Line $null "No config.json yet. Start the server and open the page: it will ask you to create your username and password." }
else {
  try {
    . (Join-Path $root "backend\lib\00-core.ps1"); . (Join-Path $root "backend\lib\20-store.ps1"); . (Join-Path $root "backend\lib\30-auth.ps1")
    $cfg = ConvertFrom-JsonText ([IO.File]::ReadAllText($cfgPath))
    Line $true "config.json is valid JSON (last changed $((Get-Item $cfgPath).LastWriteTime))"
    $auth = $cfg["auth"]
    if ($auth -is [System.Collections.IDictionary] -and $auth["passwordHash"]) {
      Line $true "A password is set for user '$($auth["username"])' (stored as a hash; it cannot be shown)"
      $algo = ([string]$auth["passwordHash"]).Split('$')[0]
      Line $true "Hash type: $algo"
      $probe = New-PasswordHash "diagnose-probe-123"
      Line (Test-PasswordHash "diagnose-probe-123" $probe) "Password hashing works on this computer"
    } else { Line $false "config.json has no password. Open the app and create one on the first-run page (or run set-password.bat)." }
    $key = [string]$cfg["abuseipdbKey"]
    Line ([bool]($key -and $key -notlike "PASTE_*")) "AbuseIPDB key configured: $([bool]($key -and $key -notlike 'PASTE_*'))"
  } catch { Line $false "Could not check login settings: $($_.Exception.Message)" }
}
try {
  $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 8090); $listener.Start(); $listener.Stop()
  Line $true "Port 8090 is free (the server is NOT running right now)"
} catch { Line $null "Port 8090 is in use. If that is an OLD Cyber Suite window, close it and start again: an old server keeps the old password." }

Write-Host "`n--- Threat-intelligence sources (needs internet) ---" -ForegroundColor Cyan
$tests = @(
  @("Feodo Tracker (JSON)", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"),
  @("Feodo Tracker (text)", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"),
  @("Feodo mirror (GitHub Pages)", "https://curbengh.github.io/botnet-filter/botnet-filter.txt"),
  @("Feodo mirror (Cloudflare Pages)", "https://botnet-filter.pages.dev/botnet-filter.txt"),
  @("Emerging Threats", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
  @("AbuseIPDB (site reachable)", "https://api.abuseipdb.com/api/v2/check"),
  @("ip-api (map locations)", "http://ip-api.com/json/8.8.8.8?fields=status"),
  @("Shodan InternetDB", "https://internetdb.shodan.io/8.8.8.8"),
  @("Shodan CVEDB", "https://cvedb.shodan.io/cve/CVE-2021-44228")
)
foreach ($t in $tests) {
  try {
    $req = [System.Net.HttpWebRequest]::Create($t[1]); $req.Timeout = 15000; $req.UserAgent = "CyberSuite-diagnose"
    try { $resp = $req.GetResponse() } catch [System.Net.WebException] { if ($_.Exception.Response) { $resp = $_.Exception.Response } else { throw } }
    $code = [int]$resp.StatusCode
    $sr = New-Object System.IO.StreamReader($resp.GetResponseStream()); $buf = New-Object char[] 300; $n = $sr.Read($buf, 0, 300); $body = (New-Object string($buf, 0, $n)) -replace '\s+', ' '; $sr.Close(); $resp.Close()
    $isHtml = $body.TrimStart().StartsWith("<")
    if ($t[0] -like "AbuseIPDB*" -and ($code -eq 401 -or $code -eq 422)) { Line $true "$($t[0]): reachable (HTTP $code - expected without a key)" }
    elseif ($code -ge 200 -and $code -lt 300 -and -not $isHtml) { Line $true "$($t[0]): HTTP $code" }
    elseif ($isHtml) { Line $false "$($t[0]): HTTP $code but got a WEB PAGE instead of data -> blocked by a filter/captcha. Starts with: $($body.Substring(0, [Math]::Min(120, $body.Length)))" }
    else { Line $false "$($t[0]): HTTP $code -> $($body.Substring(0, [Math]::Min(120, $body.Length)))" }
  } catch {
    $msg = $_.Exception.Message; if ($_.Exception.InnerException) { $msg += " / " + $_.Exception.InnerException.Message }
    $st = $null; $e = $_.Exception; while ($e) { if ($e -is [System.Net.WebException]) { $st = $e.Status; break }; $e = $e.InnerException }
    $why = switch ("$st") { "NameResolutionFailure" { "DNS cannot find this site (blocked by DNS/network, or offline)" } "ConnectFailure" { "connection refused or blocked (firewall / antivirus / network filter)" } "Timeout" { "timed out (traffic dropped)" } "TrustFailure" { "certificate not trusted (HTTPS interception by proxy/antivirus)" } "SecureChannelFailure" { "TLS handshake failed" } default { $msg } }
    Line $false "$($t[0]): $why"
  }
}
Write-Host "`nIf every Feodo line fails but the others pass, your network or ISP blocks abuse.ch: try another network (phone hotspot) or a VPN. The app reports that honestly and never shows a failed feed as clean." -ForegroundColor Gray
Write-Host ""
