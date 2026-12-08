# ==============================================================================
# 50-providers.ps1  -  every external data source, behind ONE network function
#
# Rules this file enforces:
#   * All network traffic goes through Invoke-HttpRaw (tests replace it with a mock).
#   * Every provider returns the same shape, with an explicit status:
#       ok | no_data | failed | unsupported | not_configured
#     A failure is NEVER converted into "clean"; the verdict stays "unknown".
#   * Only successful lookups are cached. Failures are not cached, but a short
#     backoff stops a down/rate-limited service from stalling every request.
#   * Provider text is cleaned before it is stored; responses are validated.
# ==============================================================================

try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

$script:Cache          = @{}
$script:Backoff        = @{}
$script:ProviderHealth = @{}
$script:MaxResponseBytes = 8MB

$script:ProviderLabels = @{
  abuseipdb = "AbuseIPDB"; ipapi = "ip-api.com"; internetdb = "Shodan InternetDB"; cvedb = "Shodan CVEDB"
  feodo = "Feodo Tracker"; emergingthreats = "Emerging Threats"; abuseblacklist = "AbuseIPDB blacklist"
}

$script:AbuseCategories = @{
  1 = "DNS Compromise"; 2 = "DNS Poisoning"; 3 = "Fraud Orders"; 4 = "DDoS Attack"; 5 = "FTP Brute-Force"
  6 = "Ping of Death"; 7 = "Phishing"; 8 = "Fraud VoIP"; 9 = "Open Proxy"; 10 = "Web Spam"; 11 = "Email Spam"
  12 = "Blog Spam"; 13 = "VPN IP"; 14 = "Port Scan"; 15 = "Hacking"; 16 = "SQL Injection"; 17 = "Spoofing"
  18 = "Brute-Force"; 19 = "Bad Web Bot"; 20 = "Exploited Host"; 21 = "Web App Attack"; 22 = "SSH Abuse"; 23 = "IoT Targeted"
}

# ---------------------------------------------------------------- network -----
# The single choke point for outbound traffic. Returns @{status; content; headers}
# for ANY HTTP status (it does not throw on 4xx/5xx); throws only when no HTTP
# response was received at all (DNS failure, refused, timeout).
function Invoke-HttpRaw {
  param([string]$Url, [hashtable]$Headers = @{}, [int]$TimeoutSec = 10, [string]$Method = "GET", [string]$Body = "")
  $req = [System.Net.HttpWebRequest]::Create($Url)
  $req.Method = $Method
  $req.Timeout = $TimeoutSec * 1000
  $req.ReadWriteTimeout = $TimeoutSec * 1000
  $req.UserAgent = "CyberSuite/$($script:AppVersion) (local research tool)"
  $req.AllowAutoRedirect = $false
  foreach ($name in $Headers.Keys) {
    if ($name -eq "Accept") { $req.Accept = [string]$Headers[$name] } else { $req.Headers.Add($name, [string]$Headers[$name]) }
  }
  if ($Body) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $req.ContentType = "application/json"
    $req.ContentLength = $bytes.Length
    $stream = $req.GetRequestStream()
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
  }
  $resp = $null
  try {
    try { $resp = $req.GetResponse() }
    catch [System.Net.WebException] {
      if ($null -eq $_.Exception.Response) { throw }
      $resp = $_.Exception.Response
    }
    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
    try {
      $buffer = New-Object char[] 8192
      $sb = New-Object System.Text.StringBuilder
      while (($n = $reader.Read($buffer, 0, $buffer.Length)) -gt 0) {
        [void]$sb.Append($buffer, 0, $n)
        if ($sb.Length -gt $script:MaxResponseBytes) { throw "response larger than limit" }
      }
    } finally { $reader.Dispose() }
    $respHeaders = @{}
    foreach ($key in $resp.Headers.AllKeys) { $respHeaders[$key.ToLowerInvariant()] = $resp.Headers[$key] }
    return @{ status = [int]$resp.StatusCode; content = $sb.ToString(); headers = $respHeaders }
  } finally { if ($resp) { $resp.Close() } }
}

# ---------------------------------------------------------------- plumbing ----
function New-ProviderResult {
  param([string]$Provider, [string]$Status, [string]$Verdict = "n/a", [string]$Summary = "",
        $Evidence = @(), $Data = @{}, [string]$Error = $null, [string]$ObservedAt = $null)
  return @{
    provider = $Provider; label = $script:ProviderLabels[$Provider]; status = $Status; verdict = $Verdict
    observedAt = $ObservedAt; fetchedAt = (Get-NowIso); summary = $Summary
    evidence = (ConvertTo-Array $Evidence); data = $Data; error = $Error; cached = $false
  }
}

function Update-ProviderHealth([string]$Provider, [string]$Status, [string]$Error, $Quota) {
  if (-not $script:ProviderHealth.ContainsKey($Provider)) {
    $script:ProviderHealth[$Provider] = @{ provider = $Provider; label = $script:ProviderLabels[$Provider]; calls = 0; failures = 0
      lastSuccessAt = $null; lastErrorAt = $null; lastError = $null; lastStatus = $null; quotaRemaining = $null }
  }
  $h = $script:ProviderHealth[$Provider]
  $h.lastStatus = $Status
  if ($Status -eq "ok" -or $Status -eq "no_data") { $h.calls++; $h.lastSuccessAt = Get-NowIso }
  elseif ($Status -eq "failed") { $h.calls++; $h.failures++; $h.lastErrorAt = Get-NowIso; $h.lastError = $Error }
  if ($null -ne $Quota) { $h.quotaRemaining = $Quota }
}

function New-ProviderError([string]$Message, [int]$HttpStatus = 0) {
  $ex = New-Object System.Exception($Message)
  $ex.Data["httpStatus"] = $HttpStatus
  return $ex
}

# Runs one provider call with caching, backoff, error normalisation and health
# tracking. $Fetch must return a provider result or throw (via New-ProviderError).
function Invoke-Provider {
  param([string]$Provider, [string]$CacheKey, [int]$TtlSec, [scriptblock]$Fetch, [int]$BackoffSec = 0)

  $hit = $script:Cache[$CacheKey]
  if ($null -ne $hit -and [DateTime]::UtcNow -lt $hit.expires) {
    $copy = $hit.value.Clone()   # shallow: cached data is treated as read-only
    $copy.cached = $true
    return $copy
  }
  $bo = $script:Backoff[$Provider]
  if ($null -ne $bo -and [DateTime]::UtcNow -lt $bo.until) {
    $secs = [int][Math]::Ceiling(($bo.until - [DateTime]::UtcNow).TotalSeconds)
    return (New-ProviderResult -Provider $Provider -Status "failed" -Summary "Skipped: $($bo.error) Retrying in about $secs s." -Error $bo.error)
  }

  try {
    $result = & $Fetch
    Update-ProviderHealth $Provider $result.status $null $result.quotaRemaining
    if ($result.status -in @("ok", "no_data", "unsupported")) {
      $script:Cache[$CacheKey] = @{ value = $result; expires = [DateTime]::UtcNow.AddSeconds($TtlSec) }
    }
    $script:Backoff.Remove($Provider)
    return $result
  } catch {
    $message = Clean-Text $_.Exception.Message 700
    $httpStatus = 0
    if ($_.Exception.Data.Contains("httpStatus")) { $httpStatus = [int]$_.Exception.Data["httpStatus"] }
    $wait = if ($httpStatus -eq 429) { 300 } else { $BackoffSec }
    if ($wait -gt 0) { $script:Backoff[$Provider] = @{ until = [DateTime]::UtcNow.AddSeconds($wait); error = $message } }
    Update-ProviderHealth $Provider "failed" $message $null
    Write-Log "WARN" "provider $Provider failed: $message"
    return (New-ProviderResult -Provider $Provider -Status "failed" -Verdict "unknown" -Summary "Lookup failed: $message" -Error $message)
  }
}

# Short, safe excerpt of a response body (for error messages): tags stripped, whitespace collapsed.
function Get-BodySnippet([string]$Content, [int]$Max = 90) {
  if ([string]::IsNullOrWhiteSpace($Content)) { return "" }
  $t = $Content
  $title = [regex]::Match($t, '(?is)<title[^>]*>(.*?)</title>')
  if ($title.Success -and $title.Groups[1].Value.Trim()) { $t = $title.Groups[1].Value }
  $t = [regex]::Replace($t, '(?is)<script.*?</script>|<style.*?</style>', ' ')
  $t = [regex]::Replace($t, '<[^>]+>', ' ')
  $t = ($t -replace '\s+', ' ').Trim()
  return (Clean-Text $t $Max)
}

# Turns a low-level network failure into a sentence that says what to check.
function Get-NetworkFailureReason($Exception) {
  $ex = $Exception
  $status = $null
  while ($ex) { if ($ex -is [System.Net.WebException]) { $status = $ex.Status; break }; $ex = $ex.InnerException }
  $detail = Clean-Text ([string]$Exception.Message) 120
  switch ("$status") {
    "NameResolutionFailure"      { return "DNS lookup failed (offline, or the name is blocked by your DNS/network filter)" }
    "ProxyNameResolutionFailure" { return "the configured proxy could not be found" }
    "ConnectFailure"             { return "the connection was refused or blocked (firewall, antivirus web shield, or network filter)" }
    "Timeout"                    { return "the connection timed out (slow network, or traffic is being dropped)" }
    "TrustFailure"               { return "the TLS certificate was not trusted (a proxy or antivirus may be intercepting HTTPS)" }
    "SecureChannelFailure"       { return "the TLS handshake failed (old TLS settings, or HTTPS interception)" }
    "ConnectionClosed"           { return "the connection was closed by the remote side or a filter" }
    "SendFailure"                { return "the request could not be sent ($detail)" }
    "ReceiveFailure"             { return "the response was cut off ($detail)" }
    default                      { return "network error ($detail)" }
  }
}

# Calls Invoke-HttpRaw and turns transport problems into readable provider errors.
function Invoke-ProviderHttp([string]$Provider, [string]$Url, [hashtable]$Headers = @{}, [int]$TimeoutSec = 10, [string]$Method = "GET", [string]$Body = "") {
  try { return (Invoke-HttpRaw -Url $Url -Headers $Headers -TimeoutSec $TimeoutSec -Method $Method -Body $Body) }
  catch {
    $hostName = ([Uri]$Url).Host
    throw (New-ProviderError "Could not reach ${hostName}: $(Get-NetworkFailureReason $_.Exception).")
  }
}

function Read-ProviderJson([string]$Provider, $Response) {
  # The leading comma keeps a list intact: without it PowerShell unrolls the array on return, so a
  # list with ONE item arrived as a bare object and an empty list as nothing (real bug seen on live
  # data: a 1-address map chunk and a 1-entry Feodo list were rejected as "unexpected response shape").
  try { $parsed = ConvertFrom-JsonText $Response.content; return ,$parsed }
  catch {
    $label = $script:ProviderLabels[$Provider]
    if ([string]$Response.content -match '^\s*<') {
      throw (New-ProviderError "$label returned a web page instead of data - probably a network filter, firewall or captcha page: `"$(Get-BodySnippet $Response.content)`".")
    }
    throw (New-ProviderError "$label returned malformed data.")
  }
}

function Assert-HttpOk([string]$Provider, $Response, [bool]$KeyBased = $false) {
  $s = [int]$Response.status
  if ($s -ge 200 -and $s -lt 300) { return }
  $label = $script:ProviderLabels[$Provider]
  if ($KeyBased -and ($s -eq 401 -or $s -eq 403)) { throw (New-ProviderError "$label rejected the API key (HTTP $s). Check abuseipdbKey in config.json." $s) }
  if ($s -eq 429) { throw (New-ProviderError "$label rate limit reached (HTTP 429)." 429) }
  if ($s -eq 422) { throw (New-ProviderError "$label could not process this address (HTTP 422)." $s) }
  $snip = Get-BodySnippet ([string]$Response.content)
  $hint = ""
  if ($s -eq 403 -or $s -eq 451) { $hint = " Access blocked (network filter, VPN/IP rule, or the provider)." }
  $tail = ""
  if ($snip) { $tail = ' Response: "' + $snip + '".' }
  throw (New-ProviderError ("$label returned HTTP $s." + $hint + $tail) $s)
}

function Get-Number($Value) {
  if ($null -eq $Value) { return $null }
  $d = 0.0
  if ([double]::TryParse("$Value", [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
  return $null
}

# -------------------------------------------------------------- AbuseIPDB -----
function Get-AbuseIpdbResult([string]$Ip) {
  $key = Get-AbuseKey
  if (-not $key) {
    return (New-ProviderResult -Provider "abuseipdb" -Status "not_configured" -Verdict "unknown" `
      -Summary "No AbuseIPDB API key is configured, so crowd-sourced abuse reports were not checked." -Error "not_configured")
  }
  Invoke-Provider -Provider "abuseipdb" -CacheKey "abuse:$Ip" -TtlSec 900 -Fetch {
    $url = "https://api.abuseipdb.com/api/v2/check?ipAddress=$Ip&maxAgeInDays=90&verbose"
    $resp = Invoke-ProviderHttp "abuseipdb" $url @{ Key = $key; Accept = "application/json" } 12
    Assert-HttpOk "abuseipdb" $resp $true
    $json = Read-ProviderJson "abuseipdb" $resp
    $d = Get-Prop $json "data"
    $score = Get-Number (Get-Prop $d "abuseConfidenceScore")
    if ($d -isnot [System.Collections.IDictionary] -or $null -eq $score) { throw (New-ProviderError "AbuseIPDB returned an unexpected response shape.") }

    $reports = [int](Get-Number (Get-Prop $d "totalReports"))
    $users = [int](Get-Number (Get-Prop $d "numDistinctUsers"))
    $catCounts = @{}
    foreach ($rep in (ConvertTo-Array (Get-Prop $d "reports"))) {
      foreach ($c in (ConvertTo-Array (Get-Prop $rep "categories"))) {
        $n = [int](Get-Number $c)
        if ($script:AbuseCategories.ContainsKey($n)) { $catCounts[$script:AbuseCategories[$n]] = 1 + [int]$catCounts[$script:AbuseCategories[$n]] }
      }
    }
    $topCats = @($catCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { $_.Key })
    $last = Get-Prop $d "lastReportedAt"
    $verdict = if ([int]$score -ge 25) { "malicious_evidence" } else { "no_malicious_evidence" }
    $evidence = @("Abuse confidence score: $([int]$score)%", "$reports report(s) from $users distinct reporter(s) in the last 90 days")
    if ($topCats.Count -gt 0) { $evidence += "Reported for: $($topCats -join ', ')" }
    $summary = if ($reports -eq 0) { "No abuse reports in the last 90 days (score $([int]$score)%)." }
               else { "Score $([int]$score)% from $reports report(s) by $users reporter(s)." }

    $quota = $null
    if ($resp.headers.ContainsKey("x-ratelimit-remaining")) { $quota = [int](Get-Number $resp.headers["x-ratelimit-remaining"]) }
    $data = @{
      score = [int]$score; totalReports = $reports; numDistinctUsers = $users; lastReportedAt = $last
      isTor = [bool](Get-Prop $d "isTor"); isWhitelisted = [bool](Get-Prop $d "isWhitelisted")
      usageType = Clean-Text ([string](Get-Prop $d "usageType")) 80; isp = Clean-Text ([string](Get-Prop $d "isp")) 120
      domain = Clean-Text ([string](Get-Prop $d "domain")) 120; countryCode = Clean-Text ([string](Get-Prop $d "countryCode")) 4
      hostnames = @((ConvertTo-Array (Get-Prop $d "hostnames")) | Select-Object -First 5 | ForEach-Object { Clean-Text ([string]$_) 120 })
      categories = $topCats
    }
    $result = New-ProviderResult -Provider "abuseipdb" -Status "ok" -Verdict $verdict -Summary $summary -Evidence $evidence -Data $data -ObservedAt $(if ($last) { [string]$last } else { $null })
    $result.quotaRemaining = $quota
    $result
  }
}

# ------------------------------------------------------------------ ip-api ----
function Get-GeoResult([string]$Ip) {
  Invoke-Provider -Provider "ipapi" -CacheKey "geo:$Ip" -TtlSec 86400 -BackoffSec 20 -Fetch {
    $url = "http://ip-api.com/json/${Ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,asname,reverse,proxy,hosting,mobile,query"
    $resp = Invoke-ProviderHttp "ipapi" $url @{} 8
    Assert-HttpOk "ipapi" $resp
    $g = Read-ProviderJson "ipapi" $resp
    $st = [string](Get-Prop $g "status")
    if ($st -eq "fail") {
      return (New-ProviderResult -Provider "ipapi" -Status "no_data" -Summary "No geolocation available: $(Clean-Text ([string](Get-Prop $g 'message')) 80)." -Data @{})
    }
    if ($st -ne "success") { throw (New-ProviderError "ip-api.com returned an unexpected response shape.") }
    $lat = Get-Number (Get-Prop $g "lat"); $lon = Get-Number (Get-Prop $g "lon")
    $data = @{
      country = Clean-Text ([string](Get-Prop $g "country")) 80; countryCode = Clean-Text ([string](Get-Prop $g "countryCode")) 4
      region = Clean-Text ([string](Get-Prop $g "regionName")) 80; city = Clean-Text ([string](Get-Prop $g "city")) 80
      lat = $lat; lon = $lon; isp = Clean-Text ([string](Get-Prop $g "isp")) 120; org = Clean-Text ([string](Get-Prop $g "org")) 120
      asn = Clean-Text ([string](Get-Prop $g "as")) 120; asname = Clean-Text ([string](Get-Prop $g "asname")) 80
      reverse = Clean-Text ([string](Get-Prop $g "reverse")) 160
      proxy = [bool](Get-Prop $g "proxy"); hosting = [bool](Get-Prop $g "hosting"); mobile = [bool](Get-Prop $g "mobile")
    }
    $where = (@($data.city, $data.country) | Where-Object { $_ }) -join ", "
    New-ProviderResult -Provider "ipapi" -Status "ok" -Summary "Located in $where ($($data.asn))." -Data $data
  }
}

# ------------------------------------------------------- Shodan InternetDB ----
function Get-InternetDbResult([string]$Ip) {
  $family = Get-IpFamily $Ip
  Invoke-Provider -Provider "internetdb" -CacheKey "idb:$Ip" -TtlSec 3600 -BackoffSec 20 -Fetch {
    $resp = Invoke-ProviderHttp "internetdb" "https://internetdb.shodan.io/$Ip" @{} 8
    $s = [int]$resp.status
    if ($s -eq 404 -or $s -eq 400) {
      if ($family -eq 6) {
        return (New-ProviderResult -Provider "internetdb" -Status "unsupported" -Verdict "unknown" `
          -Summary "Shodan InternetDB did not return data for this IPv6 address; its IPv6 coverage is not documented, so exposure is unknown (not 'clean')." -Data @{})
      }
      return (New-ProviderResult -Provider "internetdb" -Status "no_data" -Summary "Shodan has no record of exposed services for this address." `
        -Data @{ ports = @(); vulns = @(); hostnames = @(); cpes = @(); tags = @() })
    }
    Assert-HttpOk "internetdb" $resp
    $j = Read-ProviderJson "internetdb" $resp
    if ($j -isnot [System.Collections.IDictionary] -or -not $j.Contains("ports")) { throw (New-ProviderError "Shodan InternetDB returned an unexpected response shape.") }
    $ports = @((ConvertTo-Array $j["ports"]) | ForEach-Object { [int](Get-Number $_) } | Where-Object { $_ -gt 0 -and $_ -le 65535 } | Sort-Object -Unique)
    $cves = @((ConvertTo-Array $j["vulns"]) | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^CVE-\d{4}-\d{4,}$' })
    $data = @{
      ports = $ports; vulns = $cves
      hostnames = @((ConvertTo-Array $j["hostnames"]) | Select-Object -First 10 | ForEach-Object { Clean-Text ([string]$_) 160 })
      cpes = @((ConvertTo-Array $j["cpes"]) | Select-Object -First 20 | ForEach-Object { Clean-Text ([string]$_) 160 })
      tags = @((ConvertTo-Array $j["tags"]) | Select-Object -First 10 | ForEach-Object { Clean-Text ([string]$_) 40 })
    }
    New-ProviderResult -Provider "internetdb" -Status "ok" -Summary "$($ports.Count) port(s) and $($cves.Count) CVE reference(s) in passive internet-scan data." -Data $data
  }
}

# -------------------------------------------------------------- CVE details ---
# Returns a metadata hashtable or $null. A failed detail lookup never invents data.
# Popular names for well-known vulnerabilities. This is a small hand-written list, NOT
# data from a provider, and it is labelled as such in the UI. Unlisted CVEs simply
# have no popular name.
$script:CveNames = @{
  "CVE-2021-44228" = "Log4Shell (Apache Log4j2)"; "CVE-2021-45046" = "Log4Shell follow-up (Apache Log4j2)"
  "CVE-2019-0708" = "BlueKeep (Windows RDP)"; "CVE-2017-0144" = "EternalBlue (Windows SMBv1, MS17-010)"
  "CVE-2020-0796" = "SMBGhost (Windows SMBv3)"; "CVE-2014-0160" = "Heartbleed (OpenSSL)"
  "CVE-2014-6271" = "Shellshock (GNU Bash)"; "CVE-2021-34527" = "PrintNightmare (Windows Print Spooler)"
  "CVE-2021-26855" = "ProxyLogon (Microsoft Exchange)"; "CVE-2021-34473" = "ProxyShell (Microsoft Exchange)"
  "CVE-2020-1472" = "Zerologon (Netlogon)"; "CVE-2022-22965" = "Spring4Shell (Spring Framework)"
  "CVE-2017-5638" = "Apache Struts 2 RCE (Equifax breach)"; "CVE-2022-30190" = "Follina (Microsoft MSDT)"
  "CVE-2023-34362" = "MOVEit Transfer SQL injection"; "CVE-2023-4966" = "Citrix Bleed"
  "CVE-2016-5195" = "Dirty COW (Linux kernel)"; "CVE-2022-0847" = "Dirty Pipe (Linux kernel)"
  "CVE-2021-4034" = "PwnKit (polkit)"; "CVE-2021-3156" = "Baron Samedit (sudo)"
  "CVE-2024-3094" = "XZ Utils backdoor"; "CVE-2023-44487" = "HTTP/2 Rapid Reset"
  "CVE-2024-6387" = "regreSSHion (OpenSSH)"; "CVE-2018-7600" = "Drupalgeddon 2"
  "CVE-2014-3566" = "POODLE (SSL 3.0)"; "CVE-2019-11510" = "Pulse Secure VPN arbitrary file read"
}

function Get-CveName([string]$Cve) {
  if ($script:CveNames.ContainsKey($Cve)) { return [string]$script:CveNames[$Cve] }
  return $null
}

# Reference links: official pages built from the ID, plus a few the provider lists (https only).
function Get-CveReferences([string]$Cve, [bool]$Kev, $ProviderRefs) {
  $refs = New-Object System.Collections.ArrayList
  [void]$refs.Add(@{ label = "NVD"; url = "https://nvd.nist.gov/vuln/detail/$Cve" })
  [void]$refs.Add(@{ label = "CVE.org"; url = "https://www.cve.org/CVERecord?id=$Cve" })
  if ($Kev) { [void]$refs.Add(@{ label = "CISA KEV catalog"; url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=$Cve" }) }
  $n = 0
  foreach ($u in (ConvertTo-Array $ProviderRefs)) {
    $t = [string]$u
    if ($n -ge 4) { break }
    if ($t -match '^https://[^\s<>"'']{4,200}$') { [void]$refs.Add(@{ label = ([Uri]$t).Host; url = $t }); $n++ }
  }
  return $refs.ToArray()
}

# Provider result for one CVE (status ok / no_data / failed), with the name and reference links added.
function Get-CveResult([string]$Cve) {
  if ($Cve -notmatch '^CVE-\d{4}-\d{4,7}$') { return $null }
  $r = Invoke-Provider -Provider "cvedb" -CacheKey "cve:$Cve" -TtlSec 86400 -BackoffSec 20 -Fetch {
    $resp = Invoke-ProviderHttp "cvedb" "https://cvedb.shodan.io/cve/$Cve" @{} 6
    if ([int]$resp.status -eq 404) { return (New-ProviderResult -Provider "cvedb" -Status "no_data" -Summary "CVE not found." -Data @{}) }
    Assert-HttpOk "cvedb" $resp
    $d = Read-ProviderJson "cvedb" $resp
    if ($d -isnot [System.Collections.IDictionary]) { throw (New-ProviderError "CVEDB returned an unexpected response shape.") }
    $cvss = $null
    foreach ($f in @("cvss_v3", "cvss_v2", "cvss")) { if ($null -eq $cvss) { $cvss = Get-Number $d[$f] } }
    $kev = [bool]$d["kev"]
    $data = @{
      cve = $Cve; cvss = $cvss; epss = (Get-Number $d["epss"]); kev = $kev
      published = $(if ($d["published_time"]) { [string]$d["published_time"] } else { $null })
      summary = Clean-Text ([string]$d["summary"]) 400
      kevRequiredAction = $(if ($d["ransomware_campaign"]) { "Known ransomware campaign use: $(Clean-Text ([string]$d['ransomware_campaign']) 40)" } else { $null })
      references = (Get-CveReferences $Cve $kev $d["references"])
    }
    New-ProviderResult -Provider "cvedb" -Status "ok" -Summary "CVE metadata retrieved." -Data $data
  }
  return $r
}

function Get-CveDetail([string]$Cve) {
  $r = Get-CveResult $Cve
  if ($r -and $r.status -eq "ok") { return $r.data }
  return $null
}

# -------------------------------------------------------------------- feeds ---
# Whole-list feeds are downloaded once, cached 10 minutes, and queried locally.
function ConvertFrom-FeodoText([string]$Text, [string]$Label) {
  $map = @{}; $list = New-Object System.Collections.ArrayList
  foreach ($line in ($Text -split "`n")) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith("#")) { continue }
    $m = [regex]::Match($t, '(?<![\d.])((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d.])')
    if (-not $m.Success) { continue }
    $ip = $m.Groups[1].Value
    if ($map.ContainsKey($ip) -or -not (Test-PublicIp $ip)) { continue }
    $entry = @{ ip = $ip; source = "Feodo Tracker"; malware = $null; port = $null; status = "listed"; countryCode = $null; asn = $null; firstSeen = $null; lastSeen = $null }
    $map[$ip] = $entry; [void]$list.Add($entry)
  }
  return @{ map = $map; list = $list.ToArray() }
}

# Feodo Tracker is tried from the official JSON, then the official plain-text list, then
# community mirrors of that same list. The result says which one answered, and the
# plain-text/mirror sources carry no malware family or online/offline status.
function Get-FeodoFeed {
  Invoke-Provider -Provider "feodo" -CacheKey "feed:feodo" -TtlSec 600 -BackoffSec 120 -Fetch {
    $errors = New-Object System.Collections.ArrayList
    $sources = @(
      @{ url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"; kind = "json"; name = "feodotracker.abuse.ch (JSON)" },
      @{ url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"; kind = "text"; name = "feodotracker.abuse.ch (text)" },
      @{ url = "https://curbengh.github.io/botnet-filter/botnet-filter.txt"; kind = "text"; name = "curbengh botnet-filter mirror (GitHub Pages)" },
      @{ url = "https://botnet-filter.pages.dev/botnet-filter.txt"; kind = "text"; name = "botnet-filter mirror (Cloudflare Pages)" }
    )
    foreach ($src in $sources) {
      try {
        $resp = Invoke-ProviderHttp "feodo" $src.url @{} 20
        Assert-HttpOk "feodo" $resp
        if ($src.kind -eq "json") {
          $items = Read-ProviderJson "feodo" $resp
          if ($items -isnot [System.Array]) { throw (New-ProviderError "Feodo Tracker returned an unexpected response shape.") }
          $map = @{}; $list = New-Object System.Collections.ArrayList
          foreach ($e in $items) {
            $ip = ConvertTo-CanonicalIp ([string](Get-Prop $e "ip_address"))
            if (-not $ip) { continue }
            $entry = @{
              ip = $ip; source = "Feodo Tracker"; malware = Clean-Text ([string](Get-Prop $e "malware")) 40
              port = Get-Number (Get-Prop $e "port"); status = Clean-Text ([string](Get-Prop $e "status")) 20
              countryCode = Clean-Text ([string](Get-Prop $e "country")) 4
              asn = (Clean-Text ("AS$(Get-Prop $e 'as_number') $(Get-Prop $e 'as_name')".Trim()) 120)
              firstSeen = [string](Get-Prop $e "first_seen"); lastSeen = [string](Get-Prop $e "last_online")
            }
            $map[$ip] = $entry; [void]$list.Add($entry)
          }
          $parsed = @{ map = $map; list = $list.ToArray() }
        } else {
          if ([string]$resp.content -match '^\s*<') { throw (New-ProviderError "returned a web page instead of a list (block page?): `"$(Get-BodySnippet $resp.content)`".") }
          $parsed = ConvertFrom-FeodoText $resp.content $src.name
          if ($parsed.map.Count -eq 0) { throw (New-ProviderError "the list was empty or unreadable.") }
        }
        $note = if ($errors.Count -gt 0) { " (via $($src.name); earlier source(s) failed: $($errors -join ' | '))" } else { "" }
        return (New-ProviderResult -Provider "feodo" -Status "ok" -Summary "$($parsed.map.Count) botnet C2 addresses in the current list$note." `
          -Data @{ map = $parsed.map; list = $parsed.list; count = $parsed.map.Count; via = $src.name; fallback = ($errors.Count -gt 0); detailed = ($src.kind -eq "json") })
      } catch {
        [void]$errors.Add("$($src.name): $(Clean-Text $_.Exception.Message 200)")
      }
    }
    throw (New-ProviderError ("Feodo Tracker could not be loaded from any source. " + ($errors -join " | ")))
  }
}

function Get-EmergingThreatsFeed {
  Invoke-Provider -Provider "emergingthreats" -CacheKey "feed:et" -TtlSec 600 -BackoffSec 120 -Fetch {
    $resp = Invoke-ProviderHttp "emergingthreats" "https://rules.emergingthreats.net/blockrules/compromised-ips.txt" @{} 20
    Assert-HttpOk "emergingthreats" $resp
    $map = @{}
    foreach ($line in ($resp.content -split "`n")) {
      $t = $line.Trim()
      if ($t -and -not $t.StartsWith("#") -and $t -match $script:Ipv4Regex) { $map[$t] = $true }
    }
    if ($map.Count -eq 0) { throw (New-ProviderError "Emerging Threats list was empty or unreadable.") }
    New-ProviderResult -Provider "emergingthreats" -Status "ok" -Summary "$($map.Count) compromised IPv4 hosts in the current list." -Data @{ map = $map; count = $map.Count }
  }
}

function Get-FeodoMembership([string]$Ip) {
  $feed = Get-FeodoFeed
  if ($feed.status -ne "ok") {
    return (New-ProviderResult -Provider "feodo" -Status "failed" -Verdict "unknown" -Summary "Feodo Tracker list unavailable: $($feed.error)" -Error $feed.error)
  }
  $hit = $feed.data.map[$Ip]
  if ($hit) {
    $online = ($hit.status -in @("online", "listed"))   # "listed" = text/mirror source, which only carries ACTIVE entries
    $ev = if ($hit.malware) { @("Listed as a $($hit.malware) command-and-control server (port $($hit.port)), status: $($hit.status)") }
          else { @("Listed on the Feodo Tracker recommended blocklist (via $($feed.data.via)); family and online status are not provided by this source") }
    $r = New-ProviderResult -Provider "feodo" -Status "ok" -Verdict "malicious_evidence" -Summary "Listed on Feodo Tracker ($($hit.status))." -Evidence $ev -Data @{ listed = $true; online = $online; malware = $hit.malware; port = $hit.port; firstSeen = $hit.firstSeen; lastSeen = $hit.lastSeen } -ObservedAt $hit.lastSeen
  } else {
    $r = New-ProviderResult -Provider "feodo" -Status "ok" -Verdict "no_malicious_evidence" -Summary "Not on the current Feodo Tracker C2 list ($($feed.data.count) entries checked)." -Data @{ listed = $false }
  }
  $r.cached = $feed.cached
  return $r
}

function Get-EmergingThreatsMembership([string]$Ip) {
  if ((Get-IpFamily $Ip) -eq 6) {
    return (New-ProviderResult -Provider "emergingthreats" -Status "unsupported" -Verdict "unknown" -Summary "The Emerging Threats list covers IPv4 only, so this IPv6 address was not checked against it.")
  }
  $feed = Get-EmergingThreatsFeed
  if ($feed.status -ne "ok") {
    return (New-ProviderResult -Provider "emergingthreats" -Status "failed" -Verdict "unknown" -Summary "Emerging Threats list unavailable: $($feed.error)" -Error $feed.error)
  }
  if ($feed.data.map.ContainsKey($Ip)) {
    $r = New-ProviderResult -Provider "emergingthreats" -Status "ok" -Verdict "malicious_evidence" -Summary "Listed on the Emerging Threats compromised-host list." -Evidence @("Present on compromised-ips.txt") -Data @{ listed = $true }
  } else {
    $r = New-ProviderResult -Provider "emergingthreats" -Status "ok" -Verdict "no_malicious_evidence" -Summary "Not on the Emerging Threats compromised-host list ($($feed.data.count) entries checked)." -Data @{ listed = $false }
  }
  $r.cached = $feed.cached
  return $r
}

# AbuseIPDB blacklist (needs the key; the free plan allows 5 pulls a day so it
# is cached on disk for 6 hours and a stale copy is used if a refresh fails).
function Get-AbuseBlacklistResult {
  $key = Get-AbuseKey
  if (-not $key) {
    return (New-ProviderResult -Provider "abuseblacklist" -Status "not_configured" -Verdict "unknown" -Summary "No AbuseIPDB key configured." -Error "not_configured")
  }
  $cachePath = Join-Path $script:DataDir "blacklist-cache.json"
  $stale = $null
  if (Test-Path -LiteralPath $cachePath) {
    try { $stale = ConvertFrom-JsonText ([System.IO.File]::ReadAllText($cachePath)) } catch { $stale = $null }
    if ($stale -is [System.Collections.IDictionary] -and $stale["fetchedAt"]) {
      $age = [DateTime]::UtcNow - ([DateTime]::Parse([string]$stale["fetchedAt"])).ToUniversalTime()
      if ($age.TotalHours -lt 6) {
        $r = New-ProviderResult -Provider "abuseblacklist" -Status "ok" -Summary "$(@($stale['items']).Count) high-confidence addresses." -Data @{ items = (ConvertTo-Array $stale["items"]); count = @($stale["items"]).Count }
        $r.cached = $true; $r.fetchedAt = [string]$stale["fetchedAt"]; return $r
      }
    }
  }
  $fresh = Invoke-Provider -Provider "abuseblacklist" -CacheKey "feed:abuseblacklist" -TtlSec 21600 -BackoffSec 300 -Fetch {
    $resp = Invoke-ProviderHttp "abuseblacklist" "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=60" @{ Key = $key; Accept = "application/json" } 20
    Assert-HttpOk "abuseblacklist" $resp $true
    $j = Read-ProviderJson "abuseblacklist" $resp
    $rows = Get-Prop $j "data"
    if ($rows -isnot [System.Array]) { throw (New-ProviderError "AbuseIPDB blacklist returned an unexpected response shape.") }
    $items = New-Object System.Collections.ArrayList
    foreach ($row in $rows) {
      $ip = ConvertTo-CanonicalIp ([string](Get-Prop $row "ipAddress"))
      if ($ip) { [void]$items.Add(@{ ip = $ip; countryCode = Clean-Text ([string](Get-Prop $row "countryCode")) 4; score = [int](Get-Number (Get-Prop $row "abuseConfidenceScore")); lastReportedAt = [string](Get-Prop $row "lastReportedAt") }) }
    }
    $out = @{ fetchedAt = (Get-NowIso); items = $items.ToArray() }
    try { Write-FileAtomic $cachePath (ConvertTo-JsonText $out 6) } catch { Write-Log "WARN" "could not write blacklist cache" }
    New-ProviderResult -Provider "abuseblacklist" -Status "ok" -Summary "$($items.Count) high-confidence addresses." -Data @{ items = $items.ToArray(); count = $items.Count }
  }
  if ($fresh.status -ne "ok" -and $stale -is [System.Collections.IDictionary] -and $stale["items"]) {
    $r = New-ProviderResult -Provider "abuseblacklist" -Status "ok" -Summary "Showing a stale copy from $($stale['fetchedAt']); refresh failed: $($fresh.error)" -Data @{ items = (ConvertTo-Array $stale["items"]); count = @($stale["items"]).Count; stale = $true }
    $r.cached = $true; return $r
  }
  return $fresh
}

function Get-ProviderHealthList {
  $names = @("abuseipdb", "ipapi", "internetdb", "cvedb", "feodo", "emergingthreats", "abuseblacklist", "cisakev", "ransomlive", "ngnews")
  $list = New-Object System.Collections.ArrayList
  foreach ($n in $names) {
    if ($script:ProviderHealth.ContainsKey($n)) { [void]$list.Add($script:ProviderHealth[$n]) }
    else { [void]$list.Add(@{ provider = $n; label = $script:ProviderLabels[$n]; calls = 0; failures = 0; lastSuccessAt = $null; lastErrorAt = $null; lastError = $null; lastStatus = "not_called_yet"; quotaRemaining = $null }) }
  }
  return ,$list.ToArray()
}
