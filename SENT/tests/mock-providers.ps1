# ==============================================================================
# mock-providers.ps1  -  replaces Invoke-HttpRaw with canned provider responses.
# Used by the unit/integration tests and the browser tests: NO real network.
# Dot-sourced AFTER the backend modules (server.ps1 -TestHook <this file>).
#
# Magic addresses:
#   1.1.1.1  clean                      8.8.4.4  AbuseIPDB 87%, risky ports, CVEs
#   9.9.9.9  Feodo-listed + low abuse   5.5.5.5  AbuseIPDB answers 429
#   6.6.6.6  connection failure         7.7.7.7  malformed JSON
#   4.4.4.4  hostile strings (XSS)      2606:4700:4700::1111 IPv6 clean
# ==============================================================================
$script:MockLog  = New-Object System.Collections.ArrayList
$script:MockOverride = $null
$script:MockWatchDown = $false; $script:MockKevExtra = $false; $script:MockSingleVictim = $false
$script:MockFeodoBlocked = $false
$script:MockDown = @{}      # e.g. $script:MockDown["feodotracker.abuse.ch"] = $true  -> connection failure

function New-MockResponse([int]$Status, $Body, [hashtable]$Headers = @{}) {
  $text = if ($Body -is [string]) { $Body } else { ConvertTo-Json -InputObject $Body -Depth 10 -Compress }
  return @{ status = $Status; content = $text; headers = $Headers }
}

function Invoke-HttpRaw {
  param([string]$Url, [hashtable]$Headers = @{}, [int]$TimeoutSec = 10, [string]$Method = "GET", [string]$Body = "")
  [void]$script:MockLog.Add("$Method $Url")
  if ($script:MockOverride) { return (& $script:MockOverride $Url) }   # tests can force an arbitrary reply
  $uri = [Uri]$Url
  $h = $uri.Host
  if ($script:MockDown[$h]) { throw "mock: connection refused to $h" }
  $now = [DateTime]::UtcNow
  $recent = $now.AddDays(-2).ToString("o")

  if ($h -eq "api.abuseipdb.com") {
    if ($Headers["Key"] -ne "MOCK-KEY-123456") { return (New-MockResponse 401 @{ errors = @(@{ detail = "bad key" }) }) }
    if ($uri.AbsolutePath -like "*/blacklist") {
      return (New-MockResponse 200 @{ data = @(
        @{ ipAddress = "185.220.101.1"; abuseConfidenceScore = 100; countryCode = "DE"; lastReportedAt = $recent },
        @{ ipAddress = "45.9.148.2"; abuseConfidenceScore = 96; countryCode = "NL"; lastReportedAt = $recent },
        @{ ipAddress = "2a0b:f4c2::1"; abuseConfidenceScore = 94; countryCode = "FR"; lastReportedAt = $recent },
        @{ ipAddress = "41.58.10.5"; abuseConfidenceScore = 97; countryCode = "NG"; lastReportedAt = $recent }) })
    }
    $ip = [Uri]::UnescapeDataString(($uri.Query.TrimStart("?").Split("&") | Where-Object { $_ -like "ipAddress=*" }).Substring(10))
    $quota = @{ "x-ratelimit-remaining" = "987" }
    switch ($ip) {
      "5.5.5.5" { return (New-MockResponse 429 @{ errors = @(@{ detail = "Too many" }) }) }
      "6.6.6.6" { throw "mock: connection reset" }
      "7.7.7.7" { return (New-MockResponse 200 "this is not json{") }
      "8.8.4.4" { return (New-MockResponse 200 @{ data = @{ ipAddress = $ip; abuseConfidenceScore = 87; totalReports = 143; numDistinctUsers = 31; lastReportedAt = $recent
          isTor = $false; isWhitelisted = $false; usageType = "Data Center/Web Hosting/Transit"; isp = "Example Hosting"; domain = "example.net"; countryCode = "US"; hostnames = @("host.example.net")
          reports = @(@{ categories = @(18, 22) }, @{ categories = @(14, 18) }) } } $quota) }
      "9.9.9.9" { return (New-MockResponse 200 @{ data = @{ ipAddress = $ip; abuseConfidenceScore = 3; totalReports = 1; numDistinctUsers = 1; lastReportedAt = $recent
          isTor = $false; isWhitelisted = $false; usageType = "Data Center"; isp = "Quad9"; domain = "quad9.net"; countryCode = "US"; hostnames = @(); reports = @() } } $quota) }
      "4.4.4.4" { return (New-MockResponse 200 @{ data = @{ ipAddress = $ip; abuseConfidenceScore = 60; totalReports = 9; numDistinctUsers = 5; lastReportedAt = $recent
          isTor = $true; isWhitelisted = $false; usageType = "<img src=x onerror=alert(1)>"; isp = "<script>alert('isp')</script>"; domain = "evil`"><svg onload=alert(2)>"; countryCode = "US"
          hostnames = @("<b>x</b>.example.com"); reports = @() } } $quota) }
      default   { return (New-MockResponse 200 @{ data = @{ ipAddress = $ip; abuseConfidenceScore = 0; totalReports = 0; numDistinctUsers = 0; lastReportedAt = $null
          isTor = $false; isWhitelisted = $false; usageType = "Content Delivery Network"; isp = "Cloudflare"; domain = "cloudflare.com"; countryCode = "US"; hostnames = @(); reports = @() } } $quota) }
    }
  }

  if ($h -eq "internetdb.shodan.io") {
    $ip = [Uri]::UnescapeDataString($uri.AbsolutePath.TrimStart("/"))
    switch ($ip) {
      "8.8.4.4" { return (New-MockResponse 200 @{ ip = $ip; ports = @(22, 80, 445, 3389); vulns = @("CVE-2021-44228", "CVE-2019-0708", "CVE-2017-0144", "CVE-2099-0001"); hostnames = @("host.example.net"); cpes = @("cpe:/a:openbsd:openssh:7.4"); tags = @("eol-os") }) }
      "1.1.1.1" { return (New-MockResponse 200 @{ ip = $ip; ports = @(80, 443); vulns = @(); hostnames = @("one.one.one.one"); cpes = @(); tags = @() }) }
      "4.4.4.4" { return (New-MockResponse 200 @{ ip = $ip; ports = @(80); vulns = @(); hostnames = @("<script>alert(3)</script>"); cpes = @("<i>cpe</i>"); tags = @("<b>tag</b>") }) }
      "5.5.5.5" { return (New-MockResponse 500 "boom") }
      "7.7.7.7" { return (New-MockResponse 200 "garbage<<<") }
      default   { if ($ip.Contains(":")) { return (New-MockResponse 404 @{ detail = "No information available" }) } else { return (New-MockResponse 404 @{ detail = "No information available" }) } }
    }
  }

  if ($h -eq "cvedb.shodan.io") {
    $cve = $uri.AbsolutePath.Split("/")[-1]
    switch ($cve) {
      "CVE-2021-44228" { return (New-MockResponse 200 @{ cve_id = $cve; cvss_v3 = 10.0; epss = 0.97; kev = $true; published_time = "2021-12-10T10:15:00"; summary = "Apache Log4j2 JNDI remote code execution (Log4Shell)."; references = @("https://logging.apache.org/log4j/2.x/security.html", "http://insecure.example/x", "javascript:alert(1)") }) }
      "CVE-2019-0708"  { return (New-MockResponse 200 @{ cve_id = $cve; cvss_v3 = 9.8; epss = 0.96; kev = $true; published_time = "2019-05-16T00:00:00"; summary = "Remote Desktop Services remote code execution (BlueKeep)." }) }
      "CVE-2017-0144"  { return (New-MockResponse 200 @{ cve_id = $cve; cvss_v3 = 8.1; epss = 0.97; kev = $true; published_time = "2017-03-16T00:00:00"; summary = "SMBv1 remote code execution (EternalBlue)." }) }
      default          { return (New-MockResponse 404 @{ detail = "not found" }) }
    }
  }

  if ($h -eq "ip-api.com") {
    if ($Method -eq "POST") {
      $ips = ConvertFrom-JsonText $Body
      # spread the mock locations over several countries (deterministic by address)
      $places = @(
        @("Germany","DE","Frankfurt",50.11,8.68), @("United States","US","Ashburn",39.04,-77.49), @("Russia","RU","Moscow",55.75,37.62),
        @("Netherlands","NL","Amsterdam",52.37,4.9), @("China","CN","Beijing",39.9,116.4), @("Brazil","BR","Sao Paulo",-23.55,-46.63), @("France","FR","Paris",48.85,2.35))
      $rows = @($ips | ForEach-Object {
        $sum = 0; foreach ($c in [char[]]"$_") { $sum += [int]$c }
        $pl = $places[$sum % $places.Count]
        if ("$_".StartsWith("41.")) { $pl = @("Nigeria","NG","Lagos",6.52,3.37) }
        @{ status = "success"; country = $pl[0]; countryCode = $pl[1]; city = $pl[2]; lat = $pl[3]; lon = $pl[4]; query = $_ } })
      return (New-MockResponse 200 $rows)
    }
    $ip = [Uri]::UnescapeDataString($uri.AbsolutePath.Split("/")[-1])
    if ($ip -eq "7.7.7.7") { return (New-MockResponse 200 "<<broken") }
    $host2 = ($ip -in @("8.8.4.4", "9.9.9.9"))
    return (New-MockResponse 200 @{ status = "success"; country = "United States"; countryCode = "US"; regionName = "California"; city = "Mountain View"; lat = 37.4; lon = -122.08
        isp = "Mock ISP"; org = "Mock Org"; as = "AS15169 Mock"; asname = "MOCK"; reverse = ""; proxy = $false; hosting = $host2; mobile = $false; query = $ip })
  }

  if ($h -eq "feodotracker.abuse.ch") {
    if ($script:MockFeodoBlocked) { return (New-MockResponse 403 "<html><head><title>Access denied</title></head><body>Error 1020 blocked</body></html>") }
    return (New-MockResponse 200 @(
      @{ ip_address = "9.9.9.9"; port = 443; status = "online"; hostname = $null; as_number = 1234; as_name = "MOCK-AS"; country = "US"; first_seen = "2026-09-01 10:00:00"; last_online = $now.ToString("yyyy-MM-dd"); malware = "Emotet" },
      @{ ip_address = "203.0.113.50"; port = 8080; status = "offline"; as_number = 1; as_name = "TEST"; country = "NL"; first_seen = "2026-08-01"; last_online = "2026-09-20"; malware = "QakBot" },
      @{ ip_address = "198.51.100.7"; port = 447; status = "online"; as_number = 2; as_name = "TEST2"; country = "RU"; first_seen = "2026-08-01"; last_online = "2026-10-10"; malware = "Pikabot" },
      @{ ip_address = "62.4.15.3"; port = 995; status = "online"; as_number = 3; as_name = "TEST3"; country = "FR"; first_seen = "2026-08-01"; last_online = "2026-10-12"; malware = "Dridex" }))
  }

  if ($h -eq "curbengh.github.io" -or $h -eq "botnet-filter.pages.dev") {
    return (New-MockResponse 200 "# mirror of the Feodo Tracker blocklist`n9.9.9.9`n62.4.15.3`n198.51.100.7`n")
  }

  if ($h -eq "rules.emergingthreats.net") {
    return (New-MockResponse 200 "# Emerging Threats compromised IPs`n4.4.4.4`n91.92.93.94`n103.1.2.3`n")
  }

  # ---- Nigeria Threat Watch sources
  if ($h -eq "www.cisa.gov") {
    if ($script:MockWatchDown) { return (New-MockResponse 503 "unavailable") }
    $d1 = $now.AddDays(-3).ToString("yyyy-MM-dd"); $d2 = $now.AddDays(-10).ToString("yyyy-MM-dd"); $old = $now.AddDays(-400).ToString("yyyy-MM-dd")
    $rows = @(
      @{ cveID = "CVE-2026-1001"; vendorProject = "Fortinet"; product = "FortiOS"; vulnerabilityName = "Fortinet FortiOS auth bypass"; dateAdded = $d1; shortDescription = "Authentication bypass in <b>admin</b> interface."; requiredAction = "Apply updates."; knownRansomwareCampaignUse = "Known" },
      @{ cveID = "CVE-2026-1002"; vendorProject = "Microsoft"; product = "Windows"; vulnerabilityName = "Windows privilege escalation"; dateAdded = $d2; shortDescription = "Local privilege escalation."; requiredAction = "Apply updates."; knownRansomwareCampaignUse = "Unknown" },
      @{ cveID = "CVE-2021-44228"; vendorProject = "Apache"; product = "Log4j2"; vulnerabilityName = "Log4Shell"; dateAdded = $old; shortDescription = "old entry"; requiredAction = "x"; knownRansomwareCampaignUse = "Known" },
      @{ cveID = "not-a-cve"; vendorProject = "x"; product = "y"; dateAdded = $d1 })
    if ($script:MockKevExtra) { $rows += @{ cveID = "CVE-2026-1003"; vendorProject = "Cisco"; product = "IOS XE"; vulnerabilityName = "Cisco IOS XE flaw"; dateAdded = $d1; shortDescription = "Fresh."; requiredAction = "Patch."; knownRansomwareCampaignUse = "Unknown" } }
    return (New-MockResponse 200 @{ title = "CISA KEV"; count = $rows.Count; vulnerabilities = $rows })
  }
  if ($h -eq "api.ransomware.live") {
    if ($script:MockWatchDown) { return (New-MockResponse 403 "forbidden") }
    $d = $now.AddDays(-5).ToString("yyyy-MM-dd HH:mm:ss.ffffff")
    $nig = @(
      @{ victim = "First Example Microfinance Bank"; group = "lockbit5"; country = "NG"; activity = "Financial Services"; discovered = $d; description = "Customer <i>records</i> claimed."; url = "https://example.org/post/1" },
      @{ victim = "Example State University"; group = "akira"; country = "NG"; activity = "Education"; discovered = $d },
      @{ victim = "Lagos Hospital Group"; group = "qilin"; country = "NG"; activity = ""; discovered = $d })
    if ($uri.AbsolutePath -like "*countryvictims*") {
      if ($script:MockSingleVictim) { return (New-MockResponse 200 @($nig[0])) }
      return (New-MockResponse 200 $nig)
    }
    return (New-MockResponse 200 (@($nig) + @(@{ victim = "Foreign Corp"; group = "x"; country = "US"; discovered = $d })))
  }
  if ($h -eq "techeconomy.ng" -or $h -eq "news.google.com") {
    if ($script:MockWatchDown) { return (New-MockResponse 500 "error") }
    $pd = $now.AddDays(-2).ToString("r")
    $title = if ($h -eq "news.google.com") { "Hackers breach Nigerian bank customer data - Example News" } else { "NCC-CSIRT warns of new ransomware targeting Nigerian universities" }
    $rss = "<?xml version=`"1.0`"?><rss version=`"2.0`"><channel><title>t</title><item><title>$title</title><link>https://example.org/news/$($h.Length)</link><pubDate>$pd</pubDate><description>&lt;p&gt;Advisory text about attacks.&lt;/p&gt;</description></item><item><title>Local football results</title><link>https://example.org/sport</link><pubDate>$pd</pubDate><description>match</description></item></channel></rss>"
    return @{ status = 200; content = $rss; headers = @{} }
  }

  return (New-MockResponse 404 "mock: unknown host $h")
}
