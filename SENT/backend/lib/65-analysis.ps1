# ==============================================================================
# 65-analysis.ps1  -  turns provider results into stored investigations,
#                     builds the live threat-feed bundle for the map
# ==============================================================================

function ConvertTo-ProviderSummary($R) {
  # what is stored/returned per provider: status, verdict, times, text. Never secrets.
  return @{
    provider = $R.provider; label = $R.label; status = $R.status; verdict = $R.verdict
    observedAt = $R.observedAt; fetchedAt = $R.fetchedAt; cached = $R.cached
    summary = $R.summary; evidence = $R.evidence; error = $R.error; data = $R.data
  }
}

function Get-GeoBlock($Geo) {
  if ($Geo.status -ne "ok") { return $null }
  $d = $Geo.data
  return @{ country = $d.country; countryCode = $d.countryCode; region = $d.region; city = $d.city; lat = $d.lat; lon = $d.lon
            isp = $d.isp; org = $d.org; asn = $d.asn; reverse = $d.reverse }
}

function Invoke-ReputationInvestigation([string]$Ip) {
  $p = @{
    abuseipdb       = (Get-AbuseIpdbResult $Ip)
    feodo           = (Get-FeodoMembership $Ip)
    emergingthreats = (Get-EmergingThreatsMembership $Ip)
    ipapi           = (Get-GeoResult $Ip)
  }
  $a = Get-ReputationAssessment $p
  $provs = @{}
  foreach ($k in $p.Keys) { $provs[$k] = ConvertTo-ProviderSummary $p[$k] }
  $result = @{
    ip = $Ip; version = (Get-IpFamily $Ip)
    classification = $a.classification; recommendation = $a.recommendation
    contributions = $a.contributions; context = $a.context; conflicts = $a.conflicts; limitations = $a.limitations
    coverage = $a.coverage; providers = $provs; geo = (Get-GeoBlock $p["ipapi"])
    method = "Lookups against third-party reputation sources. Nothing is sent to the target."
  }
  $record = @{
    id = (New-Id "INV"); type = "reputation"; ip = $Ip; createdAt = (Get-NowIso)
    severity = $a.severity; score = $a.score; confidence = $a.confidence; priority = $a.priority; result = $result
  }
  Add-Investigation $record
  return $record
}

function Invoke-ExposureInvestigation([string]$Ip, [string]$Profile) {
  $idb = Get-InternetDbResult $Ip
  $geo = Get-GeoResult $Ip
  $limit = switch ($Profile) { "quick" { 3 } "deep" { 20 } default { 8 } }

  $vulns = New-Object System.Collections.ArrayList
  if ($idb.status -eq "ok") {
    $n = 0
    foreach ($cve in @($idb.data.vulns)) {
      $detail = $null; $state = "not_fetched"
      if ($n -lt $limit) {
        $detail = Get-CveDetail $cve
        $state = if ($detail) { "fetched" } else { "unavailable" }
      }
      $n++
      $cvss = if ($detail) { $detail.cvss } else { $null }
      [void]$vulns.Add(@{
        cve = $cve; name = (Get-CveName $cve); references = $(if ($detail) { $detail.references } else { @(@{ label = "NVD"; url = "https://nvd.nist.gov/vuln/detail/$cve" }, @{ label = "CVE.org"; url = "https://www.cve.org/CVERecord?id=$cve" }) }); cvss = $cvss; riskLevel = (Get-CvssRisk $cvss); epss = $(if ($detail) { $detail.epss } else { $null })
        kev = [bool]($detail -and $detail.kev); published = $(if ($detail) { $detail.published } else { $null })
        summary = $(if ($detail -and $detail.summary) { $detail.summary } else { "No metadata fetched for this CVE (see NVD link)." })
        kevNote = $(if ($detail) { $detail.kevRequiredAction } else { $null })
        detail = $state; status = "provider-indicated, unconfirmed"; url = "https://nvd.nist.gov/vuln/detail/$cve"
      })
    }
  }
  $sortedVulns = @($vulns.ToArray() | Sort-Object @{ Expression = { if ($null -eq $_.cvss) { -1 } else { $_.cvss } }; Descending = $true })

  $a = Get-ExposureAssessment $idb $sortedVulns

  # Exposure only measures open ports and CVEs. A botnet server or a spammer can expose nothing,
  # so the same investigation also carries the reputation verdict (threat lists + AbuseIPDB).
  $reputation = $null
  try {
    $rp = @{ abuseipdb = (Get-AbuseIpdbResult $Ip); feodo = (Get-FeodoMembership $Ip); emergingthreats = (Get-EmergingThreatsMembership $Ip); ipapi = $geo }
    $ra = Get-ReputationAssessment $rp
    $reputation = @{
      severity = $ra.severity; score = $ra.score; confidence = $ra.confidence; classification = $ra.classification
      reasons = @($ra.contributions | ForEach-Object { $_.reason }); conflicts = @($ra.conflicts); limitations = @($ra.limitations)
      sources = @($rp.Keys | Where-Object { $_ -ne "ipapi" } | Sort-Object | ForEach-Object { @{ label = $rp[$_].label; status = $rp[$_].status; summary = $rp[$_].summary } })
    }
  } catch { Write-Log "WARN" "reputation snapshot for exposure failed: $($_.Exception.Message)" }
  $ports = if ($idb.status -eq "ok") { @($idb.data.ports) } else { @() }
  $services = @($ports | ForEach-Object {
    @{ port = $_; name = $(if ($script:PortNames.ContainsKey([int]$_)) { $script:PortNames[[int]$_] } else { "unknown" }); basis = "inferred from port number" }
  })
  $d = if ($idb.status -in @("ok", "no_data")) { $idb.data } else { @{ hostnames = @(); cpes = @(); tags = @() } }
  $summary = if ($idb.status -eq "ok") { "$($ports.Count) internet-exposed port(s) in passive data: $($ports -join ', ')." }
             elseif ($idb.status -eq "no_data") { "No exposed services are recorded for this address in passive scan data." }
             else { "Exposure data could not be retrieved." }
  $result = @{
    ip = $Ip; version = (Get-IpFamily $Ip); profile = $Profile; method = "passive"
    classification = $a.classification; recommendation = $a.recommendation; summary = $summary
    findings = $a.findings; limitations = $a.limitations
    openPorts = $ports; services = $services; products = @($d.cpes); hostnames = @($d.hostnames); tags = @($d.tags)
    vulnerabilities = $sortedVulns
    providers = @{ internetdb = (ConvertTo-ProviderSummary $idb); ipapi = (ConvertTo-ProviderSummary $geo) }
    geo = (Get-GeoBlock $geo); reputation = $reputation; exposureDataStatus = $idb.status
    dataSource = "Shodan InternetDB (passive third-party data, not a live port scan)"
  }
  $record = @{
    id = (New-Id "INV"); type = "exposure"; ip = $Ip; createdAt = (Get-NowIso)
    severity = $a.severity; score = $a.score; confidence = $a.confidence; priority = $a.priority; result = $result
  }
  Add-Investigation $record
  return $record
}

# --------------------------------------------------------------- feed bundle --
function Add-GeoToIndicators($Indicators) {
  $need = @($Indicators | Where-Object { -not $script:Cache.ContainsKey("geob:$($_.ip)") } | ForEach-Object { $_.ip } | Select-Object -Unique)
  $geoError = $null
  if ($need.Count -gt 0) {
    $bo = $script:Backoff["ipapi"]
    if ($null -ne $bo -and [DateTime]::UtcNow -lt $bo.until) { $geoError = $bo.error }
    else {
      for ($i = 0; $i -lt $need.Count; $i += 100) {
        $chunk = @($need[$i..([Math]::Min($i + 99, $need.Count - 1))])
        try {
          $resp = Invoke-ProviderHttp "ipapi" "http://ip-api.com/batch?fields=status,country,countryCode,city,lat,lon,query" @{} 15 "POST" (ConvertTo-JsonText $chunk 3)
          Assert-HttpOk "ipapi" $resp
          $rows = Read-ProviderJson "ipapi" $resp
          if ($rows -isnot [System.Array]) { throw (New-ProviderError "ip-api.com returned an unexpected response shape.") }
          foreach ($g in $rows) {
            $q = [string](Get-Prop $g "query")
            if (-not $q) { continue }
            $value = $null
            if ((Get-Prop $g "status") -eq "success") {
              $value = @{ country = Clean-Text ([string](Get-Prop $g "country")) 80; countryCode = Clean-Text ([string](Get-Prop $g "countryCode")) 4
                          city = Clean-Text ([string](Get-Prop $g "city")) 80; lat = (Get-Number (Get-Prop $g "lat")); lon = (Get-Number (Get-Prop $g "lon")) }
            }
            $script:Cache["geob:$q"] = @{ value = $value; expires = [DateTime]::UtcNow.AddHours(24) }
          }
          Update-ProviderHealth "ipapi" "ok" $null $null
        } catch {
          $msg = Clean-Text $_.Exception.Message 200
          $wait = if ($_.Exception.Data["httpStatus"] -eq 429) { 120 } else { 60 }
          $geoError = "Map locations unavailable: $msg"
          $script:Backoff["ipapi"] = @{ until = [DateTime]::UtcNow.AddSeconds($wait); error = $geoError }
          Update-ProviderHealth "ipapi" "failed" $msg $null
          break
        }
      }
    }
  }
  $mapped = 0
  foreach ($ind in $Indicators) {
    $hit = $script:Cache["geob:$($ind.ip)"]
    if ($hit -and $hit.value) {
      $ind.lat = $hit.value.lat; $ind.lon = $hit.value.lon; $ind.city = $hit.value.city; $ind.country = $hit.value.country
      if (-not $ind.countryCode) { $ind.countryCode = $hit.value.countryCode }
      $mapped++
    }
  }
  if ($geoError) { return @{ status = "failed"; count = $mapped; error = $geoError } }
  return @{ status = "ok"; count = $mapped; error = $null }
}

function Get-FeedBundle([bool]$Force = $false) {
  if ($Force) {
    foreach ($k in @("feed:feodo", "feed:et", "feed:abuseblacklist", "bundle")) { $script:Cache.Remove($k) }
    $script:Backoff.Remove("feodo"); $script:Backoff.Remove("emergingthreats"); $script:Backoff.Remove("ipapi"); $script:Backoff.Remove("abuseblacklist")
  }
  $hit = $script:Cache["bundle"]
  if ($null -ne $hit -and [DateTime]::UtcNow -lt $hit.expires) { return $hit.value }

  $feodo = Get-FeodoFeed
  $et = Get-EmergingThreatsFeed
  $bl = Get-AbuseBlacklistResult
  $indicators = New-Object System.Collections.ArrayList

  if ($feodo.status -eq "ok") {
    $rows = @($feodo.data.list | Sort-Object @{ Expression = { $_.status -in @("online", "listed") }; Descending = $true }, @{ Expression = { $_.lastSeen }; Descending = $true } | Select-Object -First 60)
    foreach ($e in $rows) {
      [void]$indicators.Add(@{ ip = $e.ip; version = (Get-IpFamily $e.ip); source = "Feodo Tracker"; severity = $(if ($e.status -in @("online", "listed")) { "critical" } else { "high" })
        label = $e.malware; detail = $(if ($e.malware) { "Botnet C2 server ($($e.malware)) on port $($e.port), status: $($e.status)" } else { "On the Feodo Tracker botnet C2 blocklist (family and online status not available from this source)" }); countryCode = $e.countryCode; asn = $e.asn
        port = $e.port; status = $e.status; firstSeen = $e.firstSeen; lastSeen = $e.lastSeen; lat = $null; lon = $null; city = $null; country = $null })
    }
  }
  if ($et.status -eq "ok") {
    foreach ($ip in @($et.data.map.Keys | Select-Object -First 40)) {
      [void]$indicators.Add(@{ ip = $ip; version = 4; source = "Emerging Threats"; severity = "high"; label = "Compromised host"
        detail = "Listed on the Emerging Threats compromised-IP blocklist"; countryCode = $null; lastSeen = $null; lat = $null; lon = $null; city = $null; country = $null })
    }
  }
  if ($bl.status -eq "ok") {
    foreach ($row in @($bl.data.items)) {
      [void]$indicators.Add(@{ ip = $row.ip; version = (Get-IpFamily $row.ip); source = "AbuseIPDB"; severity = $(if ([int]$row.score -ge 100) { "critical" } else { "high" })
        label = "Abuse confidence $($row.score)%"; detail = "On the AbuseIPDB blacklist (confidence $($row.score)%)"; countryCode = $row.countryCode
        score = $row.score; lastSeen = $row.lastReportedAt; lat = $null; lon = $null; city = $null; country = $null })
    }
  }

  $geoStatus = Add-GeoToIndicators @($indicators.ToArray())
  $rank = @{ critical = 3; high = 2; medium = 1; low = 0 }
  $sorted = @($indicators.ToArray() | Sort-Object @{ Expression = { $rank[$_.severity] }; Descending = $true }, @{ Expression = { [string]$_.lastSeen }; Descending = $true })

  $src = @{}
  foreach ($pair in @(@("feodo", $feodo), @("emergingthreats", $et), @("abuseblacklist", $bl))) {
    $r = $pair[1]
    $src[$pair[0]] = @{ label = $r.label; status = $r.status; count = $(if ($r.data -and $r.data.count) { $r.data.count } elseif ($r.data -and $r.data.items) { @($r.data.items).Count } else { 0 }); error = $r.error; fetchedAt = $r.fetchedAt; cached = $r.cached; note = $(if ($r.data -is [System.Collections.IDictionary] -and $r.data["fallback"]) { "Primary source failed; loaded from $($r.data["via"]). " + $r.summary } else { $null }) }
  }
  $src["geo"] = @{ label = "ip-api.com (map locations)"; status = $geoStatus.status; count = $geoStatus.count; error = $geoStatus.error }

  $bundle = @{ indicators = $sorted; sources = $src; fetchedAt = (Get-NowIso) }
  $allOk = (@($src.Values | Where-Object { $_.status -eq "failed" }).Count -eq 0)
  if ($allOk) { $script:Cache["bundle"] = @{ value = $bundle; expires = [DateTime]::UtcNow.AddSeconds(600) } }
  return $bundle
}
