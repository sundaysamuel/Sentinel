# ==============================================================================
# 60-scoring.ps1  -  explainable risk scoring (pure functions, easy to unit test)
#
# The score is an INTERNAL ESTIMATE of how much evidence of malicious activity
# was found. It is not a verdict and not a guarantee. Each point has a named
# source and reason, so the number can always be explained (see docs/SCORING.md).
#
# Severity, confidence and priority are three separate ideas:
#   severity   - how strong is the malicious evidence that WAS found
#   confidence - how much of the picture could we actually see (provider coverage)
#   priority   - what the analyst should do next (derived from the two above)
# ==============================================================================

$script:SeverityThresholds = @(@{ min = 75; name = "critical" }, @{ min = 50; name = "high" }, @{ min = 25; name = "medium" })

$script:PortNames = @{
  21 = "FTP"; 22 = "SSH"; 23 = "Telnet"; 25 = "SMTP"; 53 = "DNS"; 80 = "HTTP"; 110 = "POP3"; 111 = "RPC"
  123 = "NTP"; 135 = "MSRPC"; 139 = "NetBIOS"; 143 = "IMAP"; 161 = "SNMP"; 389 = "LDAP"; 443 = "HTTPS"
  445 = "SMB"; 465 = "SMTPS"; 587 = "SMTP-Submission"; 993 = "IMAPS"; 995 = "POP3S"; 1433 = "MSSQL"
  1723 = "PPTP"; 2375 = "Docker API"; 3306 = "MySQL"; 3389 = "RDP"; 5432 = "PostgreSQL"; 5900 = "VNC"
  6379 = "Redis"; 8080 = "HTTP-Alt"; 8443 = "HTTPS-Alt"; 9200 = "Elasticsearch"; 27017 = "MongoDB"
}

# port -> @(finding text, points)
$script:RiskyPorts = @{
  21    = @("FTP (cleartext) appears exposed to the internet", 10)
  23    = @("Telnet (cleartext remote access) appears exposed to the internet", 20)
  135   = @("Windows RPC (135) appears exposed to the internet", 20)
  139   = @("NetBIOS (139) appears exposed to the internet", 20)
  445   = @("SMB (445) appears exposed to the internet", 20)
  1433  = @("Microsoft SQL Server port appears exposed to the internet", 20)
  2375  = @("Docker API port (2375) appears exposed; if unauthenticated this allows remote code execution", 25)
  3306  = @("MySQL port appears exposed to the internet", 20)
  3389  = @("Remote Desktop (RDP) port appears exposed to the internet", 20)
  5432  = @("PostgreSQL port appears exposed to the internet", 20)
  5900  = @("VNC remote desktop port appears exposed to the internet", 20)
  6379  = @("Redis port appears exposed to the internet", 20)
  9200  = @("Elasticsearch port appears exposed to the internet", 20)
  27017 = @("MongoDB port appears exposed to the internet", 20)
}

function Get-SeverityFromScore($Score) {
  foreach ($t in $script:SeverityThresholds) { if ([int]$Score -ge $t.min) { return $t.name } }
  return "low"
}

# Diminishing returns: the strongest signal counts fully, the next half, the
# rest a quarter each. Two weak signals cannot add up to "critical" on their own.
function Join-Points($Points) {
  $sorted = @($Points | Where-Object { $_ -gt 0 } | Sort-Object -Descending)
  $total = 0.0
  for ($i = 0; $i -lt $sorted.Count; $i++) {
    $weight = if ($i -eq 0) { 1.0 } elseif ($i -eq 1) { 0.5 } else { 0.25 }
    $total += $sorted[$i] * $weight
  }
  return [int][Math]::Min(100, [Math]::Round($total))
}

function Get-RecencyFactor([string]$IsoTime) {
  if ([string]::IsNullOrWhiteSpace($IsoTime)) { return 0.7 }
  $when = [DateTime]::MinValue
  if (-not [DateTime]::TryParse($IsoTime, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$when)) { return 0.7 }
  $days = ([DateTime]::UtcNow - $when).TotalDays
  if ($days -le 14) { return 1.0 }
  if ($days -le 45) { return 0.85 }
  return 0.7
}

function Get-PriorityLabel([string]$Severity, [string]$Confidence) {
  switch ($Severity) {
    "unknown"  { return "Needs retry" }
    "critical" { return "P1 - act now" }
    "high"     { return "P2 - investigate today" }
    "medium"   { return "P3 - review" }
    default    { return "P4 - routine" }
  }
}

# ------------------------------------------------------------- reputation -----
# $P is a hashtable of provider results keyed: abuseipdb, feodo, emergingthreats, ipapi
function Get-ReputationAssessment($P) {
  $contrib = New-Object System.Collections.ArrayList
  $context = New-Object System.Collections.ArrayList
  $limits  = New-Object System.Collections.ArrayList
  $conflicts = New-Object System.Collections.ArrayList

  $abuse = $P["abuseipdb"]; $feodo = $P["feodo"]; $et = $P["emergingthreats"]; $geo = $P["ipapi"]
  $abuseScore = $null

  if ($abuse.status -eq "ok") {
    $abuseScore = [int]$abuse.data.score
    $factor = Get-RecencyFactor ([string]$abuse.data.lastReportedAt)
    $pts = [int][Math]::Round($abuseScore * 0.8 * $factor)
    if ($pts -gt 0) {
      [void]$contrib.Add(@{ provider = "abuseipdb"; points = $pts; reason = "AbuseIPDB confidence $abuseScore% x 0.8, recency factor $factor" })
    }
    if ($abuse.data.isTor) { [void]$context.Add("Tor exit node (context only, not scored)") }
    if ($abuse.data.isWhitelisted) { [void]$context.Add("Whitelisted by AbuseIPDB") }
    if ($abuse.data.usageType) { [void]$context.Add("Usage type: $($abuse.data.usageType)") }
  }
  if ($feodo.status -eq "ok" -and $feodo.data.listed) {
    $pts = if ($feodo.data.online) { 80 } else { 45 }
    $why = if ($feodo.data.online) { "Listed on Feodo Tracker as an ONLINE botnet C2 server" } else { "Listed on Feodo Tracker (C2 currently offline)" }
    [void]$contrib.Add(@{ provider = "feodo"; points = $pts; reason = $why })
  }
  if ($et.status -eq "ok" -and $et.data.listed) {
    [void]$contrib.Add(@{ provider = "emergingthreats"; points = 30; reason = "Listed on the Emerging Threats compromised-host list" })
  }
  if ($geo.status -eq "ok") {
    if ($geo.data.hosting) { [void]$context.Add("Hosting / datacenter network (context only, not scored)") }
    if ($geo.data.proxy)   { [void]$context.Add("Known proxy or VPN range (context only, not scored)") }
  }

  $score = Join-Points @($contrib | ForEach-Object { $_.points })

  # coverage: which core sources actually answered?
  $core = @($abuse, $feodo, $et)
  $applicable = @($core | Where-Object { $_.status -notin @("unsupported") })
  $okCore = @($applicable | Where-Object { $_.status -eq "ok" })
  $failedCore = @($applicable | Where-Object { $_.status -in @("failed", "not_configured") })
  foreach ($c in $core) {
    if ($c.status -eq "failed") { [void]$limits.Add("$($c.label) could not be checked: $($c.error)") }
    elseif ($c.status -eq "not_configured") { [void]$limits.Add("$($c.label) was not checked because no API key is configured.") }
    elseif ($c.status -eq "unsupported") { [void]$limits.Add($c.summary) }
  }
  if ($geo.status -eq "failed") { [void]$limits.Add("Geolocation unavailable: $($geo.error)") }

  # honest severity: a failed core source is never read as "clean"
  $severity = Get-SeverityFromScore $score
  $abuseOk = ($abuse.status -eq "ok")
  if ($okCore.Count -eq 0) { $severity = "unknown" }
  elseif ($score -lt 25 -and -not $abuseOk) { $severity = "unknown" }

  # confidence is about coverage, kept separate from severity
  $listHit = ($contrib | Where-Object { $_.provider -in @("feodo", "emergingthreats") }).Count -gt 0
  $confidence = "none"
  if ($okCore.Count -gt 0) {
    if ($abuseOk -and $failedCore.Count -eq 0) { $confidence = "high" }
    elseif ($abuseOk) { $confidence = "medium" }
    elseif ($listHit) { $confidence = "medium" }
    else { $confidence = "low" }
    if ($abuseOk -and [int]$abuse.data.totalReports -gt 0 -and [int]$abuse.data.numDistinctUsers -lt 3 -and -not $listHit -and $confidence -eq "high") {
      $confidence = "medium"
      [void]$limits.Add("Only $($abuse.data.numDistinctUsers) distinct reporter(s): the abuse score rests on thin evidence.")
    }
  }

  # providers disagreeing is information the analyst needs
  if ($abuseOk -and $abuse.verdict -eq "no_malicious_evidence" -and $listHit) {
    [void]$conflicts.Add("A threat list reports this address as malicious while AbuseIPDB shows a low score ($abuseScore%). Lists are curated and narrow, so treat the list match as significant but verify.")
  }
  if ($abuseOk -and $abuse.data.isWhitelisted -and $abuseScore -ge 25) {
    [void]$conflicts.Add("AbuseIPDB whitelists this address yet reports a score of $abuseScore%.")
  }

  $reports = if ($abuseOk) { [int]$abuse.data.totalReports } else { 0 }
  $classification = switch ($severity) {
    "unknown"  { "Inconclusive - provider data unavailable" }
    "critical" { "Strong malicious evidence" }
    "high"     { "Significant malicious evidence" }
    "medium"   { "Some suspicious evidence" }
    default    { if ($reports -eq 0 -and $failedCore.Count -eq 0) { "No malicious evidence found in the checked sources" } else { "Low risk - limited evidence" } }
  }
  $recommendation = switch ($severity) {
    "unknown"  { "Retry once the failed providers are reachable (or add the missing API key). Do not treat this address as safe." }
    "critical" { "Block or isolate traffic to and from this address and review logs for contact with it." }
    "high"     { "Restrict access and review recent connections from or to this address." }
    "medium"   { "Add to a watchlist and review supporting logs before acting." }
    default    { "No action indicated by these sources. Absence of evidence is not proof of safety." }
  }
  $sev = $severity
  return @{
    score = $(if ($severity -eq "unknown") { $null } else { $score })
    internalScore = $score
    severity = $sev; classification = $classification; confidence = $confidence
    priority = (Get-PriorityLabel $severity $confidence)
    contributions = $contrib.ToArray(); context = $context.ToArray(); conflicts = $conflicts.ToArray(); limitations = $limits.ToArray()
    recommendation = $recommendation
    coverage = @{ checked = $okCore.Count; failed = $failedCore.Count; applicable = $applicable.Count }
  }
}

# --------------------------------------------------------------- exposure -----
function Get-CvssRisk($Cvss) {
  if ($null -eq $Cvss) { return "UNKNOWN" }
  if ($Cvss -ge 9.0) { return "CRITICAL" }
  if ($Cvss -ge 7.0) { return "HIGH" }
  if ($Cvss -ge 4.0) { return "MEDIUM" }
  return "LOW"
}

# $Idb: InternetDB provider result. $Vulns: list of enriched CVE hashtables.
function Get-ExposureAssessment($Idb, $Vulns) {
  $findings = New-Object System.Collections.ArrayList
  $limits = New-Object System.Collections.ArrayList

  if ($Idb.status -in @("failed", "not_configured")) {
    [void]$limits.Add("Exposure data unavailable: $($Idb.error)")
    return @{ score = $null; internalScore = 0; severity = "unknown"; classification = "Inconclusive - exposure data unavailable"; confidence = "none"
      priority = "Needs retry"; findings = @(); limitations = $limits.ToArray()
      recommendation = "Retry later. An empty result here means the lookup failed, not that the host is safe." }
  }
  if ($Idb.status -eq "unsupported") {
    [void]$limits.Add($Idb.summary)
    return @{ score = $null; internalScore = 0; severity = "unknown"; classification = "Inconclusive - no exposure data for this address"; confidence = "none"
      priority = "Needs retry"; findings = @(); limitations = $limits.ToArray()
      recommendation = "This passive source has no usable data for the address. Unknown does not mean safe." }
  }

  $ports = @($Idb.data.ports)
  foreach ($p in $ports) {
    if ($script:RiskyPorts.ContainsKey([int]$p)) {
      $r = $script:RiskyPorts[[int]$p]
      [void]$findings.Add(@{ id = "port-$p"; text = $r[0]; points = $r[1]; basis = "Port $p listed in passive scan data; the service is inferred from the port number, not confirmed" })
    }
  }
  if (($ports -contains 80) -and -not ($ports -contains 443)) {
    [void]$findings.Add(@{ id = "http-no-https"; text = "HTTP (80) is listed without an HTTPS (443) companion port"; points = 5; basis = "Port list in passive scan data" })
  }
  foreach ($v in $Vulns) {
    $pts = 3
    if ($v.kev) { $pts = 25 }
    elseif ($null -ne $v.cvss) { if ($v.cvss -ge 9) { $pts = 15 } elseif ($v.cvss -ge 7) { $pts = 10 } elseif ($v.cvss -ge 4) { $pts = 4 } else { $pts = 2 } }
    $why = "CVE referenced by Shodan for this host (unconfirmed - version-based matching can be wrong)"
    if ($v.kev) { $why += "; listed in CISA KEV (known exploited)" }
    if ($null -ne $v.cvss) { $why += "; CVSS $($v.cvss)" }
    [void]$findings.Add(@{ id = $v.cve; text = "$($v.cve) is associated with this host"; points = $pts; basis = $why })
  }
  foreach ($t in @($Idb.data.tags)) {
    if ($t -in @("compromised", "malware", "c2")) { [void]$findings.Add(@{ id = "tag-$t"; text = "Shodan tags this host as '$t'"; points = 40; basis = "Shodan InternetDB tag" }) }
    elseif ($t -in @("eol-os", "eol-product")) { [void]$findings.Add(@{ id = "tag-$t"; text = "Shodan tags this host as running end-of-life software ($t)"; points = 8; basis = "Shodan InternetDB tag" }) }
  }

  $score = Join-Points @($findings | ForEach-Object { $_.points })
  $severity = Get-SeverityFromScore $score
  $nodata = ($Idb.status -eq "no_data")
  $classification = switch ($severity) {
    "critical" { "Serious exposure indicators" }
    "high"     { "Significant exposure indicators" }
    "medium"   { "Some exposure indicators" }
    default    { if ($nodata) { "No known exposure in passive data" } elseif ($findings.Count -eq 0) { "No risky exposure found in passive data" } else { "Minor exposure indicators" } }
  }
  if ($nodata) { [void]$limits.Add("Shodan has no record for this address. That is not proof it exposes nothing: passive data only covers what Shodan has seen.") }
  [void]$limits.Add("This is passive analysis of third-party scan data. No packets were sent to the target, so open ports and services are as of Shodan's last scan, not live.")
  $recommendation = if ($score -ge 50) { "Restrict the exposed services, verify and patch the CVEs listed, and review access logs." }
                    elseif ($score -ge 25) { "Review the flagged services and confirm they are intended to be public." }
                    else { "No urgent action indicated by passive data. Re-check periodically." }
  return @{
    score = $score; internalScore = $score; severity = $severity; classification = $classification
    confidence = $(if ($nodata) { "low" } else { "medium" })
    priority = (Get-PriorityLabel $severity "medium")
    findings = $findings.ToArray(); limitations = $limits.ToArray(); recommendation = $recommendation
  }
}
