# ==============================================================================
# 73-assets.ps1  -  Phase 5: asset inventory, vulnerability findings, prioritisation, remediation
#
# What this does: keeps an inventory of assets, imports findings from scanners you run elsewhere
# (Greenbone/OpenVAS CSV, Nessus CSV, generic CSV, Nmap XML), scores and prioritises them with a
# documented formula, and tracks remediation with due dates and risk acceptance.
#
# What it does NOT do (docs/VULNERABILITY-MANAGEMENT.md): it does not scan. Scanning is done by the
# tools built for it; this app imports their output. A finding's "confidence" says how it was
# learned: reported (a scanner said so), inferred (version match), confirmed (an analyst verified).
# Nothing is shown as confirmed unless a person confirmed it.
# ==============================================================================

$script:AssetDir = $null
$script:Assets = @{}
$script:Findings = @{}
$script:AssetsDirty = $false
$script:FindingsDirty = $false
$script:AssetCriticality = @("low", "medium", "high", "critical")
$script:FindingStatuses = @("open", "in_progress", "mitigated", "fixed", "accepted_risk", "false_positive")
$script:FindingConfidence = @("reported", "inferred", "confirmed")
$script:SlaDays = @{ P1 = 7; P2 = 30; P3 = 60; P4 = 90 }
$script:CsvAliases = @{
  asset = @("asset", "host", "hostname", "host name", "ip", "ip address", "host ip", "address", "dns name")
  cve = @("cve", "cves", "cve id", "cve(s)", "cve-id")
  title = @("title", "name", "nvt name", "plugin name", "vulnerability", "summary")
  cvss = @("cvss", "cvss v3.0 base score", "cvss v3.1 base score", "cvss base score", "cvss score", "cvss3", "cvss v3")
  port = @("port")
  description = @("description", "synopsis", "insight")
}

function Initialize-Assets([string]$DataDir, $Config) {
  $script:AssetDir = Join-Path $DataDir "assets"
  if (-not (Test-Path -LiteralPath $script:AssetDir)) { New-Item -ItemType Directory -Force -Path $script:AssetDir | Out-Null }
  $script:Assets = @{}; $script:Findings = @{}; $script:AssetsDirty = $false; $script:FindingsDirty = $false
  $c = if ($Config -is [System.Collections.IDictionary]) { $Config["vuln"] } else { $null }
  if ($c -is [System.Collections.IDictionary] -and $c["slaDays"] -is [System.Collections.IDictionary]) { foreach ($k in @("P1", "P2", "P3", "P4")) { if ($c["slaDays"][$k]) { $script:SlaDays[$k] = [int]$c["slaDays"][$k] } } }
  foreach ($pair in @(@("assets.json", $script:Assets), @("findings.json", $script:Findings))) {
    $p = Join-Path $script:AssetDir $pair[0]
    if (Test-Path -LiteralPath $p) { try { foreach ($r in (Get-Items (ConvertFrom-JsonText ([IO.File]::ReadAllText($p))))) { $pair[1][[string]$r["id"]] = $r } } catch { Write-Log "ERROR" "$($pair[0]) unreadable: $($_.Exception.Message)" } }
  }
}

function Save-AssetsIfDirty {
  if (-not $script:AssetDir) { return }
  if ($script:AssetsDirty) { Write-FileAtomic (Join-Path $script:AssetDir "assets.json") (ConvertTo-JsonText @($script:Assets.Values) 6); $script:AssetsDirty = $false }
  if ($script:FindingsDirty) { Write-FileAtomic (Join-Path $script:AssetDir "findings.json") (ConvertTo-JsonText @($script:Findings.Values) 6); $script:FindingsDirty = $false }
}

# --------------------------------------------------------------------- assets -----
function Find-AssetByNameOrIp([string]$Name, $Ips) {
  foreach ($a in $script:Assets.Values) {
    if ($Name -and [string]$a["name"] -ieq $Name) { return $a }
    foreach ($ip in (Get-Items $Ips)) { if ((Get-Items $a["ips"]) -contains $ip) { return $a } }
  }
  return $null
}

function ConvertTo-AssetFields($P, [bool]$Creating) {
  $o = @{}
  if ($null -ne $P["name"]) { $n = Clean-Text ([string]$P["name"]) 120; if ($n.Length -lt 1 -or $n -notmatch '^[A-Za-z0-9._\- ]+$') { Throw-ApiError 400 "invalid_name" "Asset name may use letters, digits, dot, dash, underscore and space." }; $o["name"] = $n }
  elseif ($Creating) { Throw-ApiError 400 "invalid_name" "Give the asset a name (host name or label)." }
  if ($null -ne $P["ips"]) { $ips = @(); foreach ($x in (Get-Items $P["ips"])) { $c = ConvertTo-CanonicalIp ([string]$x); if (-not $c) { Throw-ApiError 400 "invalid_ip" "'$(Clean-Text ([string]$x) 40)' is not a valid IP address." }; $ips += $c }; $o["ips"] = @($ips | Select-Object -Unique -First 20) }
  if ($P["criticality"]) { if ([string]$P["criticality"] -notin $script:AssetCriticality) { Throw-ApiError 400 "invalid_field" "Criticality must be low, medium, high or critical." }; $o["criticality"] = [string]$P["criticality"] }
  if ($P["environment"]) { if ([string]$P["environment"] -notin @("production", "staging", "development", "other")) { Throw-ApiError 400 "invalid_field" "Environment must be production, staging, development or other." }; $o["environment"] = [string]$P["environment"] }
  if ($P["status"]) { if ([string]$P["status"] -notin @("active", "retired")) { Throw-ApiError 400 "invalid_field" "Status must be active or retired." }; $o["status"] = [string]$P["status"] }
  if ($null -ne $P["owner"]) { $o["owner"] = Clean-Text ([string]$P["owner"]) 80 }
  if ($null -ne $P["os"]) { $o["os"] = Clean-Text ([string]$P["os"]) 80 }
  if ($null -ne $P["internetFacing"]) { $o["internetFacing"] = [bool]($P["internetFacing"] -eq $true) }
  if ($null -ne $P["tags"]) { $o["tags"] = @(Get-Items $P["tags"] | ForEach-Object { Clean-Text ([string]$_) 40 } | Where-Object { $_ } | Select-Object -First 10) }
  return $o
}

function New-AssetRecord($Fields, [string]$Source) {
  $now = Get-NowIso
  $a = @{ id = (New-Id "AST"); name = ""; ips = @(); owner = ""; criticality = "medium"; environment = "production"; os = ""; internetFacing = $false; tags = @(); status = "active"
          ports = @(); source = $Source; firstSeen = $now; lastSeen = $now; createdBy = [string]$script:CurrentUser }
  foreach ($k in $Fields.Keys) { $a[$k] = $Fields[$k] }
  return $a
}

function Add-Asset($Actor, $P) {
  $f = ConvertTo-AssetFields $P $true
  if (Find-AssetByNameOrIp $f.name $f.ips) { Throw-ApiError 409 "exists" "An asset with that name or address already exists." }
  $a = New-AssetRecord $f "manual"; $script:Assets[$a.id] = $a; $script:AssetsDirty = $true; Save-AssetsIfDirty
  Write-Audit -Action "asset.create" -Resource ([string]$a.name) -Severity "notice" -Detail "criticality $($a.criticality)"
  return $a
}

function Update-Asset($Actor, [string]$Id, $P) {
  $a = $script:Assets[$Id]; if (-not $a) { Throw-ApiError 404 "not_found" "No such asset." }
  $f = ConvertTo-AssetFields $P $false
  foreach ($k in $f.Keys) { $a[$k] = $f[$k] }
  $a["lastSeen"] = $a["lastSeen"]; $script:AssetsDirty = $true
  if ($f.ContainsKey("criticality") -or $f.ContainsKey("internetFacing")) { foreach ($v in $script:Findings.Values) { if ($v["assetId"] -eq $Id) { Set-FindingRisk $v; $script:FindingsDirty = $true } } }
  Save-AssetsIfDirty
  Write-Audit -Action "asset.update" -Resource ([string]$a["name"]) -Severity "notice" -Detail (($f.Keys | Sort-Object) -join ", ")
  return $a
}

# Used by imports: find or create an asset for a host string (name or IP).
function Resolve-AssetForHost([string]$HostText, [string]$Source, $Counters) {
  $h = $HostText.Trim(); if (-not $h) { return $null }
  $ip = ConvertTo-CanonicalIp $h
  $a = if ($ip) { Find-AssetByNameOrIp "" @($ip) } else { Find-AssetByNameOrIp $h @() }
  if ($a) { $a["lastSeen"] = Get-NowIso; if ($a["status"] -eq "retired") { $a["status"] = "active" }; $script:AssetsDirty = $true; return $a }
  $name = if ($ip) { $ip } else { $h.ToLowerInvariant() }
  if ($name -notmatch '^[A-Za-z0-9._\-]{1,120}$') { return $null }
  $f = @{ name = $name; ips = $(if ($ip) { @($ip) } else { @() }); tags = @("auto-created") }
  $a = New-AssetRecord $f $Source; $script:Assets[$a.id] = $a; $script:AssetsDirty = $true
  if ($Counters) { $Counters.assetsCreated++ }
  return $a
}

# ------------------------------------------------------------------- scoring ------
# Heuristic, documented in docs/VULNERABILITY-MANAGEMENT.md. Not a substitute for judgement.
function Set-FindingRisk($F) {
  $a = $script:Assets[[string]$F["assetId"]]
  $crit = if ($a) { [string]$a["criticality"] } else { "medium" }
  $cvss = if ($null -ne $F["cvss"]) { [double]$F["cvss"] } else { 5.0 }
  $score = $cvss * 6
  if ($F["kev"] -eq $true) { $score += 20 }
  if ($null -ne $F["epss"]) { $score += [Math]::Min(1.0, [double]$F["epss"]) * 15 }
  $score += @{ low = 0; medium = 3; high = 6; critical = 10 }[$crit]
  if ($a -and $a["internetFacing"] -eq $true) { $score += 5 }
  $score = [Math]::Round([Math]::Min(100, $score), 1)
  $p = if ($score -ge 75 -or ($F["kev"] -eq $true -and $crit -in @("high", "critical"))) { "P1" } elseif ($score -ge 55) { "P2" } elseif ($score -ge 35) { "P3" } else { "P4" }
  $F["riskScore"] = $score; $F["priority"] = $p
  $first = ConvertTo-SiemTime $F["firstSeen"]; if (-not $first) { $first = [DateTime]::UtcNow }
  if (-not $F["dueManual"]) { $F["due"] = $first.AddDays($script:SlaDays[$p]).ToString("o") }
}

function Test-FindingOverdue($F) {
  if ($F["status"] -notin @("open", "in_progress") -or -not $F["due"]) { return $false }
  $d = ConvertTo-SiemTime $F["due"]; return ($d -and $d -lt [DateTime]::UtcNow)
}

# -------------------------------------------------------------------- findings ----
function Set-Finding([string]$AssetId, [string]$Cve, [string]$Title, $Props, [string]$Source, $Counters) {
  $key = "$AssetId|$(if ($Cve) { $Cve } else { $Title.ToLowerInvariant() })"; $existing = $null
  foreach ($f in $script:Findings.Values) { if ($f["key"] -eq $key) { $existing = $f; break } }
  $now = Get-NowIso
  if ($existing) {
    $existing["lastSeen"] = $now
    foreach ($k in @("cvss", "epss", "kev", "description", "port")) { if ($null -ne $Props[$k]) { $existing[$k] = $Props[$k] } }
    if ($existing["status"] -in @("fixed", "mitigated")) {
      $existing["status"] = "open"; $existing["closedAt"] = $null
      $existing["history"] = @(@(Get-Items $existing["history"]) + @{ at = $now; by = "import"; text = "reappeared in a later import; reopened (regression)" } | Select-Object -Last 50)
      if ($Counters) { $Counters.reopened++ }
    } elseif ($Counters) { $Counters.updated++ }
    Set-FindingRisk $existing; $script:FindingsDirty = $true; return $existing
  }
  $f = @{ id = (New-Id "VUL"); key = $key; assetId = $AssetId; cve = $Cve; title = (Clean-Text $Title 200); cvss = $null; epss = $null; kev = $null; description = ""; port = $null
          source = $Source; confidence = "reported"; status = "open"; assignee = $null; firstSeen = $now; lastSeen = $now; notes = @(); history = @(@{ at = $now; by = [string]$script:CurrentUser; text = "created from $Source" }); createdBy = [string]$script:CurrentUser }
  foreach ($k in $Props.Keys) { $f[$k] = $Props[$k] }
  Set-FindingRisk $f; $script:Findings[$f.id] = $f; $script:FindingsDirty = $true
  if ($Counters) { $Counters.added++ }
  return $f
}

function Get-CsvColumn($Row, [string]$Kind) {
  $names = @($Row.PSObject.Properties.Name)
  foreach ($alias in $script:CsvAliases[$Kind]) { foreach ($n in $names) { if ($n.Trim().ToLowerInvariant() -eq $alias) { return [string]$Row.$n } } }
  return ""
}

function Import-FindingsCsv($Actor, [string]$Text) {
  $rows = @($Text | ConvertFrom-Csv)
  if ($rows.Count -eq 0) { Throw-ApiError 400 "unreadable" "The CSV has no rows." }
  if ($rows.Count -gt 5000) { Throw-ApiError 413 "too_many" "At most 5000 rows per import." }
  $c = @{ rows = $rows.Count; added = 0; updated = 0; reopened = 0; skipped = 0; assetsCreated = 0 }
  foreach ($r in $rows) {
    $hostText = Get-CsvColumn $r "asset"; $cveText = Get-CsvColumn $r "cve"; $title = Get-CsvColumn $r "title"
    $asset = Resolve-AssetForHost $hostText "import:csv" $c
    if (-not $asset) { $c.skipped++; continue }
    $props = @{}; $n = 0.0
    if ([double]::TryParse((Get-CsvColumn $r "cvss"), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n) -and $n -ge 0 -and $n -le 10) { $props["cvss"] = $n }
    $port = 0; if ([int]::TryParse((Get-CsvColumn $r "port"), [ref]$port) -and $port -gt 0 -and $port -lt 65536) { $props["port"] = $port }
    $d = Get-CsvColumn $r "description"; if ($d) { $props["description"] = Clean-Text $d 400 }
    $cves = @([regex]::Matches($cveText.ToUpperInvariant(), 'CVE-\d{4}-\d{4,7}') | ForEach-Object { $_.Value } | Select-Object -Unique)
    if ($cves.Count -eq 0) { if (-not $title) { $c.skipped++; continue }; [void](Set-Finding $asset.id "" $title $props "import:csv" $c) }
    else { foreach ($cv in $cves) { [void](Set-Finding $asset.id $cv $(if ($title) { $title } else { $cv }) $props "import:csv" $c) } }
  }
  Save-AssetsIfDirty
  Write-Audit -Action "vuln.import" -Resource "csv" -Severity "notice" -Detail "$($c.rows) row(s): $($c.added) new, $($c.updated) refreshed, $($c.reopened) reopened, $($c.skipped) skipped, $($c.assetsCreated) asset(s) created"
  return $c
}

# XML from a scanner is untrusted: DTDs (entity expansion, external entities) are refused outright.
function Read-SafeXml([string]$Text) {
  $s = New-Object System.Xml.XmlReaderSettings
  $s.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit; $s.XmlResolver = $null; $s.MaxCharactersInDocument = 20000000
  $sr = New-Object System.IO.StringReader($Text)
  try { $r = [System.Xml.XmlReader]::Create($sr, $s); try { $doc = New-Object System.Xml.XmlDocument; $doc.XmlResolver = $null; $doc.Load($r); return $doc } finally { $r.Dispose() } }
  catch { Throw-ApiError 400 "unreadable" "The XML could not be read (DTDs are not accepted): $(Clean-Text $_.Exception.Message 100)" }
  finally { $sr.Dispose() }
}

function Import-NmapXml($Actor, [string]$Text) {
  $doc = Read-SafeXml $Text
  if (-not $doc.DocumentElement -or $doc.DocumentElement.Name -ne "nmaprun") { Throw-ApiError 400 "unreadable" "That is not an Nmap XML report (root element nmaprun expected)." }
  $c = @{ hosts = 0; added = 0; updated = 0; reopened = 0; skipped = 0; assetsCreated = 0; openPorts = 0; outsideScopes = 0 }
  foreach ($h in @($doc.SelectNodes("//host"))) {
    if ($h.SelectSingleNode("status") -and $h.SelectSingleNode("status").GetAttribute("state") -ne "up") { continue }
    $ipNode = $h.SelectSingleNode("address[@addrtype='ipv4' or @addrtype='ipv6']"); if (-not $ipNode) { $c.skipped++; continue }
    $ip = ConvertTo-CanonicalIp $ipNode.GetAttribute("addr"); if (-not $ip) { $c.skipped++; continue }
    $hn = $h.SelectSingleNode("hostnames/hostname"); $name = if ($hn) { $hn.GetAttribute("name") } else { "" }
    $a = Find-AssetByNameOrIp $name @($ip)
    if (-not $a) { $a = Resolve-AssetForHost $(if ($name -match '^[A-Za-z0-9._\-]{1,120}$') { $name } else { $ip }) "import:nmap" $c; if ($a -and (Get-Items $a["ips"]) -notcontains $ip) { $a["ips"] = @(@(Get-Items $a["ips"]) + $ip) } }
    if (-not $a) { $c.skipped++; continue }
    $a["lastSeen"] = Get-NowIso
    $ports = New-Object System.Collections.ArrayList
    foreach ($p in @($h.SelectNodes("ports/port"))) {
      $st = $p.SelectSingleNode("state"); if (-not $st -or $st.GetAttribute("state") -ne "open") { continue }
      $svc = $p.SelectSingleNode("service"); $pn = 0; [void][int]::TryParse($p.GetAttribute("portid"), [ref]$pn)
      [void]$ports.Add(@{ port = $pn; proto = (Clean-Text $p.GetAttribute("protocol") 6); service = $(if ($svc) { Clean-Text $svc.GetAttribute("name") 40 } else { "" })
                          version = $(if ($svc) { Clean-Text (($svc.GetAttribute("product") + " " + $svc.GetAttribute("version")).Trim()) 80 } else { "" }); seen = (Get-NowIso) })
    }
    $a["ports"] = @($ports.ToArray() | Select-Object -First 200); $c.openPorts += $ports.Count; $c.hosts++; $script:AssetsDirty = $true
    try { if ((Get-Command Get-ActiveScope -ErrorAction SilentlyContinue) -and ($script:Config["scan"]) -and $ip -and -not (Get-ActiveScope $ip)) { $c.outsideScopes++ } } catch { }
  }
  Save-AssetsIfDirty
  Write-Audit -Action "asset.import.nmap" -Resource "nmap xml" -Severity "notice" -Detail "$($c.hosts) host(s), $($c.openPorts) open port(s), $($c.assetsCreated) asset(s) created"
  return $c
}

# ------------------------------------------------------------- remediation --------
function Update-Finding($Actor, [string]$Id, $P, [bool]$MayAccept) {
  $f = $script:Findings[$Id]; if (-not $f) { Throw-ApiError 404 "not_found" "No such finding." }
  $now = Get-NowIso; $ch = @()
  if ($P["status"]) {
    $s = [string]$P["status"]; if ($s -notin $script:FindingStatuses) { Throw-ApiError 400 "invalid_status" "Status must be one of: $($script:FindingStatuses -join ', ')." }
    if ($s -ne $f["status"]) {
      if (($s -eq "fixed" -or $s -eq "mitigated") -and -not $P["note"]) { Throw-ApiError 400 "note_required" "Add a note saying what was done." }
      if ($s -eq "accepted_risk") {
        if (-not $MayAccept) { Write-Audit -Action "authz.denied" -Resource "vuln.accept" -Result "denied" -Severity "warning"; Throw-ApiError 403 "forbidden" "Only a manager may accept a risk." }
        $reason = Clean-Text ([string]$P["acceptReason"]) 300; if ($reason.Length -lt 10) { Throw-ApiError 400 "reason_required" "Accepting a risk needs a written reason of at least 10 characters." }
        $until = ConvertTo-SiemTime $P["acceptUntil"]; if (-not $until -or $until -le [DateTime]::UtcNow -or $until -gt [DateTime]::UtcNow.AddDays(366)) { Throw-ApiError 400 "invalid_date" "Give an acceptance end date within the next year." }
        $f["acceptance"] = @{ by = $Actor.username; reason = $reason; until = $until.ToString("o"); at = $now }
      }
      $ch += "status $($f['status']) -> $s"; $f["status"] = $s
      if ($s -in @("fixed", "mitigated", "false_positive")) { $f["closedAt"] = $now } else { $f["closedAt"] = $null }
      if ($s -ne "accepted_risk") { $f["acceptance"] = $null }
    }
  }
  if ($null -ne $P["assignee"]) { $u = if ([string]$P["assignee"] -eq "") { $null } else { Find-UserByName ([string]$P["assignee"]) }; if ([string]$P["assignee"] -ne "" -and -not $u) { Throw-ApiError 400 "unknown_user" "No such user." }; $f["assignee"] = $(if ($u) { [string]$u["username"] } else { $null }); $ch += "assignee" }
  if ($P["confidence"]) { if ([string]$P["confidence"] -notin $script:FindingConfidence) { Throw-ApiError 400 "invalid_field" "Confidence must be reported, inferred or confirmed." }; $f["confidence"] = [string]$P["confidence"]; $ch += "confidence $($P['confidence'])" }
  if ($P["dueDate"]) { $d = ConvertTo-SiemTime $P["dueDate"]; if (-not $d) { Throw-ApiError 400 "invalid_date" "Not a valid date." }; $f["due"] = $d.ToString("o"); $f["dueManual"] = $true; $ch += "due date" }
  if ($P["note"]) { $f["notes"] = @(@(Get-Items $f["notes"]) + @{ at = $now; by = $Actor.username; text = (Clean-Text ([string]$P["note"]) 400) } | Select-Object -Last 50); $ch += "note" }
  if ($ch.Count -gt 0) {
    $f["history"] = @(@(Get-Items $f["history"]) + @{ at = $now; by = $Actor.username; text = ($ch -join "; ") } | Select-Object -Last 50)
    $script:FindingsDirty = $true; Save-AssetsIfDirty
    Write-Audit -Action "vuln.update" -Resource "$($f['id']) $($f['cve'])" -Severity $(if ($f["status"] -eq "accepted_risk") { "warning" } else { "notice" }) -Detail ($ch -join "; ")
  }
  return $f
}

function Add-ManualFinding($Actor, $P) {
  $a = $script:Assets[[string]$P["assetId"]]; if (-not $a) { Throw-ApiError 400 "unknown_asset" "Choose an existing asset." }
  $cve = ([string]$P["cve"]).Trim().ToUpperInvariant(); if ($cve -and $cve -notmatch '^CVE-\d{4}-\d{4,7}$') { Throw-ApiError 400 "invalid_cve" "Enter a CVE id like CVE-2021-44228, or leave it empty." }
  $title = Clean-Text ([string]$P["title"]) 200; if (-not $title -and -not $cve) { Throw-ApiError 400 "invalid_field" "Give a title or a CVE id." }
  $props = @{}; if ($null -ne $P["cvss"] -and [string]$P["cvss"] -ne "") { $n = 0.0; if (-not [double]::TryParse([string]$P["cvss"], [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n) -or $n -lt 0 -or $n -gt 10) { Throw-ApiError 400 "invalid_field" "CVSS must be 0 to 10." }; $props["cvss"] = $n }
  $c = @{ added = 0; updated = 0; reopened = 0 }
  $f = Set-Finding $a.id $cve $(if ($title) { $title } else { $cve }) $props "manual" $c
  Save-AssetsIfDirty; Write-Audit -Action "vuln.create" -Resource "$($f['id']) $cve" -Severity "notice" -Detail "asset $($a.name)"
  return $f
}

# Pulls CVSS, EPSS and the CISA KEV flag for a finding's CVE (network call through the existing CVE provider).
function Update-FindingFromCve($Actor, [string]$Id) {
  $f = $script:Findings[$Id]; if (-not $f) { Throw-ApiError 404 "not_found" "No such finding." }
  if (-not $f["cve"]) { Throw-ApiError 400 "no_cve" "This finding has no CVE id to look up." }
  $d = Get-CveDetail ([string]$f["cve"])
  if (-not $d) { Throw-ApiError 502 "lookup_failed" "The CVE service did not return data for $($f['cve']). The finding was left unchanged." }
  if ($null -ne $d["cvss"]) { $f["cvss"] = $d["cvss"] }; if ($null -ne $d["epss"]) { $f["epss"] = $d["epss"] }; $f["kev"] = [bool]$d["kev"]
  if ($d["summary"] -and -not $f["description"]) { $f["description"] = $d["summary"] }
  $f["enrichedAt"] = Get-NowIso; Set-FindingRisk $f; $script:FindingsDirty = $true; Save-AssetsIfDirty
  Write-Audit -Action "vuln.enrich" -Resource "$($f['id']) $($f['cve'])" -Detail "cvss $($f['cvss']), kev $($f['kev'])"
  return $f
}

# Accepted risks lapse on their end date and become open again.
function Invoke-VulnMaintenance {
  $now = [DateTime]::UtcNow; $n = 0
  foreach ($f in $script:Findings.Values) {
    if ($f["status"] -eq "accepted_risk" -and $f["acceptance"]) {
      $u = ConvertTo-SiemTime $f["acceptance"]["until"]
      if ($u -and $u -lt $now) { $f["status"] = "open"; $f["acceptance"] = $null; $f["history"] = @(@(Get-Items $f["history"]) + @{ at = (Get-NowIso); by = "system"; text = "risk acceptance expired; reopened" } | Select-Object -Last 50); $n++; $script:FindingsDirty = $true }
    }
  }
  if ($n -gt 0) { Save-AssetsIfDirty; Write-Audit -Action "vuln.acceptance.expired" -Resource "$n finding(s)" -User "system" -SourceIp "-" -Severity "notice" }
  return $n
}

function Get-FindingView($F) {
  $v = @{}; foreach ($k in $F.Keys) { $v[$k] = $F[$k] }
  $a = $script:Assets[[string]$F["assetId"]]; $v["assetName"] = $(if ($a) { $a["name"] } else { "(deleted asset)" }); $v["assetCriticality"] = $(if ($a) { $a["criticality"] } else { $null })
  $v["overdue"] = Test-FindingOverdue $F
  return $v
}

function Get-FindingList($Fl, [int]$Limit, [int]$Offset) {
  $rows = @($script:Findings.Values | Where-Object {
    (-not $Fl.Status -or $_["status"] -eq $Fl.Status) -and (-not $Fl.Priority -or $_["priority"] -eq $Fl.Priority) -and (-not $Fl.AssetId -or $_["assetId"] -eq $Fl.AssetId) -and
    (-not $Fl.Overdue -or (Test-FindingOverdue $_)) -and (-not $Fl.Kev -or $_["kev"] -eq $true) -and
    (-not $Fl.Q -or ([string]$_["cve"]).IndexOf($Fl.Q, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ([string]$_["title"]).IndexOf($Fl.Q, [StringComparison]::OrdinalIgnoreCase) -ge 0) } |
    Sort-Object @{ Expression = { [double]$_["riskScore"] }; Descending = $true })
  $page = @($rows | Select-Object -Skip $Offset -First $Limit | ForEach-Object { Get-FindingView $_ })
  return @{ total = $rows.Count; findings = $page }
}

function Get-AssetList($Fl, [int]$Limit, [int]$Offset) {
  $open = @{}; foreach ($f in $script:Findings.Values) { if ($f["status"] -in @("open", "in_progress")) { $k = [string]$f["assetId"]; if (-not $open.ContainsKey($k)) { $open[$k] = @{ count = 0; risk = 0.0 } }; $open[$k].count++; $open[$k].risk = [Math]::Max($open[$k].risk, [double]$f["riskScore"]) } }
  $rows = @($script:Assets.Values | Where-Object {
    (-not $Fl.Status -or $_["status"] -eq $Fl.Status) -and (-not $Fl.Criticality -or $_["criticality"] -eq $Fl.Criticality) -and
    (-not $Fl.Q -or ([string]$_["name"]).IndexOf($Fl.Q, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ((Get-Items $_["ips"]) -contains $Fl.Q)) } |
    Sort-Object { [string]$_["name"] })
  $page = @($rows | Select-Object -Skip $Offset -First $Limit | ForEach-Object { $v = @{}; foreach ($k in $_.Keys) { $v[$k] = $_[$k] }; $o = $open[[string]$_["id"]]; $v["openFindings"] = $(if ($o) { $o.count } else { 0 }); $v["topRisk"] = $(if ($o) { $o.risk } else { 0 }); $v })
  return @{ total = $rows.Count; assets = $page }
}

function Get-VulnSummary {
  $by = @{ P1 = 0; P2 = 0; P3 = 0; P4 = 0 }; $st = @{}; $overdue = 0; $kev = 0; $ageSum = 0.0; $ageN = 0; $per = @{}; $now = [DateTime]::UtcNow
  foreach ($f in $script:Findings.Values) {
    $st[[string]$f["status"]] = 1 + [int]$st[[string]$f["status"]]
    if ($f["status"] -notin @("open", "in_progress")) { continue }
    $by[[string]$f["priority"]]++; if (Test-FindingOverdue $f) { $overdue++ }; if ($f["kev"] -eq $true) { $kev++ }
    $fs = ConvertTo-SiemTime $f["firstSeen"]; if ($fs) { $ageSum += ($now - $fs).TotalDays; $ageN++ }
    $k = [string]$f["assetId"]; if (-not $per.ContainsKey($k)) { $per[$k] = @{ risk = 0.0; open = 0 } }; $per[$k].risk = [Math]::Max($per[$k].risk, [double]$f["riskScore"]); $per[$k].open++
  }
  $top = @($per.GetEnumerator() | Sort-Object { $_.Value.risk } -Descending | Select-Object -First 10 | ForEach-Object { $a = $script:Assets[$_.Key]; @{ assetId = $_.Key; name = $(if ($a) { $a["name"] } else { "?" }); topRisk = $_.Value.risk; open = $_.Value.open } })
  $fixed = @($script:Findings.Values | Where-Object { $_["status"] -eq "fixed" -and $_["closedAt"] -and $_["firstSeen"] })
  $mttr = $null; if ($fixed.Count -gt 0) { $mttr = [Math]::Round((($fixed | ForEach-Object { ((ConvertTo-SiemTime $_["closedAt"]) - (ConvertTo-SiemTime $_["firstSeen"])).TotalDays } | Measure-Object -Average).Average), 1) }
  return @{ assets = $script:Assets.Count; activeAssets = @($script:Assets.Values | Where-Object { $_["status"] -eq "active" }).Count; findings = $script:Findings.Count; byStatus = $st; openByPriority = $by; overdue = $overdue; openKev = $kev
           averageOpenAgeDays = $(if ($ageN) { [Math]::Round($ageSum / $ageN, 1) } else { $null }); meanDaysToFix = $mttr; topAssets = $top; sla = $script:SlaDays }
}

function ConvertTo-FindingsCsv($Rows) {
  $cols = @("id", "assetName", "cve", "title", "priority", "riskScore", "cvss", "epss", "kev", "status", "confidence", "assignee", "firstSeen", "due", "overdue")
  $sb = New-Object System.Text.StringBuilder; [void]$sb.AppendLine(($cols -join ","))
  foreach ($r in $Rows) { $cells = foreach ($c in $cols) { $v = [string]$r[$c]; if ($v -match '^[=+\-@\t\r]') { $v = "'" + $v }; '"' + ($v -replace '"', '""') + '"' }; [void]$sb.AppendLine(($cells -join ",")) }
  return $sb.ToString()
}
