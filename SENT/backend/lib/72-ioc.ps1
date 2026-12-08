# ==============================================================================
# 72-ioc.ps1  -  Phase 4 threat intelligence: indicator (IOC) store, feeds, matching
#
# What this is: a small indicator store with a lifecycle, a feed manager, matching of every
# ingested SIEM event against the store, a retro-hunt over recent events, and STIX 2.1 export.
#
# Lifecycle of an indicator:  active -> expired (time-to-live passed; reactivated if a feed
# lists it again) | revoked (an analyst says it is wrong; feeds never reactivate it) |
# allowlisted (never alerts, even if a feed lists it; feeds never override it).
#
# Honest limits (also in docs/THREAT-INTEL.md):
#   * a feed that fails to load NEVER removes or ages indicators earlier than their own expiry;
#     the failure is recorded and shown ("failed is never clean")
#   * custom feed URLs are fetched only over https from public addresses (no redirects followed).
#     DNS is checked just before each fetch; a hostile DNS server could still change its answer
#     between the check and the connection (rebinding). Only trusted roles may add feeds.
#   * the MISP connector is written to MISP's documented REST search API and tested against a mock
#     only. It has not been run against a real MISP server.
#   * provider licences differ; several are non-commercial. See docs/THREAT-INTEL.md.
#   * the store is held in memory and written as one JSON file: sized for tens of thousands of
#     indicators, not millions.
# ==============================================================================

$script:IocDir = $null
$script:Iocs = @{}
$script:IocDirty = $false
$script:IocFeeds = New-Object System.Collections.ArrayList
$script:IocSettings = @{ maxIocs = 50000; minAlertConfidence = 50; expiredKeepDays = 90; importMax = 20000 }
$script:IocTypes = @("ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5", "email")
$script:IocStatuses = @("active", "expired", "revoked", "allowlisted")
$script:IocSeverities = @("low", "medium", "high", "critical")
$script:IocTlp = @("clear", "green", "amber", "red")
$script:FeedResolver = { param($HostName) @([System.Net.Dns]::GetHostAddresses($HostName) | ForEach-Object { $_.IPAddressToString }) }
$script:LastIocMaintenance = [DateTime]::MinValue
$script:IocHunting = $false

# ----------------------------------------------------------------- setup --------
function Initialize-Ioc([string]$DataDir, $Config) {
  $script:IocDir = Join-Path $DataDir "ioc"
  if (-not (Test-Path -LiteralPath $script:IocDir)) { New-Item -ItemType Directory -Force -Path $script:IocDir | Out-Null }
  $c = if ($Config -is [System.Collections.IDictionary]) { $Config["intel"] } else { $null }
  if ($c -is [System.Collections.IDictionary]) { foreach ($k in @("maxIocs", "minAlertConfidence", "expiredKeepDays", "importMax")) { if ($null -ne $c[$k]) { $script:IocSettings[$k] = [int]$c[$k] } } }
  $script:Iocs = @{}; $script:IocDirty = $false
  $p = Join-Path $script:IocDir "iocs.json"
  if (Test-Path -LiteralPath $p) {
    try { foreach ($r in (ConvertTo-Array (ConvertFrom-JsonText ([IO.File]::ReadAllText($p))))) { $script:Iocs[(Get-IocKey $r["type"] $r["value"])] = $r } }
    catch { Write-Log "ERROR" "iocs.json unreadable: $($_.Exception.Message)" }
  }
  Import-IocFeeds
}

# ConvertTo-Array returns ,$array, so @(ConvertTo-Array x) would wrap it a second time. Get-Items yields the items.
function Get-Items($Value) { $a = ConvertTo-Array $Value; foreach ($i in $a) { $i } }

function Get-IocKey([string]$Type, [string]$Value) { return "$Type|$Value" }

function Save-IocsIfDirty {
  if (-not $script:IocDirty -or -not $script:IocDir) { return }
  $sb = New-Object System.Text.StringBuilder; [void]$sb.Append("[`n"); $first = $true
  foreach ($r in $script:Iocs.Values) { if (-not $first) { [void]$sb.Append(",`n") }; $first = $false; [void]$sb.Append((ConvertTo-JsonText $r 4)) }
  [void]$sb.Append("`n]")
  Write-FileAtomic (Join-Path $script:IocDir "iocs.json") $sb.ToString()
  $script:IocDirty = $false
}

# ---------------------------------------------------------- normalisation -------
function ConvertTo-Indicator([string]$Text) {
  if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
  $t = $Text.Trim().Trim('"', "'", '<', '>', ',', ';')
  if ($t.Length -lt 3 -or $t.Length -gt 2000) { return $null }
  $t = $t -replace '(?i)^hxxp', 'http' -replace '\[\.\]|\(\.\)|\{\.\}', '.' -replace '\[:\]', ':' -replace '\[@\]|\[at\]', '@'
  $ip = ConvertTo-CanonicalIp $t
  if ($ip) { return @{ type = $(if ((Get-IpFamily $ip) -eq 6) { "ipv6" } else { "ipv4" }); value = $ip } }
  if ($t -match '^[A-Fa-f0-9]{64}$') { return @{ type = "sha256"; value = $t.ToLowerInvariant() } }
  if ($t -match '^[A-Fa-f0-9]{40}$') { return @{ type = "sha1"; value = $t.ToLowerInvariant() } }
  if ($t -match '^[A-Fa-f0-9]{32}$') { return @{ type = "md5"; value = $t.ToLowerInvariant() } }
  $m = [regex]::Match($t, '^(?i)(https?)://([^/\s?#]+)([^\s#]*)')
  if ($m.Success -and $m.Value.Length -eq ($t -replace '#.*$', '').Length) { return @{ type = "url"; value = ($m.Groups[1].Value.ToLowerInvariant() + "://" + $m.Groups[2].Value.ToLowerInvariant() + $m.Groups[3].Value) } }
  if ($t -match '^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{3,253}\.[A-Za-z]{2,63}$') { return @{ type = "email"; value = $t.ToLowerInvariant() } }
  $d = $t.TrimEnd('.').ToLowerInvariant()
  if ($d -match '^(?=.{4,253}$)([a-z0-9_]([a-z0-9_\-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9\-]{1,62}$') { return @{ type = "domain"; value = $d } }
  return $null
}

# ------------------------------------------------------------------ records ------
function New-IocRecord($Ind, [string]$Source, $Props) {
  $now = Get-NowIso
  $r = @{ id = (New-Id "IOC"); uuid = [guid]::NewGuid().ToString(); type = $Ind.type; value = $Ind.value; status = "active"
          confidence = 50; severity = "medium"; tlp = "amber"; tags = @(); description = ""; sources = @($Source)
          firstSeen = $now; lastSeen = $now; expires = $null; sightings = 0; lastSighting = $null; createdBy = [string]$script:CurrentUser; notes = @() }
  foreach ($k in @($Props.Keys)) { $r[$k] = $Props[$k] }
  return $r
}

function Get-IocPropsChecked($P) {
  $o = @{}
  if ($null -ne $P["confidence"]) { $n = 0; if (-not [int]::TryParse([string]$P["confidence"], [ref]$n) -or $n -lt 0 -or $n -gt 100) { Throw-ApiError 400 "invalid_field" "Confidence must be 0 to 100." }; $o["confidence"] = $n }
  if ($P["severity"]) { if ([string]$P["severity"] -notin $script:IocSeverities) { Throw-ApiError 400 "invalid_field" "Severity must be low, medium, high or critical." }; $o["severity"] = [string]$P["severity"] }
  if ($P["tlp"]) { if ([string]$P["tlp"] -notin $script:IocTlp) { Throw-ApiError 400 "invalid_field" "TLP must be clear, green, amber or red." }; $o["tlp"] = [string]$P["tlp"] }
  if ($null -ne $P["tags"]) { $o["tags"] = @(Get-Items $P["tags"] | ForEach-Object { Clean-Text ([string]$_) 40 } | Where-Object { $_ } | Select-Object -First 10) }
  if ($null -ne $P["description"]) { $o["description"] = Clean-Text ([string]$P["description"]) 300 }
  if ($null -ne $P["ttlDays"] -and [string]$P["ttlDays"] -ne "") { $n = 0; if (-not [int]::TryParse([string]$P["ttlDays"], [ref]$n) -or $n -lt 1 -or $n -gt 3650) { Throw-ApiError 400 "invalid_field" "Time to live must be 1 to 3650 days." }; $o["expires"] = [DateTime]::UtcNow.AddDays($n).ToString("o") }
  return $o
}

# Insert or refresh. Returns added | updated | skipped | capped.
function Set-IocRecord($Ind, [string]$Source, $Props, [bool]$FromFeed = $false) {
  $key = Get-IocKey $Ind.type $Ind.value
  $now = Get-NowIso
  if ($script:Iocs.ContainsKey($key)) {
    $r = $script:Iocs[$key]
    if ($r["status"] -in @("revoked", "allowlisted")) { return "skipped" }       # an analyst's decision beats a feed
    $r["lastSeen"] = $now
    if ($null -ne $Props["confidence"]) { $r["confidence"] = [Math]::Max([int]$r["confidence"], [int]$Props["confidence"]) }
    if ($Props["severity"] -and ($script:IocSeverities.IndexOf([string]$Props["severity"]) -gt $script:IocSeverities.IndexOf([string]$r["severity"]))) { $r["severity"] = $Props["severity"] }
    if ($Props["expires"]) { $r["expires"] = $Props["expires"] }
    if ($Props["tags"]) { $r["tags"] = @(@(Get-Items $r["tags"]) + @(Get-Items $Props["tags"]) | Select-Object -Unique | Select-Object -First 10) }
    if ($Props["description"] -and -not $r["description"]) { $r["description"] = $Props["description"] }
    if (@(Get-Items $r["sources"]) -notcontains $Source) { $r["sources"] = @(@(Get-Items $r["sources"]) + $Source | Select-Object -Last 10) }
    if ($r["status"] -eq "expired") { $r["status"] = "active" }
    $script:IocDirty = $true; return "updated"
  }
  if ($script:Iocs.Count -ge $script:IocSettings.maxIocs) { Remove-ExpiredIocs -Force; if ($script:Iocs.Count -ge $script:IocSettings.maxIocs) { return "capped" } }
  $script:Iocs[$key] = New-IocRecord $Ind $Source $Props
  $script:IocDirty = $true; return "added"
}

# ----------------------------------------------------------------- parsing -------
function ConvertFrom-StixIndicators($Json) {
  $bundle = ConvertFrom-JsonText $Json; $out = New-Object System.Collections.ArrayList; $skipped = 0
  $objs = if ($bundle -is [System.Collections.IDictionary] -and $bundle["objects"]) { ConvertTo-Array $bundle["objects"] } else { ConvertTo-Array $bundle }
  foreach ($o in $objs) {
    if ($o -isnot [System.Collections.IDictionary] -or [string]$o["type"] -ne "indicator") { continue }
    $pm = [regex]::Match([string]$o["pattern"], "^\[\s*([a-z0-9\-]+:[A-Za-z0-9_\-\.']+)\s*=\s*'([^']{1,2000})'\s*\]$")
    if (-not $pm.Success) { $skipped++; continue }                                 # compound patterns are not imported
    $ind = ConvertTo-Indicator $pm.Groups[2].Value
    if (-not $ind) { $skipped++; continue }
    $p = @{}; if ($null -ne $o["confidence"]) { $p["confidence"] = [Math]::Min(100, [Math]::Max(0, [int]$o["confidence"])) }
    if ($o["valid_until"]) { $t = ConvertTo-SiemTime $o["valid_until"]; if ($t) { $p["expires"] = $t.ToString("o") } }
    if ($o["labels"]) { $p["tags"] = @(Get-Items $o["labels"] | Select-Object -First 10 | ForEach-Object { Clean-Text ([string]$_) 40 }) }
    if ($o["name"]) { $p["description"] = Clean-Text ([string]$o["name"]) 300 }
    [void]$out.Add(@{ ind = $ind; props = $p })
  }
  return @{ items = $out.ToArray(); skipped = $skipped }
}

function ConvertFrom-IndicatorText([string]$Text, [string]$Format = "auto") {
  $out = New-Object System.Collections.ArrayList; $skipped = 0
  $trim = $Text.TrimStart()
  if ($Format -eq "auto") {
    if ($trim.StartsWith("{") -or $trim.StartsWith("[")) { $Format = "stix" }
    elseif ($trim -match '^(?i)[^\r\n]*\b(indicator|ioc|value|ip|ip_address|domain|url|sha256|md5|sha1)\b[^\r\n]*,') { $Format = "csv" } else { $Format = "list" }
  }
  if ($Format -eq "stix") { $s = ConvertFrom-StixIndicators $Text; return @{ items = $s.items; skipped = $s.skipped; format = "stix" } }
  if ($Format -eq "csv") {
    $rows = @($Text | ConvertFrom-Csv)
    $col = $null
    if ($rows.Count -gt 0) { foreach ($n in @("indicator", "ioc", "value", "ip", "ip_address", "domain", "url", "sha256", "md5", "sha1")) { if ($rows[0].PSObject.Properties.Name -contains $n) { $col = $n; break } } }
    if (-not $col) { throw (New-ProviderError "the CSV has no column named indicator, ioc, value, ip, domain, url or a hash type.") }
    foreach ($row in $rows) {
      $ind = ConvertTo-Indicator ([string]$row.$col); if (-not $ind) { $skipped++; continue }
      $p = @{}; $n = 0
      if ($row.PSObject.Properties.Name -contains "confidence" -and [int]::TryParse([string]$row.confidence, [ref]$n) -and $n -ge 0 -and $n -le 100) { $p["confidence"] = $n }
      if ($row.PSObject.Properties.Name -contains "description" -and $row.description) { $p["description"] = Clean-Text ([string]$row.description) 300 }
      if ($row.PSObject.Properties.Name -contains "tags" -and $row.tags) { $p["tags"] = @(([string]$row.tags -split '[;|]') | ForEach-Object { Clean-Text $_ 40 } | Where-Object { $_ } | Select-Object -First 10) }
      [void]$out.Add(@{ ind = $ind; props = $p })
    }
    return @{ items = $out.ToArray(); skipped = $skipped; format = "csv" }
  }
  foreach ($line in ($Text -split "`r?`n")) {
    $l = ($line -replace '(^|\s)(#|;|//).*$', '').Trim(); if (-not $l) { continue }
    $ind = $null
    foreach ($tok in @(($l -split '[\s,;|]+') | Where-Object { $_ } | Select-Object -First 2)) { if ($tok -in @("0.0.0.0", "127.0.0.1")) { continue }; $ind = ConvertTo-Indicator $tok; if ($ind) { break } }
    if ($ind) { [void]$out.Add(@{ ind = $ind; props = @{} }) } else { $skipped++ }
  }
  return @{ items = $out.ToArray(); skipped = $skipped; format = "list" }
}

# Applies parsed items. $FeedOnly drops private/reserved addresses, which have no business in a public feed.
function Import-IocItems($Parsed, [string]$Source, $Defaults, [bool]$FromFeed) {
  $c = @{ added = 0; updated = 0; skipped = $Parsed.skipped; capped = 0; total = @($Parsed.items).Count }
  if ($c.total -gt $script:IocSettings.importMax) { Throw-ApiError 413 "too_many" "At most $($script:IocSettings.importMax) indicators per import." }
  $newKeys = New-Object System.Collections.ArrayList
  foreach ($it in $Parsed.items) {
    if ($FromFeed -and $it.ind.type -in @("ipv4", "ipv6") -and -not (Test-PublicIp $it.ind.value)) { $c.skipped++; continue }
    $props = @{}; foreach ($k in $Defaults.Keys) { $props[$k] = $Defaults[$k] }; foreach ($k in $it.props.Keys) { $props[$k] = $it.props[$k] }
    switch (Set-IocRecord $it.ind $Source $props $FromFeed) {
      "added" { $c.added++; [void]$newKeys.Add((Get-IocKey $it.ind.type $it.ind.value)) } "updated" { $c.updated++ } "skipped" { $c.skipped++ } "capped" { $c.capped++ }
    }
  }
  Save-IocsIfDirty
  if ($newKeys.Count -gt 0) { $c["retroHunt"] = Invoke-IocRetroHunt $newKeys.ToArray() }
  return $c
}

# ---------------------------------------------------------------- analyst ops -----
function Add-ManualIoc($Actor, [string]$Value, $P) {
  $ind = ConvertTo-Indicator $Value
  if (-not $ind) { Throw-ApiError 400 "invalid_indicator" "That is not a valid IP address, domain, URL, file hash or e-mail address." }
  $props = Get-IocPropsChecked $P
  $status = if ($P["status"]) { [string]$P["status"] } else { "active" }
  if ($status -notin @("active", "allowlisted")) { Throw-ApiError 400 "invalid_field" "A new indicator can be active or allowlisted." }
  $key = Get-IocKey $ind.type $ind.value
  if ($script:Iocs.ContainsKey($key)) { Throw-ApiError 409 "exists" "That indicator is already in the store (status: $($script:Iocs[$key]['status'])). Update it instead." }
  if ($status -eq "allowlisted") { $props["confidence"] = 0 }
  $r = Set-IocRecord $ind "manual" $props
  if ($r -eq "capped") { Throw-ApiError 409 "store_full" "The indicator store is full ($($script:IocSettings.maxIocs))." }
  $rec = $script:Iocs[$key]; $rec["status"] = $status; $rec["createdBy"] = $Actor.username
  Save-IocsIfDirty
  Write-Audit -Action "ioc.add" -Resource "$($ind.type) $($ind.value)" -Severity "notice" -Detail "status $status; confidence $($rec['confidence'])"
  if ($status -eq "active") { [void](Invoke-IocRetroHunt @($key)) }
  return $rec
}

function Update-IocRecord($Actor, [string]$Id, $P) {
  $rec = $null; foreach ($r in $script:Iocs.Values) { if ($r["id"] -eq $Id) { $rec = $r; break } }
  if (-not $rec) { Throw-ApiError 404 "not_found" "No such indicator." }
  $changes = @(); $props = Get-IocPropsChecked $P
  foreach ($k in @("confidence", "severity", "tlp", "tags", "description", "expires")) { if ($props.ContainsKey($k)) { $rec[$k] = $props[$k]; $changes += $k } }
  if ($P["status"]) {
    $s = [string]$P["status"]
    if ($s -notin $script:IocStatuses) { Throw-ApiError 400 "invalid_status" "Status must be one of: $($script:IocStatuses -join ', ')." }
    if ($s -ne $rec["status"]) { $changes += "status $($rec['status']) -> $s"; $rec["status"] = $s }
  }
  if ($P["note"]) { $rec["notes"] = @(@(Get-Items $rec["notes"]) + @{ at = (Get-NowIso); by = $Actor.username; text = (Clean-Text ([string]$P["note"]) 300) } | Select-Object -Last 20); $changes += "note" }
  if ($changes.Count -gt 0) { $script:IocDirty = $true; Save-IocsIfDirty; Write-Audit -Action "ioc.update" -Resource "$($rec['type']) $($rec['value'])" -Severity "notice" -Detail ($changes -join "; ") }
  return $rec
}

function Get-IocList($F, [int]$Limit, [int]$Offset) {
  $rows = @($script:Iocs.Values | Where-Object {
    (-not $F.Type -or $_["type"] -eq $F.Type) -and (-not $F.Status -or $_["status"] -eq $F.Status) -and
    (-not $F.Source -or @(Get-Items $_["sources"]) -contains $F.Source) -and
    (-not $F.Q -or ([string]$_["value"]).IndexOf($F.Q, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ([string]$_["description"]).IndexOf($F.Q, [StringComparison]::OrdinalIgnoreCase) -ge 0) } |
    Sort-Object { $_["lastSeen"] } -Descending)
  return @{ total = $rows.Count; iocs = @($rows | Select-Object -Skip $Offset -First $Limit) }
}

function Get-IocStats {
  $by = @{}; $types = @{}; $src = @{}; $new24 = 0; $soon = 0; $now = [DateTime]::UtcNow; $sight = 0
  foreach ($r in $script:Iocs.Values) {
    $by[[string]$r["status"]] = 1 + [int]$by[[string]$r["status"]]
    if ($r["status"] -eq "active") {
      $types[[string]$r["type"]] = 1 + [int]$types[[string]$r["type"]]
      foreach ($s in (ConvertTo-Array $r["sources"])) { $src[[string]$s] = 1 + [int]$src[[string]$s] }
      if ($r["expires"]) { $e = ConvertTo-SiemTime $r["expires"]; if ($e -and $e -lt $now.AddDays(7)) { $soon++ } }
    }
    $f = ConvertTo-SiemTime $r["firstSeen"]; if ($f -and $f -gt $now.AddHours(-24)) { $new24++ }
    $sight += [int]$r["sightings"]
  }
  return @{ total = $script:Iocs.Count; byStatus = $by; activeByType = $types; activeBySource = $src; addedLast24h = $new24; expiringIn7Days = $soon; totalSightings = $sight
            capacity = $script:IocSettings.maxIocs; minAlertConfidence = $script:IocSettings.minAlertConfidence }
}

# Looks a single value up against the local store only (no network).
function Find-IocMatches([string]$Value) {
  $ind = ConvertTo-Indicator $Value
  if (-not $ind) { Throw-ApiError 400 "invalid_indicator" "That is not a valid IP address, domain, URL, file hash or e-mail address." }
  $hits = New-Object System.Collections.ArrayList
  foreach ($o in (Get-Observables @{ "x" = $ind })) { $r = $script:Iocs[(Get-IocKey $o.type $o.value)]; if ($r) { [void]$hits.Add($r) } }
  return @{ indicator = $ind; matches = @($hits.ToArray() | Select-Object -Unique) }
}

# -------------------------------------------------------------- maintenance ------
function Remove-ExpiredIocs([switch]$Force) {
  $now = [DateTime]::UtcNow; $drop = $now.AddDays(-$script:IocSettings.expiredKeepDays); $changed = $false
  foreach ($k in @($script:Iocs.Keys)) {
    $r = $script:Iocs[$k]
    if ($r["status"] -eq "active" -and $r["expires"]) { $e = ConvertTo-SiemTime $r["expires"]; if ($e -and $e -lt $now) { $r["status"] = "expired"; $changed = $true } }
    if ($r["status"] -eq "expired") {
      $e = ConvertTo-SiemTime $(if ($r["expires"]) { $r["expires"] } else { $r["lastSeen"] })
      if ($e -and $e -lt $drop -or ($Force -and $e -and $e -lt $now.AddDays(-1))) { $script:Iocs.Remove($k); $changed = $true }
    }
  }
  if ($changed) { $script:IocDirty = $true }
}

# ------------------------------------------------------------ SIEM matching ------
# Observables of an event (or of a pseudo-event): what could be looked up in the store.
function Get-Observables($Fields) {
  $out = New-Object System.Collections.ArrayList
  $add = { param($t, $v) if ($v) { [void]$out.Add(@{ type = $t; value = $v }) } }
  foreach ($k in @($Fields.Keys)) {
    $v = $Fields[$k]
    if ($v -is [System.Collections.IDictionary]) { & $add $v.type $v.value; if ($v.type -eq "url") { foreach ($o in (Get-UrlObservables $v.value)) { & $add $o.type $o.value } }; if ($v.type -eq "domain") { foreach ($p in (Get-ParentDomains $v.value)) { & $add "domain" $p } }; continue }
    $s = [string]$v; if (-not $s) { continue }
    switch -Wildcard ($k) {
      "*.ip"        { $i = ConvertTo-CanonicalIp $s; if ($i) { & $add $(if ((Get-IpFamily $i) -eq 6) { "ipv6" } else { "ipv4" }) $i } }
      "url.original" { $ind = ConvertTo-Indicator $s; if ($ind -and $ind.type -eq "url") { & $add "url" $ind.value; foreach ($o in (Get-UrlObservables $ind.value)) { & $add $o.type $o.value } } }
      "*domain*"    { $d = ConvertTo-Indicator $s; if ($d -and $d.type -eq "domain") { & $add "domain" $d.value; foreach ($p in (Get-ParentDomains $d.value)) { & $add "domain" $p } } }
      "dns.question.name" { $d = ConvertTo-Indicator $s; if ($d -and $d.type -eq "domain") { & $add "domain" $d.value; foreach ($p in (Get-ParentDomains $d.value)) { & $add "domain" $p } } }
      "file.hash.*" { $h = ConvertTo-Indicator $s; if ($h -and $h.type -in @("sha256", "sha1", "md5")) { & $add $h.type $h.value } }
    }
  }
  return ,$out.ToArray()
}

function Get-UrlObservables([string]$Url) {
  $m = [regex]::Match($Url, '^https?://([^/:?#]+)'); if (-not $m.Success) { return @() }
  $h = $m.Groups[1].Value; $ip = ConvertTo-CanonicalIp $h
  if ($ip) { return @(@{ type = $(if ((Get-IpFamily $ip) -eq 6) { "ipv6" } else { "ipv4" }); value = $ip }) }
  $res = @(@{ type = "domain"; value = $h }); foreach ($p in (Get-ParentDomains $h)) { $res += @{ type = "domain"; value = $p } }
  return $res
}

function Get-ParentDomains([string]$Domain) {
  $labels = $Domain.Split("."); $res = @()
  for ($i = 1; $i -le $labels.Count - 2; $i++) { $res += ($labels[$i..($labels.Count - 1)] -join ".") }
  return $res
}

function Get-EventObservableFields($E) {
  $f = @{}; foreach ($k in @("source.ip", "destination.ip", "url.original", "dns.question.name", "url.domain", "file.hash.sha256", "file.hash.sha1", "file.hash.md5")) { if ($E[$k]) { $f[$k] = $E[$k] } }
  return $f
}

# Finds the strongest active match for an event and records it on the event. Allowlisted wins over everything.
function Invoke-IocEnrich($E) {
  if ($script:Iocs.Count -eq 0) { return $null }
  $best = $null; $count = 0
  foreach ($o in (Get-Observables (Get-EventObservableFields $E))) {
    $r = $script:Iocs[(Get-IocKey $o.type $o.value)]
    if (-not $r) { continue }
    if ($r["status"] -eq "allowlisted") { if ($o.type -eq "ipv4" -or $o.type -eq "ipv6" -or $o.type -eq "domain") { continue } else { return $null } }
    if ($r["status"] -ne "active") { continue }
    $count++
    if (-not $best -or ([int]$r["confidence"] -gt [int]$best["confidence"])) { $best = $r }
  }
  if (-not $best) { return $null }
  Set-IocFieldsOnEvent $E $best $count
  $best["sightings"] = [int]$best["sightings"] + 1; $best["lastSighting"] = Get-NowIso; $script:IocDirty = $true
  return $best
}

function Set-IocFieldsOnEvent($E, $R, [int]$Count) {
  $E["threat.indicator.id"] = [string]$R["id"]; $E["threat.indicator.type"] = [string]$R["type"]; $E["threat.indicator.value"] = [string]$R["value"]
  $E["threat.indicator.source"] = (@(Get-Items $R["sources"]) -join ","); $E["threat.indicator.severity"] = [string]$R["severity"]
  $E["threat.indicator.confidence"] = [int]$R["confidence"]; $E["threat.indicator.matches"] = $Count
  $E["threat.indicator.alertable"] = $(if ([int]$R["confidence"] -ge $script:IocSettings.minAlertConfidence) { "true" } else { "false" })
  Add-SiemTag $E "ioc-match"
}

# New indicators are checked against the events already in memory. The stored event files are not rewritten.
function Invoke-IocRetroHunt($NewKeys) {
  if ($script:IocHunting -or $NewKeys.Count -eq 0 -or $NewKeys.Count -gt 20000 -or $script:SiemRing.Count -eq 0) { return @{ events = 0; alerts = 0 } }
  $script:IocHunting = $true
  try {
    $set = @{}; foreach ($k in $NewKeys) { $set[$k] = $true }
    $hits = 0; $alerts = 0; $rule = @(Get-SiemRules | Where-Object { $_["id"] -eq "CS-TI-001" }) | Select-Object -First 1
    foreach ($e in @($script:SiemRing.ToArray())) {
      $match = $null
      foreach ($o in (Get-Observables (Get-EventObservableFields $e))) { $k = Get-IocKey $o.type $o.value; if ($set.ContainsKey($k) -and $script:Iocs.ContainsKey($k) -and $script:Iocs[$k]["status"] -eq "active") { $match = $script:Iocs[$k]; break } }
      if (-not $match) { continue }
      $hits++; Set-IocFieldsOnEvent $e $match 1; Add-SiemTag $e "ioc-retrohunt"
      $match["sightings"] = [int]$match["sightings"] + 1; $match["lastSighting"] = Get-NowIso
      if ($rule -and $rule["enabled"] -and $e["threat.indicator.alertable"] -eq "true") { [void](Set-AlertFromRule $rule $e ("match|" + $match["id"]) 1 $null @{ indicator = $match["value"]; retroHunt = $true }); $alerts++ }
    }
    if ($hits -gt 0) { $script:IocDirty = $true; Save-AlertsIfDirty; Save-IocsIfDirty; Write-Audit -Action "ioc.retrohunt" -Resource "$($NewKeys.Count) new indicator(s)" -Severity "notice" -Detail "$hits recent event(s) matched; $alerts alert(s) raised" }
    return @{ events = $hits; alerts = $alerts }
  } finally { $script:IocHunting = $false }
}

# ---------------------------------------------------------------- feeds ---------
function Get-BuiltinFeeds {
  return @(
    @{ id = "feodo"; name = "Feodo Tracker botnet C2 (abuse.ch)"; kind = "feodo"; url = "https://feodotracker.abuse.ch/"; intervalHours = 6; ttlDays = 7; confidence = 85; severity = "high"; tlp = "clear"; tags = @("botnet-c2"); license = "CC0 (abuse.ch)" }
    @{ id = "emergingthreats"; name = "Emerging Threats compromised IPs"; kind = "emergingthreats"; url = "https://rules.emergingthreats.net/"; intervalHours = 12; ttlDays = 3; confidence = 60; severity = "medium"; tlp = "clear"; tags = @("compromised-host"); license = "Proofpoint ET open ruleset terms" }
    @{ id = "urlhaus"; name = "URLhaus recent malware URLs (abuse.ch)"; kind = "text"; url = "https://urlhaus.abuse.ch/downloads/text_recent/"; intervalHours = 6; ttlDays = 3; confidence = 80; severity = "high"; tlp = "clear"; tags = @("malware-distribution"); license = "CC0 (abuse.ch)" }
  )
}

function Import-IocFeeds {
  $script:IocFeeds = New-Object System.Collections.ArrayList
  $saved = @{}; $custom = @()
  $p = Join-Path $script:IocDir "feeds.json"
  if (Test-Path -LiteralPath $p) { try { foreach ($f in (ConvertTo-Array (ConvertFrom-JsonText ([IO.File]::ReadAllText($p))))) { $saved[[string]$f["id"]] = $f; if (-not $f["builtin"]) { $custom += $f } } } catch { Write-Log "ERROR" "feeds.json unreadable" } }
  foreach ($b in (Get-BuiltinFeeds)) {
    $f = $b.Clone(); $f["builtin"] = $true; $f["enabled"] = $false; $f["lastStatus"] = "never"
    if ($saved.ContainsKey($f.id)) { foreach ($k in @("enabled", "intervalHours", "lastAttempt", "lastSuccess", "lastStatus", "lastError", "lastCount", "lastAdded")) { if ($null -ne $saved[$f.id][$k]) { $f[$k] = $saved[$f.id][$k] } } }
    [void]$script:IocFeeds.Add($f)
  }
  foreach ($f in $custom) { [void]$script:IocFeeds.Add($f) }
}

function Save-IocFeeds { Write-FileAtomic (Join-Path $script:IocDir "feeds.json") (ConvertTo-JsonText @($script:IocFeeds.ToArray()) 6) }

function Get-FeedView($F) {
  $v = @{}; foreach ($k in $F.Keys) { $v[$k] = $F[$k] }
  if ($F["kind"] -eq "misp") { $v["keyConfigured"] = [bool](Get-SecretFromEnv "CYBERSUITE_MISP_KEY") }
  return $v
}
function Get-IocFeedViews { $r = @($script:IocFeeds.ToArray() | ForEach-Object { Get-FeedView $_ }); return ,$r }
function Find-IocFeed([string]$Id) { foreach ($f in $script:IocFeeds) { if ($f["id"] -eq $Id) { return $f } }; return $null }

# Custom feeds: https only, public addresses only (unless an administrator marks a feed as an internal MISP).
function Assert-FeedUrl([string]$Url, [bool]$AllowPrivate) {
  $u = $null
  if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -notin @("https", "http")) { Throw-ApiError 400 "unsafe_url" "The feed address must be a full http(s) URL." }
  if ($u.UserInfo) { Throw-ApiError 400 "unsafe_url" "The feed address must not contain a user name or password." }
  if ($u.Scheme -ne "https" -and -not $AllowPrivate) { Throw-ApiError 400 "unsafe_url" "Feeds must use https." }
  if ($u.Port -ne 443 -and -not $AllowPrivate) { Throw-ApiError 400 "unsafe_url" "Feeds must use the standard https port." }
  if ($AllowPrivate) { return }
  $lit = ConvertTo-CanonicalIp $u.DnsSafeHost
  if ($lit) { if (-not (Test-PublicIp $lit)) { Throw-ApiError 400 "unsafe_url" "The feed address is a private or reserved IP address, which is not allowed." }; return }
  $addrs = @(& $script:FeedResolver $u.DnsSafeHost)
  if ($addrs.Count -eq 0) { Throw-ApiError 400 "unsafe_url" "The feed host did not resolve." }
  foreach ($a in $addrs) { if (-not (Test-PublicIp ([string]$a))) { Throw-ApiError 400 "unsafe_url" "The feed host resolves to a private or reserved address, which is not allowed." } }
}

function New-IocFeed($Actor, $P) {
  $name = Clean-Text ([string]$P["name"]) 60
  if ($name.Length -lt 3) { Throw-ApiError 400 "invalid_name" "Give the feed a name of at least 3 characters." }
  $kind = [string]$P["kind"]; if ($kind -notin @("text", "csv", "stix", "misp")) { Throw-ApiError 400 "invalid_kind" "Kind must be text, csv, stix or misp." }
  $allowPrivate = ($P["allowPrivate"] -eq $true)
  if ($allowPrivate -and $kind -ne "misp") { Throw-ApiError 400 "invalid_field" "Internal addresses are only allowed for a MISP connector." }
  Assert-FeedUrl ([string]$P["url"]) $allowPrivate
  $props = Get-IocPropsChecked @{ confidence = $(if ($null -ne $P["confidence"]) { $P["confidence"] } else { 60 }); severity = $(if ($P["severity"]) { $P["severity"] } else { "medium" }); tlp = $(if ($P["tlp"]) { $P["tlp"] } else { "amber" }); tags = $P["tags"] }
  $iv = 24; if ($null -ne $P["intervalHours"]) { if (-not [int]::TryParse([string]$P["intervalHours"], [ref]$iv) -or $iv -lt 1 -or $iv -gt 720) { Throw-ApiError 400 "invalid_field" "Interval must be 1 to 720 hours." } }
  $ttl = 14; if ($null -ne $P["ttlDays"]) { if (-not [int]::TryParse([string]$P["ttlDays"], [ref]$ttl) -or $ttl -lt 1 -or $ttl -gt 3650) { Throw-ApiError 400 "invalid_field" "Time to live must be 1 to 3650 days." } }
  $f = @{ id = (New-Id "feed"); name = $name; kind = $kind; url = [string]$P["url"]; builtin = $false; enabled = $false; intervalHours = $iv; ttlDays = $ttl
          confidence = $props.confidence; severity = $props.severity; tlp = $props.tlp; tags = @($props.tags); allowPrivate = $allowPrivate; lastStatus = "never"; license = Clean-Text ([string]$P["license"]) 120 }
  [void]$script:IocFeeds.Add($f); Save-IocFeeds
  Write-Audit -Action "ioc.feed.create" -Resource $name -Severity "warning" -Detail "$kind $(([Uri]$f.url).Host)$(if ($allowPrivate) { '; internal addresses allowed' })"
  return (Get-FeedView $f)
}

function Update-IocFeed($Actor, [string]$Id, $P) {
  $f = Find-IocFeed $Id; if (-not $f) { Throw-ApiError 404 "not_found" "No such feed." }
  $ch = @()
  if ($P["enabled"] -is [bool] -and $P["enabled"] -ne [bool]$f["enabled"]) { $f["enabled"] = $P["enabled"]; $ch += $(if ($P["enabled"]) { "enabled" } else { "disabled" }); if ($P["enabled"]) { $f["lastAttempt"] = $null } }
  if ($null -ne $P["intervalHours"]) { $n = 0; if (-not [int]::TryParse([string]$P["intervalHours"], [ref]$n) -or $n -lt 1 -or $n -gt 720) { Throw-ApiError 400 "invalid_field" "Interval must be 1 to 720 hours." }; $f["intervalHours"] = $n; $ch += "interval $n h" }
  if ($ch.Count -gt 0) { Save-IocFeeds; Write-Audit -Action "ioc.feed.update" -Resource ([string]$f["name"]) -Severity "warning" -Detail ($ch -join "; ") }
  return (Get-FeedView $f)
}

function Remove-IocFeed($Actor, [string]$Id) {
  $f = Find-IocFeed $Id; if (-not $f) { Throw-ApiError 404 "not_found" "No such feed." }
  if ($f["builtin"]) { Throw-ApiError 409 "builtin" "Built-in feeds cannot be deleted. Disable them instead." }
  $script:IocFeeds.Remove($f); Save-IocFeeds
  Write-Audit -Action "ioc.feed.delete" -Resource ([string]$f["name"]) -Severity "warning" -Detail "indicators already imported are kept until they expire"
}

function Get-FeedHttp($F) {
  Assert-FeedUrl ([string]$F["url"]) ([bool]$F["allowPrivate"])
  $hdr = @{ Accept = "*/*" }; $body = ""; $method = "GET"; $url = [string]$F["url"]
  if ($F["kind"] -eq "misp") {
    $key = Get-SecretFromEnv "CYBERSUITE_MISP_KEY"; if (-not $key) { throw (New-ProviderError "the MISP API key is not configured (set CYBERSUITE_MISP_KEY).") }
    Register-Secret $key; $hdr = @{ Accept = "application/json"; Authorization = $key }; $method = "POST"; $url = $url.TrimEnd("/") + "/attributes/restSearch"
    $body = ConvertTo-JsonText @{ returnFormat = "json"; to_ids = 1; last = "7d"; limit = 5000; type = @("ip-src", "ip-dst", "domain", "hostname", "url", "sha256", "sha1", "md5", "email-src") }
  }
  $resp = Invoke-ProviderHttp "ioc-feed" $url $hdr 30 $method $body
  $s = [int]$resp.status
  if ($s -lt 200 -or $s -ge 300) { throw (New-ProviderError "the feed answered HTTP $s$(if ($s -ge 300 -and $s -lt 400) { ' (redirects are not followed)' }).") }
  if ([string]$resp.content -match '^\s*<(!doctype|html)') { throw (New-ProviderError "the feed returned a web page instead of data (block page or login page?).") }
  return $resp.content
}

function ConvertFrom-MispAttributes([string]$Json) {
  $d = ConvertFrom-JsonText $Json; $attrs = @(); $out = New-Object System.Collections.ArrayList; $skip = 0
  if ($d -is [System.Collections.IDictionary] -and $d["response"] -is [System.Collections.IDictionary]) { $attrs = @(Get-Items $d["response"]["Attribute"]) } else { throw (New-ProviderError "the MISP reply had no response.Attribute list.") }
  foreach ($a in $attrs) {
    $ind = ConvertTo-Indicator ([string]$a["value"]); if (-not $ind) { $skip++; continue }
    $p = @{}; if ($a["comment"]) { $p["description"] = Clean-Text ([string]$a["comment"]) 300 }
    $tags = @(Get-Items $a["Tag"] | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { Clean-Text ([string]$_["name"]) 40 } } | Where-Object { $_ } | Select-Object -First 10); if ($tags.Count) { $p["tags"] = $tags }
    [void]$out.Add(@{ ind = $ind; props = $p })
  }
  return @{ items = $out.ToArray(); skipped = $skip; format = "misp" }
}

# Never throws to the caller: the outcome is stored on the feed. A failure leaves the store untouched.
function Invoke-IocFeedRefresh($F, [string]$By = "scheduler") {
  $F["lastAttempt"] = Get-NowIso
  try {
    switch ([string]$F["kind"]) {
      "feodo" {
        $feed = Get-FeodoFeed; if ($feed.status -ne "ok") { throw (New-ProviderError "$($feed.error)") }
        $items = foreach ($e in $feed.data.list) { $p = @{}; if ($e.malware) { $p["tags"] = @("botnet-c2", [string]$e.malware) }; if ($e.malware) { $p["description"] = "Feodo Tracker: $($e.malware) command-and-control" }; @{ ind = @{ type = $(if ((Get-IpFamily $e.ip) -eq 6) { "ipv6" } else { "ipv4" }); value = $e.ip }; props = $p } }
        $parsed = @{ items = @($items); skipped = 0 }
      }
      "emergingthreats" {
        $feed = Get-EmergingThreatsFeed; if ($feed.status -ne "ok") { throw (New-ProviderError "$($feed.error)") }
        $parsed = @{ items = @($feed.data.map.Keys | ForEach-Object { @{ ind = @{ type = "ipv4"; value = [string]$_ }; props = @{} } }); skipped = 0 }
      }
      "misp" { $parsed = ConvertFrom-MispAttributes (Get-FeedHttp $F) }
      default { $parsed = ConvertFrom-IndicatorText (Get-FeedHttp $F) $(if ($F["kind"] -eq "text") { "list" } else { [string]$F["kind"] }) }
    }
    if (@($parsed.items).Count -eq 0) { throw (New-ProviderError "the feed contained no usable indicators.") }
    $defaults = @{ confidence = [int]$F["confidence"]; severity = [string]$F["severity"]; tlp = [string]$F["tlp"]; tags = @(Get-Items $F["tags"]); expires = [DateTime]::UtcNow.AddDays([int]$F["ttlDays"]).ToString("o") }
    $c = Import-IocItems $parsed ("feed:" + $F["id"]) $defaults $true
    $F["lastStatus"] = "ok"; $F["lastSuccess"] = Get-NowIso; $F["lastError"] = $null; $F["lastCount"] = $c.total; $F["lastAdded"] = $c.added
    Save-IocFeeds
    Write-Audit -Action "ioc.feed.refresh" -Resource ([string]$F["name"]) -User $By -SourceIp "-" -Detail "$($c.total) read, $($c.added) new, $($c.updated) refreshed, $($c.skipped) skipped, $($c.capped) over capacity"
    return $c
  } catch {
    $F["lastStatus"] = "failed"; $F["lastError"] = Clean-Text (Hide-Secrets $_.Exception.Message) 300
    Save-IocFeeds
    Write-Audit -Action "ioc.feed.refresh" -Resource ([string]$F["name"]) -User $By -SourceIp "-" -Result "failure" -Severity "warning" -Detail $F["lastError"]
    return @{ failed = $true; error = $F["lastError"] }
  }
}

# One unit of work per idle moment so the single-threaded server stays responsive.
function Invoke-IocIdle {
  if (-not $script:IocDir) { return }
  $now = [DateTime]::UtcNow
  if (($now - $script:LastIocMaintenance).TotalMinutes -ge 5) { $script:LastIocMaintenance = $now; Remove-ExpiredIocs; Save-IocsIfDirty }
  foreach ($f in $script:IocFeeds) {
    if (-not $f["enabled"]) { continue }
    $last = if ($f["lastAttempt"]) { ConvertTo-SiemTime $f["lastAttempt"] } else { $null }
    $wait = if ($f["lastStatus"] -eq "failed") { [Math]::Min([double]$f["intervalHours"], 1) } else { [double]$f["intervalHours"] }
    if ($null -eq $last -or ($now - $last).TotalHours -ge $wait) { [void](Invoke-IocFeedRefresh $f); return }
  }
}

# ---------------------------------------------------------------- export --------
$script:TlpMarkings = @{
  clear = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"; green = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
  amber = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"; red = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed" }
$script:StixIdentity = "identity--8f4c1a52-3b7e-4d1a-9c5e-2f6a7b8d9e01"

function ConvertTo-StixTime($Value) { $t = ConvertTo-SiemTime $Value; if (-not $t) { $t = [DateTime]::UtcNow }; return $t.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") }
function ConvertTo-StixString([string]$S) { return ($S -replace '\\', '\\' -replace "'", "\'") }

function ConvertTo-StixPattern($R) {
  $v = ConvertTo-StixString ([string]$R["value"])
  switch ([string]$R["type"]) {
    "ipv4" { return "[ipv4-addr:value = '$v']" }  "ipv6" { return "[ipv6-addr:value = '$v']" }
    "domain" { return "[domain-name:value = '$v']" }  "url" { return "[url:value = '$v']" }  "email" { return "[email-addr:value = '$v']" }
    "sha256" { return "[file:hashes.'SHA-256' = '$v']" }  "sha1" { return "[file:hashes.'SHA-1' = '$v']" }  "md5" { return "[file:hashes.MD5 = '$v']" }
  }
  return $null
}

function ConvertTo-StixBundle($Records) {
  $objs = New-Object System.Collections.ArrayList; $used = @{}
  [void]$objs.Add(@{ type = "identity"; spec_version = "2.1"; id = $script:StixIdentity; created = "2026-01-01T00:00:00.000Z"; modified = "2026-01-01T00:00:00.000Z"; name = "Cyber Suite"; identity_class = "system" })
  foreach ($r in $Records) {
    $pat = ConvertTo-StixPattern $r; if (-not $pat) { continue }
    $tlp = if ($script:TlpMarkings.ContainsKey([string]$r["tlp"])) { [string]$r["tlp"] } else { "amber" }; $used[$tlp] = $true
    $o = [ordered]@{ type = "indicator"; spec_version = "2.1"; id = "indicator--$($r['uuid'])"; created_by_ref = $script:StixIdentity; created = (ConvertTo-StixTime $r["firstSeen"]); modified = (ConvertTo-StixTime $r["lastSeen"])
                     name = "$($r['type']): $($r['value'])"; pattern = $pat; pattern_type = "stix"; pattern_version = "2.1"; valid_from = (ConvertTo-StixTime $r["firstSeen"])
                     indicator_types = @("malicious-activity"); confidence = [int]$r["confidence"]; object_marking_refs = @($script:TlpMarkings[$tlp]) }
    if ($r["expires"]) { $o["valid_until"] = ConvertTo-StixTime $r["expires"] }
    if (@(Get-Items $r["tags"]).Count) { $o["labels"] = @(Get-Items $r["tags"]) }
    if ($r["description"]) { $o["description"] = [string]$r["description"] }
    [void]$objs.Add($o)
  }
  foreach ($t in $used.Keys) { [void]$objs.Add([ordered]@{ type = "marking-definition"; spec_version = "2.1"; id = $script:TlpMarkings[$t]; created = "2017-01-20T00:00:00.000Z"; definition_type = "tlp"; name = "TLP:$($t.ToUpperInvariant())"; definition = @{ tlp = $t } }) }
  return [ordered]@{ type = "bundle"; id = "bundle--$([guid]::NewGuid())"; objects = @($objs.ToArray()) }
}

function ConvertTo-IocCsv($Records) {
  $cols = @("type", "value", "status", "confidence", "severity", "tlp", "sources", "tags", "firstSeen", "lastSeen", "expires", "sightings", "description")
  $sb = New-Object System.Text.StringBuilder; [void]$sb.AppendLine(($cols -join ","))
  foreach ($r in $Records) {
    $cells = foreach ($c in $cols) { $v = $r[$c]; $v = if ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) { (@($v) -join ";") } else { [string]$v }; if ($v -match '^[=+\-@\t\r]') { $v = "'" + $v }; '"' + ($v -replace '"', '""') + '"' }
    [void]$sb.AppendLine(($cells -join ","))
  }
  return $sb.ToString()
}
