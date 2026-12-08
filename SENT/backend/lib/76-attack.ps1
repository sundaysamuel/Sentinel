# ==============================================================================
# 76-attack.ps1  -  Phase 8: ATT&CK coverage, hunting, Sigma import, Zeek / Suricata / Wazuh ingestion
#
# Honest scope (docs/HUNTING.md):
#   * ATT&CK data is a CURATED SUBSET (all 14 enterprise tactics and about 140 commonly referenced
#     techniques), not the full matrix. Rules may still reference any technique id; ids outside the
#     subset are listed under "other techniques". It was typed in, not downloaded: check names against
#     attack.mitre.org. ATT&CK(R) is a trademark of The MITRE Corporation.
#   * Sigma import supports a documented SUBSET: one selection (field conditions combined with AND,
#     value lists as OR), modifiers contains / startswith / endswith / re / all, condition "selection"
#     or "selection and selection2". Anything else is reported as unsupported, never guessed.
#   * Zeek, Suricata and Wazuh are read as JSON log lines (metadata only): no packet capture, no agent.
#     Sensors write the logs; this application normalises, stores, searches and alerts on them.
# ==============================================================================

$script:HuntDir = $null
$script:Hunts = New-Object System.Collections.ArrayList

$script:AttackTactics = @(
  @{ id = "TA0043"; name = "Reconnaissance" }, @{ id = "TA0042"; name = "Resource Development" }, @{ id = "TA0001"; name = "Initial Access" }, @{ id = "TA0002"; name = "Execution" },
  @{ id = "TA0003"; name = "Persistence" }, @{ id = "TA0004"; name = "Privilege Escalation" }, @{ id = "TA0005"; name = "Defense Evasion" }, @{ id = "TA0006"; name = "Credential Access" },
  @{ id = "TA0007"; name = "Discovery" }, @{ id = "TA0008"; name = "Lateral Movement" }, @{ id = "TA0009"; name = "Collection" }, @{ id = "TA0011"; name = "Command and Control" },
  @{ id = "TA0010"; name = "Exfiltration" }, @{ id = "TA0040"; name = "Impact" })

# id | name | tactics (comma separated tactic names)
$script:AttackTechniqueText = @"
T1595|Active Scanning|Reconnaissance
T1590|Gather Victim Network Information|Reconnaissance
T1589|Gather Victim Identity Information|Reconnaissance
T1583|Acquire Infrastructure|Resource Development
T1584|Compromise Infrastructure|Resource Development
T1588|Obtain Capabilities|Resource Development
T1566|Phishing|Initial Access
T1566.001|Spearphishing Attachment|Initial Access
T1566.002|Spearphishing Link|Initial Access
T1190|Exploit Public-Facing Application|Initial Access
T1133|External Remote Services|Initial Access,Persistence
T1078|Valid Accounts|Initial Access,Persistence,Privilege Escalation,Defense Evasion
T1078.002|Domain Accounts|Initial Access,Persistence,Privilege Escalation,Defense Evasion
T1078.003|Local Accounts|Initial Access,Persistence,Privilege Escalation,Defense Evasion
T1189|Drive-by Compromise|Initial Access
T1199|Trusted Relationship|Initial Access
T1195|Supply Chain Compromise|Initial Access
T1059|Command and Scripting Interpreter|Execution
T1059.001|PowerShell|Execution
T1059.003|Windows Command Shell|Execution
T1059.004|Unix Shell|Execution
T1059.005|Visual Basic|Execution
T1059.007|JavaScript|Execution
T1204|User Execution|Execution
T1204.002|Malicious File|Execution
T1047|Windows Management Instrumentation|Execution
T1053|Scheduled Task/Job|Execution,Persistence,Privilege Escalation
T1053.003|Cron|Execution,Persistence,Privilege Escalation
T1053.005|Scheduled Task|Execution,Persistence,Privilege Escalation
T1569.002|Service Execution|Execution
T1203|Exploitation for Client Execution|Execution
T1136|Create Account|Persistence
T1136.001|Local Account|Persistence
T1136.002|Domain Account|Persistence
T1098|Account Manipulation|Persistence,Privilege Escalation
T1543.003|Windows Service|Persistence,Privilege Escalation
T1547.001|Registry Run Keys / Startup Folder|Persistence,Privilege Escalation
T1505.003|Web Shell|Persistence
T1546|Event Triggered Execution|Persistence,Privilege Escalation
T1068|Exploitation for Privilege Escalation|Privilege Escalation
T1548|Abuse Elevation Control Mechanism|Privilege Escalation,Defense Evasion
T1548.002|Bypass User Account Control|Privilege Escalation,Defense Evasion
T1134|Access Token Manipulation|Privilege Escalation,Defense Evasion
T1055|Process Injection|Privilege Escalation,Defense Evasion
T1070|Indicator Removal|Defense Evasion
T1070.001|Clear Windows Event Logs|Defense Evasion
T1070.004|File Deletion|Defense Evasion
T1027|Obfuscated Files or Information|Defense Evasion
T1562|Impair Defenses|Defense Evasion
T1562.001|Disable or Modify Tools|Defense Evasion
T1218|System Binary Proxy Execution|Defense Evasion
T1036|Masquerading|Defense Evasion
T1112|Modify Registry|Defense Evasion
T1140|Deobfuscate/Decode Files or Information|Defense Evasion
T1110|Brute Force|Credential Access
T1110.001|Password Guessing|Credential Access
T1110.002|Password Cracking|Credential Access
T1110.003|Password Spraying|Credential Access
T1110.004|Credential Stuffing|Credential Access
T1003|OS Credential Dumping|Credential Access
T1003.001|LSASS Memory|Credential Access
T1555|Credentials from Password Stores|Credential Access
T1056.001|Keylogging|Collection,Credential Access
T1552|Unsecured Credentials|Credential Access
T1558.003|Kerberoasting|Credential Access
T1621|Multi-Factor Authentication Request Generation|Credential Access
T1046|Network Service Discovery|Discovery
T1018|Remote System Discovery|Discovery
T1082|System Information Discovery|Discovery
T1083|File and Directory Discovery|Discovery
T1087|Account Discovery|Discovery
T1057|Process Discovery|Discovery
T1135|Network Share Discovery|Discovery
T1049|System Network Connections Discovery|Discovery
T1021|Remote Services|Lateral Movement
T1021.001|Remote Desktop Protocol|Lateral Movement
T1021.002|SMB/Windows Admin Shares|Lateral Movement
T1021.004|SSH|Lateral Movement
T1550|Use Alternate Authentication Material|Defense Evasion,Lateral Movement
T1570|Lateral Tool Transfer|Lateral Movement
T1210|Exploitation of Remote Services|Lateral Movement
T1005|Data from Local System|Collection
T1074|Data Staged|Collection
T1114|Email Collection|Collection
T1560|Archive Collected Data|Collection
T1113|Screen Capture|Collection
T1071|Application Layer Protocol|Command and Control
T1071.001|Web Protocols|Command and Control
T1071.004|DNS|Command and Control
T1105|Ingress Tool Transfer|Command and Control
T1090|Proxy|Command and Control
T1572|Protocol Tunneling|Command and Control
T1573|Encrypted Channel|Command and Control
T1219|Remote Access Software|Command and Control
T1095|Non-Application Layer Protocol|Command and Control
T1041|Exfiltration Over C2 Channel|Exfiltration
T1048|Exfiltration Over Alternative Protocol|Exfiltration
T1567|Exfiltration Over Web Service|Exfiltration
T1020|Automated Exfiltration|Exfiltration
T1486|Data Encrypted for Impact|Impact
T1490|Inhibit System Recovery|Impact
T1489|Service Stop|Impact
T1485|Data Destruction|Impact
T1498|Network Denial of Service|Impact
T1499|Endpoint Denial of Service|Impact
T1531|Account Access Removal|Impact
T1496|Resource Hijacking|Impact
"@

function Get-AttackTechniques {
  $list = New-Object System.Collections.ArrayList
  foreach ($line in ($script:AttackTechniqueText -split "`r?`n")) { $p = $line.Split("|"); if ($p.Count -eq 3) { [void]$list.Add(@{ id = $p[0].Trim(); name = $p[1].Trim(); tactics = @($p[2].Split(",") | ForEach-Object { $_.Trim() }) }) } }
  return ,$list.ToArray()
}

# Rule -> technique coverage. A technique is "covered" only by an ENABLED rule; a rule on a sub-technique
# marks its parent "partial". Alert counts come from stored alerts (last 30 days).
function Get-AttackCoverage {
  $rules = @(Get-SiemRules | Where-Object { $_["technique"] }); $cut = [DateTime]::UtcNow.AddDays(-30); $alerts = @{}
  foreach ($a in (Get-SiemAlertList)) { $c = ConvertTo-SiemTime $a["created"]; if ($c -and $c -gt $cut -and $a["technique"]) { $alerts[[string]$a["technique"]] = 1 + [int]$alerts[[string]$a["technique"]] } }
  $techs = Get-AttackTechniques; $known = @{}; foreach ($t in $techs) { $known[$t.id] = $true }
  $tacticsOut = foreach ($tac in $script:AttackTactics) {
    $row = foreach ($t in ($techs | Where-Object { $_.tactics -contains $tac.name })) {
      $own = @($rules | Where-Object { $_["technique"] -eq $t.id }); $sub = @($rules | Where-Object { $_["technique"] -like "$($t.id).*" })
      $en = @($own | Where-Object { $_["enabled"] }); $subEn = @($sub | Where-Object { $_["enabled"] })
      $state = if ($en.Count) { "covered" } elseif ($subEn.Count) { "partial" } elseif ($own.Count -or $sub.Count) { "disabled" } else { "gap" }
      @{ id = $t.id; name = $t.name; state = $state; rules = @(($own + $sub) | ForEach-Object { $_["id"] }); alerts30d = [int]$alerts[$t.id] + @($alerts.Keys | Where-Object { $_ -like "$($t.id).*" } | ForEach-Object { $alerts[$_] } | Measure-Object -Sum).Sum }
    }
    @{ id = $tac.id; name = $tac.name; techniques = @($row) }
  }
  $other = @($rules | Where-Object { -not $known.ContainsKey([string]$_["technique"]) } | ForEach-Object { @{ id = $_["technique"]; rule = $_["id"]; enabled = [bool]$_["enabled"] } })
  $all = @($tacticsOut | ForEach-Object { $_.techniques }); $uniq = @($all | Select-Object -ExpandProperty id -Unique)
  $covered = @($all | Where-Object { $_.state -eq "covered" } | Select-Object -ExpandProperty id -Unique).Count
  return @{ tactics = @($tacticsOut); otherTechniques = $other; summary = @{ curatedTechniques = $uniq.Count; covered = $covered; partial = @($all | Where-Object { $_.state -eq "partial" } | Select-Object -ExpandProperty id -Unique).Count; rulesWithTechnique = $rules.Count; enabledRules = @($rules | Where-Object { $_["enabled"] }).Count }
           note = "Curated subset of ATT&CK, not the full matrix. 'Covered' means an enabled rule exists for the technique, not that it detects every way the technique is used. Gaps are normal; this shows where to look." }
}

# ------------------------------------------------------------------- hunting -----
function Initialize-Hunts([string]$DataDir) {
  $script:HuntDir = Join-Path $DataDir "hunts"; if (-not (Test-Path -LiteralPath $script:HuntDir)) { New-Item -ItemType Directory -Force -Path $script:HuntDir | Out-Null }
  $script:Hunts = New-Object System.Collections.ArrayList
  $p = Join-Path $script:HuntDir "hunts.json"
  if (Test-Path -LiteralPath $p) { try { foreach ($h in (Get-Items (ConvertFrom-JsonText ([IO.File]::ReadAllText($p))))) { [void]$script:Hunts.Add($h) } } catch { Write-Log "ERROR" "hunts.json unreadable" } }
}
function Save-Hunts { Write-FileAtomic (Join-Path $script:HuntDir "hunts.json") (ConvertTo-JsonText @($script:Hunts.ToArray()) 6) }

function ConvertTo-HuntQuery($P) {
  $q = @{}
  foreach ($k in @("q", "sourceIp", "user", "host", "category", "outcome", "action", "tag", "source")) { if ($null -ne $P[$k] -and ([string]$P[$k]).Trim() -ne "") { $q[$k] = Clean-Text ([string]$P[$k]) 200 } }
  if ($q["sourceIp"]) { $ip = ConvertTo-CanonicalIp $q["sourceIp"]; if (-not $ip) { Throw-ApiError 400 "invalid_field" "Source IP is not a valid address." }; $q["sourceIp"] = $ip }
  if ($q["category"] -and $q["category"] -notin $script:SiemCategories) { Throw-ApiError 400 "invalid_field" "Unknown category." }
  if ($q["outcome"] -and $q["outcome"] -notin @("success", "failure", "unknown")) { Throw-ApiError 400 "invalid_field" "Outcome must be success, failure or unknown." }
  if ($null -ne $P["hours"] -and [string]$P["hours"] -ne "") { $h = 0; if (-not [int]::TryParse([string]$P["hours"], [ref]$h) -or $h -lt 1 -or $h -gt 8760) { Throw-ApiError 400 "invalid_field" "Hours must be 1 to 8760." }; $q["hours"] = $h }
  if ($q.Count -eq 0) { Throw-ApiError 400 "empty_query" "A hunt needs at least one condition." }
  return $q
}

function Invoke-HuntQuery($Query, [bool]$Archive, [int]$Limit = 200) {
  $f = @{ Q = $Query["q"]; SourceIp = $Query["sourceIp"]; User = $Query["user"]; Host = $Query["host"]; Category = $Query["category"]; Outcome = $Query["outcome"]; Action = $Query["action"]; Tag = $Query["tag"]; Source = $Query["source"]; From = $null; To = $null }
  if ($Query["hours"]) { $f.From = [DateTime]::UtcNow.AddHours(-[int]$Query["hours"]).ToString("o") }
  $r = Search-SiemEvents $f $Limit 0 $Archive
  $ips = @{}; $users = @{}; $hosts = @{}
  foreach ($e in $r.events) { foreach ($pair in @(@("source.ip", $ips), @("user.name", $users), @("host.name", $hosts))) { $v = [string]$e[$pair[0]]; if ($v) { $pair[1][$v] = 1 + [int]$pair[1][$v] } } }
  $top = { param($h) $x = @($h.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { @{ value = $_.Key; count = $_.Value } }); return ,$x }
  $r["count"] = @($r.events).Count; $r["topIps"] = & $top $ips; $r["topUsers"] = & $top $users; $r["topHosts"] = & $top $hosts
  return $r
}

function Add-Hunt($Actor, $P) {
  $name = Clean-Text ([string]$P["name"]) 80; if ($name.Length -lt 3) { Throw-ApiError 400 "invalid_name" "Give the hunt a name of at least 3 characters." }
  if ($script:Hunts.Count -ge 200) { Throw-ApiError 409 "too_many" "At most 200 saved hunts." }
  $tech = ([string]$P["technique"]).Trim().ToUpperInvariant(); if ($tech -and $tech -notmatch '^T\d{4}(\.\d{3})?$') { Throw-ApiError 400 "invalid_field" "Technique must look like T1110 or T1110.003." }
  $h = @{ id = (New-Id "HNT"); name = $name; description = (Clean-Text ([string]$P["description"]) 400); technique = $tech; query = (ConvertTo-HuntQuery $P["query"]); createdBy = $Actor.username; createdAt = (Get-NowIso); lastRunAt = $null; lastCount = $null }
  [void]$script:Hunts.Add($h); Save-Hunts; Write-Audit -Action "hunt.save" -Resource "$($h.id) $name" -Severity "notice"; return $h
}

function Remove-Hunt($Actor, [string]$Id) {
  $h = @($script:Hunts | Where-Object { $_["id"] -eq $Id }) | Select-Object -First 1; if (-not $h) { Throw-ApiError 404 "not_found" "No such hunt." }
  $script:Hunts.Remove($h); Save-Hunts; Write-Audit -Action "hunt.delete" -Resource "$Id $($h['name'])" -Severity "notice"
}

function Invoke-SavedHunt($Actor, [string]$Id, [bool]$Archive) {
  $h = @($script:Hunts | Where-Object { $_["id"] -eq $Id }) | Select-Object -First 1; if (-not $h) { Throw-ApiError 404 "not_found" "No such hunt." }
  $r = Invoke-HuntQuery $h["query"] $Archive; $h["lastRunAt"] = Get-NowIso; $h["lastCount"] = $r.count; Save-Hunts
  Write-Audit -Action "hunt.run" -Resource "$Id $($h['name'])" -Detail "$($r.count) event(s); scope $($r.scope)"
  $r["hunt"] = $h; return $r
}

function Add-HuntToCase($Actor, [string]$CaseId, $Query, [string]$Title) {
  $c = Get-CaseOrThrow $CaseId; $q = ConvertTo-HuntQuery $Query; $r = Invoke-HuntQuery $q $false 500
  $ips = (@($r.topIps | ForEach-Object { "$($_.value) ($($_.count))" }) -join ", ")
  Add-CaseTimeline $c $Actor.username "hunt" ("Hunt '" + (Clean-Text $Title 60) + "': $($r.count) event(s) matched in the recent window ($($r.windowSize) events held). Filter: " + (($q.Keys | Sort-Object | ForEach-Object { "$_=$($q[$_])" }) -join "; ") + $(if ($ips) { ". Top source addresses: $ips" } else { "" }))
  Save-CasesIfDirty; Write-Audit -Action "hunt.tocase" -Resource "$CaseId" -Severity "notice" -Detail "$($r.count) event(s)"
  return @{ matched = $r.count; case = $CaseId }
}

# --------------------------------------------------------------- mini YAML --------
# A small YAML subset parser, enough for Sigma rules. It REFUSES what it does not understand.
function ConvertFrom-YamlScalar([string]$S) {
  $t = $S.Trim()
  if ($t -eq "" -or $t -eq "~" -or $t -eq "null") { return $null }
  if ($t -match "^'(.*)'$") { return $Matches[1].Replace("''", "'") }
  if ($t -match '^"(.*)"$') { return ($Matches[1] -replace '\\"', '"' -replace '\\\\', '\') }
  if ($t -match '^\[(.*)\]$') { $inner = $Matches[1].Trim(); if ($inner -eq "") { return @() }; $items = @(); foreach ($m in [regex]::Matches($inner, "\s*('(?:[^']|'')*'|`"(?:[^`"\\]|\\.)*`"|[^,]+)\s*(,|$)")) { if ($m.Groups[1].Value.Trim() -ne "") { $items += (ConvertFrom-YamlScalar $m.Groups[1].Value) } }; return ,$items }
  if ($t -in @("true", "True")) { return $true }; if ($t -in @("false", "False")) { return $false }
  if ($t -match '^[|>][+-]?$') { throw "multi-line YAML blocks (| or >) are not supported" }
  if ($t -match '^[&*!]') { throw "YAML anchors, aliases and tags are not supported" }
  return $t
}

function Remove-YamlComment([string]$Line) {
  $inS = $false; $inD = $false
  for ($i = 0; $i -lt $Line.Length; $i++) { $ch = $Line[$i]; if ($ch -eq "'" -and -not $inD) { $inS = -not $inS } elseif ($ch -eq '"' -and -not $inS) { $inD = -not $inD } elseif ($ch -eq '#' -and -not $inS -and -not $inD -and ($i -eq 0 -or $Line[$i - 1] -match '\s')) { return $Line.Substring(0, $i) } }
  return $Line
}

function ConvertFrom-MiniYaml([string]$Text) {
  $lines = New-Object System.Collections.ArrayList
  foreach ($raw in ($Text -split "`r?`n")) {
    if ($raw -match "`t") { throw "tabs are not allowed in YAML indentation" }
    $l = (Remove-YamlComment $raw).TrimEnd(); if ($l.Trim() -eq "") { continue }
    [void]$lines.Add(@{ indent = ($l.Length - $l.TrimStart().Length); text = $l.Trim() })
  }
  if ($lines.Count -eq 0) { throw "empty document" }
  $pos = @{ i = 0 }
  $res = Read-YamlBlock $lines $pos $lines[0].indent
  if ($pos.i -lt $lines.Count) { throw "unexpected content near '$(Limit-Text $lines[$pos.i].text 40)'" }
  return $res
}

function Read-YamlBlock($Lines, $Pos, [int]$Indent) {
  if ($Pos.i -ge $Lines.Count) { return $null }
  $first = $Lines[$Pos.i].text
  if ($first -eq "-" -or $first.StartsWith("- ")) {
    $list = New-Object System.Collections.ArrayList
    while ($Pos.i -lt $Lines.Count -and $Lines[$Pos.i].indent -eq $Indent -and ($Lines[$Pos.i].text -eq "-" -or $Lines[$Pos.i].text.StartsWith("- "))) {
      $rest = $Lines[$Pos.i].text.Substring(1).Trim()
      if ($rest -eq "") { $Pos.i++; [void]$list.Add((Read-YamlBlock $Lines $Pos $Lines[$Pos.i].indent)) }
      elseif ($rest -match '^[^\s"''\[\{][^:]*:(\s|$)') { $Lines[$Pos.i] = @{ indent = ($Indent + 2); text = $rest }; [void]$list.Add((Read-YamlBlock $Lines $Pos ($Indent + 2))) }
      else { [void]$list.Add((ConvertFrom-YamlScalar $rest)); $Pos.i++ }
    }
    return ,$list.ToArray()
  }
  $map = [ordered]@{}
  while ($Pos.i -lt $Lines.Count -and $Lines[$Pos.i].indent -eq $Indent) {
    $t = $Lines[$Pos.i].text
    $m = [regex]::Match($t, '^("[^"]*"|''[^'']*''|[^:]+?):(?:\s+(.*))?$')
    if (-not $m.Success) { throw "cannot read line '$(Limit-Text $t 40)'" }
    $key = $m.Groups[1].Value.Trim().Trim('"', "'"); $val = $m.Groups[2].Value
    $Pos.i++
    if ($val -eq "" ) {
      if ($Pos.i -lt $Lines.Count -and ($Lines[$Pos.i].indent -gt $Indent -or ($Lines[$Pos.i].indent -eq $Indent -and ($Lines[$Pos.i].text -eq "-" -or $Lines[$Pos.i].text.StartsWith("- "))))) { $map[$key] = Read-YamlBlock $Lines $Pos $Lines[$Pos.i].indent } else { $map[$key] = $null }
    } else { $map[$key] = ConvertFrom-YamlScalar $val }
  }
  return $map
}

# ------------------------------------------------------------------- Sigma -------
$script:SigmaFieldMap = @{
  commandline = "process.command_line"; image = "process.name"; originalfilename = "process.name"; eventid = "event.code"; targetusername = "user.name"; subjectusername = "user.name"; user = "user.name"; username = "user.name"
  ipaddress = "source.ip"; sourceip = "source.ip"; src_ip = "source.ip"; clientip = "source.ip"; destinationip = "destination.ip"; dst_ip = "destination.ip"; destinationport = "destination.port"; sourceport = "source.port"
  computer = "host.name"; hostname = "host.name"; "c-uri" = "url.original"; "cs-uri-query" = "url.original"; url = "url.original"; "c-useragent" = "http.user_agent"; "cs-user-agent" = "http.user_agent"; queryname = "dns.question.name"
}
$script:SigmaTactics = @{ reconnaissance = "Reconnaissance"; resource_development = "Resource Development"; initial_access = "Initial Access"; execution = "Execution"; persistence = "Persistence"; privilege_escalation = "Privilege Escalation"; defense_evasion = "Defense Evasion"; credential_access = "Credential Access"; discovery = "Discovery"; lateral_movement = "Lateral Movement"; collection = "Collection"; command_and_control = "Command and Control"; exfiltration = "Exfiltration"; impact = "Impact" }

function ConvertTo-SigmaRegexValue([string]$V) { return ([regex]::Escape($V) -replace '\\\*', '.*' -replace '\\\?', '.') }

function ConvertFrom-SigmaSelection($Sel, [string]$Name) {
  if ($Sel -is [System.Collections.IList]) { if (@($Sel).Count -eq 1 -and $Sel[0] -is [System.Collections.IDictionary]) { $Sel = $Sel[0] } else { return @{ error = "selection '$Name' is a list (OR of several maps), which is not supported" } } }
  if ($Sel -isnot [System.Collections.IDictionary]) { return @{ error = "selection '$Name' must be a map of fields" } }
  $conds = @()
  foreach ($k in $Sel.Keys) {
    $parts = ([string]$k).Split("|"); $fieldRaw = $parts[0]; $mods = @($parts | Select-Object -Skip 1)
    $field = $script:SigmaFieldMap[$fieldRaw.ToLowerInvariant()]; if (-not $field) { return @{ error = "field '$fieldRaw' has no equivalent in this application's event model" } }
    foreach ($m in $mods) { if ($m -notin @("contains", "startswith", "endswith", "re", "all")) { return @{ error = "modifier '$m' is not supported" } } }
    $vals = @(Get-Items $Sel[$k] | ForEach-Object { [string]$_ }); if ($vals.Count -eq 0) { return @{ error = "field '$fieldRaw' has no value" } }
    $all = $mods -contains "all"; $kind = @($mods | Where-Object { $_ -ne "all" }) | Select-Object -First 1
    switch ($kind) {
      "contains" { if ($all -and $vals.Count -gt 1) { foreach ($v in $vals) { $conds += @{ field = $field; op = "contains"; value = $v } } } elseif ($vals.Count -eq 1) { $conds += @{ field = $field; op = "contains"; value = $vals[0] } } else { $conds += @{ field = $field; op = "regex"; value = "(?i)(" + (($vals | ForEach-Object { [regex]::Escape($_) }) -join "|") + ")" } } }
      "startswith" { if ($vals.Count -eq 1) { $conds += @{ field = $field; op = "startswith"; value = $vals[0] } } else { $conds += @{ field = $field; op = "regex"; value = "(?i)^(" + (($vals | ForEach-Object { [regex]::Escape($_) }) -join "|") + ")" } } }
      "endswith" { $conds += @{ field = $field; op = "regex"; value = "(?i)(" + (($vals | ForEach-Object { [regex]::Escape($_) }) -join "|") + ")$" } }
      "re" { $conds += @{ field = $field; op = "regex"; value = $(if ($vals.Count -eq 1) { $vals[0] } else { ($vals | ForEach-Object { "(?:$_)" }) -join "|" }) } }
      default {
        if ($all) { return @{ error = "'all' without contains is not supported" } }
        if (@($vals | Where-Object { $_ -match '[*?]' }).Count -gt 0) { $conds += @{ field = $field; op = "regex"; value = "(?i)^(" + (($vals | ForEach-Object { ConvertTo-SigmaRegexValue $_ }) -join "|") + ")$" } }
        elseif ($vals.Count -eq 1) { $conds += @{ field = $field; op = "eq"; value = $vals[0] } } else { $conds += @{ field = $field; op = "in"; value = $vals } }
      }
    }
  }
  return @{ conds = $conds }
}

function ConvertFrom-SigmaRule($Y) {
  $title = Clean-Text ([string]$Y["title"]) 120; if (-not $title) { return @{ title = "(untitled)"; error = "no title" } }
  $det = $Y["detection"]; if ($det -isnot [System.Collections.IDictionary]) { return @{ title = $title; error = "no detection section" } }
  $cond = ([string]$det["condition"]).Trim(); if (-not $cond) { return @{ title = $title; error = "no condition" } }
  if ($cond -match '\b(not|or|of|them|count|near)\b|[()|]') { return @{ title = $title; error = "condition '$(Limit-Text $cond 60)' is not supported (only a selection, or selections joined with 'and')" } }
  $names = @($cond -split '\s+and\s+' | ForEach-Object { $_.Trim() }); $conds = @()
  foreach ($n in $names) { if (-not $det.Contains($n)) { return @{ title = $title; error = "selection '$n' is not defined" } }; $r = ConvertFrom-SigmaSelection $det[$n] $n; if ($r.error) { return @{ title = $title; error = $r.error } }; $conds += $r.conds }
  $tags = @(Get-Items $Y["tags"] | ForEach-Object { ([string]$_).ToLowerInvariant() })
  $tech = $tags | Where-Object { $_ -match '^attack\.t\d{4}(\.\d{3})?$' } | Select-Object -First 1; if (-not $tech) { return @{ title = $title; error = "no ATT&CK technique tag (attack.tNNNN) to attach" } }
  $tacKey = ($tags | Where-Object { $_ -match '^attack\.[a-z_]+$' -and $_ -notmatch '^attack\.t\d' } | Select-Object -First 1); $tactic = if ($tacKey) { $script:SigmaTactics[$tacKey.Substring(7)] } else { $null }
  $lvl = ([string]$Y["level"]).ToLowerInvariant(); $sev = switch ($lvl) { "critical" { "critical" } "high" { "high" } "medium" { "medium" } default { "low" } }
  $ls = $Y["logsource"]; $lsText = if ($ls -is [System.Collections.IDictionary]) { (@($ls.Keys | ForEach-Object { "$_=$($ls[$_])" }) -join ", ") } else { "" }
  $desc = Clean-Text ("$([string]$Y['description']) (Sigma rule; log source: $lsText. Check it matches your own log source and field names.)") 300
  return @{ title = $title; rule = @{ name = $title; description = $desc; severity = $sev; tactic = $(if ($tactic) { $tactic } else { "Unspecified" }); technique = $tech.Substring(7).ToUpperInvariant(); type = "match"; where = $conds; sigmaId = [string]$Y["id"] } }
}

function Import-SigmaRules($Actor, [string]$Text) {
  $docs = @(($Text -split '(?m)^---\s*$') | Where-Object { $_.Trim() }); if ($docs.Count -eq 0) { Throw-ApiError 400 "unreadable" "Paste at least one Sigma rule." }
  if ($docs.Count -gt 20) { Throw-ApiError 413 "too_many" "At most 20 rules per import." }
  $cp = Join-Path $script:SiemDir "rules.custom.json"; $existing = @(); if (Test-Path -LiteralPath $cp) { try { $existing = @(Get-Items (ConvertFrom-JsonText ([IO.File]::ReadAllText($cp)))) } catch { Throw-ApiError 500 "custom_rules_unreadable" "The existing custom rules file is unreadable; fix or remove it first." } }
  if ($existing.Count + $docs.Count -gt 100) { Throw-ApiError 409 "too_many" "At most 100 custom rules." }
  $imported = @(); $unsupported = @(); $seq = 0; foreach ($r in $existing) { if ($r["id"] -match '^CUS-SIG-(\d{3})$') { $seq = [Math]::Max($seq, [int]$Matches[1]) } }
  foreach ($d in $docs) {
    try { $y = ConvertFrom-MiniYaml $d } catch { $unsupported += @{ title = "(unreadable)"; reason = Clean-Text $_.Exception.Message 120 }; continue }
    if ($y -isnot [System.Collections.IDictionary]) { $unsupported += @{ title = "(unreadable)"; reason = "not a rule document" }; continue }
    $c = ConvertFrom-SigmaRule $y; if ($c.error) { $unsupported += @{ title = $c.title; reason = $c.error }; continue }
    if ($c.rule.sigmaId -and @($existing | Where-Object { $_["sigmaId"] -eq $c.rule.sigmaId }).Count -gt 0) { $unsupported += @{ title = $c.title; reason = "already imported (same Sigma id)" }; continue }
    $seq++; $c.rule["id"] = "CUS-SIG-{0:D3}" -f $seq
    $bad = Test-RuleDefinition $c.rule; if ($bad) { $unsupported += @{ title = $c.title; reason = $bad }; $seq--; continue }
    $existing += $c.rule; $imported += @{ id = $c.rule.id; title = $c.title; technique = $c.rule.technique; severity = $c.rule.severity }
  }
  if ($imported.Count -gt 0) { Write-FileAtomic $cp (ConvertTo-JsonText @($existing) 8); $script:RuleCache = $null; Write-Audit -Action "siem.rule.import" -Resource "sigma ($($imported.Count) rule(s))" -Severity "warning" -Detail (($imported | ForEach-Object { $_.id }) -join ", ") }
  return @{ imported = $imported; unsupported = $unsupported }
}

# ------------------------------------------------- Zeek / Suricata / Wazuh --------
function ConvertTo-SensorEvent($Item, [string]$Format, [string]$SourceName) {
  if ($Item -is [string]) { try { $Item = ConvertFrom-JsonText $Item } catch { throw "not valid JSON" } }
  if ($Item -isnot [System.Collections.IDictionary]) { throw "$Format events must be JSON objects" }
  $e = New-BaseEvent $SourceName $Format
  $ts = ConvertTo-SiemTime (Get-AnyField $Item @("timestamp", "ts", "@timestamp"))
  if ($ts) { $e["timestamp"] = $ts.ToString("o") } else { $e["timestamp"] = $e["ingested"]; Add-SiemTag $e "time-from-ingest" }
  Add-SiemTag $e $Format
  switch ($Format) {
    "zeek" {
      Set-SiemIp $e "source.ip" (Get-AnyField $Item @("id.orig_h")); Set-SiemIp $e "destination.ip" (Get-AnyField $Item @("id.resp_h"))
      Set-SiemPort $e "source.port" (Get-AnyField $Item @("id.orig_p")); Set-SiemPort $e "destination.port" (Get-AnyField $Item @("id.resp_p"))
      if ($Item["query"]) { $e["event.category"] = "network"; $e["event.action"] = "dns-query"; Set-SiemField $e "dns.question.name" $Item["query"] 253; Set-SiemField $e "message" "DNS query $($Item['query']) ($($Item['qtype_name']))" 300 }
      elseif ($Item["uri"] -or $Item["method"]) { $e["event.category"] = "web"; $e["event.action"] = "http-request"; Set-SiemField $e "http.method" $Item["method"] 10; Set-SiemField $e "http.user_agent" $Item["user_agent"] 300
        Set-SiemField $e "url.original" ("http://" + [string]$Item["host"] + [string]$Item["uri"]) 1500; $n = 0; if ([int]::TryParse([string]$Item["status_code"], [ref]$n)) { $e["http.status"] = $n }; Set-SiemField $e "message" "HTTP $($Item['method']) $($Item['host'])$($Item['uri'])" 300 }
      else { $e["event.category"] = "network"; $e["event.action"] = "connection"; $st = [string]$Item["conn_state"]; $e["event.outcome"] = $(if ($st -in @("REJ", "RSTO", "RSTOS0", "S0")) { "failure" } else { "success" }); Set-SiemField $e "message" "Connection $($Item['id.orig_h']) -> $($Item['id.resp_h']):$($Item['id.resp_p']) $($Item['proto']) state $st" 300 }
    }
    "suricata" {
      Set-SiemIp $e "source.ip" (Get-AnyField $Item @("src_ip")); Set-SiemIp $e "destination.ip" (Get-AnyField $Item @("dest_ip")); Set-SiemPort $e "source.port" (Get-AnyField $Item @("src_port")); Set-SiemPort $e "destination.port" (Get-AnyField $Item @("dest_port"))
      $et = [string]$Item["event_type"]; $e["event.category"] = "network"
      if ($et -eq "alert" -and $Item["alert"] -is [System.Collections.IDictionary]) {
        $a = $Item["alert"]; $e["event.action"] = "ids-alert"; Set-SiemField $e "rule.name" $a["signature"] 200; Set-SiemField $e "rule.id" $a["signature_id"] 20; Set-SiemField $e "rule.category" $a["category"] 80
        $e["event.severity_name"] = switch ([string]$a["severity"]) { "1" { "high" } "2" { "medium" } default { "low" } }; if ([string]$a["action"] -eq "blocked") { $e["event.outcome"] = "failure" }
        Set-SiemField $e "message" "IDS alert: $($a['signature'])" 300
      } elseif ($et -eq "http" -and $Item["http"] -is [System.Collections.IDictionary]) { $h = $Item["http"]; $e["event.category"] = "web"; $e["event.action"] = "http-request"; Set-SiemField $e "url.original" ("http://" + [string]$h["hostname"] + [string]$h["url"]) 1500; Set-SiemField $e "http.user_agent" $h["http_user_agent"] 300; Set-SiemField $e "http.method" $h["http_method"] 10; Set-SiemField $e "message" "HTTP $($h['http_method']) $($h['hostname'])$($h['url'])" 300 }
      elseif ($et -eq "dns" -and $Item["dns"] -is [System.Collections.IDictionary]) { $e["event.action"] = "dns-query"; Set-SiemField $e "dns.question.name" $Item["dns"]["rrname"] 253; Set-SiemField $e "message" "DNS $($Item['dns']['rrname'])" 300 }
      else { $e["event.action"] = "flow"; Set-SiemField $e "message" "Suricata $et event" 300 }
    }
    "wazuh" {
      $r = $Item["rule"]; if ($r -isnot [System.Collections.IDictionary]) { throw "wazuh alert has no rule object" }
      $e["event.action"] = "wazuh-alert"; Set-SiemField $e "rule.id" $r["id"] 20; Set-SiemField $e "rule.name" $r["description"] 200
      $lvl = 0; [void][int]::TryParse([string]$r["level"], [ref]$lvl); $e["event.severity_name"] = if ($lvl -ge 14) { "critical" } elseif ($lvl -ge 12) { "high" } elseif ($lvl -ge 7) { "medium" } else { "low" }
      $groups = @(Get-Items $r["groups"] | ForEach-Object { ([string]$_).ToLowerInvariant() })
      if ($groups -contains "authentication_failed" -or $groups -contains "invalid_login") { $e["event.category"] = "authentication"; $e["event.outcome"] = "failure" } elseif ($groups -contains "authentication_success") { $e["event.category"] = "authentication"; $e["event.outcome"] = "success" }
      elseif ($groups -contains "web" -or $groups -contains "attack") { $e["event.category"] = "web" } elseif ($groups -contains "syscheck") { $e["event.category"] = "file" } elseif ($groups -contains "malware" -or $groups -contains "virus") { $e["event.category"] = "malware" } else { $e["event.category"] = "host" }
      $ag = $Item["agent"]; if ($ag -is [System.Collections.IDictionary]) { Set-SiemField $e "host.name" $ag["name"] 120 }
      $d = $Item["data"]; if ($d -is [System.Collections.IDictionary]) { Set-SiemIp $e "source.ip" $d["srcip"]; Set-SiemIp $e "destination.ip" $d["dstip"]; Set-SiemField $e "user.name" $(if ($d["dstuser"]) { $d["dstuser"] } else { $d["srcuser"] }) 120; Set-SiemField $e "url.original" $d["url"] 1500 }
      if ($r["mitre"] -is [System.Collections.IDictionary]) { foreach ($t in (Get-Items $r["mitre"]["id"] | Select-Object -First 5)) { Add-SiemTag $e ("attack." + ([string]$t).ToLowerInvariant()) } }
      Set-SiemField $e "message" $(if ($Item["full_log"]) { $Item["full_log"] } else { $r["description"] }) 2000
    }
  }
  $e["raw"] = Limit-Text (ConvertTo-JsonText $Item 6) 2000
  return $e
}
