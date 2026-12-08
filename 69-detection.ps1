# ==============================================================================
# 69-detection.ps1  -  detection rules, correlation state and alerts
#
# Rules are DATA (conditions, window, threshold), not code, so they can be listed,
# reviewed, disabled and tested. Each carries MITRE ATT&CK tactic and technique ids.
#
# Rule types
#   match                 one event satisfies "where"
#   threshold             "where" events from the same group >= threshold within window seconds
#   distinct              "where" events from one group touching >= threshold distinct values of
#                         distinctField within window seconds
#   failure_then_success  >= threshold "where" (failure) events from one group, then a "thenWhere"
#                         (success) event from the same group within window seconds
#
# Limits (also in docs/SIEM.md):
#   * windows use the time the server RECEIVED the event, not the event's own timestamp, so a
#     backfilled or badly clocked log cannot hide an attack or fire a false one
#   * correlation state is held in memory and is lost when the server restarts
#   * built-in rules are starting points. They have been tested on synthetic events only and
#     need tuning against your own logs before anyone relies on them
# ==============================================================================

$script:DetectionState = @{}
$script:SiemAlerts = New-Object System.Collections.ArrayList
$script:AlertsDirty = $false
$script:DisabledRules = @{}
$script:RuleCache = $null
$script:RegexCache = @{}
$script:AlertStatuses = @("new", "investigating", "resolved", "false_positive")

function New-Cond([string]$Field, [string]$Op, $Value = $null) { return @{ field = $Field; op = $Op; value = $Value } }

function Get-BuiltinRules {
  $fail = @((New-Cond "event.category" "eq" "authentication"), (New-Cond "event.outcome" "eq" "failure"))
  return @(
    @{ id = "CS-AUTH-001"; name = "Repeated failed logons from one source"; description = "Eight or more failed authentications from the same source address within five minutes."
       severity = "high"; tactic = "Credential Access"; technique = "T1110"; type = "threshold"; where = $fail; groupBy = @("source.ip"); window = 300; threshold = 8 }
    @{ id = "CS-AUTH-002"; name = "Password spraying"; description = "One source address failing to authenticate as five or more different accounts within ten minutes."
       severity = "high"; tactic = "Credential Access"; technique = "T1110.003"; type = "distinct"; where = $fail; groupBy = @("source.ip"); distinctField = "user.name"; window = 600; threshold = 5 }
    @{ id = "CS-AUTH-003"; name = "Successful logon after repeated failures"; description = "A successful logon from a source address that failed five or more times in the previous ten minutes. May mean a guessed password."
       severity = "critical"; tactic = "Initial Access"; technique = "T1078"; type = "failure_then_success"; where = $fail
       thenWhere = @((New-Cond "event.category" "eq" "authentication"), (New-Cond "event.outcome" "eq" "success")); groupBy = @("source.ip"); window = 600; threshold = 5 }
    @{ id = "CS-WIN-001"; name = "Audit log cleared"; description = "Windows event 1102 or 104: someone cleared an event log. Attackers do this to hide activity."
       severity = "high"; tactic = "Defense Evasion"; technique = "T1070.001"; type = "match"; where = @((New-Cond "event.code" "in" @("1102", "104"))) }
    @{ id = "CS-WIN-002"; name = "Local account created"; description = "Windows event 4720: a user account was created. Check it was planned."
       severity = "medium"; tactic = "Persistence"; technique = "T1136.001"; type = "match"; where = @((New-Cond "event.code" "eq" "4720")) }
    @{ id = "CS-WIN-003"; name = "Member added to a security group"; description = "Windows event 4728, 4732 or 4756: a user was added to a security-enabled group. Check whether the group is privileged."
       severity = "medium"; tactic = "Persistence"; technique = "T1098"; type = "match"; where = @((New-Cond "event.code" "in" @("4728", "4732", "4756"))) }
    @{ id = "CS-PROC-001"; name = "Encoded PowerShell command"; description = "PowerShell started with an encoded command, a common way to hide what is being run."
       severity = "high"; tactic = "Execution"; technique = "T1059.001"; type = "match"
       where = @((New-Cond "process.command_line" "regex" '(?i)powershell.*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}')) }
    @{ id = "CS-NET-001"; name = "Port scan"; description = "One source address contacting twenty or more different destination ports within one minute."
       severity = "medium"; tactic = "Discovery"; technique = "T1046"; type = "distinct"; where = @((New-Cond "event.category" "eq" "network"), (New-Cond "destination.port" "exists"))
       groupBy = @("source.ip"); distinctField = "destination.port"; window = 60; threshold = 20 }
    @{ id = "CS-WEB-001"; name = "SQL injection pattern in a web request"; description = "A request URL contains a common SQL injection pattern. A match is a probe, not proof the attack worked."
       severity = "medium"; tactic = "Initial Access"; technique = "T1190"; type = "match"
       where = @((New-Cond "url.original" "regex" '(?i)(union(\s|%20|\+)+(all(\s|%20|\+)+)?select|(\s|%20|\+)or(\s|%20|\+)+1(=|%3d)1|information_schema|sleep\((\s)?\d|benchmark\(\d)')) }
    @{ id = "CS-WEB-002"; name = "Path traversal pattern in a web request"; description = "A request URL tries to climb out of the web root (../ or encoded forms)."
       severity = "medium"; tactic = "Initial Access"; technique = "T1190"; type = "match"
       where = @((New-Cond "url.original" "regex" '(?i)(\.\./|\.\.%2f|%2e%2e(/|%2f)|\.\.\\)')) }
    @{ id = "CS-TI-001"; name = "Event matches a threat-intelligence indicator"; description = "An address, domain, URL or file hash in an incoming event is on an active indicator from your threat-intelligence store (confidence at or above the configured minimum). Check the indicator's source and age before acting."
       severity = "high"; severityFrom = "threat.indicator.severity"; tactic = "Command and Control"; technique = "T1071"; type = "match"; groupBy = @("threat.indicator.id")
       where = @((New-Cond "threat.indicator.alertable" "eq" "true")) }
    @{ id = "CS-IDS-001"; name = "Network sensor raised an intrusion alert"; description = "A Suricata signature fired (events from a sensor you connected). The ATT&CK technique here is a coarse default: read the signature name for what actually triggered."
       severity = "medium"; severityFrom = "event.severity_name"; tactic = "Initial Access"; technique = "T1190"; type = "match"; groupBy = @("rule.id", "source.ip")
       where = @((New-Cond "event.action" "eq" "ids-alert")) }
    @{ id = "CS-WEB-003"; name = "Known scanner user agent"; description = "The request's user agent names a common scanning tool."
       severity = "low"; tactic = "Reconnaissance"; technique = "T1595"; type = "match"
       where = @((New-Cond "http.user_agent" "regex" '(?i)(sqlmap|nikto|masscan|nmap scripting|dirbuster|gobuster|wpscan|acunetix|nessus)')) }
  )
}

# ------------------------------------------------------------ rule loading ------
function Test-RuleDefinition($R) {
  if ($R -isnot [System.Collections.IDictionary]) { return "rule must be an object" }
  if ([string]$R["id"] -notmatch '^[A-Z]{2,4}-[A-Z0-9]{2,6}-\d{3}$') { return "id must look like CUS-AUTH-001" }
  if ([string]::IsNullOrWhiteSpace([string]$R["name"])) { return "name is required" }
  if ([string]$R["severity"] -notin @("low", "medium", "high", "critical")) { return "severity must be low, medium, high or critical" }
  if ([string]$R["type"] -notin @("match", "threshold", "distinct", "failure_then_success")) { return "type is not supported" }
  if ([string]$R["technique"] -notmatch '^T\d{4}(\.\d{3})?$') { return "technique must be an ATT&CK id such as T1110 or T1110.003" }
  $w = @(As-List $R["where"]); if ($w.Count -eq 0) { return "where needs at least one condition" }
  foreach ($c in ($w + @(As-List $R["thenWhere"]))) {
    if ($c -isnot [System.Collections.IDictionary] -or [string]$c["field"] -notmatch '^[a-z][a-z0-9_.]{1,40}$') { return "each condition needs a field" }
    if ([string]$c["op"] -notin @("eq", "in", "contains", "startswith", "regex", "exists")) { return "condition operator is not supported" }
    if ([string]$c["op"] -eq "regex") { try { [void][regex]::new([string]$c["value"], [Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromMilliseconds(200)) } catch { return "invalid regular expression" } }
  }
  if ([string]$R["type"] -ne "match") {
    if (@(As-List $R["groupBy"]).Count -eq 0) { return "groupBy is required" }
    $n = 0; if (-not [int]::TryParse([string]$R["threshold"], [ref]$n) -or $n -lt 2 -or $n -gt 10000) { return "threshold must be 2 to 10000" }
    $n = 0; if (-not [int]::TryParse([string]$R["window"], [ref]$n) -or $n -lt 5 -or $n -gt 86400) { return "window must be 5 to 86400 seconds" }
  }
  if ([string]$R["type"] -eq "distinct" -and -not $R["distinctField"]) { return "distinctField is required" }
  if ([string]$R["type"] -eq "failure_then_success" -and @(As-List $R["thenWhere"]).Count -eq 0) { return "thenWhere is required" }
  return $null
}

function Initialize-Detection {
  $script:DetectionState = @{}; $script:RuleCache = $null; $script:DisabledRules = @{}
  $script:SiemAlerts = New-Object System.Collections.ArrayList; $script:AlertsDirty = $false
  $p = Join-Path $script:SiemDir "rule-state.json"
  if (Test-Path -LiteralPath $p) { try { foreach ($id in (As-List (ConvertFrom-JsonText ([IO.File]::ReadAllText($p))).disabled)) { $script:DisabledRules[[string]$id] = $true } } catch { Write-Log "WARN" "rule-state.json unreadable" } }
  $a = Join-Path $script:SiemDir "alerts.json"
  if (Test-Path -LiteralPath $a) { try { foreach ($x in (As-List (ConvertFrom-JsonText ([IO.File]::ReadAllText($a))))) { [void]$script:SiemAlerts.Add($x) } } catch { Write-Log "ERROR" "alerts.json unreadable: $($_.Exception.Message)" } }
}

function Get-SiemRules {
  if ($script:RuleCache) { return $script:RuleCache }
  $all = New-Object System.Collections.ArrayList
  foreach ($r in (Get-BuiltinRules)) { $r["source"] = "built-in"; [void]$all.Add($r) }
  $cp = if ($script:SiemDir) { Join-Path $script:SiemDir "rules.custom.json" } else { $null }
  if ($cp -and (Test-Path -LiteralPath $cp)) {
    try {
      foreach ($r in (As-List (ConvertFrom-JsonText ([IO.File]::ReadAllText($cp))))) {
        $bad = Test-RuleDefinition $r
        if ($bad) { Write-Log "WARN" "custom rule skipped: $bad"; continue }
        if (@($all | Where-Object { $_["id"] -eq $r["id"] }).Count -gt 0) { Write-Log "WARN" "custom rule $($r['id']) duplicates an existing id; skipped"; continue }
        $r["source"] = "custom"; [void]$all.Add($r)
      }
    } catch { Write-Log "WARN" "rules.custom.json unreadable: $($_.Exception.Message)" }
  }
  foreach ($r in $all) { $r["enabled"] = (-not $script:DisabledRules.ContainsKey([string]$r["id"])) }
  $script:RuleCache = $all.ToArray()
  return $script:RuleCache
}

function Set-SiemRuleEnabled([string]$Id, [bool]$Enabled) {
  $rule = @(Get-SiemRules | Where-Object { $_["id"] -eq $Id }) | Select-Object -First 1
  if (-not $rule) { Throw-ApiError 404 "not_found" "No such rule." }
  if ($Enabled) { $script:DisabledRules.Remove($Id) } else { $script:DisabledRules[$Id] = $true }
  $rule["enabled"] = $Enabled
  Write-FileAtomic (Join-Path $script:SiemDir "rule-state.json") (ConvertTo-JsonText @{ disabled = @($script:DisabledRules.Keys) })
  Write-Audit -Action "siem.rule.toggle" -Resource $Id -Severity "warning" -Detail $(if ($Enabled) { "enabled" } else { "disabled" })
  return $rule
}

# ------------------------------------------------------------- matching --------
function Get-CachedRegex([string]$Pattern) {
  if (-not $script:RegexCache.ContainsKey($Pattern)) { $script:RegexCache[$Pattern] = [regex]::new($Pattern, [Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromMilliseconds(200)) }
  return $script:RegexCache[$Pattern]
}

function Test-Condition($E, $C) {
  $v = $E[[string]$C["field"]]
  switch ([string]$C["op"]) {
    "exists" { return ($null -ne $v -and [string]$v -ne "") }
    "eq" { return ($null -ne $v -and [string]$v -ieq [string]$C["value"]) }
    "in" { if ($null -eq $v) { return $false }; foreach ($x in (As-List $C["value"])) { if ([string]$v -ieq [string]$x) { return $true } }; return $false }
    "contains" { return ($null -ne $v -and ([string]$v).IndexOf([string]$C["value"], [StringComparison]::OrdinalIgnoreCase) -ge 0) }
    "startswith" { return ($null -ne $v -and ([string]$v).StartsWith([string]$C["value"], [StringComparison]::OrdinalIgnoreCase)) }
    "regex" { if ($null -eq $v) { return $false }; try { return (Get-CachedRegex ([string]$C["value"])).IsMatch([string]$v) } catch { return $false } }
  }
  return $false
}

function Test-AllConditions($E, $Conds) { foreach ($c in (As-List $Conds)) { if (-not (Test-Condition $E $c)) { return $false } }; return $true }

function Get-GroupKey($E, $Fields) {
  $parts = foreach ($f in (As-List $Fields)) { [string]$E[[string]$f] }
  $k = ($parts -join "|"); if ($k.Trim("|") -eq "") { return $null }
  return $k
}

# --------------------------------------------------------------- engine --------
function Invoke-Detection($E, $Now = $null) {
  if ($null -eq $Now) { $Now = [DateTime]::UtcNow }
  foreach ($r in (Get-SiemRules)) {
    if (-not $r["enabled"]) { continue }
    try {
      switch ([string]$r["type"]) {
        "match" {
          if (Test-AllConditions $E $r["where"]) {
            $mk = if (@(ConvertTo-Array $r["groupBy"]).Count -gt 0) { Get-GroupKey $E $r["groupBy"] } else { $E["id"] }
            $ctx = if ($r["id"] -eq "CS-TI-001") { @{ indicator = $E["threat.indicator.value"]; indicatorType = $E["threat.indicator.type"]; indicatorSource = $E["threat.indicator.source"]; confidence = $E["threat.indicator.confidence"] } } else { $null }
            [void](Set-AlertFromRule $r $E ("match|" + $mk) 1 $null $ctx)
          }
        }
        "threshold" {
          if (-not (Test-AllConditions $E $r["where"])) { continue }
          $g = Get-GroupKey $E $r["groupBy"]; if ($null -eq $g) { continue }
          $st = Get-RuleWindow $r $g $Now; [void]$st.Add(@{ t = $Now; id = $E["id"]; v = $null })
          if ($st.Count -ge [int]$r["threshold"]) { Set-AlertFromRule $r $E $g $st.Count (@($st | ForEach-Object { $_.id })) }
        }
        "distinct" {
          if (-not (Test-AllConditions $E $r["where"])) { continue }
          $g = Get-GroupKey $E $r["groupBy"]; if ($null -eq $g) { continue }
          $dv = [string]$E[[string]$r["distinctField"]]; if ($dv -eq "") { continue }
          $st = Get-RuleWindow $r $g $Now; [void]$st.Add(@{ t = $Now; id = $E["id"]; v = $dv })
          $distinct = @($st | ForEach-Object { $_.v } | Select-Object -Unique)
          if ($distinct.Count -ge [int]$r["threshold"]) { Set-AlertFromRule $r $E $g $distinct.Count (@($st | ForEach-Object { $_.id })) @{ distinctValues = @($distinct | Select-Object -First 25) } }
        }
        "failure_then_success" {
          $g = Get-GroupKey $E $r["groupBy"]; if ($null -eq $g) { continue }
          if (Test-AllConditions $E $r["where"]) { $st = Get-RuleWindow $r $g $Now; [void]$st.Add(@{ t = $Now; id = $E["id"]; v = $null }); continue }
          if (Test-AllConditions $E $r["thenWhere"]) {
            $st = Get-RuleWindow $r $g $Now
            if ($st.Count -ge [int]$r["threshold"]) {
              $ids = @($st | ForEach-Object { $_.id }) + @($E["id"])
              Set-AlertFromRule $r $E ($g + "|" + [string]$E["user.name"]) $st.Count $ids @{ succeededAs = [string]$E["user.name"] }
              $st.Clear()
            }
          }
        }
      }
    } catch { Write-Log "WARN" "rule $($r['id']) failed on an event: $($_.Exception.Message)" }
  }
  Remove-StaleDetectionState $Now
}

function Get-RuleWindow($R, [string]$Group, $Now) {
  $key = "$($R['id'])|$Group"
  if (-not $script:DetectionState.ContainsKey($key)) { $script:DetectionState[$key] = New-Object System.Collections.ArrayList }
  $st = $script:DetectionState[$key]
  $win = [double]$R["window"]
  for ($i = $st.Count - 1; $i -ge 0; $i--) { if (($Now - $st[$i].t).TotalSeconds -gt $win) { $st.RemoveAt($i) } }
  if ($st.Count -gt 5000) { $st.RemoveRange(0, $st.Count - 5000) }
  return ,$st
}

$script:LastStateSweep = [DateTime]::UtcNow
function Remove-StaleDetectionState($Now) {
  if (($Now - $script:LastStateSweep).TotalSeconds -lt 60) { return }
  $script:LastStateSweep = $Now
  $rules = @{}; foreach ($r in (Get-SiemRules)) { $rules[[string]$r["id"]] = [double]$r["window"] }
  foreach ($k in @($script:DetectionState.Keys)) {
    $id = $k.Split("|")[0]; $st = $script:DetectionState[$k]; $win = if ($rules.ContainsKey($id)) { $rules[$id] } else { 0 }
    if ($st.Count -eq 0 -or ($Now - $st[$st.Count - 1].t).TotalSeconds -gt $win) { $script:DetectionState.Remove($k) }
  }
}

# ---------------------------------------------------------------- alerts --------
function Get-SiemAlertList { return $script:SiemAlerts.ToArray() }

function Set-AlertFromRule($Rule, $E, [string]$Key, [int]$Count, $EvidenceIds = $null, $Extra = $null) {
  $dedup = "$($Rule['id'])|$Key"; $now = Get-NowIso; $existing = $null
  foreach ($a in $script:SiemAlerts) {
    if ($a["dedupKey"] -eq $dedup -and $a["status"] -in @("new", "investigating")) {
      $ls = ConvertTo-SiemTime $a["lastSeen"]
      if ($ls -and ([DateTime]::UtcNow - $ls).TotalSeconds -le $script:SiemSettings.dedupSeconds) { $existing = $a; break }
    }
  }
  $ev = if ($EvidenceIds) { @(As-List $EvidenceIds | Select-Object -Last 25) } else { @([string]$E["id"]) }
  if ($existing) {
    $existing["lastSeen"] = $now; $existing["occurrences"] = [int]$existing["occurrences"] + 1; $existing["observed"] = $Count
    $existing["evidence"] = @(@(As-List $existing["evidence"]) + $ev | Select-Object -Unique | Select-Object -Last 25)
    $script:AlertsDirty = $true; return $existing
  }
  $entities = @{}
  foreach ($f in @("source.ip", "destination.ip", "user.name", "host.name")) { if ($E[$f]) { $entities[$f] = [string]$E[$f] } }
  $sevNow = [string]$Rule["severity"]; $titleNow = [string]$Rule["name"]
  if ($Rule["severityFrom"] -and ([string]$E[[string]$Rule["severityFrom"]]) -in @("low", "medium", "high", "critical")) { $sevNow = [string]$E[[string]$Rule["severityFrom"]] }
  if ($Rule["id"] -eq "CS-TI-001" -and $E["threat.indicator.value"]) { $titleNow = "$titleNow`: $($E['threat.indicator.value'])" }
  $a = @{ id = (New-Id "ALR"); ruleId = $Rule["id"]; title = $titleNow; description = $Rule["description"]; severity = $sevNow
          tactic = $Rule["tactic"]; technique = $Rule["technique"]; status = "new"; assignee = $null; created = $now; lastSeen = $now
          occurrences = 1; observed = $Count; dedupKey = $dedup; entities = $entities; evidence = $ev; notes = @(); logSource = $E["log.source"]
          sample = (@($E["tags"]) -contains "sample") }
  if ($Extra) { $a["context"] = $Extra }
  [void]$script:SiemAlerts.Add($a); $script:AlertsDirty = $true
  if (Get-Command Invoke-SoarOnAlert -ErrorAction SilentlyContinue) { try { Invoke-SoarOnAlert $a } catch { Write-Log "WARN" "soar hook failed: $($_.Exception.Message)" } }
  Write-Audit -Action "siem.alert.created" -Resource "$($a['id']) $($Rule['id'])" -User "system" -SourceIp "-" -Severity $(if ($sevNow -in @("high", "critical")) { "high" } else { "notice" }) -Detail "$($Rule['name'])"
  return $a
}

function Save-AlertsIfDirty {
  if (-not $script:AlertsDirty) { return }
  $max = 5000
  if ($script:SiemAlerts.Count -gt $max) {
    $closed = @($script:SiemAlerts | Where-Object { $_["status"] -in @("resolved", "false_positive") } | Select-Object -First ($script:SiemAlerts.Count - $max))
    if ($closed.Count -gt 0) {
      $arch = Join-Path $script:SiemDir ("alerts-archive-" + [DateTime]::UtcNow.ToString("yyyyMM") + ".jsonl")
      foreach ($c in $closed) { [IO.File]::AppendAllText($arch, (ConvertTo-JsonText $c 6) + "`n"); $script:SiemAlerts.Remove($c) }
    }
  }
  Write-FileAtomic (Join-Path $script:SiemDir "alerts.json") (ConvertTo-JsonText @($script:SiemAlerts.ToArray()) 8)
  $script:AlertsDirty = $false
}

function Find-SiemAlert([string]$Id) { foreach ($a in $script:SiemAlerts) { if ($a["id"] -eq $Id) { return $a } }; return $null }

function Update-SiemAlert($Actor, [string]$Id, $Status, $Assignee, [string]$Note, [bool]$MayAssign) {
  $a = Find-SiemAlert $Id
  if (-not $a) { Throw-ApiError 404 "not_found" "No such alert." }
  $changes = @()
  if ($Status) {
    if ($Status -notin $script:AlertStatuses) { Throw-ApiError 400 "invalid_status" "Status must be one of: $($script:AlertStatuses -join ', ')." }
    if ($Status -ne $a["status"]) { $changes += "status $($a['status']) -> $Status"; $a["status"] = $Status; if ($Status -in @("resolved", "false_positive")) { $a["closedAt"] = Get-NowIso; $a["closedBy"] = $Actor.username } else { $a["closedAt"] = $null } }
  }
  if ($null -ne $Assignee) {
    if (-not $MayAssign) { Write-Audit -Action "authz.denied" -Resource "alert.manage" -Result "denied" -Severity "warning"; Throw-ApiError 403 "forbidden" "Your role may triage alerts but not assign them." }
    $u = if ($Assignee -eq "") { $null } else { Find-UserByName $Assignee }
    if ($Assignee -ne "" -and -not $u) { Throw-ApiError 400 "unknown_user" "No such user to assign." }
    $new = if ($u) { [string]$u["username"] } else { $null }
    if ($new -ne $a["assignee"]) { $changes += "assignee -> $(if ($new) { $new } else { 'none' })"; $a["assignee"] = $new }
  }
  if ($Note) {
    $n = Limit-Text (Remove-ControlChars $Note) 500
    $a["notes"] = @(@(As-List $a["notes"]) + @{ at = (Get-NowIso); by = $Actor.username; text = $n } | Select-Object -Last 50)
    $changes += "note added"
  }
  if ($changes.Count -gt 0) {
    $script:AlertsDirty = $true; Save-AlertsIfDirty
    Write-Audit -Action "siem.alert.update" -Resource ([string]$Id) -Severity "notice" -Detail ($changes -join "; ")
  }
  return $a
}
