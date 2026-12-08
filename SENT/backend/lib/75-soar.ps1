# ==============================================================================
# 75-soar.ps1  -  Phase 7: playbooks, approvals, notifications (NO automatic response)
#
# Playbooks are declarative lists of steps. Two kinds of step:
#   automatic (safe)   enrich_ioc, create_case, add_case_note, notify
#   response (gated)   block_ip, block_domain, disable_account, isolate_host
#
# Response steps are OFF until an administrator switches "response actions" on. Even then every one
# of them waits for a person with the approve permission, who must not be the person who requested
# it. Nothing in this application touches a firewall, directory or endpoint itself: an approved
# action is either handed to a person as an instruction ("ticket" mode, the default) or sent as a
# preview-able JSON message to a webhook that YOUR automation owns ("webhook" mode). Every
# approval, rejection, expiry and execution is audited. All three built-in playbooks ship disabled.
#
# Limits: tested with a mocked network; no real firewall, directory, Slack or SMTP server was used.
# ==============================================================================

$script:SoarDir = $null
$script:SoarRuns = New-Object System.Collections.ArrayList
$script:SoarApprovals = New-Object System.Collections.ArrayList
$script:SoarNotifications = New-Object System.Collections.ArrayList
$script:SoarState = @{ enabled = @{}; custom = @() }
$script:SoarDirty = $false
$script:NotifySender = $null          # tests replace this; $null means send for real
$script:SoarAutoSteps = @("enrich_ioc", "create_case", "add_case_note", "notify")
$script:SoarGatedSteps = @("block_ip", "block_domain", "disable_account", "isolate_host")
$script:SoarRollback = @{ block_ip = "Remove the block rule for the address."; block_domain = "Remove the domain from the block list."; disable_account = "Re-enable the account."; isolate_host = "Release the host from isolation." }
$script:SevRank = @{ low = 0; medium = 1; high = 2; critical = 3 }

function Get-BuiltinPlaybooks {
  return @(
    @{ id = "PB-A"; name = "Brute-force triage"; description = "Enrich the attacking address, open a case, notify, and ask for approval before anything is blocked."
       trigger = @{ ruleIds = @("CS-AUTH-001", "CS-AUTH-002", "CS-AUTH-003"); minSeverity = "high" }
       steps = @(@{ action = "enrich_ioc" }, @{ action = "create_case" }, @{ action = "notify"; text = "Brute-force activity: {{alert.title}} from {{entity.source.ip}} ({{case.id}})" }, @{ action = "block_ip"; target = "{{entity.source.ip}}"; reason = "Repeated failed logons: {{alert.title}}" }) }
    @{ id = "PB-B"; name = "Threat-intelligence match"; description = "Open a case for a match against a known-bad indicator, record the context, notify, and ask for approval before blocking."
       trigger = @{ ruleIds = @("CS-TI-001"); minSeverity = "medium" }
       steps = @(@{ action = "create_case" }, @{ action = "add_case_note"; text = "Indicator {{indicator}} matched. Check the feed source and age before acting." }, @{ action = "notify"; text = "Threat-intelligence match {{indicator}} ({{case.id}})" }, @{ action = "block_ip"; target = "{{indicator}}"; reason = "Matched a known-bad indicator" }) }
    @{ id = "PB-C"; name = "Account or privilege change"; description = "Open a case when an account is created or added to a security group, notify, and ask for approval before an account is disabled."
       trigger = @{ ruleIds = @("CS-WIN-002", "CS-WIN-003"); minSeverity = "medium" }
       steps = @(@{ action = "create_case" }, @{ action = "notify"; text = "Account change: {{alert.title}} for {{entity.user.name}} ({{case.id}})" }, @{ action = "disable_account"; target = "{{entity.user.name}}"; reason = "Unplanned account change: {{alert.title}}" }) }
  )
}

# --------------------------------------------------------------- setup/storage ---
function Initialize-Soar([string]$DataDir) {
  $script:SoarDir = Join-Path $DataDir "soar"
  if (-not (Test-Path -LiteralPath $script:SoarDir)) { New-Item -ItemType Directory -Force -Path $script:SoarDir | Out-Null }
  $script:SoarRuns = New-Object System.Collections.ArrayList; $script:SoarApprovals = New-Object System.Collections.ArrayList; $script:SoarNotifications = New-Object System.Collections.ArrayList
  $script:SoarState = @{ enabled = @{}; custom = @() }; $script:SoarDirty = $false
  $p = Join-Path $script:SoarDir "soar.json"
  if (Test-Path -LiteralPath $p) {
    try {
      $d = ConvertFrom-JsonText ([IO.File]::ReadAllText($p))
      foreach ($k in @($d["enabled"].Keys)) { $script:SoarState.enabled[$k] = [bool]$d["enabled"][$k] }
      foreach ($r in (Get-Items $d["runs"])) { [void]$script:SoarRuns.Add($r) }; foreach ($r in (Get-Items $d["approvals"])) { [void]$script:SoarApprovals.Add($r) }; foreach ($r in (Get-Items $d["notifications"])) { [void]$script:SoarNotifications.Add($r) }
    } catch { Write-Log "ERROR" "soar.json unreadable: $($_.Exception.Message)" }
  }
}

function Save-SoarIfDirty {
  if (-not $script:SoarDirty -or -not $script:SoarDir) { return }
  foreach ($pair in @(@($script:SoarRuns, 1000), @($script:SoarNotifications, 300))) { $over = $pair[0].Count - $pair[1]; if ($over -gt 0) { $pair[0].RemoveRange(0, $over) } }
  $over = $script:SoarApprovals.Count - 1000; if ($over -gt 0) { for ($i = 0; $i -lt $script:SoarApprovals.Count -and $over -gt 0; $i++) { if ($script:SoarApprovals[$i]["status"] -ne "pending") { $script:SoarApprovals.RemoveAt($i); $i--; $over-- } } }
  Write-FileAtomic (Join-Path $script:SoarDir "soar.json") (ConvertTo-JsonText @{ enabled = $script:SoarState.enabled; runs = @($script:SoarRuns.ToArray()); approvals = @($script:SoarApprovals.ToArray()); notifications = @($script:SoarNotifications.ToArray()) } 9)
  $script:SoarDirty = $false
}

function Get-SoarSettings {
  $s = if ($script:Config -is [System.Collections.IDictionary] -and $script:Config["soar"] -is [System.Collections.IDictionary]) { $script:Config["soar"] } else { @{} }
  $smtp = if ($s["smtp"] -is [System.Collections.IDictionary]) { $s["smtp"] } else { @{} }
  return @{ minSeverity = $(if ($s["minSeverity"]) { [string]$s["minSeverity"] } else { "high" }); webhookUrl = [string]$s["webhookUrl"]
           responseEnabled = ($s["responseEnabled"] -eq $true); responseExecutor = $(if ($s["responseExecutor"] -eq "webhook") { "webhook" } else { "ticket" }); responseWebhookUrl = [string]$s["responseWebhookUrl"]
           smtp = @{ host = [string]$smtp["host"]; port = $(if ($smtp["port"]) { [int]$smtp["port"] } else { 587 }); ssl = ($smtp["ssl"] -ne $false); user = [string]$smtp["user"]; from = [string]$smtp["from"]; to = @(Get-Items $smtp["to"]) } }
}

function Get-SoarSettingsView { $s = Get-SoarSettings; $s["smtpPasswordConfigured"] = [bool](Get-SecretFromEnv "CYBERSUITE_SMTP_PASSWORD"); return $s }

function Set-SoarSettings($Actor, $P) {
  $cur = Get-SoarSettings; $ch = @()
  if ($null -ne $P["minSeverity"]) { if ([string]$P["minSeverity"] -notin @("low", "medium", "high", "critical")) { Throw-ApiError 400 "invalid_field" "Minimum severity must be low, medium, high or critical." }; $cur.minSeverity = [string]$P["minSeverity"]; $ch += "minSeverity" }
  foreach ($k in @("webhookUrl", "responseWebhookUrl")) { if ($null -ne $P[$k]) { $u = ([string]$P[$k]).Trim(); if ($u) { Assert-FeedUrl $u $false }; $cur[$k] = $u; $ch += $k } }
  if ($null -ne $P["responseEnabled"]) { $cur.responseEnabled = ($P["responseEnabled"] -eq $true); $ch += "responseEnabled=$($cur.responseEnabled)" }
  if ($null -ne $P["responseExecutor"]) { if ([string]$P["responseExecutor"] -notin @("ticket", "webhook")) { Throw-ApiError 400 "invalid_field" "Executor must be ticket or webhook." }; $cur.responseExecutor = [string]$P["responseExecutor"]; $ch += "responseExecutor" }
  if ($cur.responseExecutor -eq "webhook" -and $cur.responseEnabled -and -not $cur.responseWebhookUrl) { Throw-ApiError 400 "invalid_field" "Webhook mode needs a response webhook URL." }
  if ($P["smtp"] -is [System.Collections.IDictionary]) {
    $m = $P["smtp"]
    if ($null -ne $m["host"]) { $h = ([string]$m["host"]).Trim(); if ($h -and $h -notmatch '^[A-Za-z0-9.\-]{1,253}$') { Throw-ApiError 400 "invalid_field" "SMTP host is not valid." }; $cur.smtp.host = $h }
    if ($null -ne $m["port"]) { $n = 0; if (-not [int]::TryParse([string]$m["port"], [ref]$n) -or $n -lt 1 -or $n -gt 65535) { Throw-ApiError 400 "invalid_field" "SMTP port is not valid." }; $cur.smtp.port = $n }
    if ($null -ne $m["ssl"]) { $cur.smtp.ssl = ($m["ssl"] -eq $true) }
    if ($null -ne $m["user"]) { $cur.smtp.user = Clean-Text ([string]$m["user"]) 120 }
    foreach ($k in @("from")) { if ($null -ne $m[$k]) { $v = ([string]$m[$k]).Trim(); if ($v -and $v -notmatch '^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$') { Throw-ApiError 400 "invalid_field" "'from' must be an e-mail address." }; $cur.smtp[$k] = $v } }
    if ($null -ne $m["to"]) { $list = @(Get-Items $m["to"] | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ }); foreach ($x in $list) { if ($x -notmatch '^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$') { Throw-ApiError 400 "invalid_field" "'$(Clean-Text $x 40)' is not an e-mail address." } }; $cur.smtp.to = @($list | Select-Object -First 10) }
    $ch += "smtp"
  }
  if ($ch.Count -gt 0) {
    if ($script:Config -isnot [System.Collections.IDictionary]) { $script:Config = @{} }
    $script:Config["soar"] = $cur; Save-Config
    Write-Audit -Action "soar.settings" -Resource "soar settings" -Severity "warning" -Detail ($ch -join "; ")
  }
  return (Get-SoarSettingsView)
}

# ---------------------------------------------------------------- playbooks ------
function Get-Playbooks {
  $list = New-Object System.Collections.ArrayList
  foreach ($b in (Get-BuiltinPlaybooks)) { $b["builtin"] = $true; $b["enabled"] = ($script:SoarState.enabled[[string]$b["id"]] -eq $true); [void]$list.Add($b) }
  return $list.ToArray()
}

function Set-PlaybookEnabled($Actor, [string]$Id, [bool]$Enabled) {
  $pb = @(Get-Playbooks | Where-Object { $_["id"] -eq $Id }) | Select-Object -First 1; if (-not $pb) { Throw-ApiError 404 "not_found" "No such playbook." }
  $script:SoarState.enabled[$Id] = $Enabled; $script:SoarDirty = $true; Save-SoarIfDirty
  Write-Audit -Action "soar.playbook.toggle" -Resource "$Id $($pb['name'])" -Severity "warning" -Detail $(if ($Enabled) { "enabled" } else { "disabled" })
  $pb["enabled"] = $Enabled; return $pb
}

function Resolve-Template([string]$Text, $Alert, $Ctx) {
  if (-not $Text) { return "" }
  $ent = if ($Alert -and $Alert["entities"]) { $Alert["entities"] } else { @{} }
  $ind = if ($Alert -and $Alert["context"] -is [System.Collections.IDictionary]) { [string]$Alert["context"]["indicator"] } else { "" }
  $t = $Text
  $t = $t.Replace("{{alert.title}}", [string]$Alert["title"]).Replace("{{alert.severity}}", [string]$Alert["severity"]).Replace("{{alert.id}}", [string]$Alert["id"]).Replace("{{indicator}}", $ind).Replace("{{case.id}}", $(if ($Ctx["caseId"]) { [string]$Ctx["caseId"] } else { "(no case)" }))
  foreach ($k in @("source.ip", "destination.ip", "user.name", "host.name")) { $t = $t.Replace("{{entity.$k}}", $(if ($ent[$k]) { [string]$ent[$k] } else { "" })) }
  return (Clean-Text $t 600)
}

function Test-ResponseTarget([string]$Action, [string]$Target) {
  switch ($Action) {
    "block_ip" {
      $ip = ConvertTo-CanonicalIp $Target; if (-not $ip) { return "the target is not an IP address" }
      if (-not (Test-PublicIp $ip)) { return "the target is a private, loopback or reserved address; blocking internal addresses is never automated" }
      $r = $script:Iocs[(Get-IocKey $(if ((Get-IpFamily $ip) -eq 6) { "ipv6" } else { "ipv4" }) $ip)]; if ($r -and $r["status"] -eq "allowlisted") { return "the address is on your allowlist" }
    }
    "block_domain" { $i = ConvertTo-Indicator $Target; if (-not $i -or $i.type -ne "domain") { return "the target is not a domain name" }; $r = $script:Iocs[(Get-IocKey "domain" $i.value)]; if ($r -and $r["status"] -eq "allowlisted") { return "the domain is on your allowlist" } }
    "disable_account" { if ($Target -notmatch '^[A-Za-z0-9._@\\\-]{1,64}$') { return "the target is not a valid account name" } }
    "isolate_host" { if ($Target -notmatch '^[A-Za-z0-9._\-]{1,120}$') { return "the target is not a valid host name or address" } }
  }
  return $null
}

function Test-TriggerMatch($Pb, $Alert) {
  $t = $Pb["trigger"]; if (-not $t) { return $false }
  if ((Get-Items $t["ruleIds"]) -notcontains [string]$Alert["ruleId"]) { return $false }
  return ($script:SevRank[[string]$Alert["severity"]] -ge $script:SevRank[$(if ($t["minSeverity"]) { [string]$t["minSeverity"] } else { "low" })])
}

# --------------------------------------------------------------- notifications ---
function Send-SoarNotification([string]$Severity, [string]$Subject, [string]$Body, $Channels) {
  $s = Get-SoarSettings; $results = @(); $subject = (Clean-Text $Subject 150) -replace '[\r\n]', ' '
  $n = @{ at = (Get-NowIso); severity = $Severity; subject = $subject; body = (Clean-Text $Body 600) }; [void]$script:SoarNotifications.Add($n); $script:SoarDirty = $true; $results += "in-app: stored"
  if ($script:SevRank[$Severity] -lt $script:SevRank[$s.minSeverity]) { return ($results + "external channels skipped (below minimum severity $($s.minSeverity))") }
  foreach ($ch in $Channels) {
    try {
      if ($ch -eq "webhook" -and $s.webhookUrl) {
        Assert-FeedUrl $s.webhookUrl $false
        if ($script:NotifySender) { & $script:NotifySender "webhook" @{ url = $s.webhookUrl; text = "[$Severity] $subject`n$($n.body)" } } else {
          $resp = Invoke-ProviderHttp "soar-webhook" $s.webhookUrl @{ Accept = "*/*" } 10 "POST" (ConvertTo-JsonText @{ text = "[$Severity] $subject`n$($n.body)" })
          if ([int]$resp.status -lt 200 -or [int]$resp.status -ge 300) { throw "webhook answered HTTP $($resp.status)" } }
        $results += "webhook: sent"
      } elseif ($ch -eq "email" -and $s.smtp.host -and $s.smtp.to.Count -gt 0 -and $s.smtp.from) {
        if ($script:NotifySender) { & $script:NotifySender "email" @{ to = $s.smtp.to; subject = "[Cyber Suite] $subject"; body = $n.body } } else {
          $m = New-Object System.Net.Mail.MailMessage; $m.From = $s.smtp.from; foreach ($t in $s.smtp.to) { $m.To.Add($t) }; $m.Subject = "[Cyber Suite] $subject"; $m.Body = $n.body
          $c = New-Object System.Net.Mail.SmtpClient($s.smtp.host, $s.smtp.port); $c.EnableSsl = $s.smtp.ssl; $c.Timeout = 15000
          $pw = Get-SecretFromEnv "CYBERSUITE_SMTP_PASSWORD"; if ($s.smtp.user -and $pw) { Register-Secret $pw; $c.Credentials = New-Object System.Net.NetworkCredential($s.smtp.user, $pw) }
          try { $c.Send($m) } finally { $c.Dispose(); $m.Dispose() } }
        $results += "email: sent"
      }
    } catch { $results += "$ch FAILED: $(Clean-Text (Hide-Secrets $_.Exception.Message) 120)" }
  }
  return $results
}

# --------------------------------------------------------------------- engine ----
function New-RunStep([int]$Index, $Step) { return @{ index = $Index; action = [string]$Step["action"]; status = "pending"; detail = ""; at = $null } }

function Invoke-PlaybookRun($Pb, $Alert, [string]$By, $Run = $null, [int]$From = 0) {
  $new = ($null -eq $Run)
  if ($new) {
    $Run = @{ id = (New-Id "RUN"); playbookId = $Pb["id"]; playbookName = $Pb["name"]; alertId = $Alert["id"]; triggeredBy = $By; startedAt = (Get-NowIso); finishedAt = $null; status = "running"; context = @{}; steps = @() }
    $i = 0; foreach ($st in (Get-Items $Pb["steps"])) { $Run["steps"] += (New-RunStep $i $st); $i++ }
    [void]$script:SoarRuns.Add($Run)
  }
  $steps = @(Get-Items $Pb["steps"]); $settings = Get-SoarSettings
  for ($i = $From; $i -lt $steps.Count; $i++) {
    $st = $steps[$i]; $rs = $Run["steps"][$i]; $rs["at"] = Get-NowIso; $act = [string]$st["action"]
    try {
      switch ($act) {
        "enrich_ioc" {
          $hits = @(); foreach ($k in @("source.ip", "destination.ip")) { $v = $Alert["entities"][$k]; if ($v) { $m = (Find-IocMatches ([string]$v)).matches; foreach ($x in $m) { $hits += "$($x['value']) ($($x['status']), confidence $($x['confidence']))" } } }
          $rs["status"] = "ok"; $rs["detail"] = $(if ($hits.Count) { "indicator matches: " + ($hits -join "; ") } else { "no matching indicators in the local store (this is not proof the address is safe)" })
          if ($Run["context"]["caseId"]) { $c = $script:Cases[[string]$Run["context"]["caseId"]]; if ($c) { Add-CaseTimeline $c "soar" "enrichment" $rs["detail"] } }
        }
        "create_case" {
          $existing = $null; foreach ($c in $script:Cases.Values) { if ((Get-Items $c["alerts"]) -contains [string]$Alert["id"]) { $existing = $c; break } }
          if ($existing) { $Run["context"]["caseId"] = $existing["id"]; $rs["status"] = "ok"; $rs["detail"] = "alert already has case $($existing['id'])" }
          else { $actor = @{ username = "soar"; role = "system" }; $c = New-Case $actor @{ title = "$($Alert['title'])"; description = "Opened by playbook $($Pb['id']) from alert $($Alert['id']). $($Alert['description'])"; severity = $Alert["severity"]; alertId = $Alert["id"]; category = "automated" }; $Run["context"]["caseId"] = $c["id"]; $rs["status"] = "ok"; $rs["detail"] = "opened $($c['id'])" }
        }
        "add_case_note" {
          if (-not $Run["context"]["caseId"]) { $rs["status"] = "skipped"; $rs["detail"] = "no case to add the note to" } else { Add-CaseTimeline $script:Cases[[string]$Run["context"]["caseId"]] "soar" "note" (Resolve-Template ([string]$st["text"]) $Alert $Run["context"]); Save-CasesIfDirty; $rs["status"] = "ok"; $rs["detail"] = "note added" }
        }
        "notify" {
          $r = Send-SoarNotification ([string]$Alert["severity"]) (Resolve-Template ([string]$st["text"]) $Alert $Run["context"]) (Resolve-Template ([string]$st["text"]) $Alert $Run["context"]) @("webhook", "email")
          $rs["status"] = $(if (($r -join " ") -match "FAILED") { "failed" } else { "ok" }); $rs["detail"] = ($r -join "; ")
        }
        default {
          if ($act -notin $script:SoarGatedSteps) { $rs["status"] = "failed"; $rs["detail"] = "unknown action"; break }
          if (-not $settings.responseEnabled) { $rs["status"] = "skipped"; $rs["detail"] = "response actions are switched off in SOAR settings; nothing was requested"; break }
          $target = Resolve-Template ([string]$st["target"]) $Alert $Run["context"]
          $bad = Test-ResponseTarget $act $target; if ($bad) { $rs["status"] = "skipped"; $rs["detail"] = "not requested: $bad"; break }
          if (@($script:SoarApprovals | Where-Object { $_["status"] -eq "pending" }).Count -ge 50) { $rs["status"] = "failed"; $rs["detail"] = "too many pending approvals; decide some first"; break }
          $ap = @{ id = (New-Id "APR"); runId = $Run["id"]; stepIndex = $i; action = $act; target = $target; reason = (Resolve-Template ([string]$st["reason"]) $Alert $Run["context"]); alertId = $Alert["id"]; requestedBy = $By
                   requestedAt = (Get-NowIso); expiresAt = [DateTime]::UtcNow.AddHours(24).ToString("o"); status = "pending"; rollback = $script:SoarRollback[$act]; executor = $settings.responseExecutor }
          [void]$script:SoarApprovals.Add($ap); $rs["status"] = "waiting"; $rs["detail"] = "waiting for approval $($ap.id): $act $target"
          $Run["status"] = "waiting_approval"; $script:SoarDirty = $true
          Write-Audit -Action "soar.approval.request" -Resource "$($ap.id) $act $target" -User $By -SourceIp "-" -Severity "warning" -Detail $ap.reason
          Send-SoarNotification ([string]$Alert["severity"]) "Approval needed: $act $target" "Playbook $($Pb['id']) asks to $act $target. Reason: $($ap.reason). Approve or reject it in Response workflows." @("webhook", "email") | Out-Null
          Save-SoarIfDirty; return $Run
        }
      }
    } catch { $rs["status"] = "failed"; $rs["detail"] = Clean-Text (Hide-Secrets $_.Exception.Message) 200 }
  }
  $failed = @($Run["steps"] | Where-Object { $_["status"] -eq "failed" }).Count
  $Run["status"] = if ($failed) { "completed_with_errors" } else { "completed" }; $Run["finishedAt"] = Get-NowIso; $script:SoarDirty = $true
  Write-Audit -Action "soar.run" -Resource "$($Run['id']) $($Pb['id']) $($Alert['id'])" -User $By -SourceIp "-" -Severity "notice" -Detail "status $($Run['status'])"
  Save-SoarIfDirty; Save-CasesIfDirty
  return $Run
}

# Called when a NEW alert is created. Runs only enabled playbooks; at most once per playbook per alert.
function Invoke-SoarOnAlert($Alert) {
  if (-not $script:SoarDir) { return }
  foreach ($pb in (Get-Playbooks)) {
    if (-not $pb["enabled"] -or -not (Test-TriggerMatch $pb $Alert)) { continue }
    if (@($script:SoarRuns | Where-Object { $_["playbookId"] -eq $pb["id"] -and $_["alertId"] -eq $Alert["id"] }).Count -gt 0) { continue }
    try { [void](Invoke-PlaybookRun $pb $Alert "system") } catch { Write-Log "WARN" "playbook $($pb['id']) failed: $($_.Exception.Message)" }
  }
}

function Invoke-ManualRun($Actor, [string]$PlaybookId, [string]$AlertId, [bool]$Preview) {
  $pb = @(Get-Playbooks | Where-Object { $_["id"] -eq $PlaybookId }) | Select-Object -First 1; if (-not $pb) { Throw-ApiError 404 "not_found" "No such playbook." }
  $a = Find-SiemAlert $AlertId; if (-not $a) { Throw-ApiError 404 "not_found" "No such alert." }
  if ($Preview) {
    $s = Get-SoarSettings; $plan = @(); $ctx = @{ caseId = "(new case)" }
    foreach ($st in (Get-Items $pb["steps"])) {
      $act = [string]$st["action"]; $line = @{ action = $act; auto = ($act -in $script:SoarAutoSteps) }
      if ($act -in $script:SoarGatedSteps) { $t = Resolve-Template ([string]$st["target"]) $a $ctx; $bad = Test-ResponseTarget $act $t
        $line["target"] = $t; $line["wouldRun"] = ($s.responseEnabled -and -not $bad); $line["note"] = $(if (-not $s.responseEnabled) { "response actions are switched off" } elseif ($bad) { "would be refused: $bad" } else { "would wait for approval; rollback: $($script:SoarRollback[$act])" })
        $line["payload"] = @{ action = $act; target = $t; reason = (Resolve-Template ([string]$st["reason"]) $a $ctx); rollback = $script:SoarRollback[$act]; executor = $s.responseExecutor } }
      elseif ($st["text"]) { $line["text"] = Resolve-Template ([string]$st["text"]) $a $ctx }
      $plan += $line
    }
    return @{ playbook = $pb["id"]; alert = $AlertId; steps = $plan }
  }
  return (Invoke-PlaybookRun $pb $a ([string]$Actor.username))
}

function Set-ApprovalDecision($Actor, [string]$Id, [string]$Decision, [string]$Note) {
  $ap = @($script:SoarApprovals | Where-Object { $_["id"] -eq $Id }) | Select-Object -First 1; if (-not $ap) { Throw-ApiError 404 "not_found" "No such approval." }
  if ($ap["status"] -ne "pending") { Throw-ApiError 409 "already_decided" "This approval is already $($ap['status'])." }
  if ($Decision -notin @("approve", "reject")) { Throw-ApiError 400 "invalid_field" "Decision must be approve or reject." }
  if ([string]$ap["requestedBy"] -eq [string]$Actor.username) { Write-Audit -Action "soar.approval.decide" -Resource ([string]$Id) -Result "denied" -Severity "warning" -Detail "requester tried to decide their own request"; Throw-ApiError 403 "self_approval" "You cannot decide a request you made. Another approver must do it." }
  $exp = ConvertTo-SiemTime $ap["expiresAt"]; if ($exp -and $exp -lt [DateTime]::UtcNow) { $ap["status"] = "expired"; $script:SoarDirty = $true; Save-SoarIfDirty; Throw-ApiError 409 "expired" "This approval expired. Run the playbook again if it is still needed." }
  $n = Clean-Text $Note 300; if ($Decision -eq "reject" -and $n.Length -lt 5) { Throw-ApiError 400 "note_required" "Say why you are rejecting it." }
  $ap["status"] = $(if ($Decision -eq "approve") { "approved" } else { "rejected" }); $ap["decidedBy"] = $Actor.username; $ap["decidedAt"] = Get-NowIso; $ap["decisionNote"] = $n
  $run = @($script:SoarRuns | Where-Object { $_["id"] -eq $ap["runId"] }) | Select-Object -First 1; $rs = if ($run) { $run["steps"][[int]$ap["stepIndex"]] } else { $null }
  if ($Decision -eq "approve") {
    $s = Get-SoarSettings
    if (-not $s.responseEnabled) { $ap["status"] = "rejected"; $ap["decisionNote"] = "response actions were switched off before execution"; if ($rs) { $rs["status"] = "skipped"; $rs["detail"] = $ap["decisionNote"] } }
    elseif ($s.responseExecutor -eq "webhook") {
      $payload = @{ action = $ap["action"]; target = $ap["target"]; reason = $ap["reason"]; requestedBy = $ap["requestedBy"]; approvedBy = $Actor.username; approvalId = $ap["id"]; rollback = $ap["rollback"] }
      try {
        Assert-FeedUrl $s.responseWebhookUrl $false
        if ($script:NotifySender) { & $script:NotifySender "response" @{ url = $s.responseWebhookUrl; payload = $payload } } else { $resp = Invoke-ProviderHttp "soar-response" $s.responseWebhookUrl @{ Accept = "*/*" } 15 "POST" (ConvertTo-JsonText $payload); if ([int]$resp.status -lt 200 -or [int]$resp.status -ge 300) { throw "response webhook answered HTTP $($resp.status)" } }
        $ap["executedAt"] = Get-NowIso; $ap["result"] = "sent to the response webhook"; if ($rs) { $rs["status"] = "ok"; $rs["detail"] = "approved by $($Actor.username); sent to your response webhook" }
      } catch { $ap["result"] = "webhook FAILED: $(Clean-Text (Hide-Secrets $_.Exception.Message) 120)"; if ($rs) { $rs["status"] = "failed"; $rs["detail"] = $ap["result"] } }
    } else { if ($rs) { $rs["status"] = "ok"; $rs["detail"] = "approved by $($Actor.username); a person must carry it out, then confirm" }; $ap["result"] = "waiting for a person to carry it out and confirm" }
  } elseif ($rs) { $rs["status"] = "skipped"; $rs["detail"] = "rejected by $($Actor.username): $n" }
  $script:SoarDirty = $true
  Write-Audit -Action "soar.approval.decide" -Resource "$Id $($ap['action']) $($ap['target'])" -Severity "warning" -Detail "$($ap['status']) by $($Actor.username); $($ap['result'])"
  if ($run) { $pb = @(Get-Playbooks | Where-Object { $_["id"] -eq $run["playbookId"] }) | Select-Object -First 1; $al = Find-SiemAlert ([string]$run["alertId"]); if ($pb -and $al) { [void](Invoke-PlaybookRun $pb $al ([string]$run["triggeredBy"]) $run ([int]$ap["stepIndex"] + 1)) } }
  Save-SoarIfDirty; return $ap
}

function Confirm-ApprovalExecuted($Actor, [string]$Id, [string]$Note) {
  $ap = @($script:SoarApprovals | Where-Object { $_["id"] -eq $Id }) | Select-Object -First 1; if (-not $ap) { Throw-ApiError 404 "not_found" "No such approval." }
  if ($ap["status"] -ne "approved" -or $ap["executedAt"]) { Throw-ApiError 409 "not_confirmable" "Only an approved, not yet carried-out action can be confirmed." }
  $ap["executedAt"] = Get-NowIso; $ap["result"] = "carried out by $($Actor.username): $(Clean-Text $Note 200)"; $script:SoarDirty = $true; Save-SoarIfDirty
  Write-Audit -Action "soar.approval.executed" -Resource "$Id $($ap['action']) $($ap['target'])" -Severity "warning" -Detail $ap["result"]
  return $ap
}

function Invoke-SoarMaintenance {
  $now = [DateTime]::UtcNow; $n = 0
  foreach ($ap in $script:SoarApprovals) {
    if ($ap["status"] -ne "pending") { continue }
    $e = ConvertTo-SiemTime $ap["expiresAt"]
    if ($e -and $e -lt $now) {
      $ap["status"] = "expired"; $n++; $run = @($script:SoarRuns | Where-Object { $_["id"] -eq $ap["runId"] }) | Select-Object -First 1
      if ($run) { $run["steps"][[int]$ap["stepIndex"]]["status"] = "skipped"; $run["steps"][[int]$ap["stepIndex"]]["detail"] = "approval expired after 24 hours; nothing was done"; $run["status"] = "completed_with_errors"; $run["finishedAt"] = Get-NowIso }
      Write-Audit -Action "soar.approval.expired" -Resource "$($ap['id']) $($ap['action']) $($ap['target'])" -User "system" -SourceIp "-" -Severity "notice"
    }
  }
  if ($n -gt 0) { $script:SoarDirty = $true; Save-SoarIfDirty }
  return $n
}

$script:LastPlatformMaintenance = [DateTime]::MinValue
function Invoke-PlatformIdle {
  $now = [DateTime]::UtcNow
  if (($now - $script:LastPlatformMaintenance).TotalMinutes -lt 5) { return }
  $script:LastPlatformMaintenance = $now
  try { [void](Invoke-SoarMaintenance) } catch { Write-Log "WARN" "soar maintenance: $($_.Exception.Message)" }
  try { [void](Invoke-VulnMaintenance) } catch { Write-Log "WARN" "vuln maintenance: $($_.Exception.Message)" }
}
