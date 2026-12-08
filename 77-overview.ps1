# ==============================================================================
# 77-overview.ps1  -  one-page SOC overview (numbers only; every figure is counted from stored data)
# ==============================================================================
function Get-SocOverview {
  $siem = Get-SiemSummary; $cov = (Get-AttackCoverage).summary
  $sample = @(Get-SiemAlertList | Where-Object { $_["sample"] -and $_["status"] -in @("new", "investigating") }).Count
  $pending = @($script:SoarApprovals | Where-Object { $_["status"] -eq "pending" }).Count
  $s = Get-SoarSettings
  $unassigned = @(Get-SiemAlertList | Where-Object { $_["status"] -eq "new" -and -not $_["assignee"] }).Count
  return @{ generatedAt = (Get-NowIso)
           alerts = @{ open = $siem.alertsOpen; openBySeverity = $siem.openBySeverity; unassignedNew = $unassigned; openSampleAlerts = $sample; eventsLast24h = $siem.eventsLast24h; sourcesActive = $siem.sources.active; sourcesSendingLast15m = $siem.sources.sendingLast15m }
           cases = (Get-CaseMetrics); vulnerabilities = (Get-VulnSummary); indicators = (Get-IocStats)
           response = @{ responseActionsEnabled = $s.responseEnabled; executor = $s.responseExecutor; playbooksEnabled = @(Get-Playbooks | Where-Object { $_["enabled"] }).Count; pendingApprovals = $pending; runs = $script:SoarRuns.Count }
           detection = @{ rulesEnabled = $siem.rules.enabled; rulesTotal = $siem.rules.total; attackTechniquesCovered = $cov.covered; attackTechniquesInSubset = $cov.curatedTechniques }
           notes = @("Every figure is counted from this installation's own stored data.", "Alert counts include sample alerts when sample events were sent; they are tagged 'sample' in the alert list.", "ATT&CK numbers refer to a curated subset of the matrix, not the whole of it.") }
}

function ConvertTo-SocOverviewHtml {
  $o = Get-SocOverview; $e = { param($x) [System.Net.WebUtility]::HtmlEncode([string]$x) }
  $kv = { param($pairs) ($pairs | ForEach-Object { "<tr><th>$(& $e $_[0])</th><td>$(& $e $_[1])</td></tr>" }) -join "" }
  $a = $o.alerts; $c = $o.cases; $v = $o.vulnerabilities; $i = $o.indicators; $r = $o.response; $d = $o.detection
  $sev = (@("critical", "high", "medium", "low") | ForEach-Object { "$_ $([int]$a.openBySeverity[$_])" }) -join ", "
  $body = "<h2>Alerts</h2><table>" + (& $kv @(@("Open alerts", $a.open), @("Open by severity", $sev), @("New and unassigned", $a.unassignedNew), @("Events in the last 24 hours", $a.eventsLast24h), @("Log sources active / sending in last 15 min", "$($a.sourcesActive) / $($a.sourcesSendingLast15m)"))) + "</table>"
  $body += "<h2>Cases</h2><table>" + (& $kv @(@("Total / open", "$($c.total) / $($c.open)"), @("Mean hours to resolve", $(if ($null -ne $c.meanHoursToResolve) { $c.meanHoursToResolve } else { "not enough data" })), @("Mean minutes alert to case", $(if ($null -ne $c.meanMinutesAlertToCase) { $c.meanMinutesAlertToCase } else { "not enough data" })))) + "</table>"
  $body += "<h2>Vulnerabilities</h2><table>" + (& $kv @(@("Assets / findings", "$($v.assets) / $($v.findings)"), @("Open P1 / P2 / P3 / P4", "$($v.openByPriority.P1) / $($v.openByPriority.P2) / $($v.openByPriority.P3) / $($v.openByPriority.P4)"), @("Overdue", $v.overdue), @("Open and known-exploited (KEV)", $v.openKev), @("Mean days to fix", $(if ($null -ne $v.meanDaysToFix) { $v.meanDaysToFix } else { "not enough data" })))) + "</table>"
  $body += "<h2>Threat intelligence</h2><table>" + (& $kv @(@("Indicators", $i.total), @("Added in the last 24 hours", $i.addedLast24h), @("Expiring within 7 days", $i.expiringIn7Days), @("Sightings", $i.totalSightings))) + "</table>"
  $body += "<h2>Response workflows</h2><table>" + (& $kv @(@("Response actions", $(if ($r.responseActionsEnabled) { "ENABLED ($($r.executor) mode)" } else { "off" })), @("Playbooks enabled", $r.playbooksEnabled), @("Approvals waiting", $r.pendingApprovals), @("Runs recorded", $r.runs))) + "</table>"
  $body += "<h2>Detection</h2><table>" + (& $kv @(@("Rules enabled / total", "$($d.rulesEnabled) / $($d.rulesTotal)"), @("ATT&CK techniques with an enabled rule (curated subset)", "$($d.attackTechniquesCovered) of $($d.attackTechniquesInSubset)"))) + "</table>"
  $notes = ($o.notes | ForEach-Object { "<li>$(& $e $_)</li>" }) -join ""
  return "<!doctype html><html lang=""en""><head><meta charset=""utf-8""><title>SOC overview</title><style>body{font-family:Arial,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;color:#111}table{border-collapse:collapse;width:100%;margin-bottom:12px}th,td{border:1px solid #bbb;padding:6px 8px;text-align:left;font-size:14px}th{width:48%;background:#f3f3f3}h2{margin-top:20px}.m{color:#555;font-size:13px}</style></head><body><h1>SOC overview</h1><p class=""m"">Generated $(& $e (Format-LocalTime $o.generatedAt)) by Cyber Suite. Counted from stored data; not an assurance of security.</p>$body<h2>Notes</h2><ul>$notes</ul></body></html>"
}
