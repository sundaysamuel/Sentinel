# ==============================================================================
# 86-soar-routes.ps1  -  response workflow API (playbooks, runs, approvals, notifications, settings)
# ==============================================================================
$script:ExtraRoutePermissions["GET /api/soar/playbooks"]          = "soar.read"
$script:ExtraRoutePermissions["GET /api/soar/runs"]               = "soar.read"
$script:ExtraRoutePermissions["GET /api/soar/approvals"]          = "soar.read"
$script:ExtraRoutePermissions["GET /api/soar/notifications"]      = "soar.read"
$script:ExtraRoutePermissions["POST /api/soar/preview"]           = "soar.read"
$script:ExtraRoutePermissions["GET /api/soar/settings"]           = "soar.manage"
$script:ExtraRoutePermissions["POST /api/soar/settings"]          = "soar.manage"
$script:ExtraRoutePermissions["POST /api/soar/test-notify"]       = "soar.manage"
$script:ExtraRoutePermissions["POST /api/soar/playbooks/toggle"]  = "soar.manage"
$script:ExtraRoutePermissions["POST /api/soar/run"]               = "soar.run"
$script:ExtraRoutePermissions["POST /api/soar/approvals/confirm"] = "soar.run"
$script:ExtraRoutePermissions["POST /api/soar/approvals/decide"]  = "soar.approve"

function Invoke-SoarRoute($Request, $Session) {
  $q = $Request.query
  switch ("$($Request.method) $($Request.path)") {
    "GET /api/soar/playbooks" { $s = Get-SoarSettings; return (New-JsonResponse @{ playbooks = @(Get-Playbooks); responseEnabled = $s.responseEnabled; responseExecutor = $s.responseExecutor }) }
    "GET /api/soar/runs" { return (New-JsonResponse @{ runs = @($script:SoarRuns.ToArray() | Sort-Object { $_["startedAt"] } -Descending | Select-Object -First (Get-QueryInt $Request "limit" 50 1 200)) }) }
    "GET /api/soar/approvals" {
      $st = [string]$q["status"]
      return (New-JsonResponse @{ approvals = @($script:SoarApprovals.ToArray() | Where-Object { -not $st -or $_["status"] -eq $st } | Sort-Object { $_["requestedAt"] } -Descending | Select-Object -First 100); me = $Session.username })
    }
    "GET /api/soar/notifications" { return (New-JsonResponse @{ notifications = @($script:SoarNotifications.ToArray() | Sort-Object { $_["at"] } -Descending | Select-Object -First 100) }) }
    "GET /api/soar/settings" { return (New-JsonResponse (Get-SoarSettingsView)) }
    "POST /api/soar/settings" { $b = Read-JsonBody $Request; return (New-JsonResponse (Set-SoarSettings $Session $b)) }
    "POST /api/soar/test-notify" {
      Assert-RateLimit $Session 5 "soar-test"
      $r = Send-SoarNotification "critical" "Test notification" "This is a test from Cyber Suite SOAR settings." @("webhook", "email"); Save-SoarIfDirty
      Write-Audit -Action "soar.test" -Resource "notification test" -Severity "notice" -Detail ($r -join "; ")
      return (New-JsonResponse @{ results = @($r) })
    }
    "POST /api/soar/playbooks/toggle" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ playbook = (Set-PlaybookEnabled $Session (Get-BodyString $b "id" 20) ($b["enabled"] -eq $true)) }) }
    "POST /api/soar/preview" { $b = Read-JsonBody $Request; return (New-JsonResponse (Invoke-ManualRun $Session (Get-BodyString $b "playbookId" 20) (Get-BodyString $b "alertId" 40) $true)) }
    "POST /api/soar/run" { Assert-RateLimit $Session 20 "soar-run"; $b = Read-JsonBody $Request; return (New-JsonResponse @{ run = (Invoke-ManualRun $Session (Get-BodyString $b "playbookId" 20) (Get-BodyString $b "alertId" 40) $false) }) }
    "POST /api/soar/approvals/decide" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ approval = (Set-ApprovalDecision $Session (Get-BodyString $b "id" 30) (Get-BodyString $b "decision" 10) (Get-BodyString $b "note" 300)) }) }
    "POST /api/soar/approvals/confirm" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ approval = (Confirm-ApprovalExecuted $Session (Get-BodyString $b "id" 30) (Get-BodyString $b "note" 200)) }) }
  }
  return $null
}
