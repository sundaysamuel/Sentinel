# ==============================================================================
# 81-admin-routes.ps1  -  account, session, MFA and audit API routes
# Called by Invoke-RequestHandler AFTER authentication, CSRF and permission checks.
# Returns $null when the route is not one of these (the caller then tries the others).
# ==============================================================================

function Get-QueryInt($Request, [string]$Name, [int]$Default, [int]$Min, [int]$Max) {
  $n = 0
  if ([int]::TryParse([string]$Request.query[$Name], [ref]$n) -and $n -ge $Min -and $n -le $Max) { return $n }
  return $Default
}

function Get-AuditQuery($Request) {
  $q = $Request.query
  return @{ User = ([string]$q["user"]); Action = ([string]$q["action"]); Result = ([string]$q["result"]); Severity = ([string]$q["severity"])
            From = ([string]$q["from"]); To = ([string]$q["to"]); Limit = (Get-QueryInt $Request "limit" 100 1 500); Offset = (Get-QueryInt $Request "offset" 0 0 100000) }
}

function Invoke-AdminRoute($Request, $Session) {
  $method = $Request.method; $path = $Request.path
  switch ("$method $path") {
    "GET /api/me" { return (New-JsonResponse (Get-MeView $Session)) }
    "POST /api/change-password" {
      Assert-RateLimit $Session 10 "pwchange"
      $b = Read-JsonBody $Request
      Set-Password $Session (Get-BodyString $b "current" 200) (Get-BodyString $b "new" 200)
      return (New-JsonResponse @{ ok = $true })
    }
    "POST /api/logout" {
      Remove-Session $Request
      Write-Audit -Action "auth.logout" -Resource ([string]$Session.username) -Detail "session $($Session.id)"
      return (New-JsonResponse @{ ok = $true } 200 @{ "Set-Cookie" = (New-ClearCookie) })
    }
    "GET /api/sessions" { return (New-JsonResponse @{ sessions = (Get-SessionViews ([string]$Session.userId) ([string]$Session.token)) }) }
    "POST /api/sessions/revoke" {
      $b = Read-JsonBody $Request
      [void](Revoke-SessionById $Session (Get-BodyString $b "id" 40))
      return (New-JsonResponse @{ ok = $true })
    }
    "GET /api/login-history" {
      $ev = Get-AuditEvents -User ([string]$Session.username) -Action "auth." -Limit 50
      return (New-JsonResponse @{ events = $ev })
    }
    "POST /api/mfa/enroll" { return (New-JsonResponse (Start-MfaEnrollment $Session)) }
    "POST /api/mfa/confirm" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse (Confirm-MfaEnrollment $Session (Get-BodyString $b "code" 20)))
    }
    "POST /api/mfa/disable" {
      Assert-RateLimit $Session 10 "pwchange"
      $b = Read-JsonBody $Request
      Disable-Mfa $Session (Get-BodyString $b "password" 200)
      return (New-JsonResponse @{ ok = $true })
    }
    "GET /api/roles" {
      $roles = foreach ($k in $script:Roles.Keys) { @{ id = $k; label = $script:Roles[$k].label; permissions = $script:Roles[$k].permissions } }
      return (New-JsonResponse @{ roles = @($roles) })
    }
    "GET /api/users" { return (New-JsonResponse @{ users = (Get-UserViews) }) }
    "POST /api/users" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse (New-UserAccount $Session (Get-BodyString $b "username" 40) (Get-BodyString $b "role" 30)))
    }
    "POST /api/users/update" {
      $b = Read-JsonBody $Request
      $role = if ($b.Contains("role")) { Get-BodyString $b "role" 30 } else { $null }
      $dis = if ($b.Contains("disabled")) { [bool]$b["disabled"] } else { $null }
      return (New-JsonResponse @{ user = (Update-UserAccount $Session (Get-BodyString $b "id" 40) $role $dis) })
    }
    "POST /api/users/reset-token" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse (New-PasswordResetToken $Session (Get-BodyString $b "id" 40)))
    }
    "POST /api/users/reset-mfa" {
      $b = Read-JsonBody $Request
      Reset-UserMfa $Session (Get-BodyString $b "id" 40)
      return (New-JsonResponse @{ ok = $true })
    }
    "POST /api/users/revoke-sessions" {
      $b = Read-JsonBody $Request
      $u = Find-UserById (Get-BodyString $b "id" 40)
      if (-not $u) { Throw-ApiError 404 "not_found" "No such user." }
      Assert-CanManageRole $Session ([string]$u["role"])
      $n = Remove-UserSessions ([string]$u["id"])
      Write-Audit -Action "auth.session.revoke_all" -Resource ([string]$u["username"]) -Severity "warning" -Detail "$n session(s) ended by an administrator"
      return (New-JsonResponse @{ ok = $true; ended = $n })
    }
    "GET /api/scopes" { return (New-JsonResponse @{ scopes = (Get-ScanScopes); enforced = (Test-ScopeEnforced) }) }
    "POST /api/scopes" {
      $b = Read-JsonBody $Request
      Set-ScanScopes $b["scopes"]
      return (New-JsonResponse @{ scopes = (Get-ScanScopes); enforced = (Test-ScopeEnforced) })
    }
    "GET /api/audit" {
      $q = Get-AuditQuery $Request
      $ev = Get-AuditEvents -User $q.User -Action $q.Action -Result $q.Result -Severity $q.Severity -From $q.From -To $q.To -Limit $q.Limit -Offset $q.Offset
      return (New-JsonResponse @{ events = $ev; limit = $q.Limit; offset = $q.Offset })
    }
    "GET /api/audit/verify" {
      $r = Test-AuditChain
      Write-Audit -Action "audit.verify" -Resource "audit log" -Result $(if ($r.ok) { "success" } else { "failure" }) -Severity $(if ($r.ok) { "info" } else { "critical" }) -Detail "$($r.records) record(s) checked"
      return (New-JsonResponse $r)
    }
    "GET /api/audit/export" {
      $q = Get-AuditQuery $Request
      $ev = Get-AuditEvents -User $q.User -Action $q.Action -Result $q.Result -Severity $q.Severity -From $q.From -To $q.To -Limit 50000 -Offset 0
      Write-Audit -Action "audit.export" -Resource "audit log" -Severity "notice" -Detail "$(@($ev).Count) record(s)"
      $fmt = if ([string]$Request.query["format"] -eq "json") { "json" } else { "csv" }
      $body = if ($fmt -eq "json") { ConvertTo-JsonText @{ events = $ev } 6 } else { ConvertTo-AuditCsv $ev }
      $ct = if ($fmt -eq "json") { "application/json; charset=utf-8" } else { "text/csv; charset=utf-8" }
      return (New-Response -Status 200 -ContentType $ct -Body $body -Headers @{ "Content-Disposition" = "attachment; filename=`"audit-export.$fmt`"" } -NoStore $true)
    }
  }
  return $null
}
