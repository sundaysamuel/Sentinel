# ==============================================================================
# 82-siem-routes.ps1  -  SIEM API routes
#   * POST /api/siem/ingest is authenticated by a per-source bearer token, not a browser session
#     (no cookie, so no CSRF); it is dispatched from Invoke-RequestHandler before the session gate.
#   * all other routes are session routes and go through the permission table below.
# ==============================================================================

$script:ExtraRoutePermissions["GET /api/siem/summary"]          = "siem.read"
$script:ExtraRoutePermissions["GET /api/siem/events"]           = "siem.read"
$script:ExtraRoutePermissions["GET /api/siem/alerts"]           = "alert.read"
$script:ExtraRoutePermissions["POST /api/siem/alerts/update"]   = "alert.triage"
$script:ExtraRoutePermissions["GET /api/siem/rules"]            = "rule.read"
$script:ExtraRoutePermissions["POST /api/siem/rules/toggle"]    = "rule.manage"
$script:ExtraRoutePermissions["GET /api/siem/sources"]          = "siem.manage"
$script:ExtraRoutePermissions["POST /api/siem/sources"]         = "siem.manage"
$script:ExtraRoutePermissions["POST /api/siem/sources/revoke"]  = "siem.manage"

function Get-BearerToken($Request) {
  $h = [string]$Request.headers["authorization"]
  if ($h -match '^Bearer\s+(\S{10,200})$') { return $Matches[1] }
  return ""
}

# Called for POST /api/siem/ingest before any session check.
function Invoke-SiemIngestRoute($Request, [string]$Ip) {
  $src = Find-SiemSourceByToken (Get-BearerToken $Request)
  if (-not $src) {
    Write-Audit -Action "siem.ingest.denied" -Resource "ingest" -SourceIp $Ip -Result "denied" -Severity "warning" -Detail "missing, wrong or revoked token"
    Throw-ApiError 401 "unauthenticated" "A valid log-source token is required."
  }
  $script:CurrentUser = "siem:" + [string]$src["name"]
  Assert-SourceBudget $src
  $b = Read-JsonBody $Request
  $format = Get-BodyString $b "format" 12
  if ($format -and $format -ne [string]$src["format"]) { Throw-ApiError 400 "format_mismatch" "This token is registered for $($src['format']) events." }
  if ($null -eq $b["events"]) { Throw-ApiError 400 "no_events" "Send {""events"": [...]}." }
  $r = Invoke-SiemIngest $src $b["events"]
  return (New-JsonResponse $r $(if ($r.accepted -eq 0) { 422 } else { 202 }))
}

function Invoke-SiemRoute($Request, $Session) {
  $q = $Request.query
  switch ("$($Request.method) $($Request.path)") {
    "GET /api/siem/summary" { return (New-JsonResponse (Get-SiemSummary)) }
    "GET /api/siem/events" {
      $f = @{ Q = ([string]$q["q"]).Trim(); Category = [string]$q["category"]; Outcome = [string]$q["outcome"]; SourceIp = [string]$q["sourceIp"]
              User = [string]$q["user"]; Host = [string]$q["host"]; Source = [string]$q["source"]; From = [string]$q["from"]; To = [string]$q["to"] }
      if ($f.Q.Length -gt 100) { Throw-ApiError 400 "invalid_query" "Search text is too long." }
      if ($f.SourceIp -and -not (ConvertTo-CanonicalIp $f.SourceIp)) { Throw-ApiError 400 "invalid_ip" "That is not a valid IP address." }
      if ($f.SourceIp) { $f.SourceIp = ConvertTo-CanonicalIp $f.SourceIp }
      $r = Search-SiemEvents $f (Get-QueryInt $Request "limit" 100 1 500) (Get-QueryInt $Request "offset" 0 0 100000) ([string]$q["archive"] -eq "1")
      return (New-JsonResponse $r)
    }
    "GET /api/siem/alerts" {
      $status = [string]$q["status"]; $sev = [string]$q["severity"]
      $rows = @(Get-SiemAlertList | Where-Object { (-not $status -or $_["status"] -eq $status) -and (-not $sev -or $_["severity"] -eq $sev) } | Sort-Object { $_["lastSeen"] } -Descending | Select-Object -First (Get-QueryInt $Request "limit" 200 1 500))
      return (New-JsonResponse @{ alerts = $rows; statuses = $script:AlertStatuses })
    }
    "POST /api/siem/alerts/update" {
      $b = Read-JsonBody $Request
      $assignee = if ($b.ContainsKey("assignee")) { Get-BodyString $b "assignee" 80 } else { $null }
      $a = Update-SiemAlert $Session (Get-BodyString $b "id" 40) (Get-BodyString $b "status" 20) $assignee (Get-BodyString $b "note" 500) (Test-Permission ([string]$Session.role) "alert.manage")
      return (New-JsonResponse @{ alert = $a })
    }
    "GET /api/siem/rules" {
      $rows = @(Get-SiemRules | ForEach-Object { $_ })
      return (New-JsonResponse @{ rules = $rows })
    }
    "POST /api/siem/rules/toggle" {
      $b = Read-JsonBody $Request
      if ($b["enabled"] -isnot [bool]) { Throw-ApiError 400 "invalid_field" "Field 'enabled' must be true or false." }
      $r = Set-SiemRuleEnabled (Get-BodyString $b "id" 40) ([bool]$b["enabled"])
      return (New-JsonResponse @{ rule = $r })
    }
    "GET /api/siem/sources" { $v = Get-SiemSourceViews; return (New-JsonResponse @{ sources = $v }) }
    "POST /api/siem/sources" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse (New-SiemSource (Get-BodyString $b "name" 80) (Get-BodyString $b "format" 12)) 201)
    }
    "POST /api/siem/sources/revoke" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse @{ source = (Revoke-SiemSource (Get-BodyString $b "id" 40)) })
    }
  }
  return $null
}
