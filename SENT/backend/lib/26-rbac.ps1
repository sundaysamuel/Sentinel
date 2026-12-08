# ==============================================================================
# 26-rbac.ps1  -  roles, permissions and the route -> permission table
#
# Every API route must have an entry in Get-RoutePermission. A route with no
# entry is never reachable (deny by default). Permissions are checked on every
# request against the user's CURRENT role, so a role change or a disabled
# account takes effect immediately, not at next login.
# ==============================================================================

$script:Roles = [ordered]@{
  super_admin = @{ label = "Super Administrator"; permissions = @("*") }
  soc_manager = @{ label = "SOC Manager"; permissions = @(
    "dashboard.read", "investigation.read", "investigation.run", "cve.read", "intel.read", "watch.read", "watch.refresh",
    "report.read", "report.create", "scan.active", "users.read", "users.manage", "audit.read",
    "siem.read", "siem.manage", "alert.read", "alert.triage", "alert.manage", "rule.read", "rule.manage", "scope.manage", "ioc.read", "ioc.write", "feed.manage", "asset.read", "asset.write", "vuln.read", "vuln.write", "vuln.accept", "case.read", "case.write", "case.close", "evidence.read", "evidence.write", "soar.read", "soar.manage", "soar.run", "soar.approve", "hunt.read", "hunt.write") }
  soc_l1 = @{ label = "SOC Level 1 Analyst"; permissions = @(
    "dashboard.read", "investigation.read", "investigation.run", "cve.read", "intel.read", "watch.read",
    "report.read", "report.create", "siem.read", "alert.read", "alert.triage", "rule.read", "ioc.read", "asset.read", "vuln.read", "case.read", "case.write", "evidence.write", "soar.read", "hunt.read") }
  soc_l2 = @{ label = "SOC Level 2 Analyst"; permissions = @(
    "dashboard.read", "investigation.read", "investigation.run", "cve.read", "intel.read", "watch.read", "watch.refresh",
    "report.read", "report.create", "scan.active", "siem.read", "alert.read", "alert.triage", "alert.manage", "rule.read", "ioc.read", "ioc.write", "asset.read", "vuln.read", "vuln.write", "case.read", "case.write", "case.close", "evidence.read", "evidence.write", "soar.read", "soar.run", "hunt.read", "hunt.write") }
  soc_l3 = @{ label = "SOC Level 3 Analyst"; permissions = @(
    "dashboard.read", "investigation.read", "investigation.run", "cve.read", "intel.read", "watch.read", "watch.refresh",
    "report.read", "report.create", "scan.active", "siem.read", "alert.read", "alert.triage", "alert.manage", "rule.read", "rule.manage", "ioc.read", "ioc.write", "asset.read", "vuln.read", "vuln.write", "case.read", "case.write", "case.close", "evidence.read", "evidence.write", "soar.read", "soar.run", "soar.approve", "hunt.read", "hunt.write") }
  ti_analyst = @{ label = "Threat Intelligence Analyst"; permissions = @(
    "dashboard.read", "investigation.read", "investigation.run", "cve.read", "intel.read", "watch.read", "watch.refresh",
    "report.read", "report.create", "siem.read", "alert.read", "rule.read", "ioc.read", "ioc.write", "feed.manage", "asset.read", "vuln.read", "case.read", "case.write", "soar.read", "hunt.read", "hunt.write") }
  vuln_analyst = @{ label = "Vulnerability Analyst"; permissions = @(
    "dashboard.read", "investigation.read", "investigation.run", "cve.read", "intel.read", "watch.read",
    "report.read", "report.create", "scan.active", "ioc.read", "asset.read", "asset.write", "vuln.read", "vuln.write", "case.read") }
  auditor = @{ label = "Read-Only Auditor"; permissions = @(
    "dashboard.read", "investigation.read", "cve.read", "intel.read", "watch.read", "report.read",
    "users.read", "audit.read", "siem.read", "alert.read", "rule.read", "ioc.read", "asset.read", "vuln.read", "case.read", "evidence.read", "soar.read", "hunt.read") }
}

function Get-RoleNames { return ,@($script:Roles.Keys) }

function Assert-ValidRole([string]$Role) {
  if (-not $script:Roles.Contains($Role)) { Throw-ApiError 400 "invalid_role" "Role must be one of: $((Get-RoleNames) -join ', ')." }
  return $Role
}

function Get-RolePermissions([string]$Role) {
  if (-not $script:Roles.Contains($Role)) { return ,@() }
  return ,@($script:Roles[$Role].permissions)
}

function Test-Permission([string]$Role, [string]$Permission) {
  $p = Get-RolePermissions $Role
  return ($p -contains "*" -or $p -contains $Permission)
}

# "self" = any signed-in user (own account only). $null = route does not exist.
function Get-RoutePermission([string]$Method, [string]$Path) {
  $key = "$Method $Path"
  switch ($key) {
    "GET /api/health"            { return "dashboard.read" }
    "GET /api/dashboard"         { return "dashboard.read" }
    "GET /api/state"             { return "investigation.read" }
    "GET /api/investigations"    { return "investigation.read" }
    "POST /api/analyze"          { return "investigation.run" }
    "POST /api/scan"             { return "investigation.run" }
    "POST /api/active-scan"      { return "scan.active" }
    "GET /api/cve"               { return "cve.read" }
    "GET /api/feeds"             { return "intel.read" }
    "GET /api/watch"             { return "watch.read" }
    "GET /api/watch/summary"     { return "watch.read" }
    "GET /api/watch/brief"       { return "watch.read" }
    "POST /api/watch/read"       { return "watch.read" }
    "POST /api/watch/refresh"    { return "watch.refresh" }
    "GET /api/reports"           { return "report.read" }
    "POST /api/reports"          { return "report.create" }
    "POST /api/reset"            { return "system.reset" }
    "POST /api/change-password"  { return "self" }
    "POST /api/logout"           { return "self" }
    "GET /api/me"                { return "self" }
    "GET /api/sessions"          { return "self" }
    "POST /api/sessions/revoke"  { return "self" }
    "GET /api/login-history"     { return "self" }
    "POST /api/mfa/enroll"       { return "self" }
    "POST /api/mfa/confirm"      { return "self" }
    "POST /api/mfa/disable"      { return "self" }
    "GET /api/roles"             { return "users.read" }
    "GET /api/users"             { return "users.read" }
    "POST /api/users"            { return "users.manage" }
    "POST /api/users/update"     { return "users.manage" }
    "POST /api/users/reset-token" { return "users.manage" }
    "POST /api/users/reset-mfa"  { return "users.manage" }
    "POST /api/users/revoke-sessions" { return "users.manage" }
    "GET /api/audit"             { return "audit.read" }
    "GET /api/audit/verify"      { return "audit.read" }
    "GET /api/audit/export"      { return "audit.read" }
    "GET /api/scopes"            { return "scan.active" }
    "POST /api/scopes"           { return "scope.manage" }
  }
  if ($Method -eq "GET" -and $Path -match '^/api/reports/[A-Za-z0-9\-]+$') { return "report.read" }
  if ($script:ExtraRoutePermissions -and $script:ExtraRoutePermissions.ContainsKey($key)) { return $script:ExtraRoutePermissions[$key] }
  return $null
}
$script:ExtraRoutePermissions = @{}

function Assert-Permission($Session, [string]$Permission) {
  if ($Permission -eq "self") { return }
  if (-not (Test-Permission ([string]$Session.role) $Permission)) {
    Write-Audit -Action "authz.denied" -Resource $Permission -Result "denied" -Severity "warning"
    Throw-ApiError 403 "forbidden" "Your role does not allow this action."
  }
}
