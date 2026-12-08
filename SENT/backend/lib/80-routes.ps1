# ==============================================================================
# 80-routes.ps1  -  request routing, authentication gate, API handlers, static files
# ==============================================================================

$script:WebRoot = $null
$script:PublicFiles = @("/login.html", "/styles.css", "/js/core.js", "/js/login.js")
$script:ContentTypes = @{
  ".html" = "text/html; charset=utf-8"; ".css" = "text/css; charset=utf-8"; ".js" = "text/javascript; charset=utf-8"
  ".json" = "application/json; charset=utf-8"; ".geojson" = "application/geo+json; charset=utf-8"; ".png" = "image/png"; ".svg" = "image/svg+xml"; ".ico" = "image/x-icon"
  ".txt" = "text/plain; charset=utf-8"
}

# ----------------------------------------------------------------- helpers ----
function Read-JsonBody($Request) {
  if ([string]::IsNullOrWhiteSpace($Request.body)) { return @{} }
  $ct = [string]$Request.headers["content-type"]
  if ($ct -notlike "application/json*") { Throw-ApiError 415 "unsupported_media_type" "Send the body as application/json." }
  try { $data = ConvertFrom-JsonText $Request.body }
  catch { Throw-ApiError 400 "invalid_json" "The request body is not valid JSON." }
  if ($data -isnot [System.Collections.IDictionary]) { Throw-ApiError 400 "invalid_json" "The request body must be a JSON object." }
  return $data
}

function Get-BodyString($Body, [string]$Name, [int]$Max = 200) {
  $v = $Body[$Name]
  if ($null -eq $v) { return "" }
  if ($v -isnot [string]) { Throw-ApiError 400 "invalid_field" "Field '$Name' must be text." }
  if ($v.Length -gt $Max) { Throw-ApiError 400 "invalid_field" "Field '$Name' is too long." }
  return $v
}

function Test-KeyConfigured { return [bool](Get-AbuseKey) }

# -------------------------------------------------------------- dashboard -----
function Get-DashboardSummary($Session = $null) {
  $all = Get-Investigations
  $sev = @{ critical = 0; high = 0; medium = 0; low = 0; unknown = 0 }
  $types = @{ reputation = 0; exposure = 0; active = 0 }
  $ips = @{}
  foreach ($i in $all) {
    $s = [string]$i["severity"]; if ($sev.ContainsKey($s)) { $sev[$s]++ } else { $sev["unknown"]++ }
    $t = [string]$i["type"]; if ($types.ContainsKey($t)) { $types[$t]++ }
    $ips[[string]$i["ip"]] = $true
  }
  $recent = @($all | Select-Object -First 8 | ForEach-Object {
    @{ id = $_["id"]; type = $_["type"]; ip = $_["ip"]; severity = $_["severity"]; score = $_["score"]; confidence = $_["confidence"]; priority = $_["priority"]; createdAt = $_["createdAt"]; legacy = [bool]$_["legacy"] } })
  $high = @($all | Where-Object { $_["severity"] -in @("critical", "high") } | Select-Object -First 8 | ForEach-Object {
    @{ id = $_["id"]; type = $_["type"]; ip = $_["ip"]; severity = $_["severity"]; score = $_["score"]; confidence = $_["confidence"]; priority = $_["priority"]; createdAt = $_["createdAt"] } })

  # vulnerability totals use only the LATEST exposure result per address
  $seen = @{}; $cves = 0; $kev = 0; $ports = 0; $exposed = 0
  foreach ($i in $all) {
    if ($i["type"] -ne "exposure" -or $seen.ContainsKey($i["ip"]) -or $i["legacy"]) { continue }
    $seen[$i["ip"]] = $true
    $r = $i["result"]
    $v = ConvertTo-Array $r["vulnerabilities"]; $cves += $v.Count
    $kev += @($v | Where-Object { $_["kev"] }).Count
    $p = ConvertTo-Array $r["openPorts"]; $ports += $p.Count
    if ($p.Count -gt 0) { $exposed++ }
  }

  # activity per Nigerian day (UTC+1) for the last 7 days, split by kind of check
  $off = 1.0
  if ($script:Config -is [System.Collections.IDictionary] -and $null -ne $script:Config["utcOffsetHours"]) { $o = 0.0; if ([double]::TryParse([string]$script:Config["utcOffsetHours"], [ref]$o)) { $off = $o } }
  $today = [DateTime]::UtcNow.AddHours($off).Date
  $bucket = @{}
  foreach ($i in $all) {
    $d = [DateTime]::MinValue
    if ([DateTime]::TryParse([string]$i["createdAt"], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) {
      $k = $d.AddHours($off).ToString("yyyy-MM-dd")
      if (-not $bucket.ContainsKey($k)) { $bucket[$k] = @{ reputation = 0; exposure = 0; active = 0 } }
      $t = [string]$i["type"]; if ($bucket[$k].ContainsKey($t)) { $bucket[$k][$t]++ }
    }
  }
  $trend = @()
  for ($n = 6; $n -ge 0; $n--) {
    $day = $today.AddDays(-$n); $label = $day.ToString("yyyy-MM-dd"); $b = $bucket[$label]
    if (-not $b) { $b = @{ reputation = 0; exposure = 0; active = 0 } }
    $trend += @{ date = $label; label = $day.ToString("ddd dd MMM", [Globalization.CultureInfo]::InvariantCulture); reputation = $b.reputation; exposure = $b.exposure; active = $b.active; count = ($b.reputation + $b.exposure + $b.active) }
  }

  # live checks: only the LATEST live check per address counts
  $liveSeen = @{}; $liveUp = 0; $liveNoResp = 0; $liveOpen = 0; $recentLive = @()
  foreach ($i in $all) {
    if ($i["type"] -ne "active" -or $liveSeen.ContainsKey($i["ip"])) { continue }
    $liveSeen[$i["ip"]] = $true
    $r = $i["result"]; $reach = $r["reachability"]
    if ($reach -and $reach["state"] -eq "up") { $liveUp++ } elseif ($reach -and $reach["state"] -eq "no_response") { $liveNoResp++ }
    $liveOpen += (ConvertTo-Array $r["openPorts"]).Count
    if ($recentLive.Count -lt 6) { $recentLive += @{ ip = $i["ip"]; state = $(if ($reach) { $reach["state"] } else { "unknown" }); open = (ConvertTo-Array $r["openPorts"]).Count; at = $i["createdAt"] } }
  }

  $role = if ($Session) { [string]$Session.role } else { "" }
  $soc = $null
  if ($role -and (Test-Permission $role "siem.read")) {
    try {
      $siem = Get-SiemSummary
      $soc = @{ alertsOpen = $siem.alertsOpen; openBySeverity = $siem.openBySeverity; eventsLast24h = $siem.eventsLast24h; casesOpen = (Get-CaseMetrics).open; rulesEnabled = $siem.rules.enabled }
    } catch { $soc = $null }
  }
  $intel = $null
  if ($role -and (Test-Permission $role "watch.read")) { try { $w = Get-WatchSummary; $intel = @{ unread = $w.unread } } catch { $intel = $null } }

  return @{
    total = $all.Count; uniqueIps = $ips.Count; bySeverity = $sev; byType = $types
    recent = $recent; highPriority = $high; trend = $trend
    exposure = @{ addressesAnalysed = $seen.Count; addressesWithOpenPorts = $exposed; openPortsTotal = $ports; cves = $cves; kevCves = $kev }
    live = @{ addressesChecked = $liveSeen.Count; up = $liveUp; noResponse = $liveNoResp; openPorts = $liveOpen; recent = $recentLive }
    soc = $soc; intel = $intel
    activity = (Get-RecentActivity 20)
    providers = (Get-ProviderHealthList); keyConfigured = (Test-KeyConfigured)
    serverTime = (Get-NowIso)
    legacyNote = (Get-State)["legacyNote"]
  }
}

# ---------------------------------------------------------------- API ---------
function Invoke-ApiRoute($Request, $Session) {
  $method = $Request.method; $path = $Request.path

  switch ("$method $path") {
    "GET /api/health" {
      return (New-JsonResponse @{
        app = $script:AppName; version = $script:AppVersion; status = "running"
        uptimeSeconds = [int]([DateTime]::UtcNow - $script:StartedAt).TotalSeconds
        keyConfigured = (Test-KeyConfigured); providers = (Get-ProviderHealthList)
        store = @{ schemaVersion = $script:SchemaVersion; investigations = (Get-Investigations).Count }
        time = (Get-NowIso)
      })
    }
    "GET /api/dashboard" { return (New-JsonResponse (Get-DashboardSummary $Session)) }
    "GET /api/state" {
      $s = Get-State
      return (New-JsonResponse @{ investigations = (Get-Investigations); legacyNote = $s["legacyNote"] })
    }
    "GET /api/investigations" {
      $ip = $Request.query["ip"]; $type = $Request.query["type"]
      $all = Get-Investigations   # (assign first: piping the function directly would hand Where-Object the whole array as ONE item)
      $list = @($all | Where-Object { (-not $ip -or $_["ip"] -eq $ip) -and (-not $type -or $_["type"] -eq $type) })
      return (New-JsonResponse @{ investigations = $list })
    }
    "POST /api/analyze" {
      $b = Read-JsonBody $Request
      $ip = Assert-PublicIp (Get-BodyString $b "ip" 64)
      Assert-RateLimit $Session
      $inv = Invoke-ReputationInvestigation $ip
      Write-Audit -Action "investigation.create" -Resource $ip -Detail "reputation $($inv.id): severity $($inv.severity)"
      return (New-JsonResponse @{ investigation = $inv })
    }
    "POST /api/scan" {
      $b = Read-JsonBody $Request
      $ip = Assert-PublicIp (Get-BodyString $b "target" 64)
      $profile = Assert-ScanProfile (Get-BodyString $b "profile" 20)
      Assert-RateLimit $Session
      $inv = Invoke-ExposureInvestigation $ip $profile
      Write-Audit -Action "scan.passive" -Resource $ip -Detail "exposure $($inv.id) profile ${profile}: severity $($inv.severity)"
      return (New-JsonResponse @{ investigation = $inv })
    }
    "POST /api/active-scan" {
      $b = Read-JsonBody $Request
      $target = Assert-ActiveTarget (Get-BodyString $b "target" 64) $b["authorized"] (Get-BodyString $b "reason" 300)
      $profile = Assert-ActiveProfile (Get-BodyString $b "profile" 20)
      Assert-RateLimit $Session 10 "activeCalls"
      Write-Audit -Action "scan.active.start" -Resource $target.ip -Severity "notice" -Detail "scope $($target.scope); profile ${profile}; scope rule $($target.rule); reason: $($target.reason)"
      $inv = Invoke-ActiveScan $target.ip $target.scope $profile ($target.scope -eq "public") $null @{ rule = $target.rule; reason = $target.reason }
      Write-Audit -Action "scan.active.finish" -Resource $target.ip -Detail "$($inv.id): severity $($inv.severity); open ports $(@($inv.result.openPorts).Count)"
      return (New-JsonResponse @{ investigation = $inv })
    }
    "GET /api/cve" {
      $id = ([string]$Request.query["id"]).Trim().ToUpperInvariant()
      if ($id -notmatch '^CVE-\d{4}-\d{4,7}$') { Throw-ApiError 400 "invalid_cve" "Enter a CVE id like CVE-2021-44228." }
      Assert-RateLimit $Session 60
      $r = Get-CveResult $id
      $out = @{ cve = $id; name = (Get-CveName $id); status = $r.status; error = $r.error; fetchedAt = $r.fetchedAt; cached = $r.cached
                references = @(@{ label = "NVD"; url = "https://nvd.nist.gov/vuln/detail/$id" }, @{ label = "CVE.org"; url = "https://www.cve.org/CVERecord?id=$id" }) }
      if ($r.status -eq "ok") { foreach ($k in @("cvss", "epss", "kev", "published", "summary", "kevRequiredAction", "references")) { $out[$k] = $r.data[$k] } }
      return (New-JsonResponse $out)
    }
    "GET /api/feeds" {
      $bundle = Get-FeedBundle ($Request.query["refresh"] -eq "1")
      return (New-JsonResponse $bundle)
    }
    "GET /api/watch" {
      $scope = [string]$Request.query["scope"]; if ($scope -notin @("nigeria", "global")) { $scope = "all" }
      $sector = [string]$Request.query["sector"]; if (-not $script:SectorLabels.ContainsKey($sector)) { $sector = "all" }
      $kind = [string]$Request.query["kind"]; if ($kind -notin @("kev", "victim", "news", "ioc")) { $kind = "all" }
      $limit = 100; $l = 0; if ([int]::TryParse([string]$Request.query["limit"], [ref]$l) -and $l -ge 1 -and $l -le 400) { $limit = $l }
      $items = Get-WatchItems $scope $sector $kind ($Request.query["unread"] -eq "1") $limit
      return (New-JsonResponse @{ items = $items; summary = (Get-WatchSummary) })
    }
    "GET /api/watch/summary" { return (New-JsonResponse (Get-WatchSummary)) }
    "POST /api/watch/refresh" {
      Assert-RateLimit $Session 6 "watchrefresh"
      Write-Audit -Action "watch.refresh" -Resource "threat watch" -Detail "manual refresh"
      Invoke-WatchAll $true
      return (New-JsonResponse (Get-WatchSummary))
    }
    "POST /api/watch/read" {
      $b = Read-JsonBody $Request
      $all = ($b -is [System.Collections.IDictionary] -and $b["all"] -eq $true)
      $id = Get-BodyString $b "id" 80
      if (-not $all -and -not $id) { Throw-ApiError 400 "missing_field" "Provide an id or all: true." }
      $n = Set-WatchRead $id $all
      return (New-JsonResponse @{ ok = $true; marked = $n; summary = (Get-WatchSummary) })
    }
    "GET /api/watch/brief" {
      return (New-Response -Status 200 -ContentType "text/html; charset=utf-8" -Body (Format-WatchBrief))
    }
    "GET /api/reports" { return (New-JsonResponse @{ reports = (Get-ReportList) }) }
    "POST /api/reports" {
      $b = Read-JsonBody $Request
      $invId = Get-BodyString $b "investigationId" 40
      $ipText = Get-BodyString $b "ip" 64
      $cveText = Get-BodyString $b "cve" 20
      if (-not $invId -and -not $ipText -and -not $cveText) { Throw-ApiError 400 "missing_field" "Provide an ip, a cve or an investigationId." }
      $model = if ($cveText) { New-CveReportModel $cveText } else { New-ReportModel $ipText $invId }
      Save-Report $model
      Write-Audit -Action "report.create" -Resource ([string]$model["id"]) -Detail $(if ($cveText) { "CVE report $cveText" } else { "IP report $ipText $invId" })
      return (New-JsonResponse @{ report = $model })
    }
    "POST /api/reset" {
      $b = Read-JsonBody $Request
      if ((Get-BodyString $b "confirm" 20) -ne "RESET") { Throw-ApiError 400 "confirmation_required" "Send confirm: RESET to clear stored investigations." }
      $backup = Reset-State
      Write-Log "WARN" "state reset by user; backup $backup"
      Write-Audit -Action "data.reset" -Resource "investigations" -Severity "high" -Detail "backup $backup"
      return (New-JsonResponse @{ ok = $true; backup = $backup })
    }
  }

  if ($method -eq "GET" -and $path -match '^/api/reports/([A-Za-z0-9\-]+)$') {
    $id = $Matches[1]
    $format = if ($Request.query["format"]) { [string]$Request.query["format"] } else { "json" }
    $text = Read-ReportFile $id $format
    if ($Request.query["download"] -eq "1") { Write-Audit -Action "report.download" -Resource $id -Detail "format $format" }
    $ct = switch ($format) { "json" { "application/json; charset=utf-8" } "txt" { "text/plain; charset=utf-8" } default { "text/html; charset=utf-8" } }
    $headers = @{}
    if ($Request.query["download"] -eq "1") { $headers["Content-Disposition"] = "attachment; filename=`"$id.$format`"" }
    return (New-Response -Status 200 -ContentType $ct -Body $text -Headers $headers -NoStore $true)
  }
  Throw-ApiError 404 "not_found" "Unknown API route."
}

# ------------------------------------------------------------------ static ----
function Get-StaticResponse([string]$Path) {
  if ($Path.Contains("..") -or $Path.Contains("\") -or $Path.Contains([char]0)) { Throw-ApiError 400 "bad_request" "Invalid path." }
  $rel = $Path.TrimStart("/")
  if ($rel -eq "") { Throw-ApiError 404 "not_found" "Not found." }
  foreach ($segment in $rel.Split("/")) { if ($segment.StartsWith(".")) { Throw-ApiError 404 "not_found" "Not found." } }
  $full = [System.IO.Path]::GetFullPath((Join-Path $script:WebRoot $rel))
  $root = [System.IO.Path]::GetFullPath($script:WebRoot)
  if (-not $full.StartsWith($root + [System.IO.Path]::DirectorySeparatorChar)) { Throw-ApiError 404 "not_found" "Not found." }
  if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { Throw-ApiError 404 "not_found" "Not found." }
  $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
  if (-not $script:ContentTypes.ContainsKey($ext)) { Throw-ApiError 404 "not_found" "Not found." }
  $bytes = [System.IO.File]::ReadAllBytes($full)
  return (New-Response -Status 200 -ContentType $script:ContentTypes[$ext] -Body $bytes -Headers @{ "Cache-Control" = "no-cache" })
}

function New-Redirect([string]$Location) {
  return (New-Response -Status 302 -ContentType "text/plain; charset=utf-8" -Body "Redirecting" -Headers @{ Location = $Location })
}

# ----------------------------------------------------------------- router -----
function New-SessionCookie([string]$Token) {
  $c = "$($script:CookieName)=$Token; Path=/; HttpOnly; SameSite=Strict; Max-Age=$($script:SessionAbsoluteHours * 3600)"
  if (Test-SecureDeployment) { $c += "; Secure" }
  return $c
}
function New-ClearCookie {
  $c = "$($script:CookieName)=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
  if (Test-SecureDeployment) { $c += "; Secure" }
  return $c
}

function Get-MeView($Session) {
  $u = Find-UserById $Session.userId
  $mfa = [bool]($u -and $u["mfa"] -is [System.Collections.IDictionary] -and $u["mfa"]["enabled"] -eq $true)
  return @{ authenticated = $true; username = $Session.username; role = $Session.role
           roleLabel = $(if ($script:Roles.Contains([string]$Session.role)) { $script:Roles[[string]$Session.role].label } else { [string]$Session.role })
           permissions = (Get-RolePermissions ([string]$Session.role)); mfaEnabled = $mfa; mustChange = [bool]$Session.mustChange; csrf = $Session.csrf }
}

# Entry point passed to the HTTP loop. Anything it throws becomes a safe error response.
function Invoke-RequestHandler($Request) {
  if (-not (Test-LocalRequest $Request)) { Throw-ApiError 403 "forbidden_host" "This server does not answer requests addressed to that host name." }
  $path = $Request.path; $method = $Request.method
  $ip = if ($script:CurrentIp) { $script:CurrentIp } else { Get-ClientIp $Request }
  $ua = [string]$Request.headers["user-agent"]

  if ($path.StartsWith("/api/")) {
    Assert-IpBudget $ip
    # public API: session probe, first-run setup, login (and its second step), reset with a token
    if ($method -eq "GET" -and $path -eq "/api/session") {
      Sync-ConfigFromDisk
      $s = Get-Session $Request
      if ($s) { return (New-JsonResponse (Get-MeView $s)) }
      return (New-JsonResponse @{ authenticated = $false; setupRequired = [bool](Test-SetupRequired); setupCodeRequired = [bool](-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable("CYBERSUITE_SETUP_TOKEN"))) })
    }
    if ($method -eq "POST" -and $path -eq "/api/setup") {
      $b = Read-JsonBody $Request
      # On a hosted copy the first visitor must not be able to claim the administrator account:
      # when CYBERSUITE_SETUP_TOKEN is set, the setup form needs that code.
      $need = [Environment]::GetEnvironmentVariable("CYBERSUITE_SETUP_TOKEN")
      if (-not [string]::IsNullOrWhiteSpace($need)) {
        $given = Get-BodyString $b "setupCode" 200
        if (-not (Test-ConstantTimeEqual ([string]$need) ([string]$given))) {
          Write-Audit -Action "auth.setup.denied" -Resource "setup" -Result "denied" -Severity "warning"
          Throw-ApiError 403 "setup_code" "The setup code is not correct. It is the CYBERSUITE_SETUP_TOKEN value set where this server is hosted."
        }
      }
      $s = Complete-Setup (Get-BodyString $b "username" 80) (Get-BodyString $b "password" 200) (Get-BodyString $b "abuseKey" 200) $ip $ua
      return (New-JsonResponse @{ ok = $true; username = $s.username; csrf = $s.csrf } 200 @{ "Set-Cookie" = (New-SessionCookie $s.token) })
    }
    if ($method -eq "POST" -and $path -eq "/api/login") {
      $b = Read-JsonBody $Request
      $r = Invoke-Login (Get-BodyString $b "username" 80) (Get-BodyString $b "password" 200) $ip $ua
      if ($r.mfaRequired) { return (New-JsonResponse @{ ok = $false; mfaRequired = $true; mfaToken = $r.mfaToken; username = $r.username }) }
      return (New-JsonResponse @{ ok = $true; username = $r.username; csrf = $r.csrf; mustChange = [bool]$r.mustChange } 200 @{ "Set-Cookie" = (New-SessionCookie $r.token) })
    }
    if ($method -eq "POST" -and $path -eq "/api/login/mfa") {
      $b = Read-JsonBody $Request
      $s = Complete-MfaLogin (Get-BodyString $b "mfaToken" 80) (Get-BodyString $b "code" 20) $ip $ua
      return (New-JsonResponse @{ ok = $true; username = $s.username; csrf = $s.csrf; mustChange = [bool]$s.mustChange } 200 @{ "Set-Cookie" = (New-SessionCookie $s.token) })
    }
    if ($method -eq "POST" -and $path -eq "/api/password-reset") {
      $b = Read-JsonBody $Request
      Complete-PasswordReset (Get-BodyString $b "username" 80) (Get-BodyString $b "token" 80) (Get-BodyString $b "newPassword" 200) $ip
      return (New-JsonResponse @{ ok = $true })
    }

    if ($method -eq "POST" -and $path -eq "/api/siem/ingest") { return (Invoke-SiemIngestRoute $Request $ip) }

    $session = Get-Session $Request
    if ($null -eq $session) { Throw-ApiError 401 "unauthenticated" "Please sign in." }
    $script:CurrentUser = [string]$session.username
    if ($method -eq "POST") {
      if ([string]$Request.headers["x-csrf-token"] -cne [string]$session.csrf) {
        Write-Audit -Action "authz.csrf" -Resource $path -Result "denied" -Severity "warning"
        Throw-ApiError 403 "csrf" "Missing or invalid CSRF token. Reload the page."
      }
    }
    $perm = Get-RoutePermission $method $path
    if ($null -eq $perm) { Throw-ApiError 404 "not_found" "Unknown API route." }
    if ($session.mustChange -and $path -notin @("/api/change-password", "/api/logout", "/api/me")) {
      Throw-ApiError 403 "password_change_required" "You must choose a new password before using the application."
    }
    Assert-Permission $session $perm
    $r = Invoke-AdminRoute $Request $session
    if ($null -ne $r) { return $r }
    $r = Invoke-SiemRoute $Request $session
    if ($null -ne $r) { return $r }
    $r = Invoke-IocRoute $Request $session
    if ($null -ne $r) { return $r }
    $r = Invoke-AssetRoute $Request $session
    if ($null -ne $r) { return $r }
    $r = Invoke-CaseRoute $Request $session
    if ($null -ne $r) { return $r }
    $r = Invoke-SoarRoute $Request $session
    if ($null -ne $r) { return $r }
    $r = Invoke-AttackRoute $Request $session
    if ($null -ne $r) { return $r }
    return (Invoke-ApiRoute $Request $session)
  }

  if ($method -ne "GET") { Throw-ApiError 405 "method_not_allowed" "Only GET is supported here." }
  if ($path -eq "/favicon.ico") { return (New-Response -Status 204 -ContentType "image/x-icon" -Body "") }

  $session = Get-Session $Request
  if ($path -eq "/") { return (New-Redirect $(if ($session) { "/dashboard.html" } else { "/login.html" })) }
  if ($script:PublicFiles -contains $path) {
    if ($path -eq "/login.html" -and $session) { return (New-Redirect "/dashboard.html") }
    return (Get-StaticResponse $path)
  }
  if ($null -eq $session) {
    if ($path.EndsWith(".html")) { return (New-Redirect "/login.html") }
    Throw-ApiError 401 "unauthenticated" "Please sign in."
  }
  return (Get-StaticResponse $path)
}
