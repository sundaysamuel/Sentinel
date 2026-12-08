# ==============================================================================
# 83-ioc-routes.ps1  -  threat-intelligence API routes (session routes, CSRF and RBAC apply)
# ==============================================================================

$script:ExtraRoutePermissions["GET /api/ioc"]                = "ioc.read"
$script:ExtraRoutePermissions["GET /api/ioc/stats"]          = "ioc.read"
$script:ExtraRoutePermissions["GET /api/ioc/lookup"]         = "ioc.read"
$script:ExtraRoutePermissions["GET /api/ioc/export"]         = "ioc.read"
$script:ExtraRoutePermissions["GET /api/ioc/feeds"]          = "ioc.read"
$script:ExtraRoutePermissions["POST /api/ioc"]               = "ioc.write"
$script:ExtraRoutePermissions["POST /api/ioc/import"]        = "ioc.write"
$script:ExtraRoutePermissions["POST /api/ioc/update"]        = "ioc.write"
$script:ExtraRoutePermissions["POST /api/ioc/feeds"]         = "feed.manage"
$script:ExtraRoutePermissions["POST /api/ioc/feeds/update"]  = "feed.manage"
$script:ExtraRoutePermissions["POST /api/ioc/feeds/delete"]  = "feed.manage"
$script:ExtraRoutePermissions["POST /api/ioc/feeds/refresh"] = "ioc.write"

function Invoke-IocRoute($Request, $Session) {
  $q = $Request.query
  switch ("$($Request.method) $($Request.path)") {
    "GET /api/ioc" {
      $f = @{ Type = [string]$q["type"]; Status = [string]$q["status"]; Source = [string]$q["source"]; Q = ([string]$q["q"]).Trim() }
      if ($f.Type -and $f.Type -notin $script:IocTypes) { Throw-ApiError 400 "invalid_field" "Unknown indicator type." }
      if ($f.Status -and $f.Status -notin $script:IocStatuses) { Throw-ApiError 400 "invalid_field" "Unknown status." }
      if ($f.Q.Length -gt 100) { Throw-ApiError 400 "invalid_query" "Search text is too long." }
      $r = Get-IocList $f (Get-QueryInt $Request "limit" 100 1 500) (Get-QueryInt $Request "offset" 0 0 1000000)
      return (New-JsonResponse $r)
    }
    "GET /api/ioc/stats" { return (New-JsonResponse (Get-IocStats)) }
    "GET /api/ioc/lookup" {
      $v = ([string]$q["value"]).Trim(); if (-not $v) { Throw-ApiError 400 "invalid_query" "Give a value to look up." }
      return (New-JsonResponse (Find-IocMatches $v))
    }
    "GET /api/ioc/export" {
      $fmt = [string]$q["format"]; if ($fmt -notin @("stix", "csv", "json")) { $fmt = "stix" }
      $status = if ($q["status"]) { [string]$q["status"] } else { "active" }
      $recs = @($script:Iocs.Values | Where-Object { $status -eq "all" -or $_["status"] -eq $status } | Sort-Object { $_["lastSeen"] } -Descending | Select-Object -First 50000)
      Write-Audit -Action "ioc.export" -Resource "indicators ($fmt)" -Severity "notice" -Detail "$($recs.Count) indicator(s), status $status"
      switch ($fmt) {
        "stix" { return (New-Response -Status 200 -ContentType "application/stix+json;version=2.1; charset=utf-8" -Body (ConvertTo-JsonText (ConvertTo-StixBundle $recs) 8) -Headers @{ "Content-Disposition" = "attachment; filename=`"indicators.stix.json`"" } -NoStore $true) }
        "csv"  { return (New-Response -Status 200 -ContentType "text/csv; charset=utf-8" -Body (ConvertTo-IocCsv $recs) -Headers @{ "Content-Disposition" = "attachment; filename=`"indicators.csv`"" } -NoStore $true) }
        default { return (New-Response -Status 200 -ContentType "application/json; charset=utf-8" -Body (ConvertTo-JsonText @{ indicators = $recs } 6) -Headers @{ "Content-Disposition" = "attachment; filename=`"indicators.json`"" } -NoStore $true) }
      }
    }
    "GET /api/ioc/feeds" { $v = Get-IocFeedViews; return (New-JsonResponse @{ feeds = $v }) }
    "POST /api/ioc" {
      $b = Read-JsonBody $Request
      $rec = Add-ManualIoc $Session (Get-BodyString $b "value" 2000) $b
      return (New-JsonResponse @{ ioc = $rec } 201)
    }
    "POST /api/ioc/import" {
      Assert-RateLimit $Session 10 "ioc-import"
      $b = Read-JsonBody $Request
      $fmt = Get-BodyString $b "format" 10; if ($fmt -and $fmt -notin @("auto", "list", "csv", "stix")) { Throw-ApiError 400 "invalid_field" "Format must be auto, list, csv or stix." }
      $text = Get-BodyString $b "text" 60000; if (-not $text.Trim()) { Throw-ApiError 400 "invalid_field" "Paste the indicators to import." }
      $props = Get-IocPropsChecked $b
      $defaults = @{ confidence = $(if ($props.ContainsKey("confidence")) { $props.confidence } else { 50 }); severity = $(if ($props.severity) { $props.severity } else { "medium" }); tlp = $(if ($props.tlp) { $props.tlp } else { "amber" }); tags = @($props.tags) }
      if ($props.expires) { $defaults["expires"] = $props.expires }
      try { $parsed = ConvertFrom-IndicatorText $text $(if ($fmt) { $fmt } else { "auto" }) }
      catch { if ($_.Exception.Data["code"]) { throw }; Throw-ApiError 400 "unreadable" "The pasted data could not be read: $(Clean-Text $_.Exception.Message 120)" }
      $c = Import-IocItems $parsed "manual-import" $defaults $false
      $c["format"] = $parsed.format
      Write-Audit -Action "ioc.import" -Resource "manual import ($($parsed.format))" -Severity "notice" -Detail "$($c.total) read, $($c.added) new, $($c.updated) refreshed, $($c.skipped) skipped"
      return (New-JsonResponse $c)
    }
    "POST /api/ioc/update" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse @{ ioc = (Update-IocRecord $Session (Get-BodyString $b "id" 40) $b) })
    }
    "POST /api/ioc/feeds" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ feed = (New-IocFeed $Session $b) } 201) }
    "POST /api/ioc/feeds/update" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ feed = (Update-IocFeed $Session (Get-BodyString $b "id" 40) $b) }) }
    "POST /api/ioc/feeds/delete" { $b = Read-JsonBody $Request; Remove-IocFeed $Session (Get-BodyString $b "id" 40); return (New-JsonResponse @{ ok = $true }) }
    "POST /api/ioc/feeds/refresh" {
      Assert-RateLimit $Session 6 "ioc-feed"
      $b = Read-JsonBody $Request
      $f = Find-IocFeed (Get-BodyString $b "id" 40); if (-not $f) { Throw-ApiError 404 "not_found" "No such feed." }
      $r = Invoke-IocFeedRefresh $f ([string]$Session.username)
      return (New-JsonResponse @{ result = $r; feed = (Get-FeedView $f) } $(if ($r.failed) { 502 } else { 200 }))
    }
  }
  return $null
}
