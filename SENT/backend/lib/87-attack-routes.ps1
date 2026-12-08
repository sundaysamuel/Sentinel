# ==============================================================================
# 87-attack-routes.ps1  -  ATT&CK coverage, hunting and Sigma import API
# ==============================================================================
$script:ExtraRoutePermissions["GET /api/attack/coverage"]        = "hunt.read"
$script:ExtraRoutePermissions["GET /api/hunts"]                  = "hunt.read"
$script:ExtraRoutePermissions["POST /api/hunts/search"]          = "hunt.read"
$script:ExtraRoutePermissions["POST /api/hunts/run"]             = "hunt.read"
$script:ExtraRoutePermissions["POST /api/hunts"]                 = "hunt.write"
$script:ExtraRoutePermissions["POST /api/hunts/delete"]          = "hunt.write"
$script:ExtraRoutePermissions["POST /api/hunts/tocase"]          = "hunt.write"
$script:ExtraRoutePermissions["POST /api/siem/rules/import-sigma"] = "rule.manage"
$script:ExtraRoutePermissions["GET /api/soc/overview"]          = "siem.read"
$script:ExtraRoutePermissions["GET /api/soc/overview/report"]   = "siem.read"

function Invoke-AttackRoute($Request, $Session) {
  switch ("$($Request.method) $($Request.path)") {
    "GET /api/soc/overview" { return (New-JsonResponse (Get-SocOverview)) }
    "GET /api/soc/overview/report" { Write-Audit -Action "soc.overview.report" -Resource "overview" -Severity "notice"; return (New-Response -Status 200 -ContentType "text/html; charset=utf-8" -Body (ConvertTo-SocOverviewHtml) -Headers @{ "Content-Disposition" = "attachment; filename=`"soc-overview.html`"" } -NoStore $true) }
    "GET /api/attack/coverage" { return (New-JsonResponse (Get-AttackCoverage)) }
    "GET /api/hunts" { return (New-JsonResponse @{ hunts = @($script:Hunts.ToArray() | Sort-Object { $_["createdAt"] } -Descending) }) }
    "POST /api/hunts/search" {
      Assert-RateLimit $Session 30 "hunt"; $b = Read-JsonBody $Request; $q = ConvertTo-HuntQuery $b["query"]
      $r = Invoke-HuntQuery $q ($b["archive"] -eq $true) 200; Write-Audit -Action "hunt.search" -Resource "ad hoc" -Detail "$($r.count) event(s); scope $($r.scope)"
      return (New-JsonResponse $r)
    }
    "POST /api/hunts/run" { Assert-RateLimit $Session 30 "hunt"; $b = Read-JsonBody $Request; return (New-JsonResponse (Invoke-SavedHunt $Session (Get-BodyString $b "id" 30) ($b["archive"] -eq $true))) }
    "POST /api/hunts" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ hunt = (Add-Hunt $Session $b) } 201) }
    "POST /api/hunts/delete" { $b = Read-JsonBody $Request; Remove-Hunt $Session (Get-BodyString $b "id" 30); return (New-JsonResponse @{ ok = $true }) }
    "POST /api/hunts/tocase" { $b = Read-JsonBody $Request; return (New-JsonResponse (Add-HuntToCase $Session (Get-BodyString $b "caseId" 20) $b["query"] (Get-BodyString $b "title" 80))) }
    "POST /api/siem/rules/import-sigma" {
      $b = Read-JsonBody $Request; $t = [string]$b["yaml"]; if (-not $t.Trim()) { Throw-ApiError 400 "empty" "Paste a Sigma rule." }
      return (New-JsonResponse (Import-SigmaRules $Session $t))
    }
  }
  return $null
}
