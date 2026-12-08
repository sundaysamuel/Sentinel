# ==============================================================================
# 84-assets-routes.ps1  -  asset inventory and vulnerability management API
# ==============================================================================
$script:ExtraRoutePermissions["GET /api/assets"]            = "asset.read"
$script:ExtraRoutePermissions["POST /api/assets"]           = "asset.write"
$script:ExtraRoutePermissions["POST /api/assets/update"]    = "asset.write"
$script:ExtraRoutePermissions["POST /api/assets/import-nmap"] = "asset.write"
$script:ExtraRoutePermissions["GET /api/vulns"]             = "vuln.read"
$script:ExtraRoutePermissions["GET /api/vulns/summary"]     = "vuln.read"
$script:ExtraRoutePermissions["GET /api/vulns/export"]      = "vuln.read"
$script:ExtraRoutePermissions["POST /api/vulns"]            = "vuln.write"
$script:ExtraRoutePermissions["POST /api/vulns/import"]     = "vuln.write"
$script:ExtraRoutePermissions["POST /api/vulns/update"]     = "vuln.write"
$script:ExtraRoutePermissions["POST /api/vulns/enrich"]     = "vuln.write"

function Invoke-AssetRoute($Request, $Session) {
  $q = $Request.query
  switch ("$($Request.method) $($Request.path)") {
    "GET /api/assets" {
      $fl = @{ Status = [string]$q["status"]; Criticality = [string]$q["criticality"]; Q = ([string]$q["q"]).Trim() }
      if ($fl.Q.Length -gt 100) { Throw-ApiError 400 "invalid_query" "Search text is too long." }
      return (New-JsonResponse (Get-AssetList $fl (Get-QueryInt $Request "limit" 200 1 500) (Get-QueryInt $Request "offset" 0 0 100000)))
    }
    "POST /api/assets" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ asset = (Add-Asset $Session $b) } 201) }
    "POST /api/assets/update" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ asset = (Update-Asset $Session (Get-BodyString $b "id" 40) $b) }) }
    "POST /api/assets/import-nmap" {
      Assert-RateLimit $Session 10 "asset-import"
      $b = Read-JsonBody $Request; $t = Get-BodyString $b "text" 60000; if (-not $t.Trim()) { Throw-ApiError 400 "invalid_field" "Paste the Nmap XML." }
      return (New-JsonResponse (Import-NmapXml $Session $t))
    }
    "GET /api/vulns" {
      $fl = @{ Status = [string]$q["status"]; Priority = [string]$q["priority"]; AssetId = [string]$q["assetId"]; Overdue = ([string]$q["overdue"] -eq "1"); Kev = ([string]$q["kev"] -eq "1"); Q = ([string]$q["q"]).Trim() }
      if ($fl.Status -and $fl.Status -notin $script:FindingStatuses) { Throw-ApiError 400 "invalid_field" "Unknown status." }
      if ($fl.Priority -and $fl.Priority -notin @("P1", "P2", "P3", "P4")) { Throw-ApiError 400 "invalid_field" "Priority must be P1 to P4." }
      if ($fl.Q.Length -gt 100) { Throw-ApiError 400 "invalid_query" "Search text is too long." }
      return (New-JsonResponse (Get-FindingList $fl (Get-QueryInt $Request "limit" 100 1 500) (Get-QueryInt $Request "offset" 0 0 100000)))
    }
    "GET /api/vulns/summary" { return (New-JsonResponse (Get-VulnSummary)) }
    "GET /api/vulns/export" {
      $r = Get-FindingList @{ Status = [string]$q["status"]; Priority = ""; AssetId = ""; Overdue = $false; Kev = $false; Q = "" } 50000 0
      Write-Audit -Action "vuln.export" -Resource "findings csv" -Severity "notice" -Detail "$($r.total) finding(s)"
      return (New-Response -Status 200 -ContentType "text/csv; charset=utf-8" -Body (ConvertTo-FindingsCsv $r.findings) -Headers @{ "Content-Disposition" = "attachment; filename=`"findings.csv`"" } -NoStore $true)
    }
    "POST /api/vulns" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ finding = (Add-ManualFinding $Session $b) } 201) }
    "POST /api/vulns/import" {
      Assert-RateLimit $Session 10 "vuln-import"
      $b = Read-JsonBody $Request; $t = Get-BodyString $b "text" 60000; if (-not $t.Trim()) { Throw-ApiError 400 "invalid_field" "Paste the CSV." }
      return (New-JsonResponse (Import-FindingsCsv $Session $t))
    }
    "POST /api/vulns/update" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse @{ finding = (Get-FindingView (Update-Finding $Session (Get-BodyString $b "id" 40) $b (Test-Permission ([string]$Session.role) "vuln.accept"))) })
    }
    "POST /api/vulns/enrich" {
      Assert-RateLimit $Session 20 "vuln-enrich"
      $b = Read-JsonBody $Request
      return (New-JsonResponse @{ finding = (Get-FindingView (Update-FindingFromCve $Session (Get-BodyString $b "id" 40))) })
    }
  }
  return $null
}
