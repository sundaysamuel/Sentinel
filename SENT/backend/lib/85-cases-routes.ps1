# ==============================================================================
# 85-cases-routes.ps1  -  incident / case management API (evidence uploads are chunked)
# ==============================================================================
$script:ExtraRoutePermissions["GET /api/cases"]                   = "case.read"
$script:ExtraRoutePermissions["GET /api/cases/detail"]            = "case.read"
$script:ExtraRoutePermissions["GET /api/cases/metrics"]           = "case.read"
$script:ExtraRoutePermissions["GET /api/cases/report"]            = "case.read"
$script:ExtraRoutePermissions["POST /api/cases"]                  = "case.write"
$script:ExtraRoutePermissions["POST /api/cases/update"]           = "case.write"
$script:ExtraRoutePermissions["POST /api/cases/escalate"]         = "case.write"
$script:ExtraRoutePermissions["POST /api/cases/evidence/start"]   = "evidence.write"
$script:ExtraRoutePermissions["POST /api/cases/evidence/chunk"]   = "evidence.write"
$script:ExtraRoutePermissions["POST /api/cases/evidence/finish"]  = "evidence.write"
$script:ExtraRoutePermissions["POST /api/cases/evidence/cancel"]  = "evidence.write"
$script:ExtraRoutePermissions["GET /api/cases/evidence/download"] = "evidence.read"

function Invoke-CaseRoute($Request, $Session) {
  $q = $Request.query
  switch ("$($Request.method) $($Request.path)") {
    "GET /api/cases" {
      $f = @{ Status = [string]$q["status"]; Severity = [string]$q["severity"]; Assignee = [string]$q["assignee"]; Q = ([string]$q["q"]).Trim() }
      if ($f.Status -and $f.Status -notin $script:CaseStatuses) { Throw-ApiError 400 "invalid_field" "Unknown status." }
      if ($f.Q.Length -gt 100) { Throw-ApiError 400 "invalid_query" "Search text is too long." }
      return (New-JsonResponse (Get-CaseList $f (Get-QueryInt $Request "limit" 100 1 500) (Get-QueryInt $Request "offset" 0 0 100000)))
    }
    "GET /api/cases/metrics" { return (New-JsonResponse (Get-CaseMetrics)) }
    "GET /api/cases/detail" { $c = Get-CaseOrThrow ([string]$q["id"]); return (New-JsonResponse @{ case = (Get-CaseView $c $true); canDownloadEvidence = (Test-Permission ([string]$Session.role) "evidence.read") }) }
    "GET /api/cases/report" {
      $c = Get-CaseOrThrow ([string]$q["id"]); Write-Audit -Action "case.report" -Resource ([string]$c["id"]) -Severity "notice"
      return (New-Response -Status 200 -ContentType "text/html; charset=utf-8" -Body (ConvertTo-CaseReportHtml $c) -Headers @{ "Content-Disposition" = "attachment; filename=`"$($c['id'])-report.html`"" } -NoStore $true)
    }
    "POST /api/cases" { $b = Read-JsonBody $Request; return (New-JsonResponse @{ case = (Get-CaseView (New-Case $Session $b) $true) } 201) }
    "POST /api/cases/update" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse @{ case = (Get-CaseView (Update-Case $Session (Get-BodyString $b "id" 20) $b (Test-Permission ([string]$Session.role) "case.close")) $true) })
    }
    "POST /api/cases/escalate" {
      $b = Read-JsonBody $Request
      return (New-JsonResponse @{ case = (Get-CaseView (Invoke-CaseEscalation $Session (Get-BodyString $b "id" 20) (Get-BodyString $b "reason" 400) $(if ($b["assignee"]) { [string]$b["assignee"] } else { $null })) $true) })
    }
    "POST /api/cases/evidence/start" {
      $b = Read-JsonBody $Request; $sz = 0L; [void][long]::TryParse([string]$b["size"], [ref]$sz)
      return (New-JsonResponse (Start-EvidenceUpload $Session (Get-BodyString $b "caseId" 20) (Get-BodyString $b "name" 200) $sz (Get-BodyString $b "description" 300)))
    }
    "POST /api/cases/evidence/chunk" {
      $b = Read-JsonBody $Request; $i = -1; [void][int]::TryParse([string]$b["index"], [ref]$i)
      return (New-JsonResponse (Add-EvidenceChunk $Session (Get-BodyString $b "uploadId" 40) $i (Get-BodyString $b "data" 60000)))
    }
    "POST /api/cases/evidence/finish" { $b = Read-JsonBody $Request; return (New-JsonResponse (Complete-EvidenceUpload $Session (Get-BodyString $b "uploadId" 40) (Get-BodyString $b "sha256" 64)) 201) }
    "POST /api/cases/evidence/cancel" { $b = Read-JsonBody $Request; Close-EvidenceUpload (Get-BodyString $b "uploadId" 40); return (New-JsonResponse @{ ok = $true }) }
    "GET /api/cases/evidence/download" {
      $f = Get-EvidenceFile $Session ([string]$q["caseId"]) ([string]$q["id"])
      return (New-Response -Status 200 -ContentType "application/octet-stream" -Body $f.bytes -Headers @{ "Content-Disposition" = "attachment; filename=`"$($f.name)`"" } -NoStore $true)
    }
  }
  return $null
}
