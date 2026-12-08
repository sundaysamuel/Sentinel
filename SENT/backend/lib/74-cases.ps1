# ==============================================================================
# 74-cases.ps1  -  Phase 6: incidents / cases, append-only timeline, evidence with custody log
#
# * A case links alerts, indicators, assets and findings, and has an append-only timeline
#   (there is no edit or delete: corrections are new entries).
# * Evidence is stored on disk under data/cases/evidence/<case>/<id>.bin, hashed with SHA-256 when it
#   arrives, and re-hashed on every download. Each access adds a chain-of-custody entry. The hash proves
#   the file did not change AFTER it reached this server; it says nothing about what happened before.
# * Evidence arrives in chunks (the HTTP layer caps a request at 64 KB). Limit: 5 MB per file.
# * Closing a case needs a written resolution. Escalation (tier 1 -> 3) is recorded with a reason.
# * Nothing here blocks, disables or isolates anything.
# ==============================================================================

$script:CaseDir = $null
$script:Cases = @{}
$script:CasesDirty = $false
$script:CaseSeq = 0
$script:CaseStatuses = @("open", "investigating", "contained", "resolved", "closed")
$script:EvidenceUploads = @{}
$script:EvidenceMaxBytes = 5MB
$script:EvidenceMaxFiles = 25

function Initialize-Cases([string]$DataDir) {
  $script:CaseDir = Join-Path $DataDir "cases"
  foreach ($d in @($script:CaseDir, (Join-Path $script:CaseDir "evidence"))) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }
  $script:Cases = @{}; $script:CasesDirty = $false; $script:CaseSeq = 0; $script:EvidenceUploads = @{}
  $p = Join-Path $script:CaseDir "cases.json"
  if (Test-Path -LiteralPath $p) {
    try { foreach ($c in (Get-Items (ConvertFrom-JsonText ([IO.File]::ReadAllText($p))))) { $script:Cases[[string]$c["id"]] = $c; if ($c["id"] -match '^CASE-(\d+)$') { $script:CaseSeq = [Math]::Max($script:CaseSeq, [int]$Matches[1]) } } }
    catch { Write-Log "ERROR" "cases.json unreadable: $($_.Exception.Message)" }
  }
}

function Save-CasesIfDirty {
  if (-not $script:CasesDirty -or -not $script:CaseDir) { return }
  Write-FileAtomic (Join-Path $script:CaseDir "cases.json") (ConvertTo-JsonText @($script:Cases.Values) 8)
  $script:CasesDirty = $false
}

function Add-CaseTimeline($C, [string]$By, [string]$Type, [string]$Text) {
  $C["timeline"] = @(@(Get-Items $C["timeline"]) + @{ at = (Get-NowIso); by = $By; type = $Type; text = (Clean-Text $Text 600) })
  $C["updatedAt"] = Get-NowIso; $script:CasesDirty = $true
}

function Get-CaseOrThrow([string]$Id) { $c = $script:Cases[$Id]; if (-not $c) { Throw-ApiError 404 "not_found" "No such case." }; return $c }

function Get-SeverityPriority([string]$Sev) { return @{ critical = "P1"; high = "P2"; medium = "P3"; low = "P4" }[$Sev] }

function New-Case($Actor, $P) {
  $title = Clean-Text ([string]$P["title"]) 160; if ($title.Length -lt 4) { Throw-ApiError 400 "invalid_field" "Give the case a title of at least 4 characters." }
  $sev = if ($P["severity"]) { [string]$P["severity"] } else { "medium" }; if ($sev -notin @("low", "medium", "high", "critical")) { Throw-ApiError 400 "invalid_field" "Severity must be low, medium, high or critical." }
  $tlp = if ($P["tlp"]) { [string]$P["tlp"] } else { "amber" }; if ($tlp -notin @("clear", "green", "amber", "red")) { Throw-ApiError 400 "invalid_field" "TLP must be clear, green, amber or red." }
  $now = Get-NowIso; $script:CaseSeq++
  $c = @{ id = ("CASE-{0:D4}" -f $script:CaseSeq); title = $title; description = (Clean-Text ([string]$P["description"]) 2000); severity = $sev; priority = (Get-SeverityPriority $sev); status = "open"; tier = 1
          assignee = $null; tlp = $tlp; category = (Clean-Text ([string]$P["category"]) 60); alerts = @(); iocs = @(); assets = @(); findings = @(); timeline = @(); evidence = @()
          createdBy = $Actor.username; createdAt = $now; updatedAt = $now; resolvedAt = $null; closedAt = $null; resolution = $null; fromAlertAt = $null }
  $script:Cases[$c.id] = $c
  Add-CaseTimeline $c $Actor.username "created" "Case opened ($sev)"
  if ($P["alertId"]) { Add-CaseLink $Actor $c "alert" ([string]$P["alertId"]) $true }
  if ($P["assignee"]) { Set-CaseAssignee $Actor $c ([string]$P["assignee"]) }
  Save-CasesIfDirty
  Write-Audit -Action "case.create" -Resource "$($c.id) $title" -Severity "notice" -Detail "severity $sev"
  return $c
}

function Set-CaseAssignee($Actor, $C, [string]$Name) {
  $u = if ($Name -eq "") { $null } else { Find-UserByName $Name }
  if ($Name -ne "" -and -not $u) { Throw-ApiError 400 "unknown_user" "No such user." }
  if ($u -and $u["disabled"]) { Throw-ApiError 400 "unknown_user" "That account is disabled." }
  $new = if ($u) { [string]$u["username"] } else { $null }
  if ($new -ne $C["assignee"]) { $C["assignee"] = $new; Add-CaseTimeline $C $Actor.username "assignment" "Assigned to $(if ($new) { $new } else { 'nobody' })" }
}

function Add-CaseLink($Actor, $C, [string]$Kind, [string]$Ref, [bool]$FromCreate = $false) {
  switch ($Kind) {
    "alert" {
      $a = Find-SiemAlert $Ref; if (-not $a) { Throw-ApiError 404 "not_found" "No such alert." }
      if ((Get-Items $C["alerts"]) -contains $Ref) { return }
      $C["alerts"] = @(@(Get-Items $C["alerts"]) + $Ref)
      if ($FromCreate -and -not $C["fromAlertAt"]) { $C["fromAlertAt"] = [string]$a["created"] }
      if ($a["status"] -eq "new") { $a["status"] = "investigating"; $script:AlertsDirty = $true; Save-AlertsIfDirty }
      $a["notes"] = @(@(Get-Items $a["notes"]) + @{ at = (Get-NowIso); by = $Actor.username; text = "Linked to $($C['id'])" } | Select-Object -Last 50); $script:AlertsDirty = $true; Save-AlertsIfDirty
      Add-CaseTimeline $C $Actor.username "link" "Linked alert $Ref ($($a['title']))"
      if ($a["context"] -is [System.Collections.IDictionary] -and $a["context"]["indicator"]) { Add-CaseLink $Actor $C "ioc" ([string]$a["context"]["indicator"]) $true }
    }
    "ioc" {
      $ind = ConvertTo-Indicator $Ref; if (-not $ind) { Throw-ApiError 400 "invalid_indicator" "Not a valid indicator." }
      if ((Get-Items $C["iocs"]) -contains $ind.value) { return }
      $C["iocs"] = @(@(Get-Items $C["iocs"]) + $ind.value | Select-Object -First 200); Add-CaseTimeline $C $Actor.username "link" "Linked indicator $($ind.value)"
    }
    "asset" { $a = $script:Assets[$Ref]; if (-not $a) { Throw-ApiError 404 "not_found" "No such asset." }; if ((Get-Items $C["assets"]) -contains $Ref) { return }; $C["assets"] = @(@(Get-Items $C["assets"]) + $Ref); Add-CaseTimeline $C $Actor.username "link" "Linked asset $($a['name'])" }
    "finding" { $f = $script:Findings[$Ref]; if (-not $f) { Throw-ApiError 404 "not_found" "No such finding." }; if ((Get-Items $C["findings"]) -contains $Ref) { return }; $C["findings"] = @(@(Get-Items $C["findings"]) + $Ref); Add-CaseTimeline $C $Actor.username "link" "Linked finding $Ref $($f['cve'])" }
    default { Throw-ApiError 400 "invalid_field" "Link kind must be alert, ioc, asset or finding." }
  }
}

function Update-Case($Actor, [string]$Id, $P, [bool]$MayClose) {
  $c = Get-CaseOrThrow $Id; $ch = @()
  if ($P["status"] -and [string]$P["status"] -ne $c["status"]) {
    $s = [string]$P["status"]; if ($s -notin $script:CaseStatuses) { Throw-ApiError 400 "invalid_status" "Status must be one of: $($script:CaseStatuses -join ', ')." }
    if ($s -in @("resolved", "closed") -or $c["status"] -in @("resolved", "closed")) { if (-not $MayClose) { Write-Audit -Action "authz.denied" -Resource "case.close" -Result "denied" -Severity "warning"; Throw-ApiError 403 "forbidden" "Your role may not resolve, close or reopen cases." } }
    if ($s -in @("resolved", "closed")) {
      $sum = Clean-Text ([string]$P["resolutionSummary"]) 1000; if (-not $c["resolution"] -and $sum.Length -lt 10) { Throw-ApiError 400 "resolution_required" "Resolving a case needs a written resolution of at least 10 characters." }
      if ($sum) { $c["resolution"] = @{ summary = $sum; rootCause = (Clean-Text ([string]$P["rootCause"]) 500); lessons = (Clean-Text ([string]$P["lessons"]) 800); by = $Actor.username; at = (Get-NowIso) } }
      if ($s -eq "resolved" -or -not $c["resolvedAt"]) { $c["resolvedAt"] = Get-NowIso }
      if ($s -eq "closed") { $c["closedAt"] = Get-NowIso }
    } else { $c["resolvedAt"] = $null; $c["closedAt"] = $null }
    Add-CaseTimeline $c $Actor.username "status" "Status $($c['status']) -> $s"; $ch += "status $($c['status']) -> $s"; $c["status"] = $s
  }
  if ($P["severity"] -and [string]$P["severity"] -ne $c["severity"]) {
    if ([string]$P["severity"] -notin @("low", "medium", "high", "critical")) { Throw-ApiError 400 "invalid_field" "Severity must be low, medium, high or critical." }
    Add-CaseTimeline $c $Actor.username "severity" "Severity $($c['severity']) -> $($P['severity'])"; $ch += "severity"; $c["severity"] = [string]$P["severity"]; $c["priority"] = Get-SeverityPriority $c["severity"]
  }
  if ($null -ne $P["assignee"]) { Set-CaseAssignee $Actor $c ([string]$P["assignee"]); $ch += "assignee" }
  if ($P["note"]) { Add-CaseTimeline $c $Actor.username "note" ([string]$P["note"]); $ch += "note" }
  if ($P["linkKind"]) { Add-CaseLink $Actor $c ([string]$P["linkKind"]) ([string]$P["linkRef"]); $ch += "link" }
  if ($ch.Count -gt 0) { Save-CasesIfDirty; Write-Audit -Action "case.update" -Resource ([string]$c["id"]) -Severity "notice" -Detail ($ch -join "; ") }
  return $c
}

function Invoke-CaseEscalation($Actor, [string]$Id, [string]$Reason, $ToUser) {
  $c = Get-CaseOrThrow $Id
  if ($c["status"] -in @("resolved", "closed")) { Throw-ApiError 409 "case_closed" "A resolved or closed case cannot be escalated. Reopen it first." }
  if ([int]$c["tier"] -ge 3) { Throw-ApiError 409 "max_tier" "This case is already at tier 3." }
  $r = Clean-Text $Reason 400; if ($r.Length -lt 10) { Throw-ApiError 400 "reason_required" "Escalation needs a reason of at least 10 characters." }
  $c["tier"] = [int]$c["tier"] + 1
  Add-CaseTimeline $c $Actor.username "escalation" "Escalated to tier $($c['tier']): $r"
  if ($ToUser) { Set-CaseAssignee $Actor $c ([string]$ToUser) } else { $c["assignee"] = $null }
  Save-CasesIfDirty; Write-Audit -Action "case.escalate" -Resource ([string]$c["id"]) -Severity "warning" -Detail "tier $($c['tier']): $r"
  return $c
}

# ------------------------------------------------------------------ evidence -----
function Get-SafeFileName([string]$Name) {
  $n = [IO.Path]::GetFileName(($Name -replace '\\', '/')); $n = ($n -replace '[^A-Za-z0-9._\- ]', '_').Trim('. ')
  if (-not $n) { $n = "evidence.bin" }; return (Limit-Text $n 100)
}

function Start-EvidenceUpload($Actor, [string]$CaseId, [string]$Name, [long]$Size, [string]$Description) {
  $c = Get-CaseOrThrow $CaseId
  if ($c["status"] -eq "closed") { Throw-ApiError 409 "case_closed" "Evidence cannot be added to a closed case." }
  if ($Size -le 0 -or $Size -gt $script:EvidenceMaxBytes) { Throw-ApiError 400 "invalid_size" "Evidence files must be 1 byte to $([int]($script:EvidenceMaxBytes / 1MB)) MB." }
  if (@(Get-Items $c["evidence"]).Count -ge $script:EvidenceMaxFiles) { Throw-ApiError 409 "too_many" "A case holds at most $($script:EvidenceMaxFiles) evidence files." }
  foreach ($k in @($script:EvidenceUploads.Keys)) { if ($script:EvidenceUploads[$k].expires -lt [DateTime]::UtcNow) { $script:EvidenceUploads[$k].ms.Dispose(); $script:EvidenceUploads.Remove($k) } }
  if (@($script:EvidenceUploads.Keys | Where-Object { $script:EvidenceUploads[$_].by -eq $Actor.username }).Count -ge 3) { Throw-ApiError 429 "rate_limited" "Finish or wait for your other uploads first." }
  $id = New-RandomHex 12
  $script:EvidenceUploads[$id] = @{ caseId = $CaseId; name = (Get-SafeFileName $Name); size = $Size; desc = (Clean-Text $Description 300); ms = (New-Object System.IO.MemoryStream); next = 0; by = $Actor.username; expires = [DateTime]::UtcNow.AddMinutes(30) }
  return @{ uploadId = $id; chunkBytes = 36000 }
}

function Add-EvidenceChunk($Actor, [string]$UploadId, [int]$Index, [string]$Base64) {
  $u = $script:EvidenceUploads[$UploadId]; if (-not $u -or $u.by -ne $Actor.username -or $u.expires -lt [DateTime]::UtcNow) { Throw-ApiError 404 "not_found" "Unknown or expired upload." }
  if ($Index -ne $u.next) { Throw-ApiError 409 "out_of_order" "Expected chunk $($u.next)." }
  try { $bytes = [Convert]::FromBase64String($Base64) } catch { Throw-ApiError 400 "invalid_chunk" "The chunk is not valid base64." }
  if ($bytes.Length -eq 0 -or $bytes.Length -gt 40000) { Throw-ApiError 400 "invalid_chunk" "Chunks are 1 to 40000 bytes." }
  if ($u.ms.Length + $bytes.Length -gt $u.size) { Throw-ApiError 400 "too_large" "More data than the declared size." }
  $u.ms.Write($bytes, 0, $bytes.Length); $u.next++
  return @{ received = $u.ms.Length }
}

function Complete-EvidenceUpload($Actor, [string]$UploadId, [string]$ClientSha256) {
  $u = $script:EvidenceUploads[$UploadId]; if (-not $u -or $u.by -ne $Actor.username) { Throw-ApiError 404 "not_found" "Unknown or expired upload." }
  $done = $false
  try {
    if ($u.ms.Length -ne $u.size) { Throw-ApiError 400 "size_mismatch" "Received $($u.ms.Length) of $($u.size) bytes." }
    $bytes = $u.ms.ToArray(); $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace "-", "").ToLowerInvariant() } finally { $sha.Dispose() }
    if ($ClientSha256 -and $ClientSha256.ToLowerInvariant() -ne $hash) { Throw-ApiError 400 "hash_mismatch" "The file's SHA-256 on the server differs from the one your browser computed. The upload was rejected." }
    $c = Get-CaseOrThrow $u.caseId; $eid = "EVD-" + (New-RandomHex 4)
    $dir = Join-Path (Join-Path $script:CaseDir "evidence") $c["id"]; if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [IO.File]::WriteAllBytes((Join-Path $dir "$eid.bin"), $bytes)
    $now = Get-NowIso
    $c["evidence"] = @(@(Get-Items $c["evidence"]) + @{ id = $eid; name = $u.name; size = $bytes.Length; sha256 = $hash; description = $u.desc; uploadedBy = $Actor.username; uploadedAt = $now
                         custody = @(@{ at = $now; by = $Actor.username; action = "received"; note = "uploaded; SHA-256 computed on receipt" }) })
    Add-CaseTimeline $c $Actor.username "evidence" "Evidence added: $($u.name) ($($bytes.Length) bytes, SHA-256 $($hash.Substring(0, 16))...)"
    Save-CasesIfDirty
    Write-Audit -Action "evidence.add" -Resource "$($c['id']) $eid" -Severity "notice" -Detail "$($u.name); sha256 $hash"
    $done = $true
    return @{ evidenceId = $eid; sha256 = $hash; size = $bytes.Length }
  } finally { if ($done) { Close-EvidenceUpload $UploadId } }
}

function Close-EvidenceUpload([string]$UploadId) { if ($script:EvidenceUploads.ContainsKey($UploadId)) { $script:EvidenceUploads[$UploadId].ms.Dispose(); $script:EvidenceUploads.Remove($UploadId) } }

function Get-EvidenceFile($Actor, [string]$CaseId, [string]$EvidenceId) {
  $c = Get-CaseOrThrow $CaseId; $e = @(Get-Items $c["evidence"] | Where-Object { $_["id"] -eq $EvidenceId }) | Select-Object -First 1
  if (-not $e) { Throw-ApiError 404 "not_found" "No such evidence." }
  $path = Join-Path (Join-Path (Join-Path $script:CaseDir "evidence") $c["id"]) "$($e['id']).bin"
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Write-Audit -Action "evidence.missing" -Resource "$CaseId $EvidenceId" -Result "failure" -Severity "critical"; Throw-ApiError 500 "evidence_missing" "The evidence file is missing from storage. This has been logged." }
  $bytes = [IO.File]::ReadAllBytes($path); $sha = [System.Security.Cryptography.SHA256]::Create()
  try { $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace "-", "").ToLowerInvariant() } finally { $sha.Dispose() }
  if ($hash -ne [string]$e["sha256"]) {
    $e["custody"] = @(@(Get-Items $e["custody"]) + @{ at = (Get-NowIso); by = $Actor.username; action = "integrity-failure"; note = "stored hash does not match file" }); $script:CasesDirty = $true; Save-CasesIfDirty
    Write-Audit -Action "evidence.integrity" -Resource "$CaseId $EvidenceId" -Result "failure" -Severity "critical" -Detail "stored file no longer matches its SHA-256"
    Throw-ApiError 500 "evidence_corrupt" "The evidence file no longer matches its recorded SHA-256. Download refused and the failure was logged."
  }
  $e["custody"] = @(@(Get-Items $e["custody"]) + @{ at = (Get-NowIso); by = $Actor.username; action = "downloaded"; note = "integrity verified before download" }); $c["updatedAt"] = Get-NowIso; $script:CasesDirty = $true; Save-CasesIfDirty
  Write-Audit -Action "evidence.download" -Resource "$CaseId $EvidenceId" -Severity "notice" -Detail ([string]$e["name"])
  return @{ bytes = $bytes; name = [string]$e["name"] }
}

# ------------------------------------------------------------------ views --------
function Get-CaseView($C, [bool]$Full) {
  $v = @{}; foreach ($k in $C.Keys) { $v[$k] = $C[$k] }
  if (-not $Full) { $v.Remove("timeline"); $v["evidenceCount"] = @(Get-Items $C["evidence"]).Count; $v.Remove("evidence") }
  return $v
}

function Get-CaseList($F, [int]$Limit, [int]$Offset) {
  $rows = @($script:Cases.Values | Where-Object {
    (-not $F.Status -or $_["status"] -eq $F.Status) -and (-not $F.Severity -or $_["severity"] -eq $F.Severity) -and (-not $F.Assignee -or $_["assignee"] -eq $F.Assignee) -and
    (-not $F.Q -or ([string]$_["title"]).IndexOf($F.Q, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or ([string]$_["id"]) -ieq $F.Q) } |
    Sort-Object { $_["updatedAt"] } -Descending)
  return @{ total = $rows.Count; cases = @($rows | Select-Object -Skip $Offset -First $Limit | ForEach-Object { Get-CaseView $_ $false }) }
}

function Get-CaseMetrics {
  $st = @{}; $sev = @{}; $res = @(); $ack = @(); $open = 0
  foreach ($c in $script:Cases.Values) {
    $st[[string]$c["status"]] = 1 + [int]$st[[string]$c["status"]]
    if ($c["status"] -notin @("resolved", "closed")) { $open++; $sev[[string]$c["severity"]] = 1 + [int]$sev[[string]$c["severity"]] }
    $created = ConvertTo-SiemTime $c["createdAt"]
    if ($c["resolvedAt"] -and $created) { $r = ConvertTo-SiemTime $c["resolvedAt"]; if ($r) { $res += ($r - $created).TotalHours } }
    if ($c["fromAlertAt"] -and $created) { $a = ConvertTo-SiemTime $c["fromAlertAt"]; if ($a -and $created -ge $a) { $ack += ($created - $a).TotalMinutes } }
  }
  return @{ total = $script:Cases.Count; open = $open; byStatus = $st; openBySeverity = $sev
            meanHoursToResolve = $(if ($res.Count) { [Math]::Round(($res | Measure-Object -Average).Average, 1) } else { $null }); resolvedCount = $res.Count
            meanMinutesAlertToCase = $(if ($ack.Count) { [Math]::Round(($ack | Measure-Object -Average).Average, 1) } else { $null }); fromAlertCount = $ack.Count }
}

function ConvertTo-CaseReportHtml($C) {
  $e = { param($x) [System.Net.WebUtility]::HtmlEncode([string]$x) }
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("<!doctype html><html lang=""en""><head><meta charset=""utf-8""><title>$(& $e $C['id']) $(& $e $C['title'])</title><style>body{font-family:Arial,sans-serif;max-width:900px;margin:2em auto;color:#111}h1{font-size:1.5em}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:4px 8px;text-align:left;font-size:.9em}code{font-size:.85em}.m{color:#555}</style></head><body>")
  [void]$sb.Append("<h1>$(& $e $C['id']): $(& $e $C['title'])</h1><p class=""m"">TLP:$(& $e ([string]$C['tlp']).ToUpperInvariant()) &middot; severity $(& $e $C['severity']) &middot; status $(& $e $C['status']) &middot; tier $(& $e $C['tier']) &middot; assignee $(& $e $(if ($C['assignee']) { $C['assignee'] } else { 'none' })) &middot; opened $(& $e $C['createdAt']) by $(& $e $C['createdBy'])</p>")
  if ($C["description"]) { [void]$sb.Append("<h2>Description</h2><p>$(& $e $C['description'])</p>") }
  if ($C["resolution"]) { $r = $C["resolution"]; [void]$sb.Append("<h2>Resolution</h2><p>$(& $e $r['summary'])</p><p><strong>Root cause:</strong> $(& $e $r['rootCause'])</p><p><strong>Lessons:</strong> $(& $e $r['lessons'])</p><p class=""m"">Recorded by $(& $e $r['by']) at $(& $e (Format-LocalTime $r['at']))</p>") }
  [void]$sb.Append("<h2>Linked items</h2><p>Alerts: $(& $e ((Get-Items $C['alerts']) -join ', '))<br>Indicators: $(& $e ((Get-Items $C['iocs']) -join ', '))<br>Assets: $(& $e ((Get-Items $C['assets'] | ForEach-Object { if ($script:Assets[$_]) { $script:Assets[$_]['name'] } else { $_ } }) -join ', '))<br>Findings: $(& $e ((Get-Items $C['findings']) -join ', '))</p>")
  [void]$sb.Append("<h2>Timeline</h2><table><tr><th>Time (UTC)</th><th>By</th><th>Type</th><th>Entry</th></tr>")
  foreach ($t in (Get-Items $C["timeline"])) { [void]$sb.Append("<tr><td>$(& $e (Format-LocalTime $t['at']))</td><td>$(& $e $t['by'])</td><td>$(& $e $t['type'])</td><td>$(& $e $t['text'])</td></tr>") }
  [void]$sb.Append("</table><h2>Evidence and chain of custody</h2>")
  foreach ($ev in (Get-Items $C["evidence"])) {
    [void]$sb.Append("<h3>$(& $e $ev['id']): $(& $e $ev['name'])</h3><p class=""m"">$(& $e $ev['size']) bytes &middot; SHA-256 <code>$(& $e $ev['sha256'])</code> &middot; $(& $e $ev['description'])</p><table><tr><th>Time (UTC)</th><th>By</th><th>Action</th><th>Note</th></tr>")
    foreach ($cu in (Get-Items $ev["custody"])) { [void]$sb.Append("<tr><td>$(& $e (Format-LocalTime $cu['at']))</td><td>$(& $e $cu['by'])</td><td>$(& $e $cu['action'])</td><td>$(& $e $cu['note'])</td></tr>") }
    [void]$sb.Append("</table>")
  }
  if (@(Get-Items $C["evidence"]).Count -eq 0) { [void]$sb.Append("<p>No evidence attached.</p>") }
  [void]$sb.Append("<p class=""m"">Generated $(Format-LocalTime (Get-NowIso)) by Cyber Suite. Hashes prove a file is unchanged since it reached this system, not what happened before.</p></body></html>")
  return $sb.ToString()
}
