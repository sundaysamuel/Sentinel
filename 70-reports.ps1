# ==============================================================================
# 70-reports.ps1  -  report model + TXT / HTML renderers, saved to reports/
#
# The canonical report is JSON built on the server from stored investigations.
# TXT and HTML are rendered from that model (HTML is fully encoded). The browser
# builds the PDF from the same JSON. Reports never contain API keys.
# ==============================================================================

$script:ReportsDir = $null
$script:SeverityOrder = @{ unknown = -1; low = 0; medium = 1; high = 2; critical = 3 }

function Initialize-Reports([string]$Dir) {
  $script:ReportsDir = $Dir
  if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Force -Path $Dir | Out-Null }
}

function Get-LatestInvestigation([string]$Ip, [string]$Type) {
  foreach ($i in (Get-Investigations)) { if ($i["ip"] -eq $Ip -and $i["type"] -eq $Type) { return $i } }
  return $null
}

function New-ReportModel([string]$Ip, [string]$InvestigationId) {
  $rep = $null; $exp = $null
  if ($InvestigationId) {
    $inv = Find-Investigation $InvestigationId
    if ($null -eq $inv) { Throw-ApiError 404 "not_found" "No investigation with that id." }
    $Ip = $inv["ip"]
    if ($inv["type"] -eq "reputation") { $rep = $inv } else { $exp = $inv }
    if ($null -eq $rep) { $rep = Get-LatestInvestigation $Ip "reputation" }
    if ($null -eq $exp) { $exp = Get-LatestInvestigation $Ip "exposure" }
  } else {
    $Ip = Assert-PublicIp $Ip
    $rep = Get-LatestInvestigation $Ip "reputation"
    $exp = Get-LatestInvestigation $Ip "exposure"
  }
  if ($null -eq $rep -and $null -eq $exp) {
    Throw-ApiError 404 "no_investigation" "Run a reputation analysis or an exposure analysis for this address first."
  }

  $parts = @($rep, $exp) | Where-Object { $_ }
  $overall = "unknown"
  foreach ($p in $parts) { if ($script:SeverityOrder[[string]$p["severity"]] -gt $script:SeverityOrder[$overall]) { $overall = [string]$p["severity"] } }
  $conf = "none"
  $order = @{ none = 0; low = 1; medium = 2; high = 3 }
  foreach ($p in $parts) { if ($order[[string]$p["confidence"]] -gt $order[$conf]) { $conf = [string]$p["confidence"] } }

  $errors = New-Object System.Collections.ArrayList
  foreach ($p in $parts) {
    foreach ($k in @($p["result"]["providers"].Keys)) {
      $pr = $p["result"]["providers"][$k]
      if ($pr["status"] -in @("failed", "not_configured")) { [void]$errors.Add("$($pr['label']): $($pr['summary'])") }
    }
  }
  $next = New-Object System.Collections.ArrayList
  if ($overall -eq "unknown") { [void]$next.Add("Retry the analysis after fixing the failed providers listed above.") }
  foreach ($p in $parts) { [void]$next.Add([string]$p["result"]["recommendation"]) }
  [void]$next.Add("Re-run this report if the evidence is older than a day: reputation data changes quickly.")

  return @{
    reportId = ("CS-{0}-{1}" -f [DateTime]::UtcNow.ToString("yyyyMMdd"), (New-RandomHex 3))
    generatedAt = (Get-NowIso); tool = "$($script:AppName) $($script:AppVersion)"
    ip = $Ip; overall = @{ severity = $overall; confidence = $conf }
    reputation = $rep; exposure = $exp
    errors = $errors.ToArray(); nextSteps = @($next.ToArray() | Select-Object -Unique)
    disclaimer = "Scores are internal estimates derived from third-party data and are not a guarantee of safety or compromise. Passive exposure data is not a live scan. Verify before acting."
  }
}

# ------------------------------------------------------------- CVE report -----
# A report about one vulnerability: scores, whether it is known to be exploited, reference
# links, and which of YOUR analysed hosts the exposure data associated with it.
function New-CveReportModel([string]$Cve) {
  $id = ([string]$Cve).Trim().ToUpperInvariant()
  if ($id -notmatch '^CVE-\d{4}-\d{4,7}$') { Throw-ApiError 400 "invalid_cve" "Enter a CVE id like CVE-2021-44228." }
  $r = Get-CveResult $id
  if ($r.status -eq "failed") { Throw-ApiError 502 "cve_source_failed" "The CVE data source could not be reached, so no report was made: $($r.error)" }
  if ($r.status -ne "ok") { Throw-ApiError 404 "cve_not_found" "The CVE data source has no record of $id. Check the id, or look it up on nvd.nist.gov." }
  $d = $r.data
  $hosts = New-Object System.Collections.ArrayList
  $seen = @{}
  foreach ($inv in (Get-Investigations)) {
    if ($inv["type"] -ne "exposure" -or $seen.ContainsKey($inv["ip"])) { continue }
    foreach ($v in @($inv["result"]["vulnerabilities"])) {
      if ($v["cve"] -eq $id) { $seen[$inv["ip"]] = $true; [void]$hosts.Add(@{ ip = $inv["ip"]; analysedAt = $inv["createdAt"]; severity = $inv["severity"] }); break }
    }
  }
  $sev = (Get-CvssRisk $d.cvss).ToLowerInvariant()
  if ($d.kev) { $sev = "critical" }
  $next = New-Object System.Collections.ArrayList
  if ($d.kev) { [void]$next.Add("This CVE is in CISA's Known Exploited Vulnerabilities catalog: patch or mitigate affected systems as a priority.") }
  [void]$next.Add("Confirm whether the affected product and version are actually in use; automated CVE matching can be wrong.")
  [void]$next.Add("Read the vendor advisory linked under References for the fixed versions and workarounds.")
  if ($hosts.Count -gt 0) { [void]$next.Add("Review the analysed hosts listed in this report first.") }
  return @{
    reportId = ("CS-{0}-{1}" -f [DateTime]::UtcNow.ToString("yyyyMMdd"), (New-RandomHex 3))
    kind = "cve"; generatedAt = (Get-NowIso); tool = "$($script:AppName) $($script:AppVersion)"
    ip = $id; overall = @{ severity = $sev; confidence = "medium" }
    cve = @{ id = $id; name = (Get-CveName $id); cvss = $d.cvss; epss = $d.epss; kev = [bool]$d.kev; published = $d.published; summary = $d.summary
             kevRequiredAction = $d.kevRequiredAction; references = $d.references; affectedHosts = $hosts.ToArray(); fetchedAt = $r.fetchedAt }
    reputation = $null; exposure = $null; errors = @(); nextSteps = $next.ToArray()
    disclaimer = "CVE metadata comes from a third-party provider and the popular name from a built-in list. Scores describe the vulnerability, not whether any specific system is affected or compromised. Verify before acting."
  }
}

function Save-Report($Model) {
  $id = Assert-SafeId $Model["reportId"]
  Write-FileAtomic (Join-Path $script:ReportsDir "$id.json") (ConvertTo-JsonText $Model 18)
  Write-FileAtomic (Join-Path $script:ReportsDir "$id.txt") (Format-ReportText $Model)
  Write-FileAtomic (Join-Path $script:ReportsDir "$id.html") (Format-ReportHtml $Model)
}

function Get-ReportList {
  $out = New-Object System.Collections.ArrayList
  if (-not (Test-Path -LiteralPath $script:ReportsDir)) { return ,@() }
  foreach ($f in (Get-ChildItem -LiteralPath $script:ReportsDir -Filter "CS-*.json" | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 50)) {
    try {
      $m = ConvertFrom-JsonText ([System.IO.File]::ReadAllText($f.FullName))
      [void]$out.Add(@{ reportId = $m["reportId"]; ip = $m["ip"]; generatedAt = $m["generatedAt"]; severity = $m["overall"]["severity"]; confidence = $m["overall"]["confidence"] })
    } catch { }
  }
  return ,$out.ToArray()
}

function Read-ReportFile([string]$Id, [string]$Format) {
  $Id = Assert-SafeId $Id
  if ($Format -notin @("json", "txt", "html")) { Throw-ApiError 400 "invalid_format" "Format must be json, txt or html." }
  $path = Join-Path $script:ReportsDir "$Id.$Format"
  if (-not (Test-Path -LiteralPath $path)) { Throw-ApiError 404 "not_found" "Report not found." }
  return [System.IO.File]::ReadAllText($path)
}

# ------------------------------------------------------------------ text ------
function Format-ProviderLines($Result, [System.Text.StringBuilder]$Sb) {
  foreach ($k in @($Result["providers"].Keys | Sort-Object)) {
    $p = $Result["providers"][$k]
    $when = if ($p["observedAt"]) { "observed $(Format-LocalTime $p['observedAt'])" } else { "fetched $(Format-LocalTime $p['fetchedAt'])" }
    [void]$Sb.AppendLine(("  - {0,-20} {1,-14} {2}" -f $p["label"], $p["status"], $p["summary"]))
    [void]$Sb.AppendLine("      ($when$(if ($p['cached']) { ', cached' }))")
  }
}

function Format-CveText($M, [System.Text.StringBuilder]$Sb) {
  $c = $M["cve"]
  [void]$Sb.AppendLine("")
  [void]$Sb.AppendLine("VULNERABILITY")
  [void]$Sb.AppendLine("-" * 60)
  if ($c["name"]) { [void]$Sb.AppendLine("Popular name : $($c['name'])  (from a built-in list, not the data provider)") }
  [void]$Sb.AppendLine("CVSS         : $(if ($null -ne $c['cvss']) { $c['cvss'] } else { 'n/a' })")
  [void]$Sb.AppendLine("EPSS         : $(if ($null -ne $c['epss']) { "$([Math]::Round([double]$c['epss'] * 100))%" } else { 'n/a' })  (estimated chance of exploitation)")
  [void]$Sb.AppendLine("CISA KEV     : $(if ($c['kev']) { 'YES - known to be exploited in the wild' } else { 'not listed' })")
  [void]$Sb.AppendLine("Published    : $(if ($c['published']) { $c['published'] } else { 'n/a' })")
  [void]$Sb.AppendLine("Summary      : $($c['summary'])")
  if ($c["kevRequiredAction"]) { [void]$Sb.AppendLine("Note         : $($c['kevRequiredAction'])") }
  [void]$Sb.AppendLine("References:")
  foreach ($r in @($c["references"])) { [void]$Sb.AppendLine("  - $($r['label']): $($r['url'])") }
  [void]$Sb.AppendLine("Analysed hosts associated with this CVE (from your stored exposure results):")
  if (@($c["affectedHosts"]).Count -eq 0) { [void]$Sb.AppendLine("  none") }
  foreach ($h in @($c["affectedHosts"])) { [void]$Sb.AppendLine("  - $($h['ip'])  (analysed $($h['analysedAt']), severity $($h['severity']))") }
}

function Format-ReportText($M) {
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.AppendLine($(if ($M["kind"] -eq "cve") { "CYBER SUITE - CVE REPORT" } else { "CYBER SUITE - INVESTIGATION REPORT" }))
  [void]$sb.AppendLine("=" * 60)
  [void]$sb.AppendLine("Report ID : $($M['reportId'])")
  [void]$sb.AppendLine("Generated : $(Format-LocalTime $M['generatedAt'])")
  [void]$sb.AppendLine("Tool      : $($M['tool'])")
  [void]$sb.AppendLine("$(if ($M['kind'] -eq 'cve') { 'CVE       ' } else { 'Address   ' }): $($M['ip'])")
  [void]$sb.AppendLine("Overall   : severity $($M['overall']['severity'].ToUpper()), confidence $($M['overall']['confidence'])")
  if ($M["kind"] -eq "cve") { Format-CveText $M $sb; $M = @{ reputation = $null; exposure = $null; errors = @(); nextSteps = $M["nextSteps"]; disclaimer = $M["disclaimer"] } }
  foreach ($key in @("reputation", "exposure")) {
    $inv = $M[$key]
    if ($null -eq $inv) { continue }
    $r = $inv["result"]
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine(("{0} (investigation {1}, {2})" -f $(if ($key -eq "reputation") { "REPUTATION ANALYSIS" } else { "EXPOSURE ANALYSIS (PASSIVE)" }), $inv["id"], (Format-LocalTime $inv["createdAt"])))
    [void]$sb.AppendLine("-" * 60)
    $scoreText = if ($null -eq $inv["score"]) { "not available" } else { "$($inv['score'])/100 (internal estimate)" }
    [void]$sb.AppendLine("Result    : $($r['classification'])")
    [void]$sb.AppendLine("Severity  : $($inv['severity'])    Score: $scoreText    Confidence: $($inv['confidence'])    Priority: $($inv['priority'])")
    if ($key -eq "reputation") {
      foreach ($c in @($r["contributions"])) { [void]$sb.AppendLine("  + $($c['points']) pts  $($c['reason'])") }
      foreach ($c in @($r["context"])) { [void]$sb.AppendLine("  . $c") }
      foreach ($c in @($r["conflicts"])) { [void]$sb.AppendLine("  ! CONFLICT: $c") }
    } else {
      [void]$sb.AppendLine("Summary   : $($r['summary'])")
      foreach ($f in @($r["findings"])) { [void]$sb.AppendLine("  + $($f['points']) pts  $($f['text'])  [$($f['basis'])]") }
      foreach ($s in @($r["services"])) { [void]$sb.AppendLine("  port $($s['port']) - $($s['name']) ($($s['basis']))") }
      foreach ($v in @($r["vulnerabilities"])) {
        $kev = if ($v["kev"]) { " KEV" } else { "" }
        [void]$sb.AppendLine("  $($v['cve'])$(if ($v['name']) { " ($($v['name']))" })  CVSS $(if ($null -ne $v['cvss']) { $v['cvss'] } else { 'n/a' })$kev  [$($v['status'])]")
      }
    }
    [void]$sb.AppendLine("Providers:")
    Format-ProviderLines $r $sb
    if (@($r["limitations"]).Count -gt 0) { [void]$sb.AppendLine("Limitations:"); foreach ($l in @($r["limitations"])) { [void]$sb.AppendLine("  * $l") } }
  }
  if (@($M["errors"]).Count -gt 0) { [void]$sb.AppendLine(""); [void]$sb.AppendLine("PROVIDER ERRORS"); foreach ($e in @($M["errors"])) { [void]$sb.AppendLine("  ! $e") } }
  [void]$sb.AppendLine(""); [void]$sb.AppendLine("NEXT STEPS")
  foreach ($n in @($M["nextSteps"])) { [void]$sb.AppendLine("  - $n") }
  [void]$sb.AppendLine(""); [void]$sb.AppendLine($M["disclaimer"])
  return $sb.ToString()
}

# ------------------------------------------------------------------ html ------
function Format-CveHtml($M, [System.Text.StringBuilder]$Sb, [scriptblock]$e) {
  $c = $M["cve"]
  [void]$Sb.AppendLine("<h2>Vulnerability</h2><table>")
  if ($c["name"]) { [void]$Sb.AppendLine("<tr><th>Popular name</th><td>$(& $e $c['name']) <span class=`"small`">(built-in list, not the data provider)</span></td></tr>") }
  [void]$Sb.AppendLine("<tr><th>CVSS</th><td>$(& $e $c['cvss'])</td></tr><tr><th>EPSS</th><td>$(if ($null -ne $c['epss']) { & $e ([string][Math]::Round([double]$c['epss'] * 100) + '%') } else { 'n/a' })</td></tr>")
  [void]$Sb.AppendLine("<tr><th>CISA KEV</th><td>$(if ($c['kev']) { '<b>YES</b> - known to be exploited' } else { 'not listed' })</td></tr><tr><th>Published</th><td>$(& $e $c['published'])</td></tr><tr><th>Summary</th><td>$(& $e $c['summary'])</td></tr></table>")
  [void]$Sb.AppendLine("<h2>References</h2><ul>")
  foreach ($r in @($c["references"])) { if ([string]$r["url"] -match '^https://') { [void]$Sb.AppendLine("<li>$(& $e $r['label']): <a href=`"$(& $e $r['url'])`">$(& $e $r['url'])</a></li>") } }
  [void]$Sb.AppendLine("</ul><h2>Analysed hosts associated with this CVE</h2>")
  if (@($c["affectedHosts"]).Count -eq 0) { [void]$Sb.AppendLine("<p>None among your stored exposure results.</p>") }
  else { [void]$Sb.AppendLine("<ul>"); foreach ($h in @($c["affectedHosts"])) { [void]$Sb.AppendLine("<li>$(& $e $h['ip']) <span class=`"small`">(analysed $(& $e $h['analysedAt']))</span></li>") }; [void]$Sb.AppendLine("</ul>") }
}

function Format-ReportHtml($M) {
  $e = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.AppendLine("<!doctype html><html lang=`"en`"><head><meta charset=`"utf-8`"><title>Report $(& $e $M['reportId'])</title>")
  [void]$sb.AppendLine("<style>body{font:14px/1.5 Segoe UI,Arial,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#12202e}h1{font-size:1.5rem}h2{border-bottom:2px solid #dbe4ee;padding-bottom:.2rem;margin-top:1.6rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #dbe4ee;padding:.3rem .5rem;text-align:left;vertical-align:top}th{background:#f1f5f9}.pill{padding:.05rem .5rem;border-radius:99px;font-weight:600;background:#e2e8f0}.critical{background:#fecaca}.high{background:#fed7aa}.medium{background:#fef08a}.low{background:#bbf7d0}.unknown{background:#e2e8f0}.small{color:#526173;font-size:.85rem}</style></head><body>")
  [void]$sb.AppendLine("<h1>Cyber Suite - $(if ($M['kind'] -eq 'cve') { 'CVE' } else { 'Investigation' }) Report</h1>")
  [void]$sb.AppendLine("<p>Report <b>$(& $e $M['reportId'])</b> &middot; generated $(& $e (Format-LocalTime $M['generatedAt'])) &middot; $(& $e $M['tool'])</p>")
  [void]$sb.AppendLine("<p>$(if ($M['kind'] -eq 'cve') { 'CVE' } else { 'Address' }) <b>$(& $e $M['ip'])</b> &middot; overall <span class=`"pill $(& $e $M['overall']['severity'])`">$(& $e $M['overall']['severity'])</span> &middot; confidence $(& $e $M['overall']['confidence'])</p>")
  if ($M["kind"] -eq "cve") { Format-CveHtml $M $sb $e }
  foreach ($key in @("reputation", "exposure")) {
    $inv = $M[$key]; if ($null -eq $inv) { continue }
    $r = $inv["result"]
    [void]$sb.AppendLine("<h2>$(if ($key -eq 'reputation') { 'Reputation analysis' } else { 'Exposure analysis (passive)' })</h2>")
    $scoreText = if ($null -eq $inv["score"]) { "not available" } else { "$($inv['score'])/100 (internal estimate)" }
    [void]$sb.AppendLine("<p><b>$(& $e $r['classification'])</b><br>Severity <span class=`"pill $(& $e $inv['severity'])`">$(& $e $inv['severity'])</span> &middot; score $(& $e $scoreText) &middot; confidence $(& $e $inv['confidence']) &middot; priority $(& $e $inv['priority'])<br><span class=`"small`">Investigation $(& $e $inv['id']) at $(& $e $inv['createdAt'])</span></p>")
    [void]$sb.AppendLine("<h3>Why this score</h3><ul>")
    if ($key -eq "reputation") {
      foreach ($c in @($r["contributions"])) { [void]$sb.AppendLine("<li>+$(& $e $c['points']): $(& $e $c['reason'])</li>") }
      foreach ($c in @($r["context"])) { [void]$sb.AppendLine("<li>$(& $e $c)</li>") }
      foreach ($c in @($r["conflicts"])) { [void]$sb.AppendLine("<li><b>Conflict:</b> $(& $e $c)</li>") }
    } else {
      foreach ($f in @($r["findings"])) { [void]$sb.AppendLine("<li>+$(& $e $f['points']): $(& $e $f['text']) <span class=`"small`">($(& $e $f['basis']))</span></li>") }
    }
    [void]$sb.AppendLine("</ul>")
    if ($key -eq "exposure" -and @($r["vulnerabilities"]).Count -gt 0) {
      [void]$sb.AppendLine("<h3>Vulnerabilities (provider-indicated, unconfirmed)</h3><table><tr><th>CVE</th><th>CVSS</th><th>KEV</th><th>Published</th><th>Summary</th></tr>")
      foreach ($v in @($r["vulnerabilities"])) { [void]$sb.AppendLine("<tr><td>$(& $e $v['cve'])$(if ($v['name']) { "<br>" + (& $e $v['name']) })</td><td>$(& $e $v['cvss'])</td><td>$(if ($v['kev']) { 'yes' } else { 'no' })</td><td>$(& $e $v['published'])</td><td>$(& $e $v['summary'])</td></tr>") }
      [void]$sb.AppendLine("</table>")
    }
    [void]$sb.AppendLine("<h3>Providers</h3><table><tr><th>Source</th><th>Status</th><th>Summary</th><th>Time</th></tr>")
    foreach ($k in @($r["providers"].Keys | Sort-Object)) {
      $p = $r["providers"][$k]
      [void]$sb.AppendLine("<tr><td>$(& $e $p['label'])</td><td>$(& $e $p['status'])</td><td>$(& $e $p['summary'])</td><td>$(& $e (Format-LocalTime $(if ($p['observedAt']) { $p['observedAt'] } else { $p['fetchedAt'] })))</td></tr>")
    }
    [void]$sb.AppendLine("</table>")
    if (@($r["limitations"]).Count -gt 0) { [void]$sb.AppendLine("<h3>Limitations</h3><ul>"); foreach ($l in @($r["limitations"])) { [void]$sb.AppendLine("<li>$(& $e $l)</li>") }; [void]$sb.AppendLine("</ul>") }
  }
  if (@($M["errors"]).Count -gt 0) { [void]$sb.AppendLine("<h2>Provider errors</h2><ul>"); foreach ($x in @($M["errors"])) { [void]$sb.AppendLine("<li>$(& $e $x)</li>") }; [void]$sb.AppendLine("</ul>") }
  [void]$sb.AppendLine("<h2>Next steps</h2><ul>"); foreach ($n in @($M["nextSteps"])) { [void]$sb.AppendLine("<li>$(& $e $n)</li>") }; [void]$sb.AppendLine("</ul>")
  [void]$sb.AppendLine("<p class=`"small`">$(& $e $M['disclaimer'])</p></body></html>")
  return $sb.ToString()
}
