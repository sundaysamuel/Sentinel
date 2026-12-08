# ==============================================================================
# 25-audit.ps1  -  security audit trail (append-only, hash-chained JSON lines)
#
# One record per security-relevant action, written to data/audit/audit-YYYYMM.jsonl.
# Every record carries the SHA-256 of the previous record, so editing or deleting
# a line in the middle breaks the chain and Test-AuditChain reports where.
#
# This is TAMPER-EVIDENT, not tamper-proof: someone with write access to the
# whole directory can rewrite the chain from a point onward. For stronger
# protection copy the files to a write-once location or a remote log server
# (see docs/SECURITY.md).
#
# Fields: seq, ts, user, ip, action, resource, result, severity, cid, detail, prev, hash
# ==============================================================================

$script:AuditDir = $null
$script:AuditSeq = 0
$script:AuditLastHash = ("0" * 64)
$script:AuditFailures = 0
$script:AuditRetentionDays = 365
$script:CorrelationId = $null
$script:CurrentUser = $null
$script:CurrentIp = $null
$script:AuditSeverities = @("info", "notice", "warning", "high", "critical")

function Get-Sha256Hex([string]$Text) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))) -replace "-", "").ToLowerInvariant() }
  finally { $sha.Dispose() }
}

function Get-AuditHash($Rec) {
  $sep = [string][char]31
  $parts = @($Rec.seq, $Rec.ts, $Rec.user, $Rec.ip, $Rec.action, $Rec.resource, $Rec.result, $Rec.severity, $Rec.cid, $Rec.detail, $Rec.prev)
  return (Get-Sha256Hex (($parts | ForEach-Object { [string]$_ }) -join $sep))
}

function Get-AuditFiles {
  if (-not $script:AuditDir -or -not (Test-Path -LiteralPath $script:AuditDir)) { return ,@() }
  $files = @(Get-ChildItem -LiteralPath $script:AuditDir -Filter "audit-*.jsonl" | Sort-Object Name)
  return ,$files
}

function Initialize-Audit([string]$DataDir, $Config) {
  $script:AuditDir = Join-Path $DataDir "audit"
  if (-not (Test-Path -LiteralPath $script:AuditDir)) { New-Item -ItemType Directory -Force -Path $script:AuditDir | Out-Null }
  $a = if ($Config -is [System.Collections.IDictionary]) { $Config["audit"] } else { $null }
  if ($a -is [System.Collections.IDictionary] -and $a["retentionDays"]) { $script:AuditRetentionDays = [Math]::Max(30, [int]$a["retentionDays"]) }
  $script:AuditSeq = 0; $script:AuditLastHash = ("0" * 64)
  $files = Get-AuditFiles
  for ($i = $files.Count - 1; $i -ge 0; $i--) {
    $lines = @([System.IO.File]::ReadAllLines($files[$i].FullName) | Where-Object { $_.Trim() })
    if ($lines.Count -eq 0) { continue }
    try {
      $last = ConvertFrom-JsonText $lines[$lines.Count - 1]
      $script:AuditSeq = [int64]$last["seq"]; $script:AuditLastHash = [string]$last["hash"]
    } catch { Write-Log "ERROR" "audit file $($files[$i].Name) has an unreadable last line; run the chain check" }
    break
  }
  Remove-ExpiredAudit
}

# Whole months older than the retention period are deleted. The chain check
# starts from the oldest remaining record, so retention never breaks verification.
function Remove-ExpiredAudit {
  $cutoff = [DateTime]::UtcNow.AddDays(-$script:AuditRetentionDays)
  $cutoffKey = $cutoff.ToString("yyyyMM")
  foreach ($f in (Get-AuditFiles)) {
    if ($f.BaseName -match '^audit-(\d{6})$' -and $Matches[1] -lt $cutoffKey) {
      Remove-Item -LiteralPath $f.FullName -Force
      Write-Log "INFO" "audit retention: removed $($f.Name)"
    }
  }
}

function Write-Audit {
  param([string]$Action, [string]$Resource = "", [string]$Result = "success", [string]$Severity = "info",
        [string]$User = $null, [string]$SourceIp = $null, [string]$Detail = "")
  if (-not $script:AuditDir) { return }
  try {
    if ($script:AuditSeverities -notcontains $Severity) { $Severity = "info" }
    $rec = [ordered]@{
      seq = ($script:AuditSeq + 1); ts = (Get-NowIso)
      user = $(if ($User) { $User } elseif ($script:CurrentUser) { $script:CurrentUser } else { "-" })
      ip = $(if ($SourceIp) { $SourceIp } elseif ($script:CurrentIp) { $script:CurrentIp } else { "-" })
      action = $Action; resource = (Hide-Secrets (Limit-Text $Resource 200)); result = $Result; severity = $Severity
      cid = $(if ($script:CorrelationId) { $script:CorrelationId } else { "-" })
      detail = (Hide-Secrets (Limit-Text (($Detail -replace "[\r\n]+", " ")) 300)); prev = $script:AuditLastHash
    }
    $rec["hash"] = Get-AuditHash ([pscustomobject]$rec)
    $file = Join-Path $script:AuditDir ("audit-" + [DateTime]::UtcNow.ToString("yyyyMM") + ".jsonl")
    [System.IO.File]::AppendAllText($file, (ConvertTo-Json -InputObject $rec -Compress) + [Environment]::NewLine)
    $script:AuditSeq = $rec["seq"]; $script:AuditLastHash = $rec["hash"]
    # Security-relevant platform activity also feeds the SIEM, so the detection rules run on real events.
    if ($Action -match '^(auth\.|authz\.|user\.|mfa\.|scan\.active\.(start|refused))' -and (Get-Command Send-PlatformEvent -ErrorAction SilentlyContinue)) { Send-PlatformEvent $rec }
  } catch {
    $script:AuditFailures++
    Write-Log "ERROR" "audit write failed: $($_.Exception.Message)"
  }
}

# Walks every retained record in order. ok=false names the first record that does not fit.
function Test-AuditChain {
  $count = 0; $prev = $null; $seq = $null
  foreach ($f in (Get-AuditFiles)) {
    $n = 0
    foreach ($line in [System.IO.File]::ReadLines($f.FullName)) {
      $n++
      if (-not $line.Trim()) { continue }
      try { $r = ConvertFrom-JsonText $line } catch { return @{ ok = $false; records = $count; file = $f.Name; line = $n; problem = "line is not valid JSON" } }
      $o = [pscustomobject]@{ seq = $r["seq"]; ts = $r["ts"]; user = $r["user"]; ip = $r["ip"]; action = $r["action"]; resource = $r["resource"]
                              result = $r["result"]; severity = $r["severity"]; cid = $r["cid"]; detail = $r["detail"]; prev = $r["prev"] }
      if ($null -ne $prev -and [string]$r["prev"] -ne $prev) { return @{ ok = $false; records = $count; file = $f.Name; line = $n; problem = "previous-record hash does not match (a record was changed, removed or inserted before this one)" } }
      if ($null -ne $seq -and [int64]$r["seq"] -ne $seq + 1) { return @{ ok = $false; records = $count; file = $f.Name; line = $n; problem = "sequence number gap (expected $($seq + 1), found $($r['seq']))" } }
      if ((Get-AuditHash $o) -ne [string]$r["hash"]) { return @{ ok = $false; records = $count; file = $f.Name; line = $n; problem = "record contents do not match its hash" } }
      $prev = [string]$r["hash"]; $seq = [int64]$r["seq"]; $count++
    }
  }
  if ($count -gt 0 -and $prev -ne $script:AuditLastHash) { return @{ ok = $false; records = $count; file = $null; line = 0; problem = "the newest record is not the one the server last wrote (records were removed from the end)" } }
  return @{ ok = $true; records = $count; file = $null; line = 0; problem = $null }
}

# Newest first. Filters: user, action prefix, result, severity, from/to (ISO text).
function Get-AuditEvents {
  param([string]$User = "", [string]$Action = "", [string]$Result = "", [string]$Severity = "", [string]$From = "", [string]$To = "", [int]$Limit = 100, [int]$Offset = 0)
  $out = New-Object System.Collections.ArrayList; $skipped = 0
  $files = @(Get-AuditFiles); [array]::Reverse($files)
  foreach ($f in $files) {
    $lines = @([System.IO.File]::ReadAllLines($f.FullName)); [array]::Reverse($lines)
    foreach ($line in $lines) {
      if (-not $line.Trim()) { continue }
      try { $r = ConvertFrom-JsonText $line } catch { continue }
      if ($User -and ([string]$r["user"]) -ne $User) { continue }
      if ($Action -and -not ([string]$r["action"]).StartsWith($Action)) { continue }
      if ($Result -and [string]$r["result"] -ne $Result) { continue }
      if ($Severity -and [string]$r["severity"] -ne $Severity) { continue }
      if ($From -and [string]$r["ts"] -lt $From) { continue }
      if ($To -and [string]$r["ts"] -gt $To) { continue }
      if ($skipped -lt $Offset) { $skipped++; continue }
      [void]$out.Add($r)
      if ($out.Count -ge $Limit) { return ,($out.ToArray()) }
    }
  }
  return ,($out.ToArray())
}

# Recent activity for the dashboard: who did what, newest first. Deliberately leaves out the
# audit "detail" text, the source address and the hash chain; the full record stays in the audit log.
function Get-RecentActivity([int]$Limit = 20) {
  $skip = @("authz.csrf", "siem.ingest.denied", "siem.ingest.cap", "soar.approval.expired", "vuln.acceptance.expired", "config.reload")
  $raw = Get-AuditEvents -Limit 120
  $out = New-Object System.Collections.ArrayList
  foreach ($r in $raw) {
    $a = [string]$r["action"]
    if ($skip -contains $a -or $a -like "audit.verify") { continue }
    if ($a -eq "authz.denied") { continue }
    [void]$out.Add(@{ ts = $r["ts"]; user = $r["user"]; action = $a; resource = $r["resource"]; result = $r["result"]; severity = $r["severity"] })
    if ($out.Count -ge $Limit) { break }
  }
  return $out.ToArray()
}

function ConvertTo-AuditCsv($Events) {
  $cols = @("seq", "ts", "user", "ip", "action", "resource", "result", "severity", "cid", "detail", "hash")
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.AppendLine(($cols -join ","))
  foreach ($e in $Events) {
    $cells = foreach ($c in $cols) {
      $v = [string]$e[$c]
      if ($v -match '^[=+\-@\t\r]') { $v = "'" + $v }          # spreadsheet formula injection
      '"' + ($v -replace '"', '""') + '"'
    }
    [void]$sb.AppendLine(($cells -join ","))
  }
  return $sb.ToString()
}
