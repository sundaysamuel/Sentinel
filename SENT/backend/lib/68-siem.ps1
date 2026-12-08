# ==============================================================================
# 68-siem.ps1  -  SIEM foundation: log sources, parsing, normalisation, storage, search
#
# Honest scope (see docs/SIEM.md):
#   * events arrive over HTTPS/HTTP at POST /api/siem/ingest (bearer token per log source);
#     syslog UDP/TCP is handled by the separate backend/syslog-forwarder.ps1 process
#   * parsers: JSON (incl. Windows event fields), syslog RFC 3164/5424 (+ sshd lines), CEF, plain text
#   * events are normalised to a flat, ECS-like field set ("source.ip", "event.action", ...)
#   * storage is append-only JSON lines per UTC day; search scans the in-memory window of the
#     newest events by default and, on request, a bounded scan of the files
#   * this is NOT a high-volume pipeline: the server is single-threaded. Plan for tens of events
#     per second, not thousands. Measure on your hardware before relying on it.
# ==============================================================================

$script:SiemDir = $null
$script:SiemSettings = @{ retentionDays = 30; maxEventsPerDay = 200000; maxBatch = 500; ringSize = 5000; dedupSeconds = 3600; scanLines = 50000 }
$script:SiemRing = New-Object System.Collections.ArrayList
$script:SiemDayCounts = @{}
$script:SiemSources = New-Object System.Collections.ArrayList
$script:SiemRate = @{}
$script:SiemStats = @{ ingested = 0; rejected = 0; parseErrors = 0; since = $null }
$script:SiemCategories = @("authentication", "network", "process", "iam", "web", "host", "file", "malware", "other")

# ConvertTo-Array returns ,array (one object); wrapping it in @() or piping it nests it. This returns a plain list.
function As-List($Value) { $a = ConvertTo-Array $Value; return @($a) }

# --------------------------------------------------------------- setup ----------
function Initialize-Siem([string]$DataDir, $Config) {
  $script:SiemDir = Join-Path $DataDir "siem"
  if (-not (Test-Path -LiteralPath $script:SiemDir)) { New-Item -ItemType Directory -Force -Path $script:SiemDir | Out-Null }
  $c = if ($Config -is [System.Collections.IDictionary]) { $Config["siem"] } else { $null }
  if ($c -is [System.Collections.IDictionary]) {
    foreach ($k in @("retentionDays", "maxEventsPerDay", "maxBatch", "ringSize", "dedupSeconds", "scanLines")) { if ($c[$k]) { $script:SiemSettings[$k] = [int]$c[$k] } }
  }
  $script:SiemSettings.retentionDays = [Math]::Max(1, $script:SiemSettings.retentionDays)
  $script:SiemSettings.maxBatch = [Math]::Min(1000, [Math]::Max(1, $script:SiemSettings.maxBatch))
  $script:SiemRing = New-Object System.Collections.ArrayList
  $script:SiemDayCounts = @{}
  $script:SiemStats = @{ ingested = 0; rejected = 0; parseErrors = 0; since = (Get-NowIso) }
  $script:SiemRate = @{}
  Remove-ExpiredSiemFiles
  Import-SiemSources
  Import-SiemRing
  Initialize-Detection
}

function Get-SiemEventFiles { if (-not $script:SiemDir) { return ,@() }; $f = @(Get-ChildItem -LiteralPath $script:SiemDir -Filter "events-*.jsonl" | Sort-Object Name); return ,$f }

function Remove-ExpiredSiemFiles {
  $cutoff = [DateTime]::UtcNow.AddDays(-$script:SiemSettings.retentionDays).ToString("yyyyMMdd")
  foreach ($f in (Get-SiemEventFiles)) {
    if ($f.BaseName -match '^events-(\d{8})$' -and $Matches[1] -lt $cutoff) { Remove-Item -LiteralPath $f.FullName -Force; Write-Log "INFO" "siem retention: removed $($f.Name)" }
  }
}

function Import-SiemRing {
  $files = Get-SiemEventFiles; $files = @($files); [array]::Reverse($files)
  $got = New-Object System.Collections.ArrayList
  foreach ($f in $files) {
    $lines = @([System.IO.File]::ReadAllLines($f.FullName) | Where-Object { $_.Trim() })
    if ($f.BaseName -match '^events-(\d{8})$') { $script:SiemDayCounts[$Matches[1]] = $lines.Count }
    if ($got.Count -ge $script:SiemSettings.ringSize) { continue }
    for ($i = $lines.Count - 1; $i -ge 0 -and $got.Count -lt $script:SiemSettings.ringSize; $i--) { try { [void]$got.Add((ConvertFrom-JsonText $lines[$i])) } catch { } }
  }
  $got.Reverse()
  foreach ($e in $got) { [void]$script:SiemRing.Add($e) }
}

# ------------------------------------------------------------ log sources -------
function Import-SiemSources {
  $script:SiemSources = New-Object System.Collections.ArrayList
  $p = Join-Path $script:SiemDir "sources.json"
  if (-not (Test-Path -LiteralPath $p)) { return }
  try { foreach ($s in (As-List (ConvertFrom-JsonText ([System.IO.File]::ReadAllText($p))))) { [void]$script:SiemSources.Add($s) } }
  catch { Write-Log "ERROR" "siem sources file unreadable: $($_.Exception.Message)" }
}

function Save-SiemSources {
  $p = Join-Path $script:SiemDir "sources.json"
  Write-FileAtomic $p (ConvertTo-JsonText @($script:SiemSources.ToArray()))
  if ($IsLinux -or $IsMacOS) { try { & chmod 600 $p 2>$null } catch { } }
}

function Get-SourceView($S) {
  return @{ id = $S["id"]; name = $S["name"]; format = $S["format"]; createdAt = $S["createdAt"]; createdBy = $S["createdBy"]
            revoked = [bool]$S["revoked"]; lastSeen = $S["lastSeen"]; eventCount = [int64]$S["eventCount"]; tokenHint = $S["tokenHint"] }
}

function Get-SiemSourceViews {
  $rows = New-Object System.Collections.ArrayList
  $p = $script:PlatformSource; $v = Get-SourceView $p; $v["tokenHint"] = "built in"; $v["builtin"] = $true; [void]$rows.Add($v)
  foreach ($s in $script:SiemSources) { [void]$rows.Add((Get-SourceView $s)) }
  return ,@($rows.ToArray())
}

function New-SiemSource([string]$Name, [string]$Format) {
  $Name = $Name.Trim()
  if ($Name -notmatch '^[A-Za-z0-9 ._-]{2,60}$') { Throw-ApiError 400 "invalid_name" "Source name must be 2 to 60 characters: letters, digits, space, dot, dash or underscore." }
  if ($Format -notin @("json", "syslog", "cef", "text", "zeek", "suricata", "wazuh")) { Throw-ApiError 400 "invalid_format" "Format must be json, syslog, cef, text, zeek, suricata or wazuh." }
  foreach ($s in $script:SiemSources) { if (-not $s["revoked"] -and $s["name"] -eq $Name) { Throw-ApiError 409 "source_exists" "A log source with that name already exists." } }
  $token = "csi_" + (New-RandomHex 24)
  $s = @{ id = (New-Id "src"); name = $Name; format = $Format; tokenHash = (Get-Sha256Hex $token); tokenHint = $token.Substring(0, 8) + "..."
          createdAt = (Get-NowIso); createdBy = [string]$script:CurrentUser; revoked = $false; lastSeen = $null; eventCount = 0 }
  [void]$script:SiemSources.Add($s); Save-SiemSources; Register-Secret $token
  Write-Audit -Action "siem.source.create" -Resource $Name -Severity "notice" -Detail "format $Format"
  return @{ source = (Get-SourceView $s); token = $token }
}

function Revoke-SiemSource([string]$Id) {
  foreach ($s in $script:SiemSources) {
    if ($s["id"] -eq $Id) {
      $s["revoked"] = $true; Save-SiemSources
      Write-Audit -Action "siem.source.revoke" -Resource ([string]$s["name"]) -Severity "warning"
      return (Get-SourceView $s)
    }
  }
  Throw-ApiError 404 "not_found" "No such log source."
}

# Constant-time lookup: every active source is compared, so timing does not reveal which token prefix matched.
function Find-SiemSourceByToken([string]$Token) {
  if (-not $Token -or $Token.Length -gt 200) { return $null }
  $h = [Text.Encoding]::UTF8.GetBytes((Get-Sha256Hex $Token)); $found = $null
  foreach ($s in $script:SiemSources) {
    $same = Test-BytesEqual $h ([Text.Encoding]::UTF8.GetBytes([string]$s["tokenHash"]))
    if ($same -and -not $s["revoked"]) { $found = $s }
  }
  return $found
}

# ------------------------------------------------------- field helpers ---------
function Remove-ControlChars([string]$Text) { return ($Text -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '') }

function Set-SiemField($E, [string]$Name, $Value, [int]$Max = 500) {
  if ($null -eq $Value) { return }
  $t = Limit-Text (Remove-ControlChars ([string]$Value)) $Max
  $t = $t.Trim()
  if ($t -eq "" -or $t -eq "-") { return }
  $E[$Name] = $t
}

function Set-SiemIp($E, [string]$Name, $Value) {
  if ($null -eq $Value) { return }
  $t = ([string]$Value).Trim()
  if ($t -eq "" -or $t -eq "-") { return }
  $c = ConvertTo-CanonicalIp $t
  if ($c) { $E[$Name] = $c } else { Add-SiemTag $E "invalid-$($Name -replace '\.', '-')" }
}

function Set-SiemPort($E, [string]$Name, $Value) {
  $n = 0
  if ($null -ne $Value -and [int]::TryParse(([string]$Value).Trim(), [ref]$n) -and $n -ge 0 -and $n -le 65535) { $E[$Name] = $n }
}

function Add-SiemTag($E, [string]$Tag) { if (-not $E["tags"]) { $E["tags"] = @() }; if ($E["tags"] -notcontains $Tag) { $E["tags"] = @($E["tags"]) + $Tag } }

function Get-AnyField($Obj, [string[]]$Names) {
  if ($Obj -isnot [System.Collections.IDictionary]) { return $null }
  foreach ($n in $Names) {
    foreach ($k in @($Obj.Keys)) { if ([string]$k -ieq $n -and $null -ne $Obj[$k] -and $Obj[$k] -isnot [System.Collections.IDictionary] -and [string]$Obj[$k] -ne "") { return $Obj[$k] } }
    if ($n.Contains(".")) {
      $cur = $Obj
      foreach ($part in $n.Split(".")) {
        if ($cur -isnot [System.Collections.IDictionary]) { $cur = $null; break }
        $next = $null; foreach ($k in @($cur.Keys)) { if ([string]$k -ieq $part) { $next = $cur[$k]; break } }
        $cur = $next
      }
      if ($null -ne $cur -and $cur -isnot [System.Collections.IDictionary] -and [string]$cur -ne "") { return $cur }
    }
  }
  return $null
}

function ConvertTo-SiemTime($Value) {
  if ($null -eq $Value) { return $null }
  if ($Value -is [DateTime]) { return $Value.ToUniversalTime() }
  $s = ([string]$Value).Trim()
  if ($s -match '^\d{10}(\.\d+)?$') { return [DateTimeOffset]::FromUnixTimeSeconds([long][Math]::Floor([double]::Parse($s, [Globalization.CultureInfo]::InvariantCulture))).UtcDateTime }
  if ($s -match '^\d{13}$') { return [DateTimeOffset]::FromUnixTimeMilliseconds([long]$s).UtcDateTime }
  $out = [DateTimeOffset]::MinValue
  if ([DateTimeOffset]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$out)) { return $out.UtcDateTime }
  return $null
}

function New-BaseEvent([string]$SourceName, [string]$Format) {
  $e = [ordered]@{ id = (New-RandomHex 8); ingested = (Get-NowIso); "log.source" = $SourceName; "log.format" = $Format; "event.category" = "other"; "event.outcome" = "unknown"; tags = @() }
  return $e
}

# --------------------------------------------------------------- parsers --------
$script:WinEventMap = @{
  "4624" = @("authentication", "logon-success", "success"); "4625" = @("authentication", "logon-failed", "failure")
  "4634" = @("authentication", "logoff", "success"); "4647" = @("authentication", "logoff", "success"); "4672" = @("authentication", "privileged-logon", "success")
  "4688" = @("process", "process-created", "success"); "4720" = @("iam", "user-created", "success"); "4722" = @("iam", "user-enabled", "success")
  "4724" = @("iam", "password-reset", "success"); "4726" = @("iam", "user-deleted", "success")
  "4728" = @("iam", "group-member-added", "success"); "4732" = @("iam", "group-member-added", "success"); "4756" = @("iam", "group-member-added", "success")
  "1102" = @("host", "audit-log-cleared", "success"); "104" = @("host", "audit-log-cleared", "success"); "7045" = @("host", "service-installed", "success")
}

function ConvertFrom-JsonLogEvent($Obj, [string]$SourceName) {
  $e = New-BaseEvent $SourceName "json"
  $ts = ConvertTo-SiemTime (Get-AnyField $Obj @("@timestamp", "timestamp", "time", "TimeCreated", "ts", "event.created"))
  if ($ts) { $e["timestamp"] = $ts.ToString("o") } else { $e["timestamp"] = $e["ingested"]; Add-SiemTag $e "time-from-ingest" }
  Set-SiemField $e "message" (Get-AnyField $Obj @("message", "msg", "Message", "log"))  2000
  Set-SiemField $e "host.name" (Get-AnyField $Obj @("host.name", "hostname", "host", "Computer", "computer_name")) 120
  Set-SiemIp $e "source.ip" (Get-AnyField $Obj @("source.ip", "src_ip", "srcip", "source_ip", "client_ip", "IpAddress", "SourceNetworkAddress", "remote_addr"))
  Set-SiemIp $e "destination.ip" (Get-AnyField $Obj @("destination.ip", "dst_ip", "dstip", "dest_ip", "destination_ip"))
  Set-SiemPort $e "source.port" (Get-AnyField $Obj @("source.port", "src_port", "spt", "IpPort"))
  Set-SiemPort $e "destination.port" (Get-AnyField $Obj @("destination.port", "dst_port", "dpt", "dest_port"))
  Set-SiemField $e "user.name" (Get-AnyField $Obj @("user.name", "username", "user", "TargetUserName", "SubjectUserName", "account")) 120
  Set-SiemField $e "process.name" (Get-AnyField $Obj @("process.name", "process", "NewProcessName", "Image")) 260
  Set-SiemField $e "process.command_line" (Get-AnyField $Obj @("process.command_line", "command_line", "CommandLine")) 1500
  Set-SiemField $e "url.original" (Get-AnyField $Obj @("url.original", "url", "request_uri", "uri", "request")) 1500
  Set-SiemField $e "http.method" (Get-AnyField $Obj @("http.request.method", "method", "http_method")) 10
  Set-SiemField $e "http.user_agent" (Get-AnyField $Obj @("user_agent.original", "user_agent", "http_user_agent", "ua")) 300
  Set-SiemField $e "dns.question.name" (Get-AnyField $Obj @("dns.question.name", "query", "qname", "QueryName")) 253
  Set-SiemField $e "url.domain" (Get-AnyField $Obj @("url.domain", "domain")) 253
  Set-SiemField $e "file.hash.sha256" (Get-AnyField $Obj @("file.hash.sha256", "sha256", "SHA256")) 64
  Set-SiemField $e "file.hash.sha1" (Get-AnyField $Obj @("file.hash.sha1", "sha1")) 40
  Set-SiemField $e "file.hash.md5" (Get-AnyField $Obj @("file.hash.md5", "md5")) 32
  $st = Get-AnyField $Obj @("http.response.status_code", "status", "status_code"); $n = 0
  if ($null -ne $st -and [int]::TryParse([string]$st, [ref]$n) -and $n -ge 100 -and $n -le 599) { $e["http.status"] = $n }
  $code = Get-AnyField $Obj @("event.code", "EventID", "event_id", "winlog.event_id", "EventCode")
  if ($null -ne $code) {
    $code = ([string]$code).Trim(); Set-SiemField $e "event.code" $code 20
    if ($script:WinEventMap.ContainsKey($code)) { $m = $script:WinEventMap[$code]; $e["event.category"] = $m[0]; $e["event.action"] = $m[1]; $e["event.outcome"] = $m[2] }
  }
  $cat = Get-AnyField $Obj @("event.category", "category"); if ($cat -and ($script:SiemCategories -contains ([string]$cat).ToLowerInvariant())) { $e["event.category"] = ([string]$cat).ToLowerInvariant() }
  $act = Get-AnyField $Obj @("event.action", "action"); if ($act) { Set-SiemField $e "event.action" ([string]$act).ToLowerInvariant() 80 }
  $out = Get-AnyField $Obj @("event.outcome", "outcome", "result")
  if ($out) { $o = ([string]$out).ToLowerInvariant(); if ($o -in @("success", "succeeded", "ok", "allowed", "accept")) { $e["event.outcome"] = "success" } elseif ($o -in @("failure", "failed", "fail", "denied", "deny", "blocked", "error")) { $e["event.outcome"] = "failure" } }
  $tg = Get-AnyField $Obj @("tags"); if ($tg) { foreach ($t in (As-List $tg | Select-Object -First 10)) { Add-SiemTag $e (Limit-Text ([string]$t) 40) } }
  $e["raw"] = Limit-Text (ConvertTo-JsonText $Obj 6) 2000
  return $e
}

function ConvertFrom-SyslogMessage([string]$Line, [string]$SourceName) {
  $e = New-BaseEvent $SourceName "syslog"
  $rest = $Line; $ts = $null; $hostName = $null; $app = $null
  if ($rest -match '^<(\d{1,3})>(.*)$') {
    $pri = [int]$Matches[1]; $rest = $Matches[2]
    $e["event.severity_syslog"] = $pri % 8
  }
  if ($rest -match '^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[.*?\])\s*(.*)$') {          # RFC 5424
    $ts = ConvertTo-SiemTime $Matches[1]; $hostName = $Matches[2]; $app = $Matches[3]; $msg = $Matches[7]
  } elseif ($rest -match '^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$') {   # RFC 3164, year and zone absent
    $ts = ConvertTo-SiemTime ("{0} {1} {2} {3}" -f $Matches[1], $Matches[2], [DateTime]::UtcNow.Year, $Matches[3])
    if ($ts -and $ts -gt [DateTime]::UtcNow.AddDays(1)) { $ts = $ts.AddYears(-1) }
    $hostName = $Matches[4]; $msg = $Matches[5]
    if ($msg -match '^([A-Za-z0-9_.\-/]+)(\[\d+\])?:\s*(.*)$') { $app = $Matches[1]; $msg = $Matches[3] }
  } else { $msg = $rest; Add-SiemTag $e "syslog-unparsed-header" }
  if ($ts) { $e["timestamp"] = $ts.ToString("o") } else { $e["timestamp"] = $e["ingested"]; Add-SiemTag $e "time-from-ingest" }
  Set-SiemField $e "host.name" $hostName 120; Set-SiemField $e "process.name" $app 120; Set-SiemField $e "message" $msg 2000
  # sshd: the two lines that matter most for brute-force detection
  if ($msg -match '^Failed (password|publickey|keyboard-interactive/pam) for (invalid user )?(\S+) from (\S+) port (\d+)') {
    $e["event.category"] = "authentication"; $e["event.action"] = "logon-failed"; $e["event.outcome"] = "failure"
    Set-SiemField $e "user.name" $Matches[3] 120; Set-SiemIp $e "source.ip" $Matches[4]; Set-SiemPort $e "source.port" $Matches[5]
  } elseif ($msg -match '^Accepted (password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port (\d+)') {
    $e["event.category"] = "authentication"; $e["event.action"] = "logon-success"; $e["event.outcome"] = "success"
    Set-SiemField $e "user.name" $Matches[2] 120; Set-SiemIp $e "source.ip" $Matches[3]; Set-SiemPort $e "source.port" $Matches[4]
  } elseif ($msg -match '^Invalid user (\S+) from (\S+)') {
    $e["event.category"] = "authentication"; $e["event.action"] = "logon-failed"; $e["event.outcome"] = "failure"
    Set-SiemField $e "user.name" $Matches[1] 120; Set-SiemIp $e "source.ip" $Matches[2]
  }
  $e["raw"] = Limit-Text (Remove-ControlChars $Line) 2000
  return $e
}

function ConvertFrom-CefMessage([string]$Line, [string]$SourceName) {
  $e = New-BaseEvent $SourceName "cef"
  $i = $Line.IndexOf("CEF:"); if ($i -lt 0) { throw "not a CEF line" }
  $body = $Line.Substring($i + 4)
  $parts = New-Object System.Collections.ArrayList; $cur = New-Object System.Text.StringBuilder; $esc = $false
  for ($k = 0; $k -lt $body.Length -and $parts.Count -lt 7; $k++) {
    $ch = $body[$k]
    if ($esc) { [void]$cur.Append($ch); $esc = $false } elseif ($ch -eq '\') { $esc = $true } elseif ($ch -eq '|') { [void]$parts.Add($cur.ToString()); [void]$cur.Clear() } else { [void]$cur.Append($ch) }
  }
  if ($parts.Count -lt 7) { throw "CEF header incomplete" }
  $ext = $body.Substring($k)
  $kv = @{}
  foreach ($m in [regex]::Matches($ext, '(\w+)=(.*?)(?=\s\w+=|$)')) { $kv[$m.Groups[1].Value] = $m.Groups[2].Value.Trim() }
  $ts = ConvertTo-SiemTime $(if ($kv["rt"]) { $kv["rt"] } elseif ($kv["start"]) { $kv["start"] } else { $null })
  if ($ts) { $e["timestamp"] = $ts.ToString("o") } else { $e["timestamp"] = $e["ingested"]; Add-SiemTag $e "time-from-ingest" }
  Set-SiemField $e "message" $(if ($kv["msg"]) { $kv["msg"] } else { $parts[5] }) 2000
  Set-SiemField $e "event.action" ($parts[5].ToLowerInvariant() -replace '\s+', '-') 80
  Set-SiemField $e "event.code" $parts[4] 40
  Set-SiemField $e "observer.product" ($parts[1] + " " + $parts[2]) 120
  Set-SiemIp $e "source.ip" $kv["src"]; Set-SiemIp $e "destination.ip" $kv["dst"]
  Set-SiemPort $e "source.port" $kv["spt"]; Set-SiemPort $e "destination.port" $kv["dpt"]
  Set-SiemField $e "user.name" $(if ($kv["suser"]) { $kv["suser"] } else { $kv["duser"] }) 120
  Set-SiemField $e "host.name" $(if ($kv["dvchost"]) { $kv["dvchost"] } elseif ($kv["shost"]) { $kv["shost"] } else { $kv["dhost"] }) 120
  Set-SiemField $e "url.original" $kv["request"] 1500
  $o = ([string]$kv["outcome"]).ToLowerInvariant()
  if ($o -in @("success", "succeeded", "ok", "allow", "allowed", "permit")) { $e["event.outcome"] = "success" } elseif ($o -in @("failure", "failed", "fail", "deny", "denied", "block", "blocked")) { $e["event.outcome"] = "failure" }
  $act = ([string]$kv["act"]).ToLowerInvariant()
  if ($act -match 'deny|block|drop|reject') { $e["event.outcome"] = "failure" } elseif ($act -match 'allow|permit|accept') { $e["event.outcome"] = "success" }
  if ($e["destination.port"] -and -not $e["url.original"]) { $e["event.category"] = "network" }
  $sev = 0; if ([int]::TryParse($parts[6], [ref]$sev)) { $e["event.severity_cef"] = $sev }
  $e["raw"] = Limit-Text (Remove-ControlChars $Line) 2000
  return $e
}

function ConvertFrom-TextMessage([string]$Line, [string]$SourceName) {
  $e = New-BaseEvent $SourceName "text"
  $e["timestamp"] = $e["ingested"]; Add-SiemTag $e "time-from-ingest"
  Set-SiemField $e "message" $Line 2000; $e["raw"] = Limit-Text (Remove-ControlChars $Line) 2000
  return $e
}

function ConvertTo-SiemEvent($Item, [string]$Format, [string]$SourceName) {
  switch ($Format) {
    "json" {
      if ($Item -is [string]) { try { $Item = ConvertFrom-JsonText $Item } catch { throw "not valid JSON" } }
      if ($Item -isnot [System.Collections.IDictionary]) { throw "JSON events must be objects" }
      return (ConvertFrom-JsonLogEvent $Item $SourceName)
    }
    "syslog" { if ($Item -isnot [string]) { throw "syslog events must be text lines" }; return (ConvertFrom-SyslogMessage $Item $SourceName) }
    "cef"    { if ($Item -isnot [string]) { throw "CEF events must be text lines" };    return (ConvertFrom-CefMessage $Item $SourceName) }
    "text"   { return (ConvertFrom-TextMessage ([string]$Item) $SourceName) }
    { $_ -in @("zeek", "suricata", "wazuh") } { return (ConvertTo-SensorEvent $Item $Format $SourceName) }
  }
  throw "unknown format"
}

# ----------------------------------------------------------- storage -----------
function Write-SiemEvents($Events) {
  $day = [DateTime]::UtcNow.ToString("yyyyMMdd")
  if (-not $script:SiemDayCounts.ContainsKey($day)) { $script:SiemDayCounts[$day] = 0 }
  $room = $script:SiemSettings.maxEventsPerDay - $script:SiemDayCounts[$day]
  if ($room -le 0) { return 0 }
  $take = @($Events | Select-Object -First $room)
  $sb = New-Object System.Text.StringBuilder
  foreach ($e in $take) { [void]$sb.Append((ConvertTo-JsonText $e 6)); [void]$sb.Append("`n") }
  [System.IO.File]::AppendAllText((Join-Path $script:SiemDir "events-$day.jsonl"), $sb.ToString())
  $script:SiemDayCounts[$day] += $take.Count
  foreach ($e in $take) { [void]$script:SiemRing.Add($e) }
  $over = $script:SiemRing.Count - $script:SiemSettings.ringSize
  if ($over -gt 0) { $script:SiemRing.RemoveRange(0, $over) }
  return $take.Count
}

# Entry point used by the API route and by the tests. Never throws for a bad single event.
function Invoke-SiemIngest($Source, $Items, [string]$FormatOverride = "") {
  $format = if ($FormatOverride) { $FormatOverride } else { [string]$Source["format"] }
  $items = @(As-List $Items)
  if ($items.Count -eq 0) { Throw-ApiError 400 "no_events" "The request contained no events." }
  if ($items.Count -gt $script:SiemSettings.maxBatch) { Throw-ApiError 413 "batch_too_large" "At most $($script:SiemSettings.maxBatch) events per request." }
  $good = New-Object System.Collections.ArrayList; $bad = 0; $reasons = New-Object System.Collections.ArrayList
  foreach ($it in $items) {
    try { [void]$good.Add((ConvertTo-SiemEvent $it $format ([string]$Source["name"]))) }
    catch { $bad++; if ($reasons.Count -lt 3) { [void]$reasons.Add((Limit-Text $_.Exception.Message 120)) } }
  }
  $stored = 0
  if ($good.Count -gt 0) {
    if (Get-Command Invoke-IocEnrich -ErrorAction SilentlyContinue) { foreach ($e in $good) { try { [void](Invoke-IocEnrich $e) } catch { Write-Log "WARN" "indicator match failed: $($_.Exception.Message)" } } }
    $stored = Write-SiemEvents $good.ToArray()
    if (Get-Command Save-IocsIfDirty -ErrorAction SilentlyContinue) { Save-IocsIfDirty }
    $kept = @($good.ToArray() | Select-Object -First $stored)
    foreach ($e in $kept) { [void](Invoke-Detection $e) }
    Save-AlertsIfDirty
  }
  $dropped = $good.Count - $stored
  $script:SiemStats.ingested += $stored; $script:SiemStats.rejected += ($bad + $dropped); $script:SiemStats.parseErrors += $bad
  $Source["lastSeen"] = Get-NowIso; $Source["eventCount"] = [int64]$Source["eventCount"] + $stored
  Save-SiemSources
  if ($dropped -gt 0) { Write-Audit -Action "siem.ingest.cap" -Resource ([string]$Source["name"]) -Severity "high" -Result "failure" -Detail "daily event cap reached; $dropped event(s) dropped" }
  return @{ accepted = $stored; rejected = ($bad + $dropped); parseErrors = $bad; droppedForCap = $dropped; reasons = @($reasons.ToArray()) }
}

# Per-source request budget (separate from the per-IP budget and from user rate limits).
function Assert-SourceBudget($Source, [int]$MaxPerMinute = 120) {
  $now = [DateTime]::UtcNow; $key = [string]$Source["id"]; $kept = New-Object System.Collections.ArrayList
  if ($script:SiemRate.ContainsKey($key)) { foreach ($t in $script:SiemRate[$key]) { if (($now - $t).TotalSeconds -lt 60) { [void]$kept.Add($t) } } }
  if ($kept.Count -ge $MaxPerMinute) { $script:SiemRate[$key] = $kept; Throw-ApiError 429 "rate_limited" "This log source is sending too fast. Batch events and retry shortly." @{ retryAfter = 10 } }
  [void]$kept.Add($now); $script:SiemRate[$key] = $kept
}

# ------------------------------------------------------------- search ----------
function Test-SiemEventMatch($E, $F) {
  if ($F.Category -and [string]$E["event.category"] -ne $F.Category) { return $false }
  if ($F.Outcome -and [string]$E["event.outcome"] -ne $F.Outcome) { return $false }
  if ($F.SourceIp -and [string]$E["source.ip"] -ne $F.SourceIp) { return $false }
  if ($F.User -and [string]$E["user.name"] -ine $F.User) { return $false }
  if ($F.Host -and [string]$E["host.name"] -ine $F.Host) { return $false }
  if ($F.Source -and [string]$E["log.source"] -ine $F.Source) { return $false }
  if ($F.Action -and [string]$E["event.action"] -ine $F.Action) { return $false }
  if ($F.Tag -and @($E["tags"]) -notcontains $F.Tag) { return $false }
  if ($F.From -and [string]$E["timestamp"] -lt $F.From) { return $false }
  if ($F.To -and [string]$E["timestamp"] -gt $F.To) { return $false }
  if ($F.Q) {
    $hay = "$($E['message']) $($E['raw']) $($E['user.name']) $($E['host.name']) $($E['source.ip']) $($E['destination.ip']) $($E['event.action']) $($E['url.original']) $($E['process.command_line'])"
    if ($hay.IndexOf($F.Q, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
  }
  return $true
}

# Default: the in-memory window of the newest events. Archive: a bounded scan of the files.
function Search-SiemEvents($Filter, [int]$Limit = 100, [int]$Offset = 0, [bool]$Archive = $false) {
  $out = New-Object System.Collections.ArrayList; $skipped = 0; $scanned = 0; $truncated = $false
  if (-not $Archive) {
    for ($i = $script:SiemRing.Count - 1; $i -ge 0; $i--) {
      $scanned++
      $e = $script:SiemRing[$i]
      if (-not (Test-SiemEventMatch $e $Filter)) { continue }
      if ($skipped -lt $Offset) { $skipped++; continue }
      [void]$out.Add($e); if ($out.Count -ge $Limit) { break }
    }
    return @{ events = @($out.ToArray()); scanned = $scanned; scope = "recent"; truncated = $false; windowSize = $script:SiemRing.Count }
  }
  $files = Get-SiemEventFiles; $files = @($files); [array]::Reverse($files)
  :outer foreach ($f in $files) {
    $lines = @([System.IO.File]::ReadAllLines($f.FullName)); [array]::Reverse($lines)
    foreach ($line in $lines) {
      if (-not $line.Trim()) { continue }
      if ($scanned -ge $script:SiemSettings.scanLines) { $truncated = $true; break outer }
      $scanned++
      try { $e = ConvertFrom-JsonText $line } catch { continue }
      if (-not (Test-SiemEventMatch $e $Filter)) { continue }
      if ($skipped -lt $Offset) { $skipped++; continue }
      [void]$out.Add($e); if ($out.Count -ge $Limit) { break outer }
    }
  }
  return @{ events = @($out.ToArray()); scanned = $scanned; scope = "archive"; truncated = $truncated; windowSize = $null }
}

# Every number here is counted from stored events and alerts. Nothing is simulated.
function Get-SiemSummary {
  $now = [DateTime]::UtcNow; $cut = $now.AddHours(-24).ToString("o")
  $byCat = @{}; $byOutcome = @{}; $topIp = @{}; $topUser = @{}; $hours = New-Object 'int[]' 24; $n = 0; $oldest = $null
  foreach ($e in $script:SiemRing) {
    if ($null -eq $oldest) { $oldest = [string]$e["timestamp"] }
    if ([string]$e["timestamp"] -lt $cut) { continue }
    $n++
    $byCat[[string]$e["event.category"]] = 1 + [int]$byCat[[string]$e["event.category"]]
    $byOutcome[[string]$e["event.outcome"]] = 1 + [int]$byOutcome[[string]$e["event.outcome"]]
    if ($e["source.ip"] -and $e["event.outcome"] -eq "failure") { $topIp[[string]$e["source.ip"]] = 1 + [int]$topIp[[string]$e["source.ip"]] }
    if ($e["user.name"] -and $e["event.outcome"] -eq "failure") { $topUser[[string]$e["user.name"]] = 1 + [int]$topUser[[string]$e["user.name"]] }
    $t = ConvertTo-SiemTime $e["timestamp"]; if ($t) { $age = [int][Math]::Floor(($now - $t).TotalHours); if ($age -ge 0 -and $age -lt 24) { $hours[23 - $age]++ } }
  }
  $top = { param($h) $r = @($h.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { @{ value = $_.Key; count = $_.Value } }); return ,$r }
  $alerts = @(Get-SiemAlertList); $open = @($alerts | Where-Object { $_["status"] -in @("new", "investigating") })
  $sev = @{ critical = 0; high = 0; medium = 0; low = 0 }; foreach ($a in $open) { if ($sev.ContainsKey([string]$a["severity"])) { $sev[[string]$a["severity"]]++ } }
  $act = @($script:SiemSources.ToArray() | Where-Object { -not $_["revoked"] }) + @($script:PlatformSource)
  $recent = [DateTime]::UtcNow.AddMinutes(-15); $live = 0
  foreach ($s in $act) { if ($s["lastSeen"]) { $ls = ConvertTo-SiemTime $s["lastSeen"]; if ($ls -and $ls -gt $recent) { $live++ } } }
  $ti = & $top $topIp; $tu = & $top $topUser
  return @{ generatedAt = (Get-NowIso); eventsLast24h = $n; windowSize = $script:SiemRing.Count; windowOldest = $oldest
            byCategory = $byCat; byOutcome = $byOutcome; topFailingIps = $ti; topFailingUsers = $tu; hourly = @($hours)
            alertsOpen = $open.Count; openBySeverity = $sev; alertsTotal = $alerts.Count
            sources = @{ active = $act.Count; sendingLast15m = $live }
            ingest = $script:SiemStats; rules = @{ total = (Get-SiemRules).Count; enabled = @(Get-SiemRules | Where-Object { $_["enabled"] }).Count }
            note = "Counted from stored events. Counts cover the most recent $($script:SiemSettings.ringSize) events held in memory." }
}


# ------------------------------------------- the platform's own activity -------
# Cyber Suite is itself a log source: sign-ins, denied requests, account changes and active checks
# become SIEM events. The source has no token and cannot be revoked, because it never leaves the process.
$script:PlatformSource = @{ id = "src_platform"; name = "Cyber Suite platform"; format = "json"; eventCount = 0; lastSeen = $null; revoked = $false; builtin = $true }
$script:InPlatformEvent = $false

function Send-PlatformEvent($Rec) {
  if ($script:InPlatformEvent -or -not $script:SiemDir) { return }
  $script:InPlatformEvent = $true
  try {
    $action = [string]$Rec["action"]; $res = [string]$Rec["result"]
    $cat = "iam"; $act = $action; $out = "success"
    if ($action -eq "auth.login") { $cat = "authentication"; $act = "logon" }
    elseif ($action -eq "authz.denied") { $act = "access-denied" }
    elseif ($action -like "scan.active.*") { $cat = "network" }
    if ($res -in @("failure", "locked", "denied")) { $out = "failure" }
    $ev = @{ timestamp = [string]$Rec["ts"]; "event.category" = $cat; "event.action" = $act; "event.outcome" = $out
             message = ("{0} {1} on {2} ({3})" -f $action, $res, $Rec["resource"], $Rec["user"]); "host.name" = "cyber-suite" }
    if ($Rec["user"] -and $Rec["user"] -ne "-") { $ev["user.name"] = [string]$Rec["user"] }
    if ($Rec["ip"] -and $Rec["ip"] -ne "-") { $ev["source.ip"] = [string]$Rec["ip"] }
    [void](Invoke-SiemIngest $script:PlatformSource @($ev))
  } catch { Write-Log "WARN" "platform event not forwarded: $($_.Exception.Message)" }
  finally { $script:InPlatformEvent = $false }
}
