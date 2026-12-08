<#
  Cyber Suite syslog forwarder (separate process).

  The web server handles one request at a time, so it does not listen for syslog itself. This
  small process listens on UDP and TCP, groups the lines into batches and POSTs them to
  /api/siem/ingest with a log-source token (create one of format "syslog" on the SOC page).

    pwsh backend/syslog-forwarder.ps1 -Url https://soc.example/api/siem/ingest -UdpPort 5514 -TcpPort 5514

  Token: environment variable CYBERSUITE_SIEM_TOKEN, or a file named by CYBERSUITE_SIEM_TOKEN_FILE.
  Never put the token on the command line.

  Limits: plain UDP/TCP only (no TLS listener: put stunnel or a TLS-terminating relay in front if
  syslog crosses an untrusted network). UDP can lose messages under load and syslog over UDP is
  unauthenticated, so run this on a network segment you trust. Lines are newline-framed (RFC 6587
  octet-counting is not supported). Batches are retried a few times, then dropped and counted.
#>
param(
  [Parameter(Mandatory)][string]$Url,
  [int]$UdpPort = 5514, [int]$TcpPort = 5514, [string]$ListenAddress = "0.0.0.0",
  [int]$BatchSize = 100, [int]$FlushSeconds = 2, [switch]$SkipCertificateCheck, [switch]$NoUdp, [switch]$NoTcp,
  [int]$RunSeconds = 0          # 0 = until stopped (tests use a small number)
)
$ErrorActionPreference = "Stop"
$token = $env:CYBERSUITE_SIEM_TOKEN
if (-not $token -and $env:CYBERSUITE_SIEM_TOKEN_FILE) { $token = ([IO.File]::ReadAllText($env:CYBERSUITE_SIEM_TOKEN_FILE)).Trim() }
if (-not $token) { Write-Error "Set CYBERSUITE_SIEM_TOKEN or CYBERSUITE_SIEM_TOKEN_FILE."; exit 1 }
if ($Url -notmatch '^https?://') { Write-Error "-Url must start with http:// or https://"; exit 1 }
if ($Url -like "http://*" -and $Url -notmatch '^http://(localhost|127\.|\[::1\])') { Write-Warning "Sending the token over plain HTTP to a non-local host. Use https." }

$queue = New-Object System.Collections.Generic.List[string]
$dropped = 0; $sent = 0; $lastFlush = [DateTime]::UtcNow; $started = [DateTime]::UtcNow
$udp = $null; $tcpL = $null; $clients = New-Object System.Collections.ArrayList
if (-not $NoUdp) { $udp = New-Object System.Net.Sockets.UdpClient([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($ListenAddress), $UdpPort)) }
if (-not $NoTcp) { $tcpL = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse($ListenAddress), $TcpPort); $tcpL.Start() }
Write-Host "syslog forwarder up: udp=$(if ($udp) { $UdpPort } else { 'off' }) tcp=$(if ($tcpL) { $TcpPort } else { 'off' }) -> $Url"

function Add-Line([string]$l) {
  $l = $l.TrimEnd("`r", "`n"); if (-not $l.Trim()) { return }
  if ($l.Length -gt 4000) { $l = $l.Substring(0, 4000) }
  if ($queue.Count -ge 20000) { $script:dropped++; return }
  $queue.Add($l)
}
function Send-Batch {
  while ($queue.Count -gt 0) {
    $n = [Math]::Min($BatchSize, $queue.Count); $batch = $queue.GetRange(0, $n)
    $body = @{ events = $batch.ToArray() } | ConvertTo-Json -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($body) -gt 60000 -and $n -gt 1) { $n = [Math]::Max(1, [int]($n / 2)); $batch = $queue.GetRange(0, $n); $body = @{ events = $batch.ToArray() } | ConvertTo-Json -Compress }
    $ok = $false
    for ($try = 1; $try -le 3 -and -not $ok; $try++) {
      try {
        $args2 = @{ Uri = $Url; Method = "POST"; Body = $body; ContentType = "application/json"; Headers = @{ Authorization = "Bearer $token" }; TimeoutSec = 15 }
        if ($SkipCertificateCheck) { $args2["SkipCertificateCheck"] = $true }
        [void](Invoke-RestMethod @args2); $ok = $true
      } catch {
        $code = try { [int]$_.Exception.Response.StatusCode } catch { 0 }
        if ($code -in 400, 401, 413, 422) { Write-Warning "server refused the batch ($code); dropping $n line(s)"; break }
        Start-Sleep -Seconds $try
      }
    }
    $queue.RemoveRange(0, $n)
    if ($ok) { $script:sent += $n } else { $script:dropped += $n }
  }
  $script:lastFlush = [DateTime]::UtcNow
}

try {
  while ($true) {
    $busy = $false
    if ($udp) { while ($udp.Available -gt 0) { $ep = $null; $b = $udp.Receive([ref]$ep); Add-Line ([Text.Encoding]::UTF8.GetString($b)); $busy = $true } }
    if ($tcpL) {
      while ($tcpL.Pending()) { $c = $tcpL.AcceptTcpClient(); $c.ReceiveTimeout = 5000; [void]$clients.Add(@{ c = $c; buf = "" }); $busy = $true }
      foreach ($k in @($clients)) {
        $s = $k.c.GetStream()
        while ($k.c.Connected -and $s.DataAvailable) {
          $buf = New-Object byte[] 8192; $r = $s.Read($buf, 0, $buf.Length); if ($r -le 0) { break }
          $k.buf += [Text.Encoding]::UTF8.GetString($buf, 0, $r); $busy = $true
          if ($k.buf.Length -gt 65536 -and $k.buf.IndexOf("`n") -lt 0) { $k.buf = "" }     # no newline in 64 KB: junk
        }
        while (($i = $k.buf.IndexOf("`n")) -ge 0) { Add-Line $k.buf.Substring(0, $i); $k.buf = $k.buf.Substring($i + 1) }
        $gone = -not $k.c.Connected -or ($k.c.Client.Poll(0, [System.Net.Sockets.SelectMode]::SelectRead) -and $k.c.Available -eq 0)
        if ($gone) { if ($k.buf.Trim()) { Add-Line $k.buf }; $k.c.Close(); $clients.Remove($k) }
      }
    }
    if ($queue.Count -ge $BatchSize -or ($queue.Count -gt 0 -and ([DateTime]::UtcNow - $lastFlush).TotalSeconds -ge $FlushSeconds)) { Send-Batch }
    if ($RunSeconds -gt 0 -and ([DateTime]::UtcNow - $started).TotalSeconds -ge $RunSeconds) { Send-Batch; break }
    if (-not $busy) { Start-Sleep -Milliseconds 100 }
  }
} finally {
  if ($udp) { $udp.Close() }; if ($tcpL) { $tcpL.Stop() }
  Write-Host "forwarder stopped: sent=$sent dropped=$dropped"
}
