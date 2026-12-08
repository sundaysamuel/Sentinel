<#
  Measures how many events per second THIS installation accepts and how long ingest requests take.
  It sends clearly labelled synthetic events (tag "loadtest", host "loadtest-*") using an ingest token.
  Do not run it against a production instance you care about: the events and any alerts they raise are real
  records in that instance. Results depend entirely on your hardware; the app is a single-threaded PowerShell server.

    $env:CYBERSUITE_SIEM_TOKEN = "csi_..."   # a source with format json
    pwsh scripts/load-test.ps1 -Url http://127.0.0.1:8090/api/siem/ingest -Events 5000 -Batch 100
#>
param([Parameter(Mandatory)][string]$Url, [int]$Events = 2000, [int]$Batch = 100)
$token = $env:CYBERSUITE_SIEM_TOKEN; if (-not $token) { Write-Error "Set CYBERSUITE_SIEM_TOKEN first."; exit 1 }
$sent = 0; $accepted = 0; $rejected = 0; $lat = New-Object System.Collections.Generic.List[double]; $sw = [Diagnostics.Stopwatch]::StartNew()
while ($sent -lt $Events) {
  $n = [Math]::Min($Batch, $Events - $sent); $ev = @()
  1..$n | ForEach-Object { $i = $sent + $_; $ev += @{ timestamp = [DateTime]::UtcNow.ToString("o"); host = "loadtest-$($i % 10)"; category = "web"; action = "request"; message = "loadtest event $i"; src_ip = "198.18.$($i % 200).$(1 + $i % 250)"; tags = @("loadtest") } }
  $t = [Diagnostics.Stopwatch]::StartNew()
  try { $r = Invoke-RestMethod -Uri $Url -Method POST -ContentType "application/json" -Headers @{ Authorization = "Bearer $token" } -Body (@{ events = $ev } | ConvertTo-Json -Depth 5); $accepted += [int]$r.accepted; $rejected += [int]$r.rejected }
  catch { $rejected += $n; Write-Warning "batch failed: $($_.Exception.Message)"; if ($_.Exception.Message -match "429") { Start-Sleep -Seconds 2 } }
  $t.Stop(); [void]$lat.Add($t.Elapsed.TotalMilliseconds); $sent += $n
}
$sw.Stop(); $s = $lat | Sort-Object; $p = { param($q) $s[[Math]::Min($s.Count - 1, [int][Math]::Floor($q * $s.Count))] }
"{0} events sent in {1:N1}s: {2} accepted, {3} rejected. Throughput {4:N0} events/s." -f $Events, $sw.Elapsed.TotalSeconds, $accepted, $rejected, ($accepted / $sw.Elapsed.TotalSeconds)
"Request latency (batch of {0}): median {1:N0} ms, p95 {2:N0} ms, max {3:N0} ms." -f $Batch, (& $p 0.5), (& $p 0.95), $s[-1]
