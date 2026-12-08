<#
  Sends CLEARLY LABELLED sample events so you can see the SOC page work before real log sources exist.
  Every event carries the tag "sample" and the page shows a "sample data" badge. Do not use this in a
  live deployment you are demonstrating as real.

    $env:CYBERSUITE_SIEM_TOKEN = "csi_..."      # token of a source with format "json"
    pwsh scripts/send-sample-events.ps1 -Url http://127.0.0.1:8090/api/siem/ingest
#>
param([Parameter(Mandatory)][string]$Url)
$token = $env:CYBERSUITE_SIEM_TOKEN; if (-not $token) { Write-Error "Set CYBERSUITE_SIEM_TOKEN first."; exit 1 }
$ev = @()
1..9 | ForEach-Object { $ev += @{ timestamp = [DateTime]::UtcNow.ToString("o"); host = "sample-web01"; category = "authentication"; action = "logon-failed"; outcome = "failure"; src_ip = "203.0.113.7"; user = "root"; message = "SAMPLE: failed ssh logon"; tags = @("sample") } }
$ev += @{ timestamp = [DateTime]::UtcNow.ToString("o"); host = "sample-dc01"; EventID = 1102; message = "SAMPLE: audit log cleared"; tags = @("sample") }
$ev += @{ timestamp = [DateTime]::UtcNow.ToString("o"); host = "sample-web01"; url = "/items?id=1 UNION SELECT name,pass FROM users"; src_ip = "198.51.100.23"; user_agent = "sqlmap/1.7"; message = "SAMPLE: web request"; tags = @("sample") }
Invoke-RestMethod -Uri $Url -Method POST -ContentType "application/json" -Headers @{ Authorization = "Bearer $token" } -Body (@{ events = $ev } | ConvertTo-Json -Depth 6 -Compress) | ConvertTo-Json -Compress
