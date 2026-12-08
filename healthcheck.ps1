# Exit 0 when the application answers its public session probe. Uses the loopback Host name the server always accepts.
$port = if ($env:PORT -match '^\d+$') { $env:PORT } else { "8090" }
try {
  $r = Invoke-WebRequest -Uri "http://127.0.0.1:$port/api/session" -Headers @{ Host = "localhost:$port" } -TimeoutSec 5 -UseBasicParsing
  if ($r.StatusCode -eq 200 -and $r.Content -match "authenticated") { exit 0 }
} catch { }
exit 1
