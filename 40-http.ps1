# ==============================================================================
# 40-http.ps1  -  a small, hardened, NON-BLOCKING HTTP/1.1 server on loopback
#
# The original server did a blocking read on each connection, so a single idle
# socket froze the whole app. This one keeps a list of open connections, reads
# whatever bytes have arrived on each (never blocking), and only handles a
# request once it is complete. Slow or silent clients are dropped after 10s.
#
# Limits: 16 KB of headers, 64 KB body, GET and POST only, 64 open sockets.
# One request per connection ("Connection: close") keeps the logic simple.
# ==============================================================================

$script:MaxHeaderBytes = 16384
$script:MaxBodyBytes   = 65536
$script:MaxConnections = 64
$script:ReadTimeoutSec = 10
$script:StopRequested  = $false
$script:TrustedProxyCache = $null
$script:ListenPort     = 0

$script:StatusText = @{
  200 = "OK"; 204 = "No Content"; 302 = "Found"; 400 = "Bad Request"; 401 = "Unauthorized"; 403 = "Forbidden"
  404 = "Not Found"; 405 = "Method Not Allowed"; 408 = "Request Timeout"; 411 = "Length Required"
  413 = "Payload Too Large"; 415 = "Unsupported Media Type"; 429 = "Too Many Requests"; 431 = "Request Header Fields Too Large"
  500 = "Internal Server Error"; 501 = "Not Implemented"; 503 = "Service Unavailable"
}

$script:SecurityHeaders = [ordered]@{
  "Content-Security-Policy"   = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://tile.openstreetmap.org https://*.tile.openstreetmap.org; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  "X-Content-Type-Options"    = "nosniff"
  "X-Frame-Options"           = "DENY"
  "Referrer-Policy"           = "same-origin"
  "Cross-Origin-Opener-Policy" = "same-origin"
  "Cross-Origin-Resource-Policy" = "same-origin"
}

# -------------------------------------------------------------------- parsing --
function Find-HeaderEnd([byte[]]$Buffer, [int]$Length) {
  for ($i = 0; $i -le $Length - 4; $i++) {
    if ($Buffer[$i] -eq 13 -and $Buffer[$i+1] -eq 10 -and $Buffer[$i+2] -eq 13 -and $Buffer[$i+3] -eq 10) { return $i }
  }
  return -1
}

function ConvertFrom-QueryString([string]$Query) {
  $result = @{}
  if ([string]::IsNullOrEmpty($Query)) { return $result }
  foreach ($pair in $Query.Split("&")) {
    if ($pair -eq "") { continue }
    $kv = $pair.Split("=", 2)
    try {
      $k = [Uri]::UnescapeDataString($kv[0].Replace("+", " "))
      $v = if ($kv.Count -gt 1) { [Uri]::UnescapeDataString($kv[1].Replace("+", " ")) } else { "" }
      $result[$k] = $v
    } catch { }
  }
  return $result
}

# Returns $null while the request is still incomplete, a request hashtable when
# complete, or throws an ApiError for malformed / oversized input.
function Read-HttpRequest([byte[]]$Buffer, [int]$Length) {
  $headerEnd = Find-HeaderEnd $Buffer $Length
  if ($headerEnd -lt 0) {
    if ($Length -gt $script:MaxHeaderBytes) { Throw-ApiError 431 "header_too_large" "Request headers are too large." }
    return $null
  }
  if ($headerEnd -gt $script:MaxHeaderBytes) { Throw-ApiError 431 "header_too_large" "Request headers are too large." }

  $head = [System.Text.Encoding]::GetEncoding("iso-8859-1").GetString($Buffer, 0, $headerEnd)
  $lines = $head -split "\r\n"
  $requestLine = $lines[0].Split(" ")
  if ($requestLine.Count -ne 3 -or $requestLine[2] -notlike "HTTP/1.*") { Throw-ApiError 400 "bad_request" "Malformed request line." }

  $method = $requestLine[0].ToUpperInvariant()
  $target = $requestLine[1]
  if (-not $target.StartsWith("/")) { Throw-ApiError 400 "bad_request" "Malformed request target." }

  $headers = @{}
  for ($i = 1; $i -lt $lines.Count; $i++) {
    $idx = $lines[$i].IndexOf(":")
    if ($idx -lt 1) { Throw-ApiError 400 "bad_request" "Malformed header." }
    $headers[$lines[$i].Substring(0, $idx).Trim().ToLowerInvariant()] = $lines[$i].Substring($idx + 1).Trim()
  }

  if ($method -ne "GET" -and $method -ne "POST") { Throw-ApiError 405 "method_not_allowed" "Only GET and POST are supported." }
  if ($headers.ContainsKey("transfer-encoding")) { Throw-ApiError 501 "not_implemented" "Chunked requests are not supported." }

  $contentLength = 0
  if ($headers.ContainsKey("content-length")) {
    if (-not [int]::TryParse($headers["content-length"], [ref]$contentLength) -or $contentLength -lt 0) {
      Throw-ApiError 400 "bad_request" "Invalid Content-Length."
    }
    if ($contentLength -gt $script:MaxBodyBytes) { Throw-ApiError 413 "body_too_large" "Request body is too large." }
  }

  $bodyStart = $headerEnd + 4
  if (($Length - $bodyStart) -lt $contentLength) { return $null }   # wait for the rest of the body

  $body = ""
  if ($contentLength -gt 0) { $body = [System.Text.Encoding]::UTF8.GetString($Buffer, $bodyStart, $contentLength) }

  $path = $target; $query = ""
  $q = $target.IndexOf("?")
  if ($q -ge 0) { $path = $target.Substring(0, $q); $query = $target.Substring($q + 1) }
  try { $path = [Uri]::UnescapeDataString($path) } catch { Throw-ApiError 400 "bad_request" "Malformed path." }

  return @{ method = $method; path = $path; query = (ConvertFrom-QueryString $query); headers = $headers; body = $body }
}

# ------------------------------------------------------------------ responses --
function New-Response {
  param([int]$Status = 200, [string]$ContentType = "application/json; charset=utf-8",
        $Body = "", [hashtable]$Headers = @{}, [bool]$NoStore = $false)
  return @{ status = $Status; contentType = $ContentType; body = $Body; headers = $Headers; noStore = $NoStore }
}

function New-JsonResponse($Data, [int]$Status = 200, [hashtable]$Headers = @{}) {
  return (New-Response -Status $Status -Body (ConvertTo-JsonText $Data 16) -Headers $Headers -NoStore $true)
}

function ConvertTo-ResponseBytes($Response) {
  $bodyBytes = if ($Response.body -is [byte[]]) { $Response.body } else { [System.Text.Encoding]::UTF8.GetBytes([string]$Response.body) }
  $status = [int]$Response.status
  $reason = if ($script:StatusText.ContainsKey($status)) { $script:StatusText[$status] } else { "OK" }
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("HTTP/1.1 $status $reason`r`n")
  [void]$sb.Append("Content-Type: $($Response.contentType)`r`n")
  [void]$sb.Append("Content-Length: $($bodyBytes.Length)`r`n")
  [void]$sb.Append("Connection: close`r`n")
  foreach ($name in $script:SecurityHeaders.Keys) { [void]$sb.Append("${name}: $($script:SecurityHeaders[$name])`r`n") }
  if (Test-SecureDeployment) { [void]$sb.Append("Strict-Transport-Security: max-age=31536000; includeSubDomains`r`n") }
  if ($Response.noStore) { [void]$sb.Append("Cache-Control: no-store`r`n") }
  foreach ($name in $Response.headers.Keys) {
    $value = [string]$Response.headers[$name]
    if ($name -match "[\r\n]" -or $value -match "[\r\n]") { continue }   # no header injection
    [void]$sb.Append("${name}: $value`r`n")
  }
  [void]$sb.Append("`r`n")
  $head = [System.Text.Encoding]::ASCII.GetBytes($sb.ToString())
  $all = New-Object byte[] ($head.Length + $bodyBytes.Length)
  [Array]::Copy($head, 0, $all, 0, $head.Length)
  [Array]::Copy($bodyBytes, 0, $all, $head.Length, $bodyBytes.Length)
  return ,$all
}

function Send-Bytes($Connection, [byte[]]$Bytes) {
  try {
    $Connection.stream.Write($Bytes, 0, $Bytes.Length)
    $Connection.stream.Flush()
  } catch { }
}

function Close-Connection($Connection) {
  try { $Connection.client.Close() } catch { }
}

# Network settings come from the environment (Docker, systemd) first, then config.json "network".
# Lists are comma-separated in the environment: CYBERSUITE_ALLOWED_HOSTS, CYBERSUITE_TRUSTED_PROXIES.
function Get-NetworkSetting([string]$Name) {
  $envName = "CYBERSUITE_" + (($Name -creplace '([a-z])([A-Z])', '$1_$2').ToUpperInvariant())
  $v = [Environment]::GetEnvironmentVariable($envName)
  if (-not [string]::IsNullOrWhiteSpace($v)) { return $v }
  $n = $script:Config["network"]
  if ($n -is [System.Collections.IDictionary] -and $null -ne $n[$Name]) { return $n[$Name] }
  return $null
}
function Get-NetworkList([string]$Name) {
  $v = Get-NetworkSetting $Name
  if ($null -eq $v) { return ,@() }
  if ($v -is [string]) { return ,@($v.Split(",") | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ }) }
  return ,@(ConvertTo-Array $v | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ })
}
function Test-SecureDeployment { $v = Get-NetworkSetting "secureCookies"; return ($v -eq $true -or "$v" -eq "1" -or "$v" -eq "true") }

# A trusted proxy is listed as an exact address or as a CIDR range such as 10.0.0.0/8.
function Test-TrustedProxy([string]$Address, $List) {
  $canon = ConvertTo-CanonicalIp $Address
  if ($null -eq $canon) { return $false }
  foreach ($entry in $List) {
    $e = [string]$entry
    if ($e.Contains("/")) { $c = ConvertFrom-CidrAny $e; if ($c -and (Test-InCidr $canon $c)) { return $true } }
    elseif ($e -eq $canon.ToLowerInvariant() -or $e -eq $Address.ToLowerInvariant()) { return $true }
  }
  return $false
}
# Like ConvertFrom-Cidr, but accepts the wide private ranges a hosting platform's proxy lives in.
function ConvertFrom-CidrAny([string]$Text) {
  $parts = $Text.Trim().Split("/"); if ($parts.Count -ne 2) { return $null }
  $ip = ConvertTo-CanonicalIp $parts[0]; $n = 0
  if ($null -eq $ip -or -not [int]::TryParse($parts[1], [ref]$n)) { return $null }
  $fam = Get-IpFamily $ip
  if ($n -lt 0 -or ($fam -eq 4 -and $n -gt 32) -or ($fam -eq 6 -and $n -gt 128)) { return $null }
  return @{ ip = $ip; prefix = $n; family = $fam; text = "$ip/$n" }
}

# The address the request really came from. X-Forwarded-For is believed ONLY when the TCP peer is a
# configured trusted proxy, and then the right-most entry that is not itself a trusted proxy is used.
function Get-ClientIp($Request) {
  $remote = [string]$Request.remoteIp
  if (-not $remote) { return "local" }
  $trusted = Get-NetworkList "trustedProxies"
  $xff = [string]$Request.headers["x-forwarded-for"]
  if ($trusted.Count -eq 0 -or -not $xff -or -not (Test-TrustedProxy $remote $trusted)) { return $remote }
  $parts = @($xff.Split(",") | ForEach-Object { $_.Trim() })
  for ($i = $parts.Count - 1; $i -ge 0; $i--) {
    $ip = ConvertTo-CanonicalIp $parts[$i]
    if ($null -eq $ip) { return $remote }
    if (-not (Test-TrustedProxy $ip $trusted)) { return $ip }
  }
  return $remote
}

# Host / Origin checks stop DNS-rebinding and cross-site requests: the page must have been
# loaded from this server under a name it expects. Loopback names are always accepted on the
# listening port; a network deployment adds its public name(s) via allowedHosts.
function Test-LocalRequest($Request) {
  $port = $script:ListenPort
  $allowedHosts = @("localhost:$port", "127.0.0.1:$port", "[::1]:$port") + (Get-NetworkList "allowedHosts")
  $hostHeader = ([string]$Request.headers["host"]).ToLowerInvariant()
  if ($allowedHosts -notcontains $hostHeader) { return $false }
  $origin = ([string]$Request.headers["origin"]).ToLowerInvariant()
  if ($origin) {
    $allowedOrigins = @()
    foreach ($h in $allowedHosts) { $allowedOrigins += "http://$h"; $allowedOrigins += "https://$h" }
    if ($allowedOrigins -notcontains $origin) { return $false }
  }
  return $true
}

# ----------------------------------------------------------------- event loop --
function Start-HttpServer {
  param([int]$Port, [string]$HandlerName, [string]$BindAddress = "127.0.0.1")
  $script:ListenPort = $Port
  $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Parse($BindAddress), $Port)
  try { $listener.Start() }
  catch { throw "Cannot listen on port $Port. Is another copy of Cyber Suite already running? ($($_.Exception.Message))" }
  Write-Log "INFO" "listening on ${BindAddress}:$Port"

  $connections = New-Object System.Collections.ArrayList
  try {
    while (-not $script:StopRequested) {
      $busy = $false

      while ($listener.Pending()) {
        $busy = $true
        $client = $listener.AcceptTcpClient()
        if ($connections.Count -ge $script:MaxConnections) {
          try { $client.Close() } catch { }
          continue
        }
        $client.SendTimeout = 5000
        $remote = "local"; try { $remote = ([System.Net.IPEndPoint]$client.Client.RemoteEndPoint).Address.ToString() } catch { }
        [void]$connections.Add(@{ client = $client; stream = $client.GetStream(); remote = $remote
          buffer = (New-Object byte[] ($script:MaxHeaderBytes + $script:MaxBodyBytes + 8)); length = 0; started = [DateTime]::UtcNow })
      }

      foreach ($conn in @($connections)) {
        $done = $false
        try {
          while ($conn.stream.DataAvailable -and $conn.length -lt $conn.buffer.Length) {
            $n = $conn.stream.Read($conn.buffer, $conn.length, $conn.buffer.Length - $conn.length)
            if ($n -le 0) { break }
            $conn.length += $n
            $busy = $true
          }
          $response = $null
          try {
            $request = Read-HttpRequest $conn.buffer $conn.length
            if ($null -ne $request) {
              $watch = [System.Diagnostics.Stopwatch]::StartNew()
              $request.remoteIp = $conn.remote
              $script:CorrelationId = New-RandomHex 6; $script:CurrentUser = $null; $script:CurrentIp = Get-ClientIp $request
              $response = & $HandlerName $request
              Write-Log "INFO" ("{0} {1} -> {2} ({3} ms)" -f $request.method, $request.path, $response.status, $watch.ElapsedMilliseconds)
            } elseif (([DateTime]::UtcNow - $conn.started).TotalSeconds -gt $script:ReadTimeoutSec) {
              $response = New-JsonResponse @{ error = @{ code = "timeout"; message = "Request timed out." } } 408
            } elseif (-not $conn.client.Connected) {
              $done = $true
            }
          } catch {
            if (-not $script:CorrelationId) { $script:CorrelationId = New-RandomHex 6 }
            $response = ConvertTo-ErrorResponse $_
          }
          if ($null -ne $response) {
            if ($script:CorrelationId) { $response.headers["X-Request-Id"] = $script:CorrelationId }
            $script:CorrelationId = $null
            Send-Bytes $conn (ConvertTo-ResponseBytes $response)
            $done = $true
            $busy = $true
          }
        } catch { $done = $true }
        if ($done) { Close-Connection $conn; $connections.Remove($conn) }
      }

      if (-not $busy) {
        # idle: background jobs (threat watch) get a turn, but never while a request is waiting
        if ($connections.Count -eq 0 -and $script:IdleHook) { try { & $script:IdleHook } catch { Write-Log "WARN" "idle task failed: $($_.Exception.Message)" } }
        Start-Sleep -Milliseconds 5
      }
    }
  } finally {
    foreach ($conn in $connections) { Close-Connection $conn }
    $listener.Stop()
  }
}

# Turns any exception into a safe JSON error. ApiErrors carry their own status
# and message; anything unexpected becomes a generic 500 with an error id that
# can be found in data/logs/server.log. Internals never reach the client.
function ConvertTo-ErrorResponse($ErrorRecord) {
  $ex = $ErrorRecord.Exception
  if ($ex.Data.Contains("api")) {
    $err = @{ code = [string]$ex.Data["code"]; message = $ex.Message }
    $headers = @{}
    if ($ex.Data.Contains("x_retryAfter")) { $err["retryAfter"] = $ex.Data["x_retryAfter"]; $headers["Retry-After"] = [string]$ex.Data["x_retryAfter"] }
    return (New-JsonResponse @{ error = $err } ([int]$ex.Data["status"]) $headers)
  }
  $errorId = New-RandomHex 4
  Write-Log "ERROR" ("[{0}] {1} at {2}" -f $errorId, $ex.Message, $ErrorRecord.ScriptStackTrace)
  return (New-JsonResponse @{ error = @{ code = "internal_error"; message = "Something went wrong on the server."; errorId = $errorId } } 500)
}
