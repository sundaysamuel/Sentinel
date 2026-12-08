# ==============================================================================
# 66-active.ps1  -  AUTHORIZED active TCP check (opt-in, clearly labelled)
#
# Unlike every other module this one really sends packets to the target: it opens
# TCP connections to a list of common ports and records which ones accept. It is
# a plain "connect" check (the same thing `Test-NetConnection` does) - no
# exploitation, no payloads, no credential guessing, no UDP.
#
# Safety rules enforced here, not only in the UI:
#   - IP addresses only (no host names, so no DNS tricks)
#   - loopback and private (LAN) addresses are allowed directly
#   - a PUBLIC address needs an explicit "I am authorized" flag, and is logged
#   - multicast, reserved, link-local and unspecified addresses are always refused
#   - bounded port lists, bounded concurrency, bounded time
# ==============================================================================

$script:ActiveProfiles = @{
  quick    = @(21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080)
  standard = @(21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 123, 135, 137, 139, 143, 161, 389, 443, 445, 465, 514, 587, 631, 636, 873, 993, 995,
               1080, 1433, 1521, 1723, 2049, 2375, 2376, 3000, 3128, 3306, 3389, 4443, 5000, 5060, 5432, 5601, 5672, 5900, 5985, 5986,
               6379, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 11211, 15672, 27017)
}
# deep = standard + a wider sweep of commonly used service ports
$script:ActiveProfiles["deep"] = @(($script:ActiveProfiles["standard"] + @(20, 69, 79, 102, 113, 119, 179, 199, 443, 500, 548, 554, 593, 902, 989, 990, 1025, 1194, 1883, 2082, 2083, 2181,
  2222, 2483, 2484, 3260, 3269, 3690, 4000, 4369, 4444, 4567, 4848, 5001, 5222, 5269, 5353, 5555, 5601, 5800, 5901, 6000, 6443, 6667, 7000,
  7070, 7474, 8009, 8082, 8083, 8086, 8088, 8161, 8333, 8500, 8834, 8880, 8983, 9042, 9092, 9100, 9443, 9999, 10000, 10250, 27018, 50000)) | Sort-Object -Unique)

$script:HttpLikePorts = @(80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090)
$script:ActiveMaxBatch = 64

function Assert-ActiveProfile([string]$Profile) {
  $v = if ([string]::IsNullOrWhiteSpace($Profile)) { "quick" } else { $Profile.Trim().ToLowerInvariant() }
  if (-not $script:ActiveProfiles.ContainsKey($v)) { Throw-ApiError 400 "invalid_profile" "Active profile must be one of: quick, standard, deep." }
  return $v
}

# Returns "loopback", "private" or "public" for an address that may be scanned.
# Throws for anything that must never be scanned.
function Get-ActiveScope([string]$Canonical) {
  if ((Get-IpFamily $Canonical) -eq 4) {
    $n = ConvertTo-IPv4Number $Canonical
    if (Test-InCidr4 $n "127.0.0.0/8") { return "loopback" }
    foreach ($c in @("0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")) {
      if (Test-InCidr4 $n $c) { Throw-ApiError 400 "target_not_allowed" "That address type (unspecified, link-local, multicast or reserved) cannot be checked." }
    }
    foreach ($c in @("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")) { if (Test-InCidr4 $n $c) { return "private" } }
    if (Test-PublicIp $Canonical) { return "public" }
    Throw-ApiError 400 "target_not_allowed" "That reserved address cannot be checked."
  }
  $b = [System.Net.IPAddress]::Parse($Canonical).GetAddressBytes()
  $allZero = (@($b | Where-Object { $_ -ne 0 }).Count -eq 0)
  $isLoop = (@($b[0..14] | Where-Object { $_ -ne 0 }).Count -eq 0) -and $b[15] -eq 1
  if ($isLoop) { return "loopback" }
  if ($allZero -or $b[0] -eq 0xFF -or ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80)) {
    Throw-ApiError 400 "target_not_allowed" "That address type (unspecified, link-local or multicast) cannot be checked."
  }
  if (($b[0] -band 0xFE) -eq 0xFC) { return "private" }
  if (Test-PublicIp $Canonical) { return "public" }
  Throw-ApiError 400 "target_not_allowed" "That reserved address cannot be checked."
}

# ----------------------------------------------------------- approved scopes ----
# Policy: when approved scopes are configured (config.json scan.scopes, or CYBERSUITE_SCAN_SCOPES),
# or the server listens on a network (NetworkMode), an active check is allowed ONLY against
# loopback or an address inside an approved scope, whatever the "authorized" flag says, and it
# needs a written reason. With no scopes and a loopback-only server (the single-user local tool)
# the earlier rules apply: private addresses directly, public ones with the authorization flag.
$script:NetworkMode = $false

function Get-ScanScopes {
  $out = New-Object System.Collections.ArrayList
  $c = $script:Config["scan"]
  if ($c -is [System.Collections.IDictionary]) { foreach ($x in (ConvertTo-Array $c["scopes"])) { if ($x -is [System.Collections.IDictionary] -and $x["cidr"]) { [void]$out.Add(@{ cidr = [string]$x["cidr"]; label = [string]$x["label"] }) } } }
  $envScopes = [Environment]::GetEnvironmentVariable("CYBERSUITE_SCAN_SCOPES")
  if ($envScopes) { foreach ($x in $envScopes.Split(",")) { if ($x.Trim()) { [void]$out.Add(@{ cidr = $x.Trim(); label = "environment" }) } } }
  return ,($out.ToArray())
}
function Test-ScopeEnforced { return ($script:NetworkMode -or ((Get-ScanScopes).Count -gt 0)) }

# Parses "addr/prefix"; returns $null when invalid. IPv4 prefix must be /16 or longer and IPv6 /48 or longer.
function ConvertFrom-Cidr([string]$Text) {
  $parts = ([string]$Text).Trim().Split("/")
  if ($parts.Count -ne 2) { return $null }
  $ip = ConvertTo-CanonicalIp $parts[0]; $n = 0
  if ($null -eq $ip -or -not [int]::TryParse($parts[1], [ref]$n)) { return $null }
  $fam = Get-IpFamily $ip
  if (($fam -eq 4 -and ($n -lt 16 -or $n -gt 32)) -or ($fam -eq 6 -and ($n -lt 48 -or $n -gt 128))) { return $null }
  return @{ ip = $ip; prefix = $n; family = $fam; text = "$ip/$n" }
}

function Test-InCidr($Canonical, $Cidr) {
  if ((Get-IpFamily $Canonical) -ne $Cidr.family) { return $false }
  $a = [System.Net.IPAddress]::Parse($Canonical).GetAddressBytes(); $b = [System.Net.IPAddress]::Parse($Cidr.ip).GetAddressBytes()
  $bits = $Cidr.prefix
  for ($i = 0; $i -lt $a.Length -and $bits -gt 0; $i++) {
    $take = [Math]::Min(8, $bits); $mask = (0xFF -shl (8 - $take)) -band 0xFF
    if (($a[$i] -band $mask) -ne ($b[$i] -band $mask)) { return $false }
    $bits -= $take
  }
  return $true
}

function Find-ScanScope([string]$Canonical) {
  foreach ($sc in (Get-ScanScopes)) { $c = ConvertFrom-Cidr $sc.cidr; if ($c -and (Test-InCidr $Canonical $c)) { return $sc } }
  return $null
}

function Set-ScanScopes($Scopes) {
  $clean = New-Object System.Collections.ArrayList
  foreach ($x in (ConvertTo-Array $Scopes)) {
    $c = ConvertFrom-Cidr ([string]$x["cidr"])
    if (-not $c) { Throw-ApiError 400 "invalid_scope" "'$([string]$x['cidr'])' is not a usable range. Use CIDR such as 192.0.2.0/24 (IPv4 /16 to /32, IPv6 /48 to /128)." }
    [void]$clean.Add(@{ cidr = $c.text; label = (Clean-Text ([string]$x["label"]) 80) })
  }
  if ($clean.Count -gt 100) { Throw-ApiError 400 "invalid_scope" "At most 100 approved ranges." }
  $cfg = $script:Config["scan"]; if ($cfg -isnot [System.Collections.IDictionary]) { $cfg = @{} }
  $cfg["scopes"] = $clean.ToArray(); $script:Config["scan"] = $cfg
  Save-Config
  Write-Audit -Action "scan.scope.change" -Resource "approved scan scopes" -Severity "warning" -Detail ((@($clean | ForEach-Object { $_.cidr })) -join ", ")
}

function Assert-ActiveTarget([string]$Text, $Authorized, [string]$Reason = "") {
  $canonical = ConvertTo-CanonicalIp $Text
  if ($null -eq $canonical) { Throw-ApiError 400 "invalid_ip" "That is not a valid IPv4 or IPv6 address. Host names are not accepted." }
  $scope = Get-ActiveScope $canonical
  $rule = "none (no approved scopes configured)"
  if (Test-ScopeEnforced) {
    $reasonClean = (Clean-Text $Reason 300)
    if ($scope -ne "loopback") {
      $match = Find-ScanScope $canonical
      if (-not $match) {
        Write-Audit -Action "scan.active.refused" -Resource $canonical -Result "denied" -Severity "warning" -Detail "outside every approved scope"
        Throw-ApiError 403 "out_of_scope" "That address is not inside an approved scan scope. Ask a SOC Manager to add the range under approved scopes, then try again."
      }
      $rule = "$($match.cidr) ($($match.label))"
    } else { $rule = "loopback" }
    if ([string]::IsNullOrWhiteSpace($reasonClean) -or $reasonClean.Trim().Length -lt 10) { Throw-ApiError 400 "reason_required" "Describe why this check is authorized (at least 10 characters). It is recorded in the audit log." }
    if ($scope -eq "public" -and $Authorized -ne $true) { Throw-ApiError 400 "authorization_required" "Confirm that you are authorized to test this address." }
    return @{ ip = $canonical; scope = $scope; rule = $rule; reason = $reasonClean }
  }
  if ($scope -eq "public" -and $Authorized -ne $true) {
    Throw-ApiError 400 "authorization_required" "This is a public address. Actively connecting to systems you do not own or have written permission to test may be illegal. Confirm authorization to continue."
  }
  return @{ ip = $canonical; scope = $scope; rule = $rule; reason = (Clean-Text $Reason 300) }
}

function ConvertTo-SafeBanner([byte[]]$Bytes, [int]$Count) {
  if ($Count -le 0) { return $null }
  $chars = New-Object System.Text.StringBuilder
  for ($i = 0; $i -lt $Count -and $chars.Length -lt 160; $i++) {
    $b = $Bytes[$i]
    if ($b -ge 32 -and $b -le 126) { [void]$chars.Append([char]$b) } elseif ($b -eq 10 -or $b -eq 13) { [void]$chars.Append(" ") }
  }
  $t = ($chars.ToString() -replace '\s+', ' ').Trim()
  if ($t.Length -eq 0) { return $null }
  return (Clean-Text $t 160)
}

function Get-ServiceFromBanner([string]$Banner, [int]$Port) {
  if ($Banner) {
    if ($Banner -match '^SSH-\d') { return "SSH" }
    if ($Banner -match '^HTTP/\d') { return "HTTP" }
    if ($Banner -match '^220[ -].*(FTP|ftp)') { return "FTP" }
    if ($Banner -match '^220[ -].*(SMTP|ESMTP|mail)') { return "SMTP" }
    if ($Banner -match '^\+OK') { return "POP3" }
    if ($Banner -match '^\* OK') { return "IMAP" }
    if ($Banner -match '^RFB \d') { return "VNC" }
  }
  if ($script:PortNames.ContainsKey($Port)) { return [string]$script:PortNames[$Port] }
  return "unknown"
}

# One batch: start every connect, then poll until all finish or the deadline passes.
function Test-TcpBatch($Address, [int[]]$Ports, [int]$TimeoutMs) {
  $family = $Address.AddressFamily
  $items = @()
  foreach ($p in $Ports) {
    $client = New-Object System.Net.Sockets.TcpClient($family)
    $ar = $null; $err = $null
    try { $ar = $client.BeginConnect($Address, $p, $null, $null) } catch { $err = $_.Exception.Message }
    $items += @{ port = $p; client = $client; ar = $ar; refused = $false; state = $(if ($err) { "filtered" } else { "pending" }) }
  }
  $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
  while ([DateTime]::UtcNow -lt $deadline) {
    $pending = 0
    foreach ($it in $items) {
      if ($it.state -ne "pending") { continue }
      if ($it.ar.IsCompleted) {
        try { $it.client.EndConnect($it.ar); $it.state = "open" } catch {
          # "refused" means the target's own network stack answered, which proves the host is up.
          # Any other failure (unreachable, reset by a middle box) is treated as no answer.
          $se = $_.Exception; while ($se -and $se -isnot [System.Net.Sockets.SocketException]) { $se = $se.InnerException }
          if ($se -and $se.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) { $it.state = "closed"; $it.refused = $true } else { $it.state = "filtered" }
        }
      } else { $pending++ }
    }
    if ($pending -eq 0) { break }
    Start-Sleep -Milliseconds 15
  }
  foreach ($it in $items) { if ($it.state -eq "pending") { $it.state = "filtered" } }
  return $items
}

function Read-Banners($OpenItems) {
  $jobs = @()
  foreach ($it in $OpenItems) {
    $job = @{ item = $it; buf = (New-Object byte[] 512); ar = $null; stream = $null }
    try {
      $stream = $it.client.GetStream()
      if ($script:HttpLikePorts -contains $it.port) {
        $req = [System.Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.0`r`nUser-Agent: CyberSuite-check`r`n`r`n")
        $stream.Write($req, 0, $req.Length)
      }
      $job.stream = $stream
      $job.ar = $stream.BeginRead($job.buf, 0, 512, $null, $null)
    } catch { }
    $jobs += $job
  }
  $deadline = [DateTime]::UtcNow.AddMilliseconds(700)
  while ([DateTime]::UtcNow -lt $deadline) {
    if (@($jobs | Where-Object { $_.ar -and -not $_.ar.IsCompleted }).Count -eq 0) { break }
    Start-Sleep -Milliseconds 20
  }
  foreach ($j in $jobs) {
    $j.item.banner = $null
    if ($j.ar -and $j.ar.IsCompleted) {
      try { $n = $j.stream.EndRead($j.ar); $j.item.banner = ConvertTo-SafeBanner $j.buf $n } catch { }
    }
  }
}

# ICMP echo, started before the port probes so both run at once. Many networks block ICMP, so a
# missing reply never proves a host is down; the TCP results are combined with it afterwards.
function Start-HostPing($Address, [int]$TimeoutMs) {
  try { $ping = New-Object System.Net.NetworkInformation.Ping; return @{ ping = $ping; task = $ping.SendPingAsync($Address, $TimeoutMs); error = $null } }
  catch { return @{ ping = $null; task = $null; error = $_.Exception.Message } }
}
function Complete-HostPing($Handle, [int]$WaitMs) {
  $r = @{ replied = $false; rttMs = $null; status = "unavailable" }
  if (-not $Handle -or -not $Handle.task) { return $r }
  try {
    if ($Handle.task.Wait($WaitMs)) {
      $reply = $Handle.task.Result; $r.status = [string]$reply.Status
      if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { $r.replied = $true; $r.rttMs = [int]$reply.RoundtripTime }
    } else { $r.status = "TimedOut" }
  } catch { $r.status = "unavailable" }
  try { $Handle.ping.Dispose() } catch { }
  return $r
}

# Is the address alive right now? "up" needs positive evidence (an echo reply, a connection, or an
# explicit refusal). Silence is reported as "no_response", never as "down".
function Get-Reachability($Ping, [int]$OpenCount, [int]$RefusedCount, [int]$Tested) {
  $ev = New-Object System.Collections.ArrayList
  if ($Ping.replied) { [void]$ev.Add("ICMP echo reply in $($Ping.rttMs) ms") }
  elseif ($Ping.status -eq "unavailable") { [void]$ev.Add("ICMP ping could not be sent from this computer") }
  else { [void]$ev.Add("no ICMP echo reply ($($Ping.status)); many networks block ping") }
  if ($OpenCount -gt 0) { [void]$ev.Add("$OpenCount of $Tested TCP ports accepted a connection") }
  if ($RefusedCount -gt 0) { [void]$ev.Add("$RefusedCount port(s) actively refused the connection, so the host's network stack answered") }
  $up = ($Ping.replied -or $OpenCount -gt 0 -or $RefusedCount -gt 0)
  return @{ state = $(if ($up) { "up" } else { "no_response" }); icmp = $Ping.replied; rttMs = $Ping.rttMs; icmpStatus = $Ping.status; evidence = $ev.ToArray()
            label = $(if ($up) { "Host is up" } else { "No response (offline, or filtering all probes)" }) }
}

function Get-ActiveAssessment($Open, [int]$Tested, [int]$ClosedCount, [int]$FilteredCount, [string]$Scope) {
  $findings = New-Object System.Collections.ArrayList
  $limits = New-Object System.Collections.ArrayList
  foreach ($o in $Open) {
    if ($script:RiskyPorts.ContainsKey([int]$o.port)) {
      $r = $script:RiskyPorts[[int]$o.port]
      $text = ($r[0] -replace 'appears exposed to the internet', 'accepted a TCP connection' -replace 'appears exposed', 'accepted a TCP connection')
      [void]$findings.Add(@{ id = "port-$($o.port)"; text = $text; points = $r[1]; basis = "TCP connect to port $($o.port) succeeded (observed directly just now)" })
    }
    if ($o.banner -and $o.banner -match '(?i)(\d+\.\d+(\.\d+)?)' -and $o.service -in @("SSH", "FTP", "SMTP", "HTTP", "POP3", "IMAP")) {
      [void]$findings.Add(@{ id = "banner-$($o.port)"; text = "$($o.service) on port $($o.port) discloses software or version details in its banner"; points = 3; basis = "Banner text returned by the service" })
    }
  }
  if (($Open | Where-Object { $_.port -eq 80 }) -and -not ($Open | Where-Object { $_.port -eq 443 })) {
    [void]$findings.Add(@{ id = "http-no-https"; text = "HTTP (80) answers but HTTPS (443) did not"; points = 5; basis = "Observed directly" })
  }
  $score = Join-Points @($findings | ForEach-Object { $_.points })
  $severity = Get-SeverityFromScore $score
  $noneOpen = (@($Open).Count -eq 0)
  $classification = if ($noneOpen) { "No open TCP ports found among $Tested tested" }
                    else { switch ($severity) { "critical" { "Serious exposure confirmed" } "high" { "Significant exposure confirmed" } "medium" { "Some exposure confirmed" } default { "$(@($Open).Count) open port(s), no risky services found" } } }
  [void]$limits.Add("TCP connect check only: no UDP, no service exploitation. A port that did not answer may be filtered by a firewall rather than closed.")
  if ($FilteredCount -gt 0 -and $FilteredCount -ge ($Tested / 2)) { [void]$limits.Add("$FilteredCount of $Tested ports gave no answer in time. The host may be offline or a firewall is dropping packets, so this result may under-report.") }
  if ($noneOpen -and $FilteredCount -eq $Tested) { [void]$limits.Add("Every port timed out. That does NOT show the host is safe; it may simply be unreachable.") }
  [void]$limits.Add("Services are identified from the port number and the first bytes a service sends, so they can be wrong.")
  $confidence = if ($FilteredCount -eq $Tested) { "low" } elseif ($FilteredCount -gt ($Tested / 2)) { "medium" } else { "high" }
  $recommendation = if ($score -ge 50) { "Close or firewall the exposed services, then re-run this check to confirm." }
                    elseif ($score -ge 25) { "Confirm each open service is intended to be reachable from this network position." }
                    elseif ($noneOpen) { "Nothing answered. If you expected services here, check the host is up and reachable." }
                    else { "No urgent action indicated by this check. Re-run after any configuration change." }
  return @{
    score = $(if ($FilteredCount -eq $Tested) { $null } else { $score }); internalScore = $score
    severity = $(if ($FilteredCount -eq $Tested) { "unknown" } else { $severity })
    classification = $(if ($FilteredCount -eq $Tested) { "Inconclusive - the target did not answer" } else { $classification })
    confidence = $confidence; priority = $(if ($FilteredCount -eq $Tested) { "Needs retry" } else { (Get-PriorityLabel $severity $confidence) })
    findings = $findings.ToArray(); limitations = $limits.ToArray(); recommendation = $recommendation
  }
}

# $PortsOverride exists for unit tests only; the API never passes it.
function Invoke-ActiveScan([string]$Ip, [string]$Scope, [string]$Profile, [bool]$AuthorizedPublic, [int[]]$PortsOverride, [hashtable]$Meta = @{}) {
  $ports = if ($PortsOverride -and $PortsOverride.Count) { $PortsOverride } else { [int[]]$script:ActiveProfiles[$Profile] }
  $address = [System.Net.IPAddress]::Parse($Ip)
  $timeout = if ($Scope -eq "public") { 1500 } else { 600 }
  $started = [DateTime]::UtcNow
  Write-Log "INFO" "active TCP check: target=$Ip scope=$Scope profile=$Profile ports=$($ports.Count) authorizedPublic=$AuthorizedPublic"

  $pingHandle = Start-HostPing $address $(if ($Scope -eq "public") { 2000 } else { 1000 })
  $all = @()
  for ($i = 0; $i -lt $ports.Count; $i += $script:ActiveMaxBatch) {
    $chunk = [int[]]@($ports[$i..([Math]::Min($i + $script:ActiveMaxBatch, $ports.Count) - 1)])
    $all += Test-TcpBatch $address $chunk $timeout
  }
  $openItems = @($all | Where-Object { $_.state -eq "open" })
  if ($openItems.Count -gt 0) { Read-Banners @($openItems | Select-Object -First 30) }
  $open = @($openItems | Sort-Object { $_.port } | ForEach-Object {
    $svc = Get-ServiceFromBanner $_.banner $_.port
    @{ port = $_.port; service = $svc; banner = $_.banner
       basis = $(if ($_.banner) { "TCP connect succeeded; service named from its banner/port" } else { "TCP connect succeeded; service inferred from port number" }) } })
  foreach ($it in $all) { try { $it.client.Close() } catch { } }
  $closed = @($all | Where-Object { $_.state -eq "closed" }).Count
  $filtered = @($all | Where-Object { $_.state -eq "filtered" }).Count

  $refusedCount = @($all | Where-Object { $_.refused }).Count
  $pingResult = Complete-HostPing $pingHandle 300
  $reach = Get-Reachability $pingResult $open.Count $refusedCount $ports.Count
  $a = Get-ActiveAssessment $open $ports.Count $closed $filtered $Scope
  if ($reach.state -eq "up" -and $filtered -eq $ports.Count) {
    # alive but every port silent: a well-filtered host, not an unreachable one
    $a.score = 0; $a.severity = "low"; $a.confidence = "medium"; $a.priority = (Get-PriorityLabel "low" "medium")
    $a.classification = "Host is up; every tested port is filtered"
    $a.recommendation = "Nothing reachable on the tested ports. That is a good sign for these ports; other ports and UDP were not tested."
  }
  $summary = if ($open.Count) { "$($open.Count) of $($ports.Count) tested TCP ports accepted a connection: $((@($open | ForEach-Object { $_.port })) -join ', ')." }
             else { "None of the $($ports.Count) tested TCP ports accepted a connection ($closed refused, $filtered no answer)." }
  $result = @{
    ip = $Ip; version = (Get-IpFamily $Ip); profile = $Profile; method = "active"; scope = $Scope; authorizedPublic = $AuthorizedPublic
    classification = $a.classification; recommendation = $a.recommendation; summary = $summary
    findings = $a.findings; limitations = $a.limitations
    reachability = $reach
    closedPorts = @($all | Where-Object { $_.state -eq "closed" } | Sort-Object { $_.port } | ForEach-Object { [int]$_.port })
    filteredPorts = @($all | Where-Object { $_.state -eq "filtered" } | Sort-Object { $_.port } | ForEach-Object { [int]$_.port })
    openPorts = $open; tested = $ports.Count; closedCount = $closed; refusedCount = $refusedCount; filteredCount = $filtered
    durationMs = [int]([DateTime]::UtcNow - $started).TotalMilliseconds; startedAt = $started.ToString("yyyy-MM-ddTHH:mm:ssZ")
    dataSource = "Live TCP connect check from this computer (active)"
    requestedBy = $(if ($script:CurrentUser) { $script:CurrentUser } else { $null }); scopeRule = $Meta["rule"]; reason = $Meta["reason"]
  }
  $record = @{
    id = (New-Id "INV"); type = "active"; ip = $Ip; createdAt = (Get-NowIso)
    severity = $a.severity; score = $a.score; confidence = $a.confidence; priority = $a.priority; result = $result
  }
  Add-Investigation $record
  return $record
}
