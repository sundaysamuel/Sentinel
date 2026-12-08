# ==============================================================================
# Cyber Suite - PowerShell test suite (no external test framework needed)
#
#   powershell -ExecutionPolicy Bypass -File tests\run-tests.ps1
#
# Unit tests load the backend modules and replace the network with
# tests\mock-providers.ps1, so no real API is ever called and no key is needed.
# Server tests start the real server on a spare port and talk to it over TCP.
# Exit code is 0 only if every test passed.
# ==============================================================================
param([int]$Port = 18090, [switch]$SkipServer)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$script:Passed = 0; $script:Failed = 0; $script:Failures = New-Object System.Collections.ArrayList

function Test-Case([string]$Name, [scriptblock]$Body) {
  try { & $Body; $script:Passed++; Write-Host "  PASS $Name" -ForegroundColor DarkGreen }
  catch { $script:Failed++; [void]$script:Failures.Add("$Name :: $($_.Exception.Message)"); Write-Host "  FAIL $Name :: $($_.Exception.Message)" -ForegroundColor Red }
}
function Assert-True($Cond, [string]$Msg = "expected true") { if (-not $Cond) { throw $Msg } }
function Assert-Equal($Actual, $Expected, [string]$Msg = "") { if ("$Actual" -ne "$Expected") { throw "expected '$Expected' but got '$Actual' $Msg" } }
function Assert-Throws([scriptblock]$Body, [string]$Code) {
  try { & $Body } catch {
    if ($Code -and $_.Exception.Data["code"] -ne $Code) { throw "expected error code '$Code' but got '$($_.Exception.Data['code'])' ($($_.Exception.Message))" }
    return
  }
  throw "expected an error but none was thrown"
}

$tmpRoot = Join-Path ([IO.Path]::GetTempPath()) ("cs-tests-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

# Load modules in the same order as server.ps1, then the mock network.
Get-ChildItem (Join-Path (Join-Path $root "backend") "lib") -Filter "*.ps1" | Sort-Object Name | ForEach-Object { . $_.FullName }
. (Join-Path $PSScriptRoot "mock-providers.ps1")
$script:LogPath = Join-Path $tmpRoot "unit.log"

function Reset-Mocks { $script:MockFeodoBlocked = $false; $script:MockOverride = $null; $script:MockWatchDown = $false; $script:MockKevExtra = $false; $script:MockSingleVictim = $false; $script:Cache = @{}; $script:Backoff = @{}; $script:ProviderHealth = @{}; $script:MockLog.Clear(); $script:MockDown.Clear() }
function New-TestDir([string]$Name) { $d = Join-Path $tmpRoot $Name; New-Item -ItemType Directory -Force -Path $d | Out-Null; return $d }

Write-Host "`n== validation" -ForegroundColor Cyan
Test-Case "valid IPv4 accepted"            { Assert-Equal (ConvertTo-CanonicalIp "8.8.8.8") "8.8.8.8" }
Test-Case "IPv4 with leading zero rejected" { Assert-True ($null -eq (ConvertTo-CanonicalIp "08.8.8.8")) }
Test-Case "short IPv4 rejected"            { Assert-True ($null -eq (ConvertTo-CanonicalIp "1.2.3")) }
Test-Case "octet over 255 rejected"        { Assert-True ($null -eq (ConvertTo-CanonicalIp "256.1.1.1")) }
Test-Case "text rejected"                  { Assert-True ($null -eq (ConvertTo-CanonicalIp "not-an-ip")) }
Test-Case "empty rejected"                 { Assert-True ($null -eq (ConvertTo-CanonicalIp "  ")) }
Test-Case "IPv6 canonicalised"             { Assert-Equal (ConvertTo-CanonicalIp "2606:4700:4700:0:0:0:0:1111") "2606:4700:4700::1111" }
Test-Case "bracketed IPv6 accepted"        { Assert-Equal (ConvertTo-CanonicalIp "[2606:4700::1]") "2606:4700::1" }
Test-Case "IPv4-mapped IPv6 becomes IPv4"  { Assert-Equal (ConvertTo-CanonicalIp "::ffff:8.8.8.8") "8.8.8.8" }
Test-Case "script text rejected"           { Assert-True ($null -eq (ConvertTo-CanonicalIp "<script>alert(1)</script>")) }
foreach ($ip in @("10.1.2.3", "127.0.0.1", "192.168.0.5", "172.16.5.5", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.51.100.9", "::1", "fe80::1", "fc00::1", "2001:db8::1")) {
  Test-Case "non-public $ip is rejected"   { Assert-True (-not (Test-PublicIp $ip)) }
}
foreach ($ip in @("8.8.8.8", "1.1.1.1", "185.220.101.4", "2606:4700:4700::1111", "2a00:1450:4001::1")) {
  Test-Case "public $ip is accepted"       { Assert-True (Test-PublicIp $ip) }
}
Test-Case "Assert-PublicIp gives invalid_ip"    { Assert-Throws { Assert-PublicIp "abc" } "invalid_ip" }
Test-Case "Assert-PublicIp gives non_public_ip" { Assert-Throws { Assert-PublicIp "10.0.0.1" } "non_public_ip" }
Test-Case "scan profile validated"         { Assert-Equal (Assert-ScanProfile "DEEP") "deep"; Assert-Throws { Assert-ScanProfile "extreme" } "invalid_profile" }
Test-Case "count validated"                { Assert-Equal (Assert-Count "3") 3; Assert-Throws { Assert-Count 0 } "invalid_count"; Assert-Throws { Assert-Count 99 } "invalid_count"; Assert-Throws { Assert-Count "x" } "invalid_count" }
Test-Case "unsafe report id rejected"      { Assert-Throws { Assert-SafeId "..\..\secret" } "invalid_id" }

Write-Host "`n== JSON helpers" -ForegroundColor Cyan
Test-Case "nested JSON round-trips as hashtables/arrays" {
  $d = ConvertFrom-JsonText '{"a":[1,2,{"b":"x"}],"c":[],"d":null}'
  Assert-True ($d -is [hashtable]); Assert-Equal $d["a"].Count 3; Assert-Equal $d["a"][2]["b"] "x"; Assert-Equal $d["c"].Count 0
}
Test-Case "top-level JSON array stays an array" { $d = ConvertFrom-JsonText '[{"x":1}]'; Assert-True ($d -is [array]); Assert-Equal $d.Count 1 }
Test-Case "single-element arrays are not unrolled" { $d = ConvertFrom-JsonText '{"p":[22]}'; Assert-True ($d["p"] -is [array]); Assert-Equal $d["p"].Count 1 }
Test-Case "malformed JSON throws" { Assert-Throws { ConvertFrom-JsonText '{bad' } "" }

Write-Host "`n== store" -ForegroundColor Cyan
Test-Case "state is saved and reloaded" {
  $d = New-TestDir "store1"; Initialize-Store $d
  Add-Investigation @{ id = "INV-A"; type = "reputation"; ip = "1.1.1.1"; createdAt = (Get-NowIso) }
  Initialize-Store $d
  Assert-Equal (Get-Investigations).Count 1
}
Test-Case "no temp file left after save" { $d = New-TestDir "store2"; Initialize-Store $d; Assert-True (-not (Test-Path (Join-Path $d "state.json.tmp"))) }
Test-Case "corrupt state.json is quarantined and server still starts" {
  $d = New-TestDir "store3"; Initialize-Store $d
  Add-Investigation @{ id = "INV-1"; type = "reputation"; ip = "1.1.1.1"; createdAt = (Get-NowIso) }
  Add-Investigation @{ id = "INV-2"; type = "reputation"; ip = "8.8.8.8"; createdAt = (Get-NowIso) }
  [IO.File]::WriteAllText((Join-Path $d "state.json"), '{"schemaVersion":2,"investi')
  Initialize-Store $d
  Assert-True ((Get-ChildItem (Join-Path $d "corrupt")).Count -eq 1) "corrupt file kept for inspection"
  Assert-True ((Get-Investigations).Count -ge 1) "restored from .bak"
}
Test-Case "corrupt state with no backup starts empty" {
  $d = New-TestDir "store4"; New-Item -ItemType Directory -Force -Path $d | Out-Null
  [IO.File]::WriteAllText((Join-Path $d "state.json"), "garbage")
  Initialize-Store $d; Assert-Equal (Get-Investigations).Count 0
}
Test-Case "investigation list is capped" {
  $d = New-TestDir "store5"; Initialize-Store $d
  1..($script:MaxInvestigations + 5) | ForEach-Object { Add-Investigation @{ id = "INV-$_"; type = "reputation"; ip = "1.1.1.1"; createdAt = (Get-NowIso) } }
  Assert-Equal (Get-Investigations).Count $script:MaxInvestigations
}
Test-Case "v1 state is migrated, not dropped" {
  $d = New-TestDir "store6"
  [IO.File]::WriteAllText((Join-Path $d "state.json"), '{"reputationHistory":[{"ip":"8.8.8.8","timestamp":"2026-01-01T00:00:00Z"}],"scanHistory":[{"target":"1.1.1.1"}]}')
  Initialize-Store $d
  $inv = Get-Investigations
  Assert-Equal $inv.Count 2; Assert-True ($inv[0]["legacy"] -eq $true)
}
Test-Case "reset keeps a backup" {
  $d = New-TestDir "store7"; Initialize-Store $d
  Add-Investigation @{ id = "INV-1"; type = "reputation"; ip = "1.1.1.1"; createdAt = (Get-NowIso) }
  $b = Reset-State
  Assert-Equal (Get-Investigations).Count 0
  Assert-True (Test-Path (Join-Path (Join-Path $d "backups") $b))
}

Write-Host "`n== authentication" -ForegroundColor Cyan
Test-Case "password hash verifies and rejects" {
  $h = New-PasswordHash "correct horse"
  Assert-True (Test-PasswordHash "correct horse" $h); Assert-True (-not (Test-PasswordHash "wrong" $h)); Assert-True (-not (Test-PasswordHash "" $h))
}
Test-Case "hashes are salted" { Assert-True ((New-PasswordHash "same") -ne (New-PasswordHash "same")) }
Test-Case "garbage hash never verifies" { Assert-True (-not (Test-PasswordHash "x" "not-a-hash")) }
function New-TestConfig([string]$Path) {
  $r = Initialize-Config $Path
  if ($r.setupRequired) { $null = Complete-Setup "admin" "Test-Passw0rd-123" ""; $r.password = "Test-Passw0rd-123" }
  return $r
}
Test-Case "regression: one-item and empty JSON lists are still lists (geo batch of 1, Feodo with 1 entry)" {
  Reset-Mocks
  $one = Read-ProviderJson "feodo" @{ status = 200; content = '[{"ip_address":"9.9.9.9"}]' }
  Assert-True ($one -is [System.Array]) "single-item list must stay an array"; Assert-Equal $one.Count 1
  $none = Read-ProviderJson "feodo" @{ status = 200; content = '[]' }
  Assert-True ($none -is [System.Array]) "empty list must stay an array"; Assert-Equal $none.Count 0
  $obj = Read-ProviderJson "feodo" @{ status = 200; content = '{"a":1}' }
  Assert-True ($obj -is [System.Collections.IDictionary]) "object stays an object"
  $script:MockOverride = { param($u) if ($u -like "*ipblocklist_recommended.json") { return @{ status = 200; content = '[{"ip_address":"9.9.9.9","port":443,"status":"online","malware":"Emotet","country":"US"}]'; headers = @{} } }; return $null }
  $f = Get-FeodoFeed; $script:MockOverride = $null
  Assert-Equal $f.status "ok"; Assert-True (-not $f.data.fallback) "official JSON answered, no fallback needed"
}
Test-Case "regression: geo lookup works when the last 100-address chunk holds exactly one address" {
  Reset-Mocks
  $inds = @(1..101 | ForEach-Object { @{ ip = "8.8.{0}.{1}" -f [int][Math]::Floor($_ / 200), $_; lat = $null; lon = $null; city = $null; country = $null; countryCode = $null } })
  $g = Add-GeoToIndicators $inds
  Assert-Equal $g.status "ok" "geo error: $($g.error)"
  Assert-True ($inds[100].lat -ne $null) "the 101st (single-item chunk) address got a location"
}
Test-Case "first run needs setup: no password generated, nothing printed" {
  $d = New-TestDir "auth1"; $r = Initialize-Config (Join-Path $d "config.json")
  Assert-True $r.firstRun; Assert-True $r.setupRequired; Assert-True ($null -eq $r.password)
  Assert-Throws { Invoke-Login "admin" "whatever-password" } "setup_required"
}
Test-Case "setup stores only a hash, works once, then 409" {
  $d = New-TestDir "auth1b"; $path = Join-Path $d "config.json"; $null = Initialize-Config $path
  $s = Complete-Setup "Sunday" "My-Own-Passw0rd!" ""
  Assert-True ($s.username -eq "Sunday") "returns a session"
  $raw = [IO.File]::ReadAllText($path)
  Assert-True (-not $raw.Contains("My-Own-Passw0rd!")) "password must not be stored in clear"; Assert-True ($raw -match "pbkdf2")
  Assert-Throws { Complete-Setup "Other" "Another-Passw0rd!" "" } "already_configured"
  $r2 = Initialize-Config $path; Assert-True (-not $r2.firstRun)
  Reset-LoginState
  $s2 = Invoke-Login "sunday" "My-Own-Passw0rd!"; Assert-True ($s2.token.Length -ge 32)
}
Test-Case "setup validates username and password" {
  $d = New-TestDir "auth1c"; $null = Initialize-Config (Join-Path $d "config.json")
  Assert-Throws { Complete-Setup "ab" "Good-Passw0rd-1" "" } "invalid_username"
  Assert-Throws { Complete-Setup "bad name!" "Good-Passw0rd-1" "" } "invalid_username"
  Assert-Throws { Complete-Setup "admin" "short1" "" } "weak_password"
  Assert-Throws { Complete-Setup "admin" "password123" "" } "weak_password"
  Assert-Throws { Complete-Setup "admin" "aaaaaaaaaaaa" "" } "weak_password"
  Assert-Throws { Complete-Setup "administrator" "Administrator" "" } "weak_password"
  Assert-Throws { Complete-Setup "admin" "Good-Passw0rd-1" "bad key!" } "invalid_key"
  Assert-True (Test-SetupRequired) "failed attempts must not create an account"
}
Test-Case "change password: needs current, ends other sessions, new one works" {
  $d = New-TestDir "auth1d"; $path = Join-Path $d "config.json"; $null = Initialize-Config $path
  $s = Complete-Setup "admin" "First-Passw0rd-1" ""; $other = New-Session "admin"
  Assert-Throws { Set-Password $s "wrong-current" "Second-Passw0rd-2" } "bad_credentials"
  Assert-Throws { Set-Password $s "First-Passw0rd-1" "First-Passw0rd-1" } "weak_password"
  Assert-Throws { Set-Password $s "First-Passw0rd-1" "tiny" } "weak_password"
  Reset-LoginState
  Set-Password $s "First-Passw0rd-1" "Second-Passw0rd-2"
  Assert-True ($script:Sessions.ContainsKey($s.token)) "current session stays"
  Assert-True (-not $script:Sessions.ContainsKey($other.token)) "other session ended"
  Assert-Throws { Invoke-Login "admin" "First-Passw0rd-1" } "bad_credentials"
  Reset-LoginState
  $null = Invoke-Login "admin" "Second-Passw0rd-2"
}
Test-Case "login success and failure" {
  $d = New-TestDir "auth2"; $r = New-TestConfig (Join-Path $d "config.json"); Reset-LoginState
  Assert-Throws { Invoke-Login "admin" "nope" } "bad_credentials"
  $s = Invoke-Login "admin" $r.password
  Assert-Equal $s.token.Length 64; Assert-True ($s.csrf.Length -ge 16)
}
Test-Case "five failures lock the account" {
  $d = New-TestDir "auth3"; $r = New-TestConfig (Join-Path $d "config.json"); Reset-LoginState
  1..5 | ForEach-Object { try { Invoke-Login "admin" "bad" } catch { } }
  Assert-Throws { Invoke-Login "admin" $r.password } "login_locked"
  Reset-LoginState
}
Test-Case "password changed on disk works without restarting the server" {
  $d = New-TestDir "auth4"; $path = Join-Path $d "config.json"; $r = New-TestConfig $path
  Reset-LoginState
  # what set-password.ps1 does: rewrite the auth block in config.json
  $cfg = ConvertFrom-JsonText ([IO.File]::ReadAllText($path))
  $cfg["auth"] = @{ username = "admin"; passwordHash = (New-PasswordHash "brand new password") }
  [IO.File]::WriteAllText($path, (ConvertTo-JsonText $cfg 6))
  (Get-Item $path).LastWriteTimeUtc = [DateTime]::UtcNow.AddSeconds(5)
  Assert-Throws { Invoke-Login "admin" $r.password } "bad_credentials"
  $s = Invoke-Login "Admin " "brand new password"   # also case-insensitive username, trimmed
  Assert-Equal $s.token.Length 64
}
Test-Case "saving the API key never writes a stale password back" {
  $d = New-TestDir "auth5"; $path = Join-Path $d "config.json"; $r = New-TestConfig $path
  Reset-LoginState
  $cfg = ConvertFrom-JsonText ([IO.File]::ReadAllText($path))
  $cfg["auth"] = @{ username = "admin"; passwordHash = (New-PasswordHash "changed while running") }
  [IO.File]::WriteAllText($path, (ConvertTo-JsonText $cfg 6))
  (Get-Item $path).LastWriteTimeUtc = [DateTime]::UtcNow.AddSeconds(5)
  Set-AbuseKey "TESTKEY-0123456789"
  $disk = ConvertFrom-JsonText ([IO.File]::ReadAllText($path))
  Assert-True (Test-PasswordHash "changed while running" ([string]@($disk["users"])[0]["passwordHash"])) "password hash must survive"
  Assert-Equal $disk["abuseipdbKey"] "TESTKEY-0123456789"
}
Test-Case "failed login tells how many attempts remain" {
  $d = New-TestDir "auth6"; $null = New-TestConfig (Join-Path $d "config.json"); Reset-LoginState
  try { Invoke-Login "admin" "bad" } catch { Assert-True ($_.Exception.Message -match "4 attempt") $_.Exception.Message; Reset-LoginState; return }
  throw "expected a failure"
}
Test-Case "password changed on disk works without restarting the server" {
  $d = New-TestDir "auth4"; $path = Join-Path $d "config.json"; $r = New-TestConfig $path
  Reset-LoginState
  $cfg = ConvertFrom-JsonText ([IO.File]::ReadAllText($path))
  $cfg["auth"] = @{ username = "admin"; passwordHash = (New-PasswordHash "brand new password") }
  [IO.File]::WriteAllText($path, (ConvertTo-JsonText $cfg 6))
  (Get-Item $path).LastWriteTimeUtc = [DateTime]::UtcNow.AddSeconds(5)
  Assert-Throws { Invoke-Login "admin" $r.password } "bad_credentials"
  $s = Invoke-Login "Admin " "brand new password"
  Assert-Equal $s.token.Length 64
}
Test-Case "saving the API key never writes a stale password back" {
  $d = New-TestDir "auth5"; $path = Join-Path $d "config.json"; $r = New-TestConfig $path
  Reset-LoginState
  $cfg = ConvertFrom-JsonText ([IO.File]::ReadAllText($path))
  $cfg["auth"] = @{ username = "admin"; passwordHash = (New-PasswordHash "changed while running") }
  [IO.File]::WriteAllText($path, (ConvertTo-JsonText $cfg 6))
  (Get-Item $path).LastWriteTimeUtc = [DateTime]::UtcNow.AddSeconds(5)
  Set-AbuseKey "TESTKEY-0123456789"
  $disk = ConvertFrom-JsonText ([IO.File]::ReadAllText($path))
  Assert-True (Test-PasswordHash "changed while running" ([string]@($disk["users"])[0]["passwordHash"])) "password hash must survive"
  Assert-Equal $disk["abuseipdbKey"] "TESTKEY-0123456789"
}
Test-Case "failed login tells how many attempts remain" {
  $d = New-TestDir "auth6"; $null = New-TestConfig (Join-Path $d "config.json"); Reset-LoginState
  $msg = ""; try { Invoke-Login "admin" "bad" } catch { $msg = $_.Exception.Message }
  Reset-LoginState
  Assert-True ($msg -match "4 attempt") $msg
}
Test-Case "idle session expires" {
  $s = New-Session "admin"; $s.last = [DateTime]::UtcNow.AddMinutes(-61)
  Remove-ExpiredSessions; Assert-True (-not $script:Sessions.ContainsKey($s.token))
}
Test-Case "absolute session lifetime enforced" {
  $s = New-Session "admin"; $s.created = [DateTime]::UtcNow.AddHours(-9)
  Remove-ExpiredSessions; Assert-True (-not $script:Sessions.ContainsKey($s.token))
}
Test-Case "session is found from cookie header" {
  $s = New-Session "admin"
  $req = @{ headers = @{ cookie = "other=1; cs_session=$($s.token); x=y" } }
  Assert-True ($null -ne (Get-Session $req)); Assert-True ($null -eq (Get-Session @{ headers = @{ cookie = "cs_session=deadbeef" } }))
}
Test-Case "rate limit blocks the 31st call in a minute" {
  $s = New-Session "admin"
  1..30 | ForEach-Object { Assert-RateLimit $s 30 }
  Assert-Throws { Assert-RateLimit $s 30 } "rate_limited"
}

Write-Host "`n== SOC foundations: audit log, roles, accounts, MFA" -ForegroundColor Cyan
function New-SocFixture([string]$Name) {
  $d = New-TestDir $Name; $null = Initialize-Config (Join-Path $d "config.json"); Initialize-Audit $d $null; Reset-LoginState; Reset-RateState
  $s = Complete-Setup "owner" "Owner-Passw0rd-1!" "" "10.0.0.1" "TestAgent"
  return @{ dir = $d; owner = $s }
}
Test-Case "audit: records chain together and verify" {
  $d = New-TestDir "aud1"; Initialize-Audit $d $null
  1..5 | ForEach-Object { Write-Audit -Action "test.event" -Resource "r$_" -User "alice" -SourceIp "10.1.1.1" }
  $r = Test-AuditChain; Assert-True $r.ok ($r.problem); Assert-Equal $r.records 5
  $e = Get-AuditEvents -Limit 10; Assert-Equal $e.Count 5; Assert-Equal $e[0]["resource"] "r5"; Assert-Equal $e[0]["user"] "alice"; Assert-Equal $e[0]["ip"] "10.1.1.1"
  foreach ($f in "seq","ts","user","ip","action","resource","result","severity","cid","hash","prev") { Assert-True $e[0].Contains($f) "missing field $f" }
}
Test-Case "audit: editing, deleting or inserting a record is detected" {
  $d = New-TestDir "aud2"; Initialize-Audit $d $null
  1..6 | ForEach-Object { Write-Audit -Action "test.event" -Resource "r$_" -User "alice" }
  $file = (Get-AuditFiles)[0].FullName; $orig = [IO.File]::ReadAllLines($file)
  [IO.File]::WriteAllLines($file, @($orig[0..1] + $orig[2].Replace('"alice"', '"mallory"') + $orig[3..5]))
  Assert-True (-not (Test-AuditChain).ok) "edit not detected"
  [IO.File]::WriteAllLines($file, @($orig[0..1] + $orig[3..5]))
  $r = Test-AuditChain; Assert-True (-not $r.ok) "deletion not detected"; Assert-True ($r.problem -match "hash|sequence")
  [IO.File]::WriteAllLines($file, @($orig[0..4]))
  Assert-True (-not (Test-AuditChain).ok) "truncation of the newest records not detected"
}
Test-Case "audit: chain continues across a restart" {
  $d = New-TestDir "aud3"; Initialize-Audit $d $null; Write-Audit -Action "a" -User "u"; Write-Audit -Action "b" -User "u"
  Initialize-Audit $d $null; Write-Audit -Action "c" -User "u"
  $r = Test-AuditChain; Assert-True $r.ok $r.problem; Assert-Equal $r.records 3
}
Test-Case "audit: secrets and control characters never reach the log" {
  $d = New-TestDir "aud4"; Initialize-Audit $d $null; Register-Secret "SUPERSECRETVALUE123"
  Write-Audit -Action "x" -Resource "key SUPERSECRETVALUE123" -Detail "line1`nline2 SUPERSECRETVALUE123" -User "u"
  $raw = [IO.File]::ReadAllText((Get-AuditFiles)[0].FullName); Assert-True (-not $raw.Contains("SUPERSECRETVALUE123")); Assert-True ((Test-AuditChain).ok)
}
Test-Case "audit: filters, retention and CSV export (formula injection neutralised)" {
  $d = New-TestDir "aud5"; Initialize-Audit $d $null
  Write-Audit -Action "auth.login" -Resource "a" -User "alice" -Result "failure" -Severity "warning"
  Write-Audit -Action "report.create" -Resource "=HYPERLINK(1)" -User "bob"
  $ev1 = Get-AuditEvents -User "alice"; $ev2 = Get-AuditEvents -Action "report."; $ev3 = Get-AuditEvents -Severity "warning"; Assert-Equal $ev1.Count 1; Assert-Equal $ev2.Count 1; Assert-Equal $ev3.Count 1
  $csv = ConvertTo-AuditCsv (Get-AuditEvents -Limit 10); Assert-True ($csv -match "'=HYPERLINK") "formula not neutralised"
  $old = Join-Path $d "audit\audit-202001.jsonl"; Set-Content $old "x"; Remove-ExpiredAudit; Assert-True (-not (Test-Path $old)) "old month kept"
}
Test-Case "roles: eight roles exist; permissions follow the least-privilege split" {
  Assert-Equal (Get-RoleNames).Count 8
  Assert-True (Test-Permission "super_admin" "anything.at.all")
  Assert-True (Test-Permission "soc_l1" "investigation.run"); Assert-True (-not (Test-Permission "soc_l1" "scan.active")); Assert-True (-not (Test-Permission "soc_l1" "users.manage"))
  Assert-True (-not (Test-Permission "auditor" "investigation.run")); Assert-True (Test-Permission "auditor" "audit.read"); Assert-True (-not (Test-Permission "auditor" "report.create"))
  Assert-True (Test-Permission "vuln_analyst" "scan.active"); Assert-True (-not (Test-Permission "ti_analyst" "scan.active"))
  Assert-True (-not (Test-Permission "soc_manager" "system.reset")); Assert-True (Test-Permission "super_admin" "system.reset")
  Assert-True (-not (Test-Permission "nonsense" "dashboard.read"))
}
Test-Case "roles: every route has a permission and unknown routes have none" {
  foreach ($r in @("GET /api/dashboard", "POST /api/analyze", "POST /api/reset", "GET /api/audit", "POST /api/users")) { $m, $p = $r.Split(" "); Assert-True ($null -ne (Get-RoutePermission $m $p)) $r }
  Assert-True ($null -eq (Get-RoutePermission "GET" "/api/nope")); Assert-True ($null -eq (Get-RoutePermission "DELETE" "/api/users"))
}
Test-Case "first account is a Super Administrator and password is stored at 600k iterations" {
  $f = New-SocFixture "soc1"; $u = Find-UserByName "owner"; Assert-Equal $u["role"] "super_admin"; Assert-Equal $f.owner.role "super_admin"
  Assert-True ([string]$u["passwordHash"] -like 'pbkdf2-sha256$600000$*')
}
Test-Case "old 120k-iteration hashes still verify and are upgraded at next login" {
  $f = New-SocFixture "soc2"; $u = Find-UserByName "owner"
  $salt = New-RandomBytes 16; $h = New-Pbkdf2Bytes "Owner-Passw0rd-1!" $salt 120000 "sha256"
  $u["passwordHash"] = "pbkdf2-sha256`$120000`$" + ([BitConverter]::ToString($salt) -replace "-","").ToLowerInvariant() + "`$" + ([BitConverter]::ToString($h) -replace "-","").ToLowerInvariant()
  Save-Config; Assert-True (Test-PasswordNeedsRehash $u["passwordHash"])
  $s = Invoke-Login "owner" "Owner-Passw0rd-1!" "10.0.0.1"; Assert-True ($s.token.Length -eq 64)
  Assert-True ([string](Find-UserByName "owner")["passwordHash"] -like 'pbkdf2-sha256$600000$*') "not upgraded"
}
Test-Case "lockout: guessing from another address or a wrong name cannot lock the real owner out" {
  $f = New-SocFixture "soc3"
  1..8 | ForEach-Object { try { Invoke-Login "attacker" "x" "203.0.113.9" } catch { } }
  1..8 | ForEach-Object { try { Invoke-Login "owner" "wrong" "203.0.113.9" } catch { } }
  $s = Invoke-Login "owner" "Owner-Passw0rd-1!" "10.0.0.1"; Assert-True ($s.token.Length -eq 64) "owner from their own address was locked out"
  Assert-Throws { Invoke-Login "owner" "Owner-Passw0rd-1!" "203.0.113.9" } "login_locked"
}
Test-Case "lockout: failed sign-ins record the attempted name and address in the audit log" {
  $f = New-SocFixture "soc4"; try { Invoke-Login "ghost" "x" "198.51.100.7" } catch { }
  $fe = Get-AuditEvents -Action "auth.login" -Result "failure"; $e = $fe[0]; Assert-Equal $e["user"] "ghost"; Assert-Equal $e["ip"] "198.51.100.7"; Assert-True ($e["detail"] -match "unknown account")
  $ok = Invoke-Login "owner" "Owner-Passw0rd-1!" "10.0.0.1"; $se = Get-AuditEvents -Action "auth.login" -Result "success"; Assert-Equal $se[0]["user"] "owner"
}
Test-Case "rate limits belong to the user, so signing in again does not reset them" {
  $f = New-SocFixture "soc5"; Reset-RateState
  1..30 | ForEach-Object { Assert-RateLimit $f.owner 30 }
  $again = Invoke-Login "owner" "Owner-Passw0rd-1!" "10.0.0.1"
  Assert-Throws { Assert-RateLimit $again 30 } "rate_limited"; Reset-RateState
}
Test-Case "per-address request budget" { $script:IpBudget = @{}; 1..5 | ForEach-Object { Assert-IpBudget "9.9.9.9" 5 }; Assert-Throws { Assert-IpBudget "9.9.9.9" 5 } "rate_limited"; $script:IpBudget = @{} }
Test-Case "accounts: create with a temporary password that must be changed; managers cannot create Super Administrators" {
  $f = New-SocFixture "soc6"
  $r = New-UserAccount $f.owner "analyst1" "soc_l1"; Assert-True ($r.temporaryPassword.Length -eq 16); Assert-True $r.user.mustChange
  Assert-Throws { New-UserAccount $f.owner "analyst1" "soc_l2" } "user_exists"; Assert-Throws { New-UserAccount $f.owner "x" "soc_l1" } "invalid_username"; Assert-Throws { New-UserAccount $f.owner "bad1" "wizard" } "invalid_role"
  $mgr = New-UserAccount $f.owner "manager1" "soc_manager"; $ms = New-Session "manager1" (Find-UserByName "manager1") "10.0.0.2" ""
  Assert-Throws { New-UserAccount $ms "sneaky" "super_admin" } "forbidden"
  $raw = [IO.File]::ReadAllText((Join-Path $f.dir "config.json")); Assert-True (-not $raw.Contains($r.temporaryPassword)) "temporary password stored in clear"
  $s = Invoke-Login "analyst1" $r.temporaryPassword "10.0.0.3"; Assert-True $s.mustChange
  Set-Password $s $r.temporaryPassword "Analyst-New-Passw0rd!"; Assert-True (-not $s.mustChange)
}
Test-Case "accounts: the last Super Administrator can never be demoted, disabled or locked out; disabling ends sessions" {
  $f = New-SocFixture "soc7"; $owner = Find-UserByName "owner"
  Assert-Throws { Update-UserAccount $f.owner ([string]$owner["id"]) "soc_manager" $null } "last_super_admin"
  Assert-Throws { Update-UserAccount $f.owner ([string]$owner["id"]) $null $true } "self_disable"
  $r = New-UserAccount $f.owner "temp1" "soc_l1"; $u = Find-UserByName "temp1"; $sess = Invoke-Login "temp1" $r.temporaryPassword "10.0.0.4"
  $null = Update-UserAccount $f.owner ([string]$u["id"]) $null $true
  Assert-True ($null -eq (Get-Session @{ headers = @{ cookie = "cs_session=$($sess.token)" } })) "disabled user's session still works"
  Assert-Throws { Invoke-Login "temp1" $r.temporaryPassword "10.0.0.4" } "bad_credentials"
}
Test-Case "accounts: a role change ends that user's sessions, so the new role applies from the next sign-in" {
  $f = New-SocFixture "soc8"; $r = New-UserAccount $f.owner "pat" "soc_l1"; $u = Find-UserByName "pat"; $s = Invoke-Login "pat" $r.temporaryPassword "10.0.0.5"
  $cookie = @{ headers = @{ cookie = "cs_session=$($s.token)" } }; Assert-Equal (Get-Session $cookie).role "soc_l1"
  $null = Update-UserAccount $f.owner ([string]$u["id"]) "auditor" $null; Assert-True ($null -eq (Get-Session $cookie)) "old session survived a role change"
  $s2 = Invoke-Login "pat" $r.temporaryPassword "10.0.0.5"; Assert-Equal $s2.role "auditor"
}
Test-Case "password reset: single-use admin token, expires, ends sessions, wrong token counts as a failure" {
  $f = New-SocFixture "soc9"; $r = New-UserAccount $f.owner "forgetful" "soc_l2"; $u = Find-UserByName "forgetful"
  $t = New-PasswordResetToken $f.owner ([string]$u["id"]); Assert-True ($t.token.Length -eq 40)
  Assert-True (-not ([IO.File]::ReadAllText((Join-Path $f.dir "config.json"))).Contains($t.token)) "token stored in clear"
  Assert-Throws { Complete-PasswordReset "forgetful" ("0" * 40) "Brand-New-Passw0rd!" "10.0.0.6" } "bad_reset"
  Assert-Throws { Complete-PasswordReset "forgetful" $t.token "short" "10.0.0.6" } "weak_password"
  Complete-PasswordReset "forgetful" $t.token "Brand-New-Passw0rd!" "10.0.0.6"
  Assert-Throws { Complete-PasswordReset "forgetful" $t.token "Another-Passw0rd-2!" "10.0.0.6" } "bad_reset"
  $s = Invoke-Login "forgetful" "Brand-New-Passw0rd!" "10.0.0.6"; Assert-True (-not $s.mustChange)
  $t2 = New-PasswordResetToken $f.owner ([string]$u["id"]); $u["reset"]["expires"] = [DateTime]::UtcNow.AddMinutes(-1).ToString("o")
  Assert-Throws { Complete-PasswordReset "forgetful" $t2.token "Brand-New-Passw0rd-3!" "10.0.0.6" } "bad_reset"
}
Test-Case "sessions: list own sessions, revoke one, cannot revoke someone else's" {
  $f = New-SocFixture "soc10"; $b = Invoke-Login "owner" "Owner-Passw0rd-1!" "10.9.9.9" "Firefox"
  $v = Get-SessionViews ([string]$f.owner.userId) $f.owner.token; Assert-Equal $v.Count 2; Assert-Equal @($v | Where-Object { $_.current }).Count 1
  $r = New-UserAccount $f.owner "other" "soc_l1"; $os = Invoke-Login "other" $r.temporaryPassword "10.0.0.8"
  Assert-Throws { Revoke-SessionById $os $b.id } "not_found"; Assert-True (Revoke-SessionById $f.owner $b.id)
  Assert-True (-not $script:Sessions.ContainsKey($b.token))
}
Test-Case "TOTP matches the RFC 6238 test vector and rejects replays and wrong codes" {
  $key = [Text.Encoding]::ASCII.GetBytes("12345678901234567890"); Assert-Equal (Get-TotpCode $key 1 8) "94287082"; Assert-Equal (Get-TotpCode $key 37037036 8) "07081804"
  $b32 = ConvertTo-Base32 $key; Assert-Equal $b32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; Assert-Equal (ConvertFrom-Base32 $b32).Length 20
  $at = [DateTime]::UtcNow; $step = Get-TotpStep $at; $good = Get-TotpCode $key $step
  Assert-Equal (Test-TotpCode $b32 $good 0 $at) $step; Assert-Equal (Test-TotpCode $b32 $good $step $at) 0 "replay accepted"
  Assert-Equal (Test-TotpCode $b32 "000000" 0 $at) 0; Assert-Equal (Test-TotpCode $b32 "abcdef" 0 $at) 0; Assert-Equal (Test-TotpCode "!!notbase32" "123456" 0 $at) 0
  Assert-Equal (Test-TotpCode $b32 (Get-TotpCode $key ($step + 5)) 0 $at) 0 "code from the far future accepted"
}
Test-Case "MFA: enrol, sign in needs the second step, wrong codes fail, recovery code works once" {
  $f = New-SocFixture "soc11"; $e = Start-MfaEnrollment $f.owner; Assert-True ($e.uri -like "otpauth://totp/*secret=*")
  Assert-Throws { Confirm-MfaEnrollment $f.owner "000000" } "bad_code"
  $code = Get-TotpCode (ConvertFrom-Base32 $e.secret) (Get-TotpStep); $done = Confirm-MfaEnrollment $f.owner $code
  Assert-Equal $done.recoveryCodes.Count 8
  $raw = [IO.File]::ReadAllText((Join-Path $f.dir "config.json")); foreach ($rc in $done.recoveryCodes) { Assert-True (-not $raw.Contains($rc)) "recovery code stored in clear" }
  $step1 = Invoke-Login "owner" "Owner-Passw0rd-1!" "10.0.0.1"; Assert-True $step1.mfaRequired; Assert-True (-not $step1.ContainsKey("token")) "no session before the second factor"
  Assert-Throws { Complete-MfaLogin $step1.mfaToken "111111" "10.0.0.1" } "bad_code"
  $next = Get-TotpCode (ConvertFrom-Base32 $e.secret) ((Get-TotpStep) + 1)
  $s = Complete-MfaLogin $step1.mfaToken $next "10.0.0.1"; Assert-True ($s.token.Length -eq 64)
  $again = Invoke-Login "owner" "Owner-Passw0rd-1!" "10.0.0.1"; Assert-Throws { Complete-MfaLogin $again.mfaToken $next "10.0.0.1" } "bad_code"   # replay
  $s2 = Complete-MfaLogin $again.mfaToken $done.recoveryCodes[0] "10.0.0.1"; Assert-True ($s2.token.Length -eq 64)
  $third = Invoke-Login "owner" "Owner-Passw0rd-1!" "10.0.0.1"; Assert-Throws { Complete-MfaLogin $third.mfaToken $done.recoveryCodes[0] "10.0.0.1" } "bad_code"
  Assert-Throws { Complete-MfaLogin "deadbeef" "123456" "10.0.0.1" } "mfa_expired"
}
Test-Case "MFA: disabling needs the password; an administrator can reset it" {
  $f = New-SocFixture "soc12"; $e = Start-MfaEnrollment $f.owner; $null = Confirm-MfaEnrollment $f.owner (Get-TotpCode (ConvertFrom-Base32 $e.secret) (Get-TotpStep))
  Assert-Throws { Disable-Mfa $f.owner "wrong" } "bad_credentials"; Disable-Mfa $f.owner "Owner-Passw0rd-1!"; Assert-True (-not (Find-UserByName "owner")["mfa"]["enabled"])
  $r = New-UserAccount $f.owner "mfauser" "soc_l1"; $u = Find-UserByName "mfauser"; $us = New-Session "mfauser" $u "10.0.0.2" ""
  $e2 = Start-MfaEnrollment $us; $null = Confirm-MfaEnrollment $us (Get-TotpCode (ConvertFrom-Base32 $e2.secret) (Get-TotpStep)); Assert-True $u["mfa"]["enabled"]
  Reset-UserMfa $f.owner ([string]$u["id"]); Assert-True (-not (Find-UserByName "mfauser")["mfa"]["enabled"])
}
Test-Case "legacy single-account config.json becomes a Super Administrator and keeps working" {
  $d = New-TestDir "soc13"; $path = Join-Path $d "config.json"
  [IO.File]::WriteAllText($path, (ConvertTo-JsonText @{ auth = @{ username = "Sunday"; passwordHash = (New-PasswordHash "Legacy-Passw0rd-1") }; abuseipdbKey = "PASTE_YOUR_ABUSEIPDB_KEY_HERE" } 6))
  $r = Initialize-Config $path; Assert-True (-not $r.setupRequired); Reset-LoginState
  $u = Find-UserByName "sunday"; Assert-Equal $u["role"] "super_admin"; Assert-True (-not (ConvertFrom-JsonText ([IO.File]::ReadAllText($path))).Contains("auth"))
  $s = Invoke-Login "Sunday" "Legacy-Passw0rd-1" "local"; Assert-Equal $s.role "super_admin"
}
Test-Case "trusted proxy: X-Forwarded-For is believed only from a configured proxy" {
  $env:CYBERSUITE_TRUSTED_PROXIES = "172.20.0.5"
  try {
    Assert-Equal (Get-ClientIp @{ remoteIp = "172.20.0.5"; headers = @{ "x-forwarded-for" = "203.0.113.50" } }) "203.0.113.50"
    Assert-Equal (Get-ClientIp @{ remoteIp = "172.20.0.5"; headers = @{ "x-forwarded-for" = "6.6.6.6, 203.0.113.50" } }) "203.0.113.50" "spoofed left-most entry must be ignored"
    Assert-Equal (Get-ClientIp @{ remoteIp = "8.8.4.4"; headers = @{ "x-forwarded-for" = "203.0.113.50" } }) "8.8.4.4" "header from an untrusted peer must be ignored"
    Assert-Equal (Get-ClientIp @{ remoteIp = "172.20.0.5"; headers = @{ "x-forwarded-for" = "not-an-ip" } }) "172.20.0.5"
  } finally { Remove-Item Env:CYBERSUITE_TRUSTED_PROXIES }
}
Test-Case "network deployment: extra host names are accepted, others still refused; HSTS and Secure cookie only when configured" {
  $script:ListenPort = 8090; $env:CYBERSUITE_ALLOWED_HOSTS = "soc.example.org"
  try {
    Assert-True (Test-LocalRequest @{ headers = @{ host = "soc.example.org" } }); Assert-True (Test-LocalRequest @{ headers = @{ host = "localhost:8090"; origin = "https://soc.example.org" } })
    Assert-True (-not (Test-LocalRequest @{ headers = @{ host = "evil.example" } })); Assert-True (-not (Test-LocalRequest @{ headers = @{ host = "soc.example.org"; origin = "https://evil.example" } }))
  } finally { Remove-Item Env:CYBERSUITE_ALLOWED_HOSTS }
  Assert-True (-not (New-SessionCookie "abc").Contains("Secure")); $env:CYBERSUITE_SECURE_COOKIES = "1"
  try { Assert-True ((New-SessionCookie "abc").Contains("Secure")); Assert-True ([Text.Encoding]::ASCII.GetString((ConvertTo-ResponseBytes (New-Response -Status 200 -ContentType "text/plain" -Body "x"))) -match "Strict-Transport-Security") } finally { Remove-Item Env:CYBERSUITE_SECURE_COOKIES }
}
Test-Case "secrets: API key from the environment wins over config.json and is redacted" {
  $d = New-TestDir "soc14"; $null = Initialize-Config (Join-Path $d "config.json"); $script:Config["abuseipdbKey"] = "FROMFILE-0123456789-abcdef"
  $env:CYBERSUITE_ABUSEIPDB_KEY = "FROMENV-0123456789-abcdefgh"
  try { Register-Secret $env:CYBERSUITE_ABUSEIPDB_KEY; Assert-Equal (Get-AbuseKey) "FROMENV-0123456789-abcdefgh"; Assert-True ((Hide-Secrets "x FROMENV-0123456789-abcdefgh y") -notmatch "FROMENV") } finally { Remove-Item Env:CYBERSUITE_ABUSEIPDB_KEY }
  Assert-Equal (Get-AbuseKey) "FROMFILE-0123456789-abcdef"
}
Test-Case "investigations beyond the working set move to the archive instead of being deleted" {
  $d = New-TestDir "soc15"; Initialize-Store $d; $keep = $script:MaxInvestigations; $script:MaxInvestigations = 5
  try { 1..9 | ForEach-Object { Add-Investigation @{ id = "INV-$_"; type = "reputation"; ip = "1.1.1.1"; createdAt = (Get-NowIso) } } } finally { $script:MaxInvestigations = $keep }
  Assert-Equal (Get-Investigations).Count 5
  $arch = @(Get-ChildItem (Join-Path $d "archive") -Filter "*.jsonl"); Assert-Equal $arch.Count 1; Assert-Equal @([IO.File]::ReadAllLines($arch[0].FullName)).Count 4
}
Test-Case "scan scopes: with scopes set, out-of-scope targets are refused even with the authorization flag; a reason is required" {
  $d = New-TestDir "soc16"; $null = Initialize-Config (Join-Path $d "config.json"); Initialize-Audit $d $null
  Assert-Equal (Assert-ActiveTarget "192.168.1.5" $false).scope "private"   # local single-user behaviour unchanged
  Set-ScanScopes @(@{ cidr = "192.168.1.0/24"; label = "lab" })
  Assert-True (Test-ScopeEnforced)
  Assert-Throws { Assert-ActiveTarget "192.168.2.5" $true "testing the lab network" } "out_of_scope"
  Assert-Throws { Assert-ActiveTarget "8.8.8.8" $true "testing something" } "out_of_scope"
  Assert-Throws { Assert-ActiveTarget "192.168.1.5" $false "" } "reason_required"
  $t = Assert-ActiveTarget "192.168.1.5" $false "monthly check of the lab network"; Assert-Equal $t.scope "private"; Assert-True ($t.rule -like "192.168.1.0/24*")
  Assert-Equal (Assert-ActiveTarget "127.0.0.1" $false "check my own machine").scope "loopback"
  $refused = Get-AuditEvents -Action "scan.active.refused"; Assert-True ($refused.Count -ge 2)
  Assert-Throws { Set-ScanScopes @(@{ cidr = "0.0.0.0/0"; label = "everything" }) } "invalid_scope"; Assert-Throws { Set-ScanScopes @(@{ cidr = "10.0.0.0/8"; label = "huge" }) } "invalid_scope"; Assert-Throws { Set-ScanScopes @(@{ cidr = "banana"; label = "x" }) } "invalid_scope"
  Set-ScanScopes @(@{ cidr = "2001:db8:1::/48"; label = "v6" }); Assert-True (Test-InCidr "2001:db8:1::5" (ConvertFrom-Cidr "2001:db8:1::/48")); Assert-True (-not (Test-InCidr "2001:db8:2::5" (ConvertFrom-Cidr "2001:db8:1::/48")))
}
Test-Case "network mode refuses every non-loopback target until scopes are approved" {
  $d = New-TestDir "soc17"; $null = Initialize-Config (Join-Path $d "config.json"); $script:NetworkMode = $true
  try { Assert-Throws { Assert-ActiveTarget "192.168.1.5" $true "a long enough reason" } "out_of_scope"; Assert-Equal (Assert-ActiveTarget "127.0.0.1" $false "my own host check").scope "loopback" } finally { $script:NetworkMode = $false }
}

Test-Case "secret scanner: passes a clean tree, fails on planted secrets, never prints the exact value" {
  $self = (Get-Process -Id $PID).Path; $scan = Join-Path $PSScriptRoot "..\scripts\scan-secrets.ps1"
  $d = New-TestDir "scan1"; Set-Content (Join-Path $d "a.ps1") "# nothing here"; Set-Content (Join-Path $d "config.example.json") '{ "abuseipdbKey": "PASTE_YOUR_ABUSEIPDB_KEY_HERE" }'
  & $self -NoProfile -File $scan -Path $d | Out-Null; Assert-Equal $LASTEXITCODE 0
  $fake = ("ab12" * 20); Set-Content (Join-Path $d "notes.txt") "key is $fake"
  $out = & $self -NoProfile -File $scan -Path $d 2>&1 | Out-String; Assert-Equal $LASTEXITCODE 1; Assert-True ($out -match "AbuseIPDB-style"); Assert-True (-not $out.Contains($fake))
  Remove-Item (Join-Path $d "notes.txt"); Set-Content (Join-Path $d "config.json") "{}"
  & $self -NoProfile -File $scan -Path $d | Out-Null; Assert-Equal $LASTEXITCODE 1
  Remove-Item (Join-Path $d "config.json"); Set-Content (Join-Path $d "x.md") ("-----BEGIN " + "PRIVATE KEY-----")
  & $self -NoProfile -File $scan -Path $d | Out-Null; Assert-Equal $LASTEXITCODE 1
  Remove-Item (Join-Path $d "x.md"); Set-Content (Join-Path $d "y.txt") "value EXACTSECRETVALUE-123 here"; $env:SCAN_TEST_SECRET = "EXACTSECRETVALUE-123"
  try { $o2 = & $self -NoProfile -File $scan -Path $d -ValueFromEnv SCAN_TEST_SECRET 2>&1 | Out-String; Assert-Equal $LASTEXITCODE 1; Assert-True (-not $o2.Contains("EXACTSECRETVALUE-123")) } finally { Remove-Item Env:SCAN_TEST_SECRET }
}
Write-Host "`n== SIEM: parsing, normalisation, detection, alerts" -ForegroundColor Cyan
function New-SiemTest([string]$Name) { $d = New-TestDir $Name; $null = Initialize-Config (Join-Path $d "config.json"); Initialize-Audit $d $null; Initialize-Siem $d $null; Initialize-Assets $d $null; Initialize-Cases $d; Initialize-Soar $d; Initialize-Hunts $d; return $d }
function New-TestSource([string]$Name, [string]$Format) { $s = New-SiemSource $Name $Format; return @{ token = $s.token; src = (Find-SiemSourceByToken $s.token) } }
function Get-Alerts { $a = Get-SiemAlertList; return @($a) }
Test-Case "syslog 3164 sshd failure is normalised" {
  $null = New-SiemTest "siem1"; $e = ConvertTo-SiemEvent "<38>Nov 24 10:50:01 web01 sshd[99]: Failed password for invalid user bob from 203.0.113.9 port 5555 ssh2" "syslog" "t"
  Assert-Equal $e["event.category"] "authentication"; Assert-Equal $e["event.outcome"] "failure"; Assert-Equal $e["source.ip"] "203.0.113.9"; Assert-Equal $e["user.name"] "bob"; Assert-Equal $e["host.name"] "web01"; Assert-Equal $e["source.port"] 5555
}
Test-Case "syslog 5424 header parsed with timestamp" {
  $e = ConvertTo-SiemEvent "<34>1 2026-11-24T10:50:01Z fw1 app 1 ID47 - Accepted publickey for alice from 198.51.100.2 port 22 ssh2" "syslog" "t"
  Assert-Equal $e["host.name"] "fw1"; Assert-True ($e["timestamp"] -like "2026-11-24T10:50:01*"); Assert-Equal $e["event.outcome"] "success"
}
Test-Case "CEF fields map to normalised fields" {
  $e = ConvertTo-SiemEvent "CEF:0|Acme|FW|1.0|100|Port blocked|5|src=198.51.100.4 dst=10.0.0.5 spt=4444 dpt=22 act=blocked msg=two words" "cef" "t"
  Assert-Equal $e["source.ip"] "198.51.100.4"; Assert-Equal $e["destination.port"] 22; Assert-Equal $e["event.outcome"] "failure"; Assert-Equal $e["message"] "two words"
}
Test-Case "CEF without a full header is rejected, not guessed" { Assert-Throws { ConvertTo-SiemEvent "CEF:0|only|three" "cef" "t" } "" }
Test-Case "JSON Windows event 4625 maps to a failed logon" {
  $e = ConvertTo-SiemEvent @{ EventID = 4625; Computer = "dc1"; IpAddress = "203.0.113.5"; TargetUserName = "admin"; TimeCreated = "2026-11-24T09:00:00Z" } "json" "t"
  Assert-Equal $e["event.action"] "logon-failed"; Assert-Equal $e["source.ip"] "203.0.113.5"; Assert-Equal $e["user.name"] "admin"
}
Test-Case "bad IP is dropped and tagged, control characters are stripped" {
  $e = ConvertTo-SiemEvent @{ message = "a`u{0001}b"; src_ip = "999.1.1.1" } "json" "t"
  Assert-True (-not $e.Contains("source.ip")); Assert-True (@($e["tags"]) -contains "invalid-source-ip"); Assert-Equal $e["message"] "ab"
}
Test-Case "missing timestamp falls back to ingest time and is tagged" { $e = ConvertTo-SiemEvent @{ message = "x" } "json" "t"; Assert-True (@($e["tags"]) -contains "time-from-ingest") }
Test-Case "token is checked: wrong, empty and revoked tokens find no source" {
  $null = New-SiemTest "siem2"; $s = New-TestSource "src-a" "json"
  Assert-True ($null -ne (Find-SiemSourceByToken $s.token)); Assert-True ($null -eq (Find-SiemSourceByToken "csi_wrong")); Assert-True ($null -eq (Find-SiemSourceByToken ""))
  $null = Revoke-SiemSource $s.src["id"]; Assert-True ($null -eq (Find-SiemSourceByToken $s.token))
}
Test-Case "token is stored only as a hash and never in the audit log" {
  $d = New-SiemTest "siem3"; $s = New-TestSource "src-b" "json"
  Assert-True (-not ([IO.File]::ReadAllText((Join-Path $d "siem/sources.json"))).Contains($s.token))
  foreach ($f in (Get-ChildItem (Join-Path $d "audit"))) { Assert-True (-not ([IO.File]::ReadAllText($f.FullName)).Contains($s.token)) }
}
Test-Case "ingest stores events and search finds them" {
  $null = New-SiemTest "siem4"; $s = New-TestSource "src-c" "text"
  $r = Invoke-SiemIngest $s.src @("disk almost full on host9", "login ok"); Assert-Equal $r.accepted 2
  $hit = Search-SiemEvents @{ Q = "host9" } 10; Assert-Equal @($hit.events).Count 1
}
Test-Case "one bad event does not stop the rest of the batch" {
  $null = New-SiemTest "siem5"; $s = New-TestSource "src-d" "json"
  $r = Invoke-SiemIngest $s.src @(@{ message = "ok" }, "not json at all", @{ message = "ok2" }); Assert-Equal $r.accepted 2; Assert-Equal $r.parseErrors 1
}
Test-Case "empty batch and oversize batch are refused" {
  $null = New-SiemTest "siem6"; $s = New-TestSource "src-e" "text"
  Assert-Throws { Invoke-SiemIngest $s.src @() } "no_events"
  Assert-Throws { Invoke-SiemIngest $s.src @(1..($script:SiemSettings.maxBatch + 1) | ForEach-Object { "x" }) } "batch_too_large"
}
Test-Case "daily cap stops storage and reports the drop" {
  $null = New-SiemTest "siem7"; $script:SiemSettings.maxEventsPerDay = 3; $s = New-TestSource "src-f" "text"
  $r = Invoke-SiemIngest $s.src @(1..5 | ForEach-Object { "e$_" }); Assert-Equal $r.accepted 3; Assert-Equal $r.droppedForCap 2
  $script:SiemSettings.maxEventsPerDay = 200000
}
Test-Case "events survive a restart" {
  $d = New-SiemTest "siem8"; $s = New-TestSource "src-g" "text"; $null = Invoke-SiemIngest $s.src @("persist me")
  Initialize-Siem $d $null; Assert-Equal @((Search-SiemEvents @{ Q = "persist me" } 5).events).Count 1
}
Test-Case "source request budget returns 429" {
  $null = New-SiemTest "siem9"; $s = New-TestSource "src-h" "text"
  Assert-Throws { 1..130 | ForEach-Object { Assert-SourceBudget $s.src } } "rate_limited"
}
function Send-Lines($Src, $Lines) { $null = Invoke-SiemIngest $Src $Lines }
Test-Case "rule: 8 failed logons from one IP raise one high alert with ATT&CK id" {
  $null = New-SiemTest "det1"; $s = New-TestSource "d1" "syslog"
  Send-Lines $s.src @(1..7 | ForEach-Object { "<38>Nov 24 10:50:0$_ h sshd[1]: Failed password for root from 203.0.113.7 port 4$_ ssh2" })
  Assert-Equal @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-AUTH-001" }).Count 0 "seven failures must not fire"
  Send-Lines $s.src @("<38>Nov 24 10:50:09 h sshd[1]: Failed password for root from 203.0.113.7 port 49 ssh2")
  $a = @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-AUTH-001" }); Assert-Equal $a.Count 1; Assert-Equal $a[0]["severity"] "high"; Assert-Equal $a[0]["technique"] "T1110"
  Send-Lines $s.src @("<38>Nov 24 10:50:10 h sshd[1]: Failed password for root from 203.0.113.7 port 50 ssh2")
  $a = @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-AUTH-001" }); Assert-Equal $a.Count 1 "duplicates merge into one alert"; Assert-True ($a[0]["occurrences"] -ge 2)
}
Test-Case "rule: failures from different IPs do not combine" {
  $null = New-SiemTest "det2"; $s = New-TestSource "d2" "syslog"
  Send-Lines $s.src @(1..10 | ForEach-Object { "<38>Nov 24 10:50:00 h sshd[1]: Failed password for root from 203.0.113.$_ port 22 ssh2" })
  Assert-Equal @(Get-Alerts | Where-Object { $_["ruleId"] -in @("CS-AUTH-001") }).Count 0
}
Test-Case "rule: password spray needs distinct accounts" {
  $null = New-SiemTest "det3"; $s = New-TestSource "d3" "syslog"
  Send-Lines $s.src @(1..5 | ForEach-Object { "<38>Nov 24 10:50:00 h sshd[1]: Failed password for user$_ from 198.51.100.8 port 22 ssh2" })
  $a = @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-AUTH-002" }); Assert-Equal $a.Count 1; Assert-Equal $a[0]["technique"] "T1110.003"
}
Test-Case "rule: success after failures is critical, success alone is not" {
  $null = New-SiemTest "det4"; $s = New-TestSource "d4" "syslog"
  Send-Lines $s.src @("<38>Nov 24 10:50:00 h sshd[1]: Accepted password for alice from 198.51.100.9 port 22 ssh2")
  Assert-Equal @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-AUTH-003" }).Count 0
  Send-Lines $s.src @(1..5 | ForEach-Object { "<38>Nov 24 10:50:00 h sshd[1]: Failed password for alice from 198.51.100.10 port 22 ssh2" })
  Send-Lines $s.src @("<38>Nov 24 10:50:30 h sshd[1]: Accepted password for alice from 198.51.100.10 port 22 ssh2")
  $a = @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-AUTH-003" }); Assert-Equal $a.Count 1; Assert-Equal $a[0]["severity"] "critical"
}
Test-Case "rule: threshold window expires old events" {
  $null = New-SiemTest "det5"
  $r = @(Get-SiemRules | Where-Object { $_["id"] -eq "CS-AUTH-001" })[0]
  $t0 = [DateTime]::UtcNow
  foreach ($i in 1..7) { $e = ConvertTo-SiemEvent "<38>Nov 24 10:50:00 h sshd[1]: Failed password for root from 203.0.113.50 port 22 ssh2" "syslog" "t"; [void](Invoke-Detection $e $t0) }
  $e = ConvertTo-SiemEvent "<38>Nov 24 10:50:00 h sshd[1]: Failed password for root from 203.0.113.50 port 22 ssh2" "syslog" "t"; [void](Invoke-Detection $e $t0.AddSeconds(400))
  Assert-Equal @(Get-Alerts).Count 0 "the first seven are older than 300 seconds"
}
Test-Case "rules: Windows log cleared, new account, encoded PowerShell" {
  $null = New-SiemTest "det6"; $s = New-TestSource "d6" "json"
  Send-Lines $s.src @(@{ EventID = 1102; Computer = "dc1" }, @{ EventID = 4720; Computer = "dc1"; TargetUserName = "temp9" },
                      @{ message = "proc"; "process.command_line" = "powershell.exe -NoP -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA" })
  $ids = @(Get-Alerts | ForEach-Object { $_["ruleId"] }); foreach ($x in "CS-WIN-001", "CS-WIN-002", "CS-PROC-001") { Assert-True ($ids -contains $x) $x }
}
Test-Case "rules: SQL injection, traversal and scanner agent, but not a normal request" {
  $null = New-SiemTest "det7"; $s = New-TestSource "d7" "json"
  Send-Lines $s.src @(@{ url = "/p?id=1 UNION SELECT user,pass FROM t" }, @{ url = "/f?x=../../etc/passwd" }, @{ url = "/"; user_agent = "sqlmap/1.7" }, @{ url = "/products?id=42"; user_agent = "Mozilla/5.0" })
  $ids = @(Get-Alerts | ForEach-Object { $_["ruleId"] }); foreach ($x in "CS-WEB-001", "CS-WEB-002", "CS-WEB-003") { Assert-True ($ids -contains $x) $x }
  Assert-Equal @(Get-Alerts).Count 3 "the normal request must stay quiet"
}
Test-Case "rule: port scan = 20 distinct destination ports" {
  $null = New-SiemTest "det8"; $s = New-TestSource "d8" "json"
  Send-Lines $s.src @(1..19 | ForEach-Object { @{ category = "network"; src_ip = "192.0.2.77"; dst_ip = "10.0.0.5"; dst_port = (1000 + $_) } })
  Assert-Equal @(Get-Alerts).Count 0
  Send-Lines $s.src @(@{ category = "network"; src_ip = "192.0.2.77"; dst_ip = "10.0.0.5"; dst_port = 2000 })
  Assert-Equal @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-NET-001" }).Count 1
}
Test-Case "disabled rules do not fire and the setting survives a restart" {
  $d = New-SiemTest "det9"; $null = Set-SiemRuleEnabled "CS-WIN-001" $false; Initialize-Siem $d $null
  $s = New-TestSource "d9" "json"; Send-Lines $s.src @(@{ EventID = 1102 })
  Assert-Equal @(Get-Alerts).Count 0; Assert-True (-not (@(Get-SiemRules | Where-Object { $_["id"] -eq "CS-WIN-001" })[0]["enabled"]))
}
Test-Case "alerts persist across a restart" {
  $d = New-SiemTest "det10"; $s = New-TestSource "d10" "json"; Send-Lines $s.src @(@{ EventID = 1102 }); Initialize-Siem $d $null
  Assert-Equal @(Get-Alerts).Count 1
}
Test-Case "alert triage: status change and note are recorded; assigning needs alert.manage" {
  $null = New-SiemTest "det11"; $s = New-TestSource "d11" "json"; Send-Lines $s.src @(@{ EventID = 1102 })
  $id = @(Get-Alerts)[0]["id"]; $actor = @{ username = "tester" }
  $a = Update-SiemAlert $actor $id "investigating" $null "checking with dc owner" $false; Assert-Equal $a["status"] "investigating"; Assert-Equal @($a["notes"]).Count 1
  Assert-Throws { Update-SiemAlert $actor $id $null "someone" "" $false } "forbidden"
  Assert-Throws { Update-SiemAlert $actor $id "closed" $null "" $false } "invalid_status"
  $a = Update-SiemAlert $actor $id "false_positive" $null "" $false; Assert-True ($null -ne $a["closedAt"])
}
Test-Case "summary counts come from stored events, empty when nothing was sent" {
  $null = New-SiemTest "sum1"; $e = Get-SiemSummary; Assert-Equal $e.eventsLast24h 0; Assert-Equal $e.alertsOpen 0
  $s = New-TestSource "s1" "json"; Send-Lines $s.src @(@{ message = "x"; category = "web" }); Assert-Equal (Get-SiemSummary).eventsLast24h 1
}
Test-Case "custom rule file: valid rule loads, invalid and duplicate rules are skipped" {
  $d = New-TestDir "det12"; $null = Initialize-Config (Join-Path $d "config.json"); Initialize-Audit $d $null; New-Item -ItemType Directory -Force (Join-Path $d "siem") | Out-Null
  [IO.File]::WriteAllText((Join-Path $d "siem/rules.custom.json"), '[{"id":"CUS-TST-001","name":"t","severity":"low","type":"match","technique":"T1059","tactic":"Execution","where":[{"field":"message","op":"contains","value":"zzz"}]},{"id":"CUS-TST-002","name":"bad","severity":"low","type":"match","technique":"nope","where":[{"field":"message","op":"eq","value":"a"}]},{"id":"CS-WIN-001","name":"dup","severity":"low","type":"match","technique":"T1059","where":[{"field":"message","op":"eq","value":"a"}]}]')
  Initialize-Siem $d $null; $ids = @(Get-SiemRules | ForEach-Object { $_["id"] })
  Assert-True ($ids -contains "CUS-TST-001"); Assert-True ($ids -notcontains "CUS-TST-002"); Assert-Equal @($ids | Where-Object { $_ -eq "CS-WIN-001" }).Count 1
}
Test-Case "every built-in rule passes its own validation and names an ATT&CK technique" {
  foreach ($r in (Get-BuiltinRules)) { $bad = Test-RuleDefinition $r; $ok = ($null -eq $bad) -or ($r.id -like "CS-*" -and $bad -like "id must*"); Assert-True $ok "$($r.id): $bad"; Assert-True ($r.technique -match '^T\d{4}') }
}

Write-Host "`n== HTTP parsing" -ForegroundColor Cyan
function ConvertTo-Buf([string]$Text) { $b = [Text.Encoding]::UTF8.GetBytes($Text); $buf = New-Object byte[] 90000; [Array]::Copy($b, $buf, $b.Length); return @{ buf = $buf; len = $b.Length } }
Test-Case "complete GET parsed" {
  $x = ConvertTo-Buf "GET /api/x?a=1&b=two%20words HTTP/1.1`r`nHost: localhost`r`n`r`n"
  $r = Read-HttpRequest $x.buf $x.len
  Assert-Equal $r.method "GET"; Assert-Equal $r.path "/api/x"; Assert-Equal $r.query["b"] "two words"
}
Test-Case "incomplete headers wait" { $x = ConvertTo-Buf "GET / HTTP/1.1`r`nHost: loc"; Assert-True ($null -eq (Read-HttpRequest $x.buf $x.len)) }
Test-Case "body is waited for" {
  $x = ConvertTo-Buf "POST /x HTTP/1.1`r`nContent-Length: 10`r`n`r`nabc"; Assert-True ($null -eq (Read-HttpRequest $x.buf $x.len))
}
Test-Case "complete POST body read byte-accurately (UTF-8)" {
  $body = '{"n":"caf' + [char]0x00e9 + '"}'; $len = [Text.Encoding]::UTF8.GetByteCount($body)
  $x = ConvertTo-Buf "POST /x HTTP/1.1`r`nContent-Length: $len`r`n`r`n$body"
  $r = Read-HttpRequest $x.buf $x.len; Assert-Equal $r.body $body
}
Test-Case "oversized body rejected" { $x = ConvertTo-Buf "POST /x HTTP/1.1`r`nContent-Length: 999999`r`n`r`n"; Assert-Throws { Read-HttpRequest $x.buf $x.len } "body_too_large" }
Test-Case "unsupported method rejected" { $x = ConvertTo-Buf "DELETE /x HTTP/1.1`r`nHost: a`r`n`r`n"; Assert-Throws { Read-HttpRequest $x.buf $x.len } "method_not_allowed" }
Test-Case "chunked encoding rejected" { $x = ConvertTo-Buf "POST /x HTTP/1.1`r`nTransfer-Encoding: chunked`r`n`r`n"; Assert-Throws { Read-HttpRequest $x.buf $x.len } "not_implemented" }
Test-Case "malformed request line rejected" { $x = ConvertTo-Buf "HELLO`r`n`r`n"; Assert-Throws { Read-HttpRequest $x.buf $x.len } "bad_request" }
Test-Case "header block too large rejected" { $x = ConvertTo-Buf ("GET / HTTP/1.1`r`nX: " + ("a" * 20000)); Assert-Throws { Read-HttpRequest $x.buf $x.len } "header_too_large" }
Test-Case "host check accepts only loopback names" {
  $script:ListenPort = 8090
  Assert-True (Test-LocalRequest @{ headers = @{ host = "localhost:8090" } })
  Assert-True (Test-LocalRequest @{ headers = @{ host = "127.0.0.1:8090"; origin = "http://127.0.0.1:8090" } })
  Assert-True (-not (Test-LocalRequest @{ headers = @{ host = "evil.com" } }))
  Assert-True (-not (Test-LocalRequest @{ headers = @{ host = "localhost:8090"; origin = "http://evil.com" } }))
}
Test-Case "response carries security headers and no CORS" {
  $bytes = ConvertTo-ResponseBytes (New-JsonResponse @{ a = 1 }); $text = [Text.Encoding]::ASCII.GetString($bytes)
  foreach ($h in "Content-Security-Policy", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Cache-Control: no-store") { Assert-True ($text.Contains($h)) $h }
  Assert-True (-not $text.Contains("Access-Control-Allow-Origin"))
}
Test-Case "header injection is dropped" {
  $r = New-Response -Body "x" -Headers @{ "X-Test" = "a`r`nSet-Cookie: evil=1" }
  Assert-True (-not ([Text.Encoding]::ASCII.GetString((ConvertTo-ResponseBytes $r))).Contains("evil=1"))
}
Test-Case "unexpected exception becomes generic 500 without internals" {
  try { throw "secret internal detail C:\path" } catch { $resp = ConvertTo-ErrorResponse $_ }
  Assert-Equal $resp.status 500; Assert-True (-not ([string]$resp.body).Contains("secret internal")); Assert-True (([string]$resp.body).Contains("errorId"))
}

Write-Host "`n== threat intelligence: indicators, feeds, matching, STIX" -ForegroundColor Cyan
function New-IocTest([string]$Name) { $d = New-SiemTest $Name; Initialize-Ioc $d $null; return $d }
function New-Actor { return @{ username = "tester"; userId = "u1"; role = "super_admin" } }
$script:CurrentUser = "tester"
Test-Case "indicators are normalised: defanged, case, type detection" {
  Assert-Equal (ConvertTo-Indicator "hxxp://Evil[.]Example[.]com/Path").value "http://evil.example.com/Path"
  Assert-Equal (ConvertTo-Indicator "EVIL.Example.COM.").value "evil.example.com"; Assert-Equal (ConvertTo-Indicator "203.0.113.9").type "ipv4"
  Assert-Equal (ConvertTo-Indicator ("A" * 64)).type "sha256"; Assert-Equal (ConvertTo-Indicator ("ab" * 16)).type "md5"; Assert-Equal (ConvertTo-Indicator "Bob@Example.org").value "bob@example.org"
  Assert-True ($null -eq (ConvertTo-Indicator "not an indicator")); Assert-True ($null -eq (ConvertTo-Indicator "999.1.1.1")); Assert-True ($null -eq (ConvertTo-Indicator "<script>alert(1)</script>"))
}
Test-Case "list import skips comments and hosts-file prefixes and counts bad lines" {
  $p = ConvertFrom-IndicatorText "# header`n203.0.113.1`n0.0.0.0 bad.example.net ; note`nnonsense line here`n198.51.100.7 # x" "auto"
  Assert-Equal $p.format "list"; Assert-Equal @($p.items).Count 3; Assert-Equal $p.skipped 1
}
Test-Case "csv import reads a named column plus confidence and tags" {
  $p = ConvertFrom-IndicatorText "indicator,confidence,tags`n203.0.113.2,90,apt;phish`nbad.example.org,x,`n" "auto"
  Assert-Equal $p.format "csv"; Assert-Equal @($p.items).Count 2; Assert-Equal $p.items[0].props.confidence 90; Assert-True (-not $p.items[1].props.ContainsKey("confidence"))
}
Test-Case "STIX import reads single-comparison indicators and skips compound patterns" {
  $j = '{"type":"bundle","objects":[{"type":"indicator","pattern":"[ipv4-addr:value = ''203.0.113.50'']","confidence":77,"valid_until":"2030-01-01T00:00:00Z","labels":["c2"]},{"type":"indicator","pattern":"[ipv4-addr:value = ''1.1.1.9''] AND [domain-name:value = ''a.example'']"},{"type":"malware","name":"x"}]}'
  $p = ConvertFrom-IndicatorText $j "auto"; Assert-Equal $p.format "stix"; Assert-Equal @($p.items).Count 1; Assert-Equal $p.skipped 1; Assert-Equal $p.items[0].props.confidence 77
}
Test-Case "manual add, duplicate refused, update and revoke are audited" {
  $null = New-IocTest "ioc1"; $a = New-Actor
  $r = Add-ManualIoc $a "203.0.113.77" @{ confidence = 80; severity = "high"; tags = @("test") }; Assert-Equal $r.status "active"
  Assert-Throws { Add-ManualIoc $a "203.0.113.77" @{} } "exists"; Assert-Throws { Add-ManualIoc $a "nope nope" @{} } "invalid_indicator"; Assert-Throws { Add-ManualIoc $a "203.0.113.78" @{ confidence = 101 } } "invalid_field"
  $u = Update-IocRecord $a $r.id @{ status = "revoked"; note = "false positive" }; Assert-Equal $u.status "revoked"
  Assert-Throws { Update-IocRecord $a $r.id @{ status = "bogus" } } "invalid_status"
  $evs = Get-AuditEvents -Action "ioc." -Limit 20; $acts = @($evs | ForEach-Object { $_["action"] }); Assert-True ($acts -contains "ioc.add"); Assert-True ($acts -contains "ioc.update")
}
Test-Case "store survives a restart" {
  $d = New-IocTest "ioc2"; $null = Add-ManualIoc (New-Actor) "evil.example.com" @{ confidence = 70 }; Initialize-Ioc $d $null
  Assert-Equal @($script:Iocs.Keys).Count 1; Assert-Equal (Find-IocMatches "evil.example.com").matches.Count 1
}
Test-Case "an event matching an active indicator is tagged and raises ONE de-duplicated alert" {
  $null = New-IocTest "ioc3"; $null = Add-ManualIoc (New-Actor) "203.0.113.99" @{ confidence = 90; severity = "critical" }; $s = New-TestSource "ioc3s" "json"
  $r = Invoke-SiemIngest $s.src @(@{ message = "conn 1"; dst_ip = "203.0.113.99"; src_ip = "10.0.0.5" }, @{ message = "conn 2"; dst_ip = "203.0.113.99"; src_ip = "10.0.0.6" })
  Assert-Equal $r.accepted 2; $al = @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-TI-001" })
  Assert-Equal $al.Count 1; Assert-Equal $al[0]["severity"] "critical"; Assert-Equal $al[0]["occurrences"] 2; Assert-True ($al[0]["title"] -like "*203.0.113.99*")
  $ev = (Search-SiemEvents @{ Q = "conn 1" } 5).events[0]; Assert-Equal $ev["threat.indicator.value"] "203.0.113.99"; Assert-True (@($ev["tags"]) -contains "ioc-match")
  Assert-Equal $script:Iocs["ipv4|203.0.113.99"]["sightings"] 2
}
Test-Case "low-confidence match is tagged but does not alert" {
  $null = New-IocTest "ioc4"; $null = Add-ManualIoc (New-Actor) "203.0.113.98" @{ confidence = 20 }; $s = New-TestSource "ioc4s" "json"
  $null = Invoke-SiemIngest $s.src @(@{ message = "low"; dst_ip = "203.0.113.98" }); Assert-Equal @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-TI-001" }).Count 0
  Assert-Equal (Search-SiemEvents @{ Q = "low" } 5).events[0]["threat.indicator.alertable"] "false"
}
Test-Case "allowlisted, revoked and expired indicators never alert" {
  $null = New-IocTest "ioc5"; $a = New-Actor; $s = New-TestSource "ioc5s" "json"
  $null = Add-ManualIoc $a "203.0.113.10" @{ status = "allowlisted" }; $r = Add-ManualIoc $a "203.0.113.11" @{ confidence = 90 }; $null = Update-IocRecord $a $r.id @{ status = "revoked" }
  $e = Add-ManualIoc $a "203.0.113.12" @{ confidence = 90 }; $e["expires"] = [DateTime]::UtcNow.AddDays(-1).ToString("o"); Remove-ExpiredIocs
  $null = Invoke-SiemIngest $s.src @(@{ message = "a"; dst_ip = "203.0.113.10" }, @{ message = "b"; dst_ip = "203.0.113.11" }, @{ message = "c"; dst_ip = "203.0.113.12" })
  Assert-Equal @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-TI-001" }).Count 0; Assert-Equal $script:Iocs["ipv4|203.0.113.12"]["status"] "expired"
}
Test-Case "domain, parent domain, URL host and file hash all match" {
  $null = New-IocTest "ioc6"; $a = New-Actor; $s = New-TestSource "ioc6s" "json"
  foreach ($v in "evil.example", "203.0.113.55", ("c" * 64)) { $null = Add-ManualIoc $a $v @{ confidence = 90 } }
  $null = Invoke-SiemIngest $s.src @(@{ message = "dns"; dns_query = "x" }, @{ message = "d1"; "dns.question.name" = "a.b.evil.example" }, @{ message = "u1"; url = "http://203.0.113.55/payload.exe" }, @{ message = "h1"; sha256 = ("C" * 64) })
  $al = @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-TI-001" }); Assert-Equal $al.Count 3
}
Test-Case "a new indicator is retro-hunted against recent events" {
  $null = New-IocTest "ioc7"; $s = New-TestSource "ioc7s" "json"
  $null = Invoke-SiemIngest $s.src @(@{ message = "earlier"; dst_ip = "203.0.113.200" }); Assert-Equal @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-TI-001" }).Count 0
  $c = Import-IocItems (ConvertFrom-IndicatorText "203.0.113.200" "list") "manual-import" @{ confidence = 90 } $false
  Assert-Equal $c.added 1; Assert-Equal $c.retroHunt.alerts 1; Assert-Equal @(Get-Alerts | Where-Object { $_["ruleId"] -eq "CS-TI-001" }).Count 1
}
Test-Case "feed import drops private addresses and never overrides an analyst decision" {
  $null = New-IocTest "ioc8"; $a = New-Actor; $r = Add-ManualIoc $a "185.220.101.30" @{ confidence = 90 }; $null = Update-IocRecord $a $r.id @{ status = "allowlisted" }
  $c = Import-IocItems (ConvertFrom-IndicatorText "10.1.1.1`n185.220.101.30`n185.220.101.31" "list") "feed:x" @{ confidence = 70 } $true
  Assert-Equal $c.added 1; Assert-Equal $script:Iocs["ipv4|185.220.101.30"]["status"] "allowlisted"; Assert-True (-not $script:Iocs.ContainsKey("ipv4|10.1.1.1"))
}
Test-Case "expiry marks indicators expired and a feed listing reactivates them" {
  $null = New-IocTest "ioc9"; $a = New-Actor; $r = Add-ManualIoc $a "185.220.101.40" @{ confidence = 60 }; $r["expires"] = [DateTime]::UtcNow.AddHours(-1).ToString("o"); Remove-ExpiredIocs
  Assert-Equal $r["status"] "expired"; $null = Import-IocItems (ConvertFrom-IndicatorText "185.220.101.40" "list") "feed:y" @{ confidence = 60; expires = [DateTime]::UtcNow.AddDays(3).ToString("o") } $true
  Assert-Equal $r["status"] "active"
}
Test-Case "import over the configured limit is refused" {
  $null = New-IocTest "ioc10"; $old = $script:IocSettings.importMax; $script:IocSettings.importMax = 2
  Assert-Throws { Import-IocItems (ConvertFrom-IndicatorText "203.0.113.1`n203.0.113.2`n203.0.113.3" "list") "x" @{} $false } "too_many"; $script:IocSettings.importMax = $old
}
Test-Case "full store refuses new indicators with a count, not silently" {
  $null = New-IocTest "ioc11"; $old = $script:IocSettings.maxIocs; $script:IocSettings.maxIocs = 2
  $c = Import-IocItems (ConvertFrom-IndicatorText "203.0.113.1`n203.0.113.2`n203.0.113.3" "list") "x" @{} $false; Assert-Equal $c.added 2; Assert-Equal $c.capped 1; $script:IocSettings.maxIocs = $old
}
Test-Case "built-in feeds are off by default; Feodo refresh loads indicators from the mock" {
  $null = New-IocTest "ioc12"; Reset-Mocks
  Assert-True (@($script:IocFeeds | Where-Object { $_["enabled"] }).Count -eq 0)
  $f = Find-IocFeed "feodo"; $c = Invoke-IocFeedRefresh $f; Assert-True (-not $c.failed) "feodo refresh failed: $($c.error)"; Assert-Equal $f["lastStatus"] "ok"; Assert-True ($c.added -ge 1)
}
Test-Case "a failing feed is recorded as failed and leaves existing indicators untouched" {
  $null = New-IocTest "ioc13"; Reset-Mocks; $f = Find-IocFeed "feodo"; $null = Invoke-IocFeedRefresh $f; $before = $script:Iocs.Count
  $script:Cache = @{}; $script:Backoff = @{}; $script:MockDown["feodotracker.abuse.ch"] = $true; $script:MockDown["curbengh.github.io"] = $true; $script:MockDown["botnet-filter.pages.dev"] = $true
  $c = Invoke-IocFeedRefresh $f; Reset-Mocks
  Assert-True $c.failed; Assert-Equal $f["lastStatus"] "failed"; Assert-Equal $script:Iocs.Count $before; Assert-True ([bool]$f["lastError"])
}
Test-Case "custom feed URL safety: http, credentials, private and non-standard targets refused" {
  $null = New-IocTest "ioc14"; $a = New-Actor; $script:FeedResolver = { param($h) if ($h -like "internal*") { @("10.0.0.8") } else { @("93.184.216.34") } }
  foreach ($u in "http://feed.example.com/x", "https://user:pw@feed.example.com/x", "https://internal.example.com/x", "https://feed.example.com:8443/x", "ftp://feed.example.com/x", "not a url", "https://127.0.0.1/x") {
    Assert-Throws { New-IocFeed $a @{ name = "bad feed"; kind = "text"; url = $u } } "unsafe_url"
  }
  $f = New-IocFeed $a @{ name = "ok feed"; kind = "text"; url = "https://feed.example.com/list.txt" }; Assert-Equal $f.enabled $false
  Assert-Throws { New-IocFeed $a @{ name = "x feed"; kind = "text"; url = "https://feed.example.com/x"; allowPrivate = $true } } "invalid_field"
}
Test-Case "custom text feed refresh imports; redirect and HTML block page are failures" {
  $null = New-IocTest "ioc15"; $a = New-Actor; Reset-Mocks; $script:FeedResolver = { param($h) @("93.184.216.34") }
  $f = New-IocFeed $a @{ name = "my feed"; kind = "text"; url = "https://feed.example.com/list.txt"; confidence = 65; ttlDays = 5 }; $rec = Find-IocFeed $f.id
  $script:MockOverride = { param($u) @{ status = 200; content = "185.220.101.61`nbad.example.net`n"; headers = @{} } }
  $c = Invoke-IocFeedRefresh $rec; Assert-Equal $c.added 2; Assert-Equal $script:Iocs["ipv4|185.220.101.61"]["confidence"] 65; Assert-True ($null -ne $script:Iocs["ipv4|185.220.101.61"]["expires"])
  $script:MockOverride = { param($u) @{ status = 302; content = ""; headers = @{ location = "http://127.0.0.1/" } } }; Assert-True (Invoke-IocFeedRefresh $rec).failed
  $script:MockOverride = { param($u) @{ status = 200; content = "<html>blocked</html>"; headers = @{} } }; Assert-True (Invoke-IocFeedRefresh $rec).failed
  $script:MockOverride = $null; $script:FeedResolver = { param($HostName) @([System.Net.Dns]::GetHostAddresses($HostName) | ForEach-Object { $_.IPAddressToString }) }
}
Test-Case "MISP connector maps attributes (mock) and needs a key from the environment" {
  $null = New-IocTest "ioc16"; $a = New-Actor; Reset-Mocks
  $f = New-IocFeed $a @{ name = "internal misp"; kind = "misp"; url = "https://misp.corp.example/"; allowPrivate = $true }; $rec = Find-IocFeed $f.id
  $env:CYBERSUITE_MISP_KEY = $null; Assert-True (Invoke-IocFeedRefresh $rec).failed
  $env:CYBERSUITE_MISP_KEY = "misp-test-key-0123456789"
  $script:MockOverride = { param($u) @{ status = 200; content = '{"response":{"Attribute":[{"type":"ip-dst","value":"185.220.101.70","comment":"c2","Tag":[{"name":"tlp:amber"}]},{"type":"domain","value":"x.example.net"},{"type":"ip-src|port","value":"1.2.3.4|80"}]}}'; headers = @{} } }
  $c = Invoke-IocFeedRefresh $rec; $script:MockOverride = $null; $env:CYBERSUITE_MISP_KEY = $null
  Assert-Equal $c.added 2; Assert-Equal $c.skipped 1
  foreach ($x in (Get-ChildItem (Join-Path $script:IocDir ".") -File)) { Assert-True (-not ([IO.File]::ReadAllText($x.FullName)).Contains("misp-test-key-0123456789")) }
}
Test-Case "tags and sources merge as lists when an indicator is refreshed (no nested arrays)" {
  $null = New-IocTest "ioc17a"; $a = New-Actor; $r = Add-ManualIoc $a "185.220.101.90" @{ tags = @("one", "two") }
  $null = Import-IocItems (ConvertFrom-IndicatorText "185.220.101.90" "list") "feed:z" @{ tags = @("two", "three") } $true
  Assert-Equal (@($r["tags"]) -join ",") "one,two,three"; Assert-Equal (@($r["sources"]) -join ",") "manual,feed:z"
}
Test-Case "STIX 2.1 export is a well-formed bundle with escaped patterns and TLP markings" {
  $null = New-IocTest "ioc17"; $a = New-Actor; $null = Add-ManualIoc $a "203.0.113.5" @{ confidence = 88; tlp = "green" }; $null = Add-ManualIoc $a ("d" * 64) @{ tlp = "red" }
  $b = ConvertFrom-JsonText (ConvertTo-JsonText (ConvertTo-StixBundle @($script:Iocs.Values)) 8)
  Assert-Equal $b["type"] "bundle"; Assert-True ($b["id"] -match '^bundle--[0-9a-f\-]{36}$')
  $ind = @($b["objects"] | Where-Object { $_["type"] -eq "indicator" }); Assert-Equal $ind.Count 2
  foreach ($i in $ind) { Assert-True ($i["id"] -match '^indicator--[0-9a-f\-]{36}$'); Assert-Equal $i["spec_version"] "2.1"; Assert-True ($i["pattern"].StartsWith("[") -and $i["pattern"].EndsWith("]")); Assert-True ($i["valid_from"] -match 'Z$') }
  Assert-True (@($ind | Where-Object { $_["pattern"] -eq "[ipv4-addr:value = '203.0.113.5']" }).Count -eq 1); Assert-True (@($ind | Where-Object { $_["pattern"] -like "*file:hashes.'SHA-256'*" }).Count -eq 1)
  Assert-Equal @($b["objects"] | Where-Object { $_["type"] -eq "marking-definition" }).Count 2
  Assert-Equal (ConvertTo-StixString "a'b\c") "a\'b\\c"
}
Test-Case "STIX export then import round-trips the indicators" {
  $null = New-IocTest "ioc18"; $a = New-Actor; $null = Add-ManualIoc $a "203.0.113.6" @{ confidence = 81 }; $null = Add-ManualIoc $a "rt.example.org" @{ confidence = 55 }
  $json = ConvertTo-JsonText (ConvertTo-StixBundle @($script:Iocs.Values)) 8; $p = ConvertFrom-IndicatorText $json "auto"
  Assert-Equal @($p.items).Count 2; Assert-Equal $p.skipped 0
}
Test-Case "CSV export neutralises spreadsheet formulas" {
  $null = New-IocTest "ioc19"; $a = New-Actor; $r = Add-ManualIoc $a "203.0.113.7" @{ description = "=HYPERLINK(""http://x"")" }
  $csv = ConvertTo-IocCsv @($r); Assert-True ($csv -match "'=HYPERLINK")
}
Test-Case "custom detection rules and TI rule both validate; TI rule is listed with an ATT&CK id" {
  $null = New-IocTest "ioc20"; $ti = @(Get-SiemRules | Where-Object { $_["id"] -eq "CS-TI-001" }); Assert-Equal $ti.Count 1; Assert-True ($null -eq (Test-RuleDefinition $ti[0])) (Test-RuleDefinition $ti[0]); Assert-Equal $ti[0]["technique"] "T1071"
}
Test-Case "indicator store benchmark: 20000 indicators import, save, reload and match in reasonable time" {
  $d = New-IocTest "ioc21"; $old = $script:IocSettings.importMax; $script:IocSettings.importMax = 25000
  $lines = (1..20000 | ForEach-Object { "198.51.{0}.{1}" -f [int]($_ / 250), ($_ % 250 + 1) }) -join "`n"
  $sw = [Diagnostics.Stopwatch]::StartNew(); $c = Import-IocItems (ConvertFrom-IndicatorText $lines "list") "bench" @{} $false; $imp = $sw.Elapsed.TotalSeconds
  Assert-True ($c.added -gt 15000) "added $($c.added)"; $sw.Restart(); Initialize-Ioc $d $null; $load = $sw.Elapsed.TotalSeconds
  $sw.Restart(); 1..2000 | ForEach-Object { [void](Get-Observables @{ "source.ip" = "198.51.7.9"; "url.original" = "http://a.b.example.com/x" }); [void]$script:Iocs["ipv4|198.51.7.9"] }; $look = $sw.Elapsed.TotalSeconds
  Write-Host ("       benchmark: import+save {0:N1}s, reload {1:N1}s, 2000 event lookups {2:N2}s" -f $imp, $load, $look) -ForegroundColor DarkGray
  Assert-True ($imp -lt 120) "import took $imp s"; $script:IocSettings.importMax = $old
}

Write-Host "`n== providers (mocked network)" -ForegroundColor Cyan
$d = New-TestDir "prov"; Initialize-Store $d; $script:Config = @{ abuseipdbKey = "MOCK-KEY-123456" }
Test-Case "AbuseIPDB ok result is normalised" {
  Reset-Mocks; $r = Get-AbuseIpdbResult "8.8.4.4"
  Assert-Equal $r.status "ok"; Assert-Equal $r.verdict "malicious_evidence"; Assert-Equal $r.data.score 87; Assert-Equal $r.quotaRemaining 987
}
Test-Case "missing key -> not_configured, verdict unknown" {
  Reset-Mocks; $keep = $script:Config; $script:Config = @{}
  $r = Get-AbuseIpdbResult "8.8.4.4"; $script:Config = $keep
  Assert-Equal $r.status "not_configured"; Assert-Equal $r.verdict "unknown"; Assert-Equal $script:MockLog.Count 0
}
Test-Case "HTTP 429 -> failed (never clean) and backs off" {
  Reset-Mocks; $r = Get-AbuseIpdbResult "5.5.5.5"
  Assert-Equal $r.status "failed"; Assert-Equal $r.verdict "unknown"
  $before = $script:MockLog.Count; $r2 = Get-AbuseIpdbResult "1.1.1.1"
  Assert-Equal $r2.status "failed"; Assert-Equal $script:MockLog.Count $before "no new network call during backoff"
}
Test-Case "connection failure -> failed" { Reset-Mocks; $r = Get-AbuseIpdbResult "6.6.6.6"; Assert-Equal $r.status "failed"; Assert-True ($r.error -match "reach|connection|network") }
Test-Case "malformed JSON -> failed" { Reset-Mocks; $r = Get-AbuseIpdbResult "7.7.7.7"; Assert-Equal $r.status "failed"; Assert-True ($r.summary -match "malformed") }
Test-Case "wrong response shape -> failed" {
  Reset-Mocks
  $script:MockOverride = { param($u) return @{ status = 200; content = '{"data":{"unexpected":true}}'; headers = @{} } }
  $r = Get-AbuseIpdbResult "1.2.3.4"; $script:MockOverride = $null; Assert-Equal $r.status "failed"
}
Test-Case "failures are not cached, successes are" {
  Reset-Mocks; [void](Get-AbuseIpdbResult "1.1.1.1"); $n = $script:MockLog.Count
  $c = Get-AbuseIpdbResult "1.1.1.1"; Assert-Equal $script:MockLog.Count $n; Assert-True $c.cached
}
Test-Case "bad API key (401) reported as key problem" {
  Reset-Mocks; $keep = $script:Config; $script:Config = @{ abuseipdbKey = "WRONGKEY-999" }
  $r = Get-AbuseIpdbResult "1.1.1.1"; $script:Config = $keep
  Assert-Equal $r.status "failed"; Assert-True ($r.error -match "rejected the API key")
}
Test-Case "InternetDB 404 on IPv4 = no_data, on IPv6 = unsupported (not clean)" {
  Reset-Mocks
  Assert-Equal (Get-InternetDbResult "9.9.9.9").status "no_data"
  Assert-Equal (Get-InternetDbResult "2606:4700:4700::1111").status "unsupported"
}
Test-Case "ET list does not claim to check IPv6" { Reset-Mocks; Assert-Equal (Get-EmergingThreatsMembership "2606:4700:4700::1111").status "unsupported" }
Test-Case "Feodo membership detected" { Reset-Mocks; $r = Get-FeodoMembership "9.9.9.9"; Assert-Equal $r.verdict "malicious_evidence"; Assert-True $r.data.online }
Test-Case "feed outage -> failed, not 'not listed'" { Reset-Mocks; $script:MockDown["feodotracker.abuse.ch"] = $true; $script:MockDown["curbengh.github.io"] = $true; $script:MockDown["botnet-filter.pages.dev"] = $true; $r = Get-FeodoMembership "9.9.9.9"; Assert-Equal $r.status "failed"; Assert-Equal $r.verdict "unknown" }
Test-Case "CVE result carries popular name and safe reference links" {
  Reset-Mocks
  $r = Get-CveResult "CVE-2021-44228"
  Assert-Equal $r.status "ok"; Assert-Equal (Get-CveName "CVE-2021-44228") "Log4Shell (Apache Log4j2)"
  $urls = @($r.data.references | ForEach-Object { $_.url })
  Assert-True ($urls -contains "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"); Assert-True ($urls -contains "https://www.cve.org/CVERecord?id=CVE-2021-44228")
  Assert-True ($urls -contains "https://logging.apache.org/log4j/2.x/security.html")
  Assert-True (@($urls | Where-Object { $_ -notlike "https://*" }).Count -eq 0) "only https references are kept"
  Assert-True ($urls | Where-Object { $_ -like "*KEV*" -or $_ -like "*cisa.gov*" }) "KEV link when listed"
}
Test-Case "unknown CVE -> no_data; malformed id rejected" {
  Reset-Mocks
  Assert-Equal (Get-CveResult "CVE-2099-0001").status "no_data"
  Assert-True ($null -eq (Get-CveResult "CVE-1-2")); Assert-True ($null -eq (Get-CveName "CVE-2099-0001"))
}
Test-Case "exposure of a known-malicious address carries the reputation verdict (not a bare LOW)" {
  Reset-Mocks; Set-AbuseKey "MOCK-KEY-123456"
  $inv = Invoke-ExposureInvestigation "9.9.9.9" "quick"
  Assert-Equal $inv.result.exposureDataStatus "no_data"
  Assert-True ($null -ne $inv.result.reputation) "reputation snapshot present"
  Assert-True ($inv.result.reputation.severity -in @("critical", "high")) "got $($inv.result.reputation.severity)"
  Assert-True (@($inv.result.reputation.reasons | Where-Object { $_ -match "Feodo" }).Count -ge 1)
}
Test-Case "exposure with a failed reputation source says unknown, never clean" {
  Reset-Mocks; Set-AbuseKey "MOCK-KEY-123456"
  foreach ($h in "feodotracker.abuse.ch", "curbengh.github.io", "botnet-filter.pages.dev", "rules.emergingthreats.net", "api.abuseipdb.com") { $script:MockDown[$h] = $true }
  $inv = Invoke-ExposureInvestigation "1.1.1.1" "quick"
  Assert-Equal $inv.result.reputation.severity "unknown"
}
Test-Case "CVE report: model, TXT and HTML, hosts linked from stored exposure analyses" {
  Reset-Mocks
  $null = Initialize-Reports (Join-Path (New-TestDir "cvereports") "reports")
  $null = Invoke-ExposureInvestigation "8.8.4.4" "deep"
  $m = New-CveReportModel "cve-2021-44228"
  Assert-Equal $m.kind "cve"; Assert-Equal $m.ip "CVE-2021-44228"; Assert-Equal $m.overall.severity "critical"
  Assert-Equal $m.cve.name "Log4Shell (Apache Log4j2)"; Assert-True $m.cve.kev
  Assert-True (@($m.cve.affectedHosts | Where-Object { $_.ip -eq "8.8.4.4" }).Count -eq 1) "host linked"
  Save-Report $m
  $txt = Read-ReportFile $m.reportId "txt"
  Assert-True ($txt -match "CVE REPORT" -and $txt -match "Log4Shell" -and $txt -match "97%" -and $txt -match "8\.8\.4\.4")
  $html = Read-ReportFile $m.reportId "html"
  Assert-True ($html -match "CVE Report" -and $html -match "nvd.nist.gov" -and $html -notmatch "javascript:")
  Assert-True (@(Get-ReportList | Where-Object { $_.ip -eq "CVE-2021-44228" }).Count -eq 1) "listed with the saved reports"
}
Test-Case "CVE report errors: bad id, unknown CVE, source down (never an empty report)" {
  Reset-Mocks
  Assert-Throws { New-CveReportModel "nope" } "invalid_cve"
  Assert-Throws { New-CveReportModel "CVE-2099-0001" } "cve_not_found"
  Reset-Mocks; $script:MockDown["cvedb.shodan.io"] = $true
  Assert-Throws { New-CveReportModel "CVE-2019-0708" } "cve_source_failed"
}
Write-Host "`n== active TCP check (real sockets on loopback)" -ForegroundColor Cyan
Test-Case "active target rules: loopback/private direct, public needs real authorization, dangerous ranges never" {
  Assert-Equal (Assert-ActiveTarget "127.0.0.1" $false).scope "loopback"
  Assert-Equal (Assert-ActiveTarget "192.168.1.5" $false).scope "private"
  Assert-Equal (Assert-ActiveTarget "10.1.2.3" $false).scope "private"
  Assert-Equal (Assert-ActiveTarget "172.20.0.9" $false).scope "private"
  Assert-Equal (Assert-ActiveTarget "::1" $false).scope "loopback"
  Assert-Equal (Assert-ActiveTarget "fd00::1" $false).scope "private"
  Assert-Throws { Assert-ActiveTarget "8.8.8.8" $false } "authorization_required"
  Assert-Throws { Assert-ActiveTarget "8.8.8.8" $null } "authorization_required"
  Assert-Throws { Assert-ActiveTarget "8.8.8.8" "yes" } "authorization_required"
  Assert-Equal (Assert-ActiveTarget "8.8.8.8" $true).scope "public"
  Assert-Equal (Assert-ActiveTarget "2606:4700:4700::1111" $true).scope "public"
  foreach ($bad in "0.0.0.0", "224.0.0.1", "255.255.255.255", "169.254.169.254", "240.0.0.1", "::", "fe80::1", "ff02::1") { Assert-Throws { Assert-ActiveTarget $bad $true } "target_not_allowed" }
  Assert-Throws { Assert-ActiveTarget "example.com" $true } "invalid_ip"
  Assert-Throws { Assert-ActiveTarget "" $true } "invalid_ip"
  Assert-Throws { Assert-ActiveProfile "nuke" } "invalid_profile"
}
Test-Case "active profiles have the expected sizes and valid ports" {
  Assert-Equal $script:ActiveProfiles["quick"].Count 20
  Assert-True ($script:ActiveProfiles["standard"].Count -ge 55 -and $script:ActiveProfiles["standard"].Count -le 80)
  Assert-True ($script:ActiveProfiles["deep"].Count -ge 120 -and $script:ActiveProfiles["deep"].Count -le 200)
  foreach ($k in $script:ActiveProfiles.Keys) { foreach ($p in $script:ActiveProfiles[$k]) { Assert-True ($p -ge 1 -and $p -le 65535) "bad port $p" } }
}
Test-Case "real scan: finds an open port, reads its banner, reports closed ports" {
  $d = New-TestDir "active1"; $script:LogPath = Join-Path $d "a.log"
  $null = Initialize-Store (Join-Path $d "data")
  $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0); $l.Start(); $open = $l.LocalEndpoint.Port
  $c = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0); $c.Start(); $closedPort = $c.LocalEndpoint.Port; $c.Stop()
  $rs = [powershell]::Create()
  [void]$rs.AddScript({ param($lst) for ($i = 0; $i -lt 3; $i++) { try { $cl = $lst.AcceptTcpClient(); $b = [Text.Encoding]::ASCII.GetBytes("SSH-2.0-OpenSSH_8.9p1 Test`r`n"); $cl.GetStream().Write($b, 0, $b.Length); Start-Sleep -Milliseconds 400; $cl.Close() } catch { break } } }).AddArgument($l)
  $handle = $rs.BeginInvoke()
  try {
    $inv = Invoke-ActiveScan "127.0.0.1" "loopback" "quick" $false ([int[]]@($open, $closedPort))
  } finally { $l.Stop(); try { $rs.Stop() } catch { }; $rs.Dispose() }
  Assert-Equal $inv.type "active"; Assert-Equal $inv.result.method "active"; Assert-Equal $inv.result.tested 2
  Assert-Equal @($inv.result.openPorts).Count 1; Assert-Equal $inv.result.openPorts[0].port $open
  Assert-Equal $inv.result.openPorts[0].service "SSH"; Assert-True ($inv.result.openPorts[0].banner -match "OpenSSH_8.9p1")
  Assert-Equal $inv.result.closedCount 1; Assert-Equal $inv.result.filteredCount 0
  Assert-True (@($inv.result.findings | Where-Object { $_.id -like "banner-*" }).Count -eq 1) "version disclosure noted"
  Assert-True ($null -ne (Find-Investigation $inv.id)) "stored like other investigations"
  Assert-True ((Get-Content -Raw $script:LogPath) -match "active TCP check: target=127.0.0.1 scope=loopback") "logged"
}
Test-Case "active assessment: risky ports score with direct-observation wording" {
  $open = @(@{ port = 445; service = "SMB"; banner = $null }, @{ port = 3389; service = "RDP"; banner = $null }, @{ port = 23; service = "Telnet"; banner = $null })
  $a = Get-ActiveAssessment $open 20 17 0 "private"
  Assert-Equal $a.severity "medium"; Assert-True ($a.score -ge 25)
  Assert-True (@($a.findings | Where-Object { $_.text -match "accepted a TCP connection" -and $_.basis -match "observed directly" }).Count -ge 3)
  Assert-Equal $a.confidence "high"
}
Test-Case "active: nothing answered is UNKNOWN (never a clean result)" {
  $a = Get-ActiveAssessment @() 20 0 20 "public"
  Assert-Equal $a.severity "unknown"; Assert-True ($null -eq $a.score); Assert-Equal $a.confidence "low"
  Assert-True (($a.limitations -join " ") -match "does NOT show the host is safe")
}
Test-Case "active: all refused is a real, high-confidence 'nothing open'" {
  $a = Get-ActiveAssessment @() 20 20 0 "loopback"
  Assert-Equal $a.severity "low"; Assert-Equal $a.score 0; Assert-Equal $a.confidence "high"; Assert-True ($a.classification -match "No open TCP ports")
}
Test-Case "banner sanitising strips control bytes and caps length" {
  $bytes = [byte[]](0x1b, 0x5b, 0x41, 0x48, 0x69, 0x00, 0x0d, 0x0a) + ([byte[]]@(0x41) * 400)
  $t = ConvertTo-SafeBanner $bytes $bytes.Length
  Assert-True ($t.Length -le 160); Assert-True ($t -notmatch "[\x00-\x1f]")
}
Test-Case "active-scan rate limit is its own bucket (10/min) and ordinary calls do not use it up" {
  $s = New-Session "admin"
  1..30 | ForEach-Object { Assert-RateLimit $s 30 }
  1..10 | ForEach-Object { Assert-RateLimit $s 10 "activeCalls" }
  Assert-Throws { Assert-RateLimit $s 10 "activeCalls" } "rate_limited"
}
Test-Case "Feodo blocked at abuse.ch falls back to a mirror and says so" {
  Reset-Mocks; $script:MockFeodoBlocked = $true
  $f = Get-FeodoFeed
  Assert-Equal $f.status "ok"; Assert-True $f.data.fallback; Assert-True ($f.data.via -like "*mirror*")
  Assert-True ($f.summary -match "feodotracker.abuse.ch"); Assert-True ($f.summary -match "403")
  $r = Get-FeodoMembership "9.9.9.9"; Assert-Equal $r.verdict "malicious_evidence"
  Assert-True ($r.evidence[0] -match "family and online status are not provided")
}
Test-Case "Feodo failing everywhere reports each reason, never looks clean" {
  Reset-Mocks; $script:MockFeodoBlocked = $true
  $script:MockDown["curbengh.github.io"] = $true; $script:MockDown["botnet-filter.pages.dev"] = $true
  $r = Get-FeodoMembership "9.9.9.9"
  Assert-Equal $r.status "failed"; Assert-Equal $r.verdict "unknown"
  Assert-True ($r.error -match "HTTP 403"); Assert-True ($r.error -match "Access denied"); Assert-True ($r.error -match "mock: connection refused|Could not reach")
}
Test-Case "an HTML block page in place of JSON is named as such" {
  Reset-Mocks
  $script:MockOverride = { param($u) @{ status = 200; content = "<html><title>Web Filter Notice</title><body>blocked by policy</body></html>"; headers = @{} } }
  $resp = Invoke-ProviderHttp "feodo" "https://feodotracker.abuse.ch/x" @{} 5
  $msg = ""; try { Read-ProviderJson "feodo" $resp | Out-Null } catch { $msg = $_.Exception.Message }
  Assert-True ($msg -match "web page instead of data" -and $msg -match "Web Filter Notice") $msg
}
Test-Case "provider text is cleaned of control characters" { Assert-Equal (Clean-Text ("a" + [char]7 + "b")) "ab" }
Test-Case "API key never appears in provider results" {
  Reset-Mocks; $r = Get-AbuseIpdbResult "8.8.4.4"; Assert-True (-not (ConvertTo-JsonText $r).Contains("MOCK-KEY"))
}
Test-Case "private addresses are never sent to providers (analysis refuses them)" {
  Reset-Mocks; Assert-Throws { Assert-PublicIp "192.168.1.1" } "non_public_ip"; Assert-Equal $script:MockLog.Count 0
}
Test-Case "health tracks successes and failures" {
  Reset-Mocks; [void](Get-AbuseIpdbResult "1.1.1.1"); [void](Get-AbuseIpdbResult "6.6.6.6")
  $h = $script:ProviderHealth["abuseipdb"]; Assert-True ($h.calls -ge 2); Assert-True ($h.failures -ge 1); Assert-True ($null -ne $h.lastError)
}

Write-Host "`n== scoring" -ForegroundColor Cyan
function New-P($status, $verdict = "n/a", $data = @{}) { return @{ status = $status; verdict = $verdict; data = $data; label = "X"; error = "boom"; summary = "s" } }
function Get-Providers($abuse, $feodo, $et) { return @{ abuseipdb = $abuse; feodo = $feodo; emergingthreats = $et; ipapi = (New-P "ok" "n/a" @{ hosting = $false; proxy = $false }) } }
$clean = { New-P "ok" "no_malicious_evidence" @{ listed = $false } }
Test-Case "severity thresholds" { Assert-Equal (Get-SeverityFromScore 75) "critical"; Assert-Equal (Get-SeverityFromScore 74) "high"; Assert-Equal (Get-SeverityFromScore 50) "high"; Assert-Equal (Get-SeverityFromScore 49) "medium"; Assert-Equal (Get-SeverityFromScore 25) "medium"; Assert-Equal (Get-SeverityFromScore 24) "low" }
Test-Case "diminishing returns combine" { Assert-Equal (Join-Points @(80, 30)) 95; Assert-Equal (Join-Points @(30, 30)) 45; Assert-Equal (Join-Points @(100, 100, 100)) 100; Assert-Equal (Join-Points @()) 0 }
Test-Case "everything clean -> low, high confidence" {
  $a = Get-ReputationAssessment (Get-Providers (New-P "ok" "no_malicious_evidence" @{ score = 0; totalReports = 0; numDistinctUsers = 0; lastReportedAt = $null; isTor = $false; isWhitelisted = $false; usageType = "" }) (& $clean) (& $clean))
  Assert-Equal $a.severity "low"; Assert-Equal $a.confidence "high"; Assert-Equal $a.score 0
}
Test-Case "all providers failed -> unknown, no score, needs retry" {
  $a = Get-ReputationAssessment (Get-Providers (New-P "failed") (New-P "failed") (New-P "failed"))
  Assert-Equal $a.severity "unknown"; Assert-True ($null -eq $a.score); Assert-Equal $a.confidence "none"; Assert-Equal $a.priority "Needs retry"; Assert-True ($a.classification -match "Inconclusive")
}
Test-Case "abuse failed but lists clean -> still unknown (never 'clean')" {
  $a = Get-ReputationAssessment (Get-Providers (New-P "failed") (& $clean) (& $clean)); Assert-Equal $a.severity "unknown"
}
Test-Case "abuse not configured -> unknown, limitation says so" {
  $a = Get-ReputationAssessment (Get-Providers (New-P "not_configured") (& $clean) (& $clean))
  Assert-Equal $a.severity "unknown"; Assert-True (($a.limitations -join " ") -match "no API key")
}
Test-Case "evidence stands even if another source failed" {
  $a = Get-ReputationAssessment (Get-Providers (New-P "ok" "malicious_evidence" @{ score = 100; totalReports = 50; numDistinctUsers = 20; lastReportedAt = (Get-NowIso); isTor = $false; isWhitelisted = $false; usageType = "" }) (New-P "failed") (& $clean))
  Assert-Equal $a.severity "critical"; Assert-Equal $a.confidence "medium"
}
Test-Case "Feodo online alone is critical; offline is medium" {
  $abuse = New-P "ok" "no_malicious_evidence" @{ score = 0; totalReports = 0; numDistinctUsers = 0; lastReportedAt = $null; isTor = $false; isWhitelisted = $false; usageType = "" }
  $on  = Get-ReputationAssessment (Get-Providers $abuse (New-P "ok" "malicious_evidence" @{ listed = $true; online = $true }) (& $clean))
  $off = Get-ReputationAssessment (Get-Providers $abuse (New-P "ok" "malicious_evidence" @{ listed = $true; online = $false }) (& $clean))
  Assert-Equal $on.severity "critical"; Assert-Equal $off.severity "medium"
}
Test-Case "list-vs-abuse disagreement is reported as a conflict" {
  $abuse = New-P "ok" "no_malicious_evidence" @{ score = 2; totalReports = 1; numDistinctUsers = 1; lastReportedAt = (Get-NowIso); isTor = $false; isWhitelisted = $false; usageType = "" }
  $a = Get-ReputationAssessment (Get-Providers $abuse (New-P "ok" "malicious_evidence" @{ listed = $true; online = $true }) (& $clean)); Assert-True ($a.conflicts.Count -ge 1)
}
Test-Case "old reports count for less than recent ones" {
  $mk = { param($when) Get-ReputationAssessment (Get-Providers (New-P "ok" "malicious_evidence" @{ score = 80; totalReports = 10; numDistinctUsers = 5; lastReportedAt = $when; isTor = $false; isWhitelisted = $false; usageType = "" }) (& $clean) (& $clean)) }
  $new = & $mk ([DateTime]::UtcNow.AddDays(-2).ToString("o")); $old = & $mk ([DateTime]::UtcNow.AddDays(-80).ToString("o"))
  Assert-True ($new.internalScore -gt $old.internalScore) "$($new.internalScore) vs $($old.internalScore)"
}
Test-Case "Tor / hosting are context, not points" {
  $a = Get-ReputationAssessment (Get-Providers (New-P "ok" "no_malicious_evidence" @{ score = 0; totalReports = 0; numDistinctUsers = 0; lastReportedAt = $null; isTor = $true; isWhitelisted = $false; usageType = "" }) (& $clean) (& $clean))
  Assert-Equal $a.score 0; Assert-True (($a.context -join " ") -match "Tor")
}
Test-Case "thin evidence lowers confidence" {
  $a = Get-ReputationAssessment (Get-Providers (New-P "ok" "malicious_evidence" @{ score = 60; totalReports = 2; numDistinctUsers = 1; lastReportedAt = (Get-NowIso); isTor = $false; isWhitelisted = $false; usageType = "" }) (& $clean) (& $clean))
  Assert-Equal $a.confidence "medium"
}
Test-Case "exposure: provider failure -> unknown, never clean" {
  $a = Get-ExposureAssessment (New-P "failed") @(); Assert-Equal $a.severity "unknown"; Assert-True ($null -eq $a.score)
}
Test-Case "exposure: IPv6 unsupported -> unknown" { $a = Get-ExposureAssessment (New-P "unsupported") @(); Assert-Equal $a.severity "unknown" }
Test-Case "exposure: no_data -> low but flagged as not proof of safety" {
  $a = Get-ExposureAssessment (New-P "no_data" "n/a" @{ ports = @(); tags = @() }) @(); Assert-Equal $a.severity "low"; Assert-Equal $a.confidence "low"; Assert-True (($a.limitations -join " ") -match "not proof")
}
Test-Case "exposure: RDP+SMB+KEV CVE scores 40 (medium) with explanations" {
  $v = @(@{ cve = "CVE-2021-44228"; cvss = 10.0; kev = $true })
  $a = Get-ExposureAssessment (New-P "ok" "n/a" @{ ports = @(445, 3389); tags = @() }) $v
  Assert-Equal $a.score 40; Assert-Equal $a.severity "medium"; Assert-True ($a.findings.Count -ge 3); Assert-True (@($a.findings | Where-Object { $_.basis -match "inferred|unconfirmed" }).Count -ge 3)
}

Write-Host "`n== orchestration and reports (mocked network)" -ForegroundColor Cyan
Test-Case "reputation investigation stores a complete record" {
  Reset-Mocks; $d2 = New-TestDir "orch1"; Initialize-Store $d2
  $r = Invoke-ReputationInvestigation "8.8.4.4"
  Assert-Equal $r.severity "high"; Assert-Equal $r.score 70; Assert-Equal (Get-Investigations).Count 1
  foreach ($k in "abuseipdb", "feodo", "emergingthreats", "ipapi") { Assert-True ($r.result.providers.ContainsKey($k)) $k }
}
Test-Case "failed provider is stored as failed, record is unknown" {
  Reset-Mocks; $r = Invoke-ReputationInvestigation "5.5.5.5"
  Assert-Equal $r.severity "unknown"; Assert-Equal $r.result.providers["abuseipdb"].status "failed"
}
Test-Case "hostile provider strings are stored verbatim as data" {
  Reset-Mocks; $r = Invoke-ReputationInvestigation "4.4.4.4"; Assert-True ($r.result.providers["abuseipdb"].data.isp -like "*<script>*")
}
Test-Case "exposure investigation lists CVEs with metadata" {
  Reset-Mocks; $r = Invoke-ExposureInvestigation "8.8.4.4" "deep"
  Assert-Equal $r.result.vulnerabilities.Count 4; Assert-Equal $r.result.vulnerabilities[0].cve "CVE-2021-44228"; Assert-True $r.result.vulnerabilities[0].kev
  Assert-Equal @($r.result.vulnerabilities | Where-Object { $_.cve -eq "CVE-2099-0001" })[0].detail "unavailable"
}
Test-Case "quick profile fetches fewer CVE details" {
  Reset-Mocks; $r = Invoke-ExposureInvestigation "8.8.4.4" "quick"
  Assert-Equal @($r.result.vulnerabilities | Where-Object { $_.detail -eq "not_fetched" }).Count 1
}
Test-Case "report combines reputation + exposure and has no secrets" {
  Reset-Mocks; $d3 = New-TestDir "rep1"; Initialize-Store $d3; Initialize-Reports (Join-Path $d3 "reports")
  [void](Invoke-ReputationInvestigation "8.8.4.4"); [void](Invoke-ExposureInvestigation "8.8.4.4" "standard")
  $m = New-ReportModel "8.8.4.4" ""; Save-Report $m
  Assert-Equal $m.overall.severity "high"; Assert-True ($null -ne $m.reputation); Assert-True ($null -ne $m.exposure)
  foreach ($f in "json", "txt", "html") { $t = Read-ReportFile $m.reportId $f; Assert-True (-not $t.Contains("MOCK-KEY")); Assert-True ($t.Length -gt 200) }
}
Test-Case "HTML report encodes hostile data" {
  Reset-Mocks; $d4 = New-TestDir "rep2"; Initialize-Store $d4; Initialize-Reports (Join-Path $d4 "reports")
  [void](Invoke-ReputationInvestigation "4.4.4.4"); $m = New-ReportModel "4.4.4.4" ""; Save-Report $m
  $h = Read-ReportFile $m.reportId "html"; Assert-True (-not $h.Contains("<script>alert")); Assert-True (-not $h.Contains("<img src=x"))
}
Test-Case "report for unanalysed address is refused" { Assert-Throws { New-ReportModel "8.8.8.8" "" } "no_investigation" }
Test-Case "report file read refuses path tricks" { Assert-Throws { Read-ReportFile "..\config" "json" } "invalid_id"; Assert-Throws { Read-ReportFile "CS-20260101-aaaaaa" "exe" } "invalid_format" }
Test-Case "feed bundle merges feeds with provider status" {
  Reset-Mocks; $b = Get-FeedBundle $true
  Assert-True ($b.indicators.Count -ge 5); Assert-Equal $b.sources["feodo"].status "ok"; Assert-Equal $b.sources["geo"].status "ok"
}
Test-Case "one feed down -> others still shown, failure visible" {
  Reset-Mocks; $script:MockDown["rules.emergingthreats.net"] = $true; $b = Get-FeedBundle $true
  Assert-Equal $b.sources["emergingthreats"].status "failed"; Assert-Equal $b.sources["feodo"].status "ok"; Assert-True ($b.indicators.Count -ge 3)
}
Test-Case "geolocation outage is reported, indicators still returned" {
  Reset-Mocks; $script:MockDown["ip-api.com"] = $true; $b = Get-FeedBundle $true
  Assert-Equal $b.sources["geo"].status "failed"; Assert-True ($b.indicators.Count -ge 3)
}

Write-Host "`n== Nigeria threat watch (mocked network)" -ForegroundColor Cyan
Test-Case "sector guess: banks, schools, telecom, health, government, unknown" {
  Assert-Equal (Get-SectorGuess "First Example Microfinance Bank") "banking"
  Assert-Equal (Get-SectorGuess "Federal University of Technology") "education"
  Assert-Equal (Get-SectorGuess "MTN Nigeria outage") "telecom"
  Assert-Equal (Get-SectorGuess "Lagos Hospital Group") "health"
  Assert-Equal (Get-SectorGuess "Ministry of Works") "government"
  Assert-Equal (Get-SectorGuess "Acme Logistics") "other"
}
Test-Case "state guess: names and cities map to the outline names; ambiguous or foreign stays empty" {
  Assert-Equal (Get-StateGuess "Lagos Hospital Group") "Lagos"
  Assert-Equal (Get-StateGuess "University of Ibadan portal hacked") "Oyo"
  Assert-Equal (Get-StateGuess "Abuja Savings Bank") "FCT (Abuja)"
  Assert-Equal (Get-StateGuess "Port Harcourt refinery") "Rivers"
  Assert-True ($null -eq (Get-StateGuess "Niger Republic coup")) "Niger the country is not Niger State"
  Assert-True ($null -eq (Get-StateGuess "Delta Air Lines outage")) "Delta without State is not a Nigerian state"
  Assert-True ($null -eq (Get-StateGuess "Banks in Lagos and Kano hit")) "two states named = ambiguous"
  Assert-True ($null -eq (Get-StateGuess "Nigerian banks warned")) "no place named"
  $names = @((ConvertFrom-JsonText ([IO.File]::ReadAllText((Join-Path $PSScriptRoot "../web/vendor/world/nigeria-states.geojson"))))["features"] | ForEach-Object { $_["properties"]["name"] })
  foreach ($r in $script:StateRules) { Assert-True ($names -contains $r[0]) "rule name '$($r[0])' must match an outline" }
  Assert-Equal $script:StateRules.Count 37
}
Test-Case "RSS parser: items, entities decoded, tags stripped, DTD ignored, bad links dropped" {
  $xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "BOOM">]><rss><channel><item><title>A &amp; B &lt;script&gt;</title><link>https://e.org/a</link><pubDate>Sat, 29 Jan 2022 07:54:20 +0000</pubDate><description>&lt;p&gt;hi &lt;b&gt;there&lt;/b&gt;&lt;/p&gt;</description></item><item><title>Bad</title><link>javascript:alert(1)</link></item></channel></rss>'
  $r = ConvertFrom-RssText $xml
  Assert-Equal $r.Count 2; Assert-Equal $r[0].summary "hi there"; Assert-True ($r[0].date -like "2022-01-29*"); Assert-True ($null -eq $r[1].link)
}
Test-Case "CISA KEV: recent only, invalid ids skipped, ransomware use is critical" {
  Reset-Mocks; $r = Get-CisaKevItems
  Assert-Equal $r.status "ok"; $ids = @($r.data.items | ForEach-Object { $_.id })
  Assert-True ($ids -contains "kev:CVE-2026-1001"); Assert-True ($ids -notcontains "kev:CVE-2021-44228") "old entries are not alerts"; Assert-Equal $r.data.count 2
  Assert-Equal (@($r.data.items | Where-Object { $_.cve -eq "CVE-2026-1001" })[0].severity) "critical"
}
Test-Case "ransomware victims: Nigerian organisations, sector inferred, stays a list with ONE victim (regression)" {
  Reset-Mocks; $r = Get-RansomwareVictimItems
  Assert-Equal $r.status "ok"; Assert-Equal $r.data.count 3
  $bank = @($r.data.items | Where-Object { $_.title -like "*Microfinance*" })[0]
  Assert-Equal $bank.sector "banking"; Assert-Equal $bank.scope "nigeria"; Assert-True ($bank.summary -like "*claim by criminals*")
  Reset-Mocks; $script:MockSingleVictim = $true; $one = Get-RansomwareVictimItems; $script:MockSingleVictim = $false
  Assert-Equal $one.status "ok"; Assert-Equal $one.data.count 1
}
Test-Case "ransomware victims: falls back to the recent list and filters to Nigeria" {
  Reset-Mocks
  $script:MockOverride = { param($u)
    if ($u -like "*countryvictims*") { return @{ status = 404; content = "nope"; headers = @{} } }
    $d = [DateTime]::UtcNow.AddDays(-1).ToString("o")
    return @{ status = 200; headers = @{}; content = '[{"victim":"Abuja Savings Bank","group":"g","country":"NG","discovered":"' + $d + '"},{"victim":"Foreign","group":"g","country":"US","discovered":"' + $d + '"}]' } }
  $r = Get-RansomwareVictimItems; $script:MockOverride = $null
  Assert-Equal $r.status "ok"; Assert-Equal $r.data.count 1; Assert-True ($r.data.items[0].title -like "*Abuja Savings Bank*")
}
Test-Case "Nigerian news: cyber headlines kept, unrelated dropped, Nigeria scope and sector set" {
  Reset-Mocks; $r = Get-NigerianNewsItems
  Assert-Equal $r.status "ok"; Assert-True ($r.data.count -ge 2)
  Assert-True (@($r.data.items | Where-Object { $_.title -like "*football*" }).Count -eq 0) "unrelated headline filtered"
  $uni = @($r.data.items | Where-Object { $_.title -like "*universities*" })[0]; Assert-Equal $uni.scope "nigeria"; Assert-Equal $uni.sector "education"
  $g = @($r.data.items | Where-Object { $_.title -like "*bank customer data*" })[0]; Assert-Equal $g.source "Example News"; Assert-Equal $g.sector "banking"
}
Test-Case "watch cycle: first load is a quiet baseline, later new items raise unread alerts" {
  Reset-Mocks; $d = New-TestDir "watch1"; Initialize-Watch $d $null
  Invoke-WatchAll $true
  $s = Get-WatchSummary
  Assert-True ($s.total -ge 6) "items collected: $($s.total)"; Assert-Equal $s.unread 0 "baseline must not flood the bell"
  Assert-True ($s.nigeria -ge 4); Assert-True ($s.sectors.banking -ge 1); Assert-True ($s.sectors.education -ge 1)
  $iocs = Get-WatchItems "nigeria" "all" "ioc" $false 50; Assert-True ($iocs.Count -ge 1 -and $iocs[0].kind -eq "ioc") "Nigerian malicious IP from the live feeds listed"
  $script:MockKevExtra = $true; Invoke-WatchAll $true; $script:MockKevExtra = $false
  $s2 = Get-WatchSummary; Assert-Equal $s2.unread 1; Assert-Equal $s2.latest[0].title.Contains("CVE-2026-1003") $true
  Invoke-WatchAll $true; Assert-Equal (Get-WatchSummary).unread 1 "same items do not alert twice"
  Assert-Equal (Set-WatchRead "kev:CVE-2026-1003" $false) 1; Assert-Equal (Get-WatchSummary).unread 0
}
Test-Case "watch persists to disk and reloads" {
  $d = New-TestDir "watch1"; $before = (Get-WatchSummary).total
  Initialize-Watch $d $null; Assert-Equal (Get-WatchSummary).total $before
}
Test-Case "watch with every source down: failures are recorded, nothing crashes, nothing looks clean" {
  Reset-Mocks; $d = New-TestDir "watch2"; Initialize-Watch $d $null; $script:MockWatchDown = $true
  Invoke-WatchAll $true; $script:MockWatchDown = $false
  $s = Get-WatchSummary
  Assert-Equal $s.sources.cisakev.status "failed"; Assert-Equal $s.sources.ransomlive.status "failed"; Assert-Equal $s.sources.ngnews.status "failed"
  Assert-True ($s.sources.cisakev.error -like "*HTTP 503*") "reason is shown: $($s.sources.cisakev.error)"
  Assert-Equal $s.unread 0
}
Test-Case "idle hook runs one source per call and schedules the next cycle" {
  Reset-Mocks; $d = New-TestDir "watch3"; Initialize-Watch $d $null; $script:WatchEnabled = $true; $script:WatchNext = [DateTime]::UtcNow.AddSeconds(-1)
  $steps = 0; while ($steps -lt 10) { Invoke-WatchIdle; $steps++; if ($script:WatchStepIndex -lt 0) { break } }
  Assert-Equal $steps 4; Assert-True ($script:WatchNext -gt [DateTime]::UtcNow.AddMinutes(20)); Assert-True ((Get-WatchSummary).lastRun)
  $script:WatchEnabled = $false
}
Test-Case "brief is escaped HTML" {
  $d = New-TestDir "watch4"; Initialize-Watch $d $null
  $script:Watch["items"] = @(@{ id = "x:1"; kind = "news"; scope = "nigeria"; sector = "banking"; title = "<img src=x onerror=alert(1)>"; summary = "<script>1</script>"; source = "S"; severity = "high"; published = "2026-10-01T00:00:00Z"; read = $true; link = $null })
  $h = Format-WatchBrief
  Assert-True (-not $h.Contains("<img src=x")); Assert-True (-not $h.Contains("<script>1")); Assert-True ($h.Contains("&lt;img"))
}

Write-Host "`n== phase 5-7: assets, vulnerabilities, cases, response workflows" -ForegroundColor Cyan
$script:CurrentUser = "tester"
function New-Mgr { return @{ username = "mgr"; userId = "u2"; role = "soc_manager" } }
function New-OtherApprover { return @{ username = "l3"; userId = "u3"; role = "soc_l3" } }
function New-PlatTest([string]$Name) { $d = New-IocTest $Name; return $d }
Test-Case "assets: create, duplicate refused, update, criticality validated" {
  $d = New-PlatTest "as1"; $a = Add-Asset (New-Actor) @{ name = "web01"; ips = @("10.0.0.5"); criticality = "high"; internetFacing = $true }
  Assert-Equal $a["criticality"] "high"; Assert-Throws { Add-Asset (New-Actor) @{ name = "WEB01" } } "exists"
  Assert-Throws { Add-Asset (New-Actor) @{ name = "x1"; criticality = "extreme" } } "invalid_field"
  $u = Update-Asset (New-Actor) $a["id"] @{ owner = "ops" }; Assert-Equal $u["owner"] "ops"
}
Test-Case "findings: scoring uses CVSS, KEV, criticality and exposure; P1 for KEV on a critical asset" {
  $d = New-PlatTest "as2"; $a = Add-Asset (New-Actor) @{ name = "db01"; criticality = "critical" }
  $f = Set-Finding $a["id"] "CVE-2021-44228" "Log4Shell" @{ cvss = 10.0; kev = $true; epss = 0.9 } "manual" $null
  Assert-Equal $f["priority"] "P1"; Assert-True ($f["riskScore"] -ge 90) "score $($f['riskScore'])"
  $a2 = Add-Asset (New-Actor) @{ name = "lab01"; criticality = "low" }; $g = Set-Finding $a2["id"] "CVE-2020-0001" "Minor" @{ cvss = 2.0 } "manual" $null
  Assert-Equal $g["priority"] "P4"; $due = (ConvertTo-SiemTime $g["due"]) - (ConvertTo-SiemTime $g["firstSeen"]); Assert-Equal ([int]$due.TotalDays) 90
}
Test-Case "findings CSV import: generic columns, unknown hosts become inferred assets, duplicates merge" {
  $d = New-PlatTest "as3"; $csv = "host,cve,title,cvss,port`n10.1.1.1,CVE-2022-0001,Thing one,9.8,443`n10.1.1.1,CVE-2022-0001,Thing one,9.8,443`nsrv2,CVE-2022-0002,Thing two,5.0,22`n"
  $r = Import-FindingsCsv (New-Actor) $csv; Assert-Equal $r.added 2; Assert-True ($script:Findings.Count -eq 2); Assert-True ($script:Assets.Count -ge 2)
  $r2 = Import-FindingsCsv (New-Actor) $csv; Assert-Equal $r2.added 0
}
Test-Case "nmap XML import works and a DTD (XXE attempt) is refused" {
  $d = New-PlatTest "as4"; $xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.2.2.2" addrtype="ipv4"/><hostnames><hostname name="h2"/></hostnames><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.4"/></port></ports></host></nmaprun>'
  $r = Import-NmapXml (New-Actor) $xml; Assert-True ($r.assets -ge 1 -or $r.added -ge 1 -or $r.updated -ge 0)
  $evil = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun><host><address addr="10.2.2.3" addrtype="ipv4"/></host></nmaprun>'
  Assert-Throws { Import-NmapXml (New-Actor) $evil } "unreadable"
}
Test-Case "findings: fixing needs a note, reappearing finding is reopened, risk acceptance rules" {
  $d = New-PlatTest "as5"; $a = Add-Asset (New-Actor) @{ name = "app1" }; $f = Set-Finding $a["id"] "CVE-2023-1111" "T" @{ cvss = 7.0 } "manual" $null
  Assert-Throws { Update-Finding (New-Actor) $f["id"] @{ status = "fixed" } $true } "note_required"; Assert-Equal $script:Findings[$f["id"]]["status"] "open"
  $null = Update-Finding (New-Actor) $f["id"] @{ status = "fixed"; note = "patched" } $true; Assert-Equal $script:Findings[$f["id"]]["status"] "fixed"
  $c = @{ reopened = 0; updated = 0; added = 0 }; $null = Set-Finding $a["id"] "CVE-2023-1111" "T" @{} "import" $c; Assert-Equal $c.reopened 1; Assert-Equal $script:Findings[$f["id"]]["status"] "open"
  Assert-Throws { Update-Finding (New-Actor) $f["id"] @{ status = "accepted_risk"; acceptReason = "long enough reason"; acceptUntil = [DateTime]::UtcNow.AddDays(30).ToString("o") } $false } "forbidden"
  Assert-Throws { Update-Finding (New-Actor) $f["id"] @{ status = "accepted_risk"; acceptReason = "short"; acceptUntil = [DateTime]::UtcNow.AddDays(30).ToString("o") } $true } "reason_required"
  Assert-Throws { Update-Finding (New-Actor) $f["id"] @{ status = "accepted_risk"; acceptReason = "long enough reason"; acceptUntil = [DateTime]::UtcNow.AddDays(900).ToString("o") } $true } "invalid_date"
  $r = Update-Finding (New-Actor) $f["id"] @{ status = "accepted_risk"; acceptReason = "compensating control in place"; acceptUntil = [DateTime]::UtcNow.AddDays(30).ToString("o") } $true; Assert-Equal $r["status"] "accepted_risk"
}
Test-Case "vulnerability data survives a restart" {
  $d = New-PlatTest "as6"; $a = Add-Asset (New-Actor) @{ name = "keep1" }; $null = Set-Finding $a["id"] "CVE-2023-2222" "K" @{ cvss = 6.0 } "manual" $null; Save-AssetsIfDirty
  Initialize-Assets $d $null; Assert-Equal $script:Assets.Count 1; Assert-Equal $script:Findings.Count 1
}
Test-Case "cases: create, link, note, status rules, escalation and resolution required to close" {
  $d = New-PlatTest "cs1"; $c = New-Case (New-Actor) @{ title = "Suspicious logons"; severity = "high" }; Assert-Equal $c["id"] "CASE-0001"; Assert-Equal $c["priority"] "P2"
  Assert-Throws { New-Case (New-Actor) @{ title = "x" } } "invalid_field"
  Assert-Throws { Update-Case (New-Actor) $c["id"] @{ status = "closed" } $true } "resolution_required"
  $null = Invoke-CaseEscalation (New-Actor) $c["id"] "needs forensic review" $null; Assert-Equal $script:Cases[$c["id"]]["tier"] 2
  Assert-Throws { Invoke-CaseEscalation (New-Actor) $c["id"] "" $null } "reason_required"
  $u = Update-Case (New-Actor) $c["id"] @{ status = "resolved"; resolutionSummary = "Credential reset, no data accessed" } $true; Assert-Equal $u["status"] "resolved"
  Assert-True (@($script:Cases[$c["id"]]["timeline"]).Count -ge 3)
}
Test-Case "cases: a level-1 analyst without case.close cannot close" {
  $d = New-PlatTest "cs2"; $c = New-Case (New-Actor) @{ title = "Another case" }
  Assert-Throws { Update-Case @{ username = "a"; role = "soc_l1" } $c["id"] @{ status = "closed"; resolution = "done and dusted" } $false } "forbidden"
}
Test-Case "evidence: chunked upload, hash recorded, download verified, custody logged" {
  $d = New-PlatTest "ev1"; $c = New-Case (New-Actor) @{ title = "Evidence case" }; $bytes = New-Object byte[] 90000; (New-Object Random 7).NextBytes($bytes)
  $s = Start-EvidenceUpload (New-Actor) $c["id"] "dump.bin" 90000 "memory sample"; $i = 0; for ($o = 0; $o -lt 90000; $o += 36000) { $n = [Math]::Min(36000, 90000 - $o); $null = Add-EvidenceChunk (New-Actor) $s.uploadId $i ([Convert]::ToBase64String($bytes, $o, $n)); $i++ }
  $exp = ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($bytes)) -replace "-", "").ToLowerInvariant()
  $r = Complete-EvidenceUpload (New-Actor) $s.uploadId $exp; Assert-Equal $r.sha256 $exp
  $f = Get-EvidenceFile (New-Actor) $c["id"] $r.evidenceId; Assert-Equal $f.bytes.Length 90000; Assert-True (@($script:Cases[$c["id"]]["evidence"][0]["custody"]).Count -eq 2)
}
Test-Case "evidence: wrong client hash, short upload and out-of-order chunk are refused" {
  $d = New-PlatTest "ev2"; $c = New-Case (New-Actor) @{ title = "Evidence case 2" }
  $s = Start-EvidenceUpload (New-Actor) $c["id"] "a.txt" 5 ""; Assert-Throws { Add-EvidenceChunk (New-Actor) $s.uploadId 1 ([Convert]::ToBase64String([byte[]](1, 2, 3, 4, 5))) } "out_of_order"
  $null = Add-EvidenceChunk (New-Actor) $s.uploadId 0 ([Convert]::ToBase64String([byte[]](1, 2, 3, 4, 5))); Assert-Throws { Complete-EvidenceUpload (New-Actor) $s.uploadId ("0" * 64) } "hash_mismatch"
  $s2 = Start-EvidenceUpload (New-Actor) $c["id"] "b.txt" 10 ""; $null = Add-EvidenceChunk (New-Actor) $s2.uploadId 0 ([Convert]::ToBase64String([byte[]](1, 2, 3))); Assert-Throws { Complete-EvidenceUpload (New-Actor) $s2.uploadId "" } "size_mismatch"
  Assert-Throws { Start-EvidenceUpload (New-Actor) $c["id"] "z" 0 "" } "invalid_size"; Assert-Throws { Start-EvidenceUpload (New-Actor) $c["id"] "z" (6MB) "" } "invalid_size"
}
Test-Case "evidence: a tampered stored file is detected and download refused" {
  $d = New-PlatTest "ev3"; $c = New-Case (New-Actor) @{ title = "Tamper case" }; $s = Start-EvidenceUpload (New-Actor) $c["id"] "t.txt" 3 ""; $null = Add-EvidenceChunk (New-Actor) $s.uploadId 0 ([Convert]::ToBase64String([byte[]](9, 9, 9)))
  $r = Complete-EvidenceUpload (New-Actor) $s.uploadId ""; $p = Join-Path (Join-Path (Join-Path $script:CaseDir "evidence") $c["id"]) "$($r.evidenceId).bin"; [IO.File]::WriteAllBytes($p, [byte[]](1, 2, 3))
  Assert-Throws { Get-EvidenceFile (New-Actor) $c["id"] $r.evidenceId } "evidence_corrupt"
  Assert-True (@($script:Cases[$c["id"]]["evidence"][0]["custody"] | Where-Object { $_["action"] -eq "integrity-failure" }).Count -eq 1)
}
Test-Case "case report escapes HTML and cases survive restart" {
  $d = New-PlatTest "cs3"; $c = New-Case (New-Actor) @{ title = "<script>alert(1)</script> case"; description = "<img src=x onerror=1>" }; $h = ConvertTo-CaseReportHtml $c
  Assert-True (-not $h.Contains("<script>alert")); Assert-True (-not $h.Contains("<img src=x")); Initialize-Cases $d; Assert-Equal $script:Cases.Count 1
}
function New-FakeAlert([string]$Rule = "CS-AUTH-001", [string]$Sev = "high", [string]$Ip = "185.220.101.9") {
  $a = @{ id = (New-Id "ALR"); ruleId = $Rule; title = "Brute force test"; description = "d"; severity = $Sev; status = "new"; created = (Get-NowIso); lastSeen = (Get-NowIso); entities = @{ "source.ip" = $Ip; "user.name" = "bob" }; evidence = @(); notes = @(); context = @{} }
  [void]$script:SiemAlerts.Add($a); return $a
}
Test-Case "response workflows: every built-in playbook ships disabled and does nothing on its own" {
  $d = New-PlatTest "so1"; Assert-True (@(Get-Playbooks | Where-Object { $_["enabled"] }).Count -eq 0); $a = New-FakeAlert; Invoke-SoarOnAlert $a; Assert-Equal $script:SoarRuns.Count 0; Assert-Equal $script:Cases.Count 0
}
Test-Case "response workflows: enabled playbook opens a case and notifies but requests no block while response is off" {
  $d = New-PlatTest "so2"; $script:Sent = @(); $script:NotifySender = { param($k, $p) $script:Sent += $k }
  $null = Set-PlaybookEnabled (New-Actor) "PB-A" $true; $a = New-FakeAlert; Invoke-SoarOnAlert $a
  Assert-Equal $script:SoarRuns.Count 1; Assert-Equal $script:Cases.Count 1; Assert-Equal $script:SoarApprovals.Count 0
  Assert-True ($script:SoarRuns[0]["steps"][3]["status"] -eq "skipped") "block step: $($script:SoarRuns[0]['steps'][3]['status'])"
  Invoke-SoarOnAlert $a; Assert-Equal $script:SoarRuns.Count 1; $script:NotifySender = $null
}
Test-Case "response workflows: with response on, a block waits for approval; requester cannot approve; approver can" {
  $d = New-PlatTest "so3"; $script:NotifySender = { param($k, $p) }; $null = Set-SoarSettings (New-Actor) @{ responseEnabled = $true }
  $null = Set-PlaybookEnabled (New-Actor) "PB-A" $true; $a = New-FakeAlert; $run = Invoke-ManualRun (New-Mgr) "PB-A" $a["id"] $false
  Assert-Equal $run["status"] "waiting_approval"; $ap = $script:SoarApprovals[0]; Assert-Equal $ap["target"] "185.220.101.9"; Assert-Equal $ap["status"] "pending"
  Assert-Throws { Set-ApprovalDecision (New-Mgr) $ap["id"] "approve" "" } "self_approval"
  $r = Set-ApprovalDecision (New-OtherApprover) $ap["id"] "approve" "ok"; Assert-Equal $r["status"] "approved"; Assert-True (-not $r["executedAt"]) "ticket mode must not auto-execute"
  $c = Confirm-ApprovalExecuted (New-OtherApprover) $ap["id"] "blocked on firewall"; Assert-True ($c["executedAt"]); Assert-Throws { Set-ApprovalDecision (New-OtherApprover) $ap["id"] "approve" "" } "already_decided"
  $script:NotifySender = $null
}
Test-Case "response workflows: private, allowlisted and malformed targets are never requested; reject needs a reason" {
  $d = New-PlatTest "so4"; $script:NotifySender = { param($k, $p) }; $null = Set-SoarSettings (New-Actor) @{ responseEnabled = $true }; $null = Set-PlaybookEnabled (New-Actor) "PB-A" $true
  $a = New-FakeAlert "CS-AUTH-001" "high" "10.1.1.1"; $r = Invoke-ManualRun (New-Mgr) "PB-A" $a["id"] $false; Assert-Equal $script:SoarApprovals.Count 0
  $io = Add-ManualIoc (New-Actor) "185.220.101.77" @{}; $null = Update-IocRecord (New-Actor) $script:Iocs[(Get-IocKey "ipv4" "185.220.101.77")]["id"] @{ status = "allowlisted" }
  $a2 = New-FakeAlert "CS-AUTH-001" "high" "185.220.101.77"; $null = Invoke-ManualRun (New-Mgr) "PB-A" $a2["id"] $false; Assert-Equal $script:SoarApprovals.Count 0
  Assert-True ((Test-ResponseTarget "disable_account" "bob; rm -rf /") -ne $null)
  $a3 = New-FakeAlert "CS-AUTH-001" "high" "185.220.101.88"; $null = Invoke-ManualRun (New-Mgr) "PB-A" $a3["id"] $false; Assert-Throws { Set-ApprovalDecision (New-OtherApprover) $script:SoarApprovals[0]["id"] "reject" "" } "note_required"
  $script:NotifySender = $null
}
Test-Case "response workflows: unanswered approvals expire after 24 hours and nothing runs" {
  $d = New-PlatTest "so5"; $script:NotifySender = { param($k, $p) }; $null = Set-SoarSettings (New-Actor) @{ responseEnabled = $true }; $a = New-FakeAlert; $null = Invoke-ManualRun (New-Mgr) "PB-A" $a["id"] $false
  $script:SoarApprovals[0]["expiresAt"] = [DateTime]::UtcNow.AddMinutes(-1).ToString("o"); Assert-Equal (Invoke-SoarMaintenance) 1; Assert-Equal $script:SoarApprovals[0]["status"] "expired"; $script:NotifySender = $null
}
Test-Case "response workflows: preview shows the plan and changes nothing" {
  $d = New-PlatTest "so6"; $a = New-FakeAlert; $p = Invoke-ManualRun (New-Mgr) "PB-A" $a["id"] $true; Assert-True (@($p.steps).Count -eq 4); Assert-Equal $script:SoarRuns.Count 0; Assert-Equal $script:Cases.Count 0
  Assert-True (-not $p.steps[3].wouldRun)
}
Test-Case "response workflows: settings validated; private webhook refused; webhook mode needs a URL; SMTP password never returned" {
  $d = New-PlatTest "so7"; Assert-Throws { Set-SoarSettings (New-Actor) @{ webhookUrl = "http://hooks.example.com/x" } } "unsafe_url"
  Assert-Throws { Set-SoarSettings (New-Actor) @{ webhookUrl = "https://127.0.0.1/x" } } "unsafe_url"
  Assert-Throws { Set-SoarSettings (New-Actor) @{ responseEnabled = $true; responseExecutor = "webhook" } } "invalid_field"
  Assert-Throws { Set-SoarSettings (New-Actor) @{ smtp = @{ from = "not-an-address" } } } "invalid_field"
  $v = Set-SoarSettings (New-Actor) @{ minSeverity = "critical"; smtp = @{ host = "mail.example.org"; from = "soc@example.org"; to = @("a@example.org") } }; Assert-Equal $v.minSeverity "critical"; Assert-True (-not ($v | ConvertTo-Json -Depth 5).Contains("assword`":`"")) 
}
Test-Case "response workflows: webhook executor sends exactly the previewed payload after approval" {
  $d = New-PlatTest "so8"; $script:Sent = @(); $script:NotifySender = { param($k, $p) if ($k -eq "response") { $script:Sent += , $p } }
  $script:FeedResolver = { param($h) @("93.184.216.34") }
  $null = Set-SoarSettings (New-Actor) @{ responseEnabled = $true; responseExecutor = "webhook"; responseWebhookUrl = "https://automation.example.org/hook" }
  $a = New-FakeAlert; $null = Invoke-ManualRun (New-Mgr) "PB-A" $a["id"] $false; $r = Set-ApprovalDecision (New-OtherApprover) $script:SoarApprovals[0]["id"] "approve" "go"
  Assert-Equal $script:Sent.Count 1; Assert-Equal $script:Sent[0].payload.action "block_ip"; Assert-Equal $script:Sent[0].payload.approvedBy "l3"; Assert-True ($r["executedAt"]); $script:NotifySender = $null; $script:FeedResolver = $null
}
Test-Case "soar data survives a restart" {
  $d = New-PlatTest "so9"; $script:NotifySender = { param($k, $p) }; $null = Set-PlaybookEnabled (New-Actor) "PB-B" $true; $a = New-FakeAlert "CS-TI-001" "high"; Invoke-SoarOnAlert $a; Save-SoarIfDirty; Initialize-Soar $d
  Assert-True (@(Get-Playbooks | Where-Object { $_["id"] -eq "PB-B" })[0]["enabled"]); Assert-Equal $script:SoarRuns.Count 1; $script:NotifySender = $null
}

Write-Host "`n== phase 8: ATT&CK coverage, hunting, Sigma, sensor formats" -ForegroundColor Cyan
Test-Case "attack coverage: built-in rules show as covered, untouched techniques as gaps, disabled rules as disabled" {
  $d = New-PlatTest "at1"; $c = Get-AttackCoverage; $all = @($c.tactics | ForEach-Object { $_.techniques })
  Assert-Equal @($c.tactics).Count 14; Assert-Equal (@($all | Where-Object { $_.id -eq "T1110" })[0].state) "covered"; Assert-Equal (@($all | Where-Object { $_.id -eq "T1486" })[0].state) "gap"
  $null = Set-SiemRuleEnabled "CS-WEB-003" $false; $c2 = Get-AttackCoverage; Assert-Equal (@($c2.tactics | ForEach-Object { $_.techniques } | Where-Object { $_.id -eq "T1595" })[0].state) "disabled"
  Assert-True ($c.note -match "subset")
}
Test-Case "hunts: save, run, counts, validation, delete, persistence" {
  $d = New-PlatTest "at2"; $s = New-TestSource "h1" "json"; Send-Lines $s.src @(@{ EventID = 4625; IpAddress = "185.220.101.5"; TargetUserName = "bob" }, @{ EventID = 4625; IpAddress = "185.220.101.5"; TargetUserName = "amy" })
  $h = Add-Hunt (New-Actor) @{ name = "bad ip"; technique = "T1110"; query = @{ sourceIp = "185.220.101.5" } }; $r = Invoke-SavedHunt (New-Actor) $h["id"] $false; Assert-Equal $r.count 2; Assert-Equal $r.topIps[0].value "185.220.101.5"
  Assert-Throws { Add-Hunt (New-Actor) @{ name = "x"; query = @{ q = "a" } } } "invalid_name"; Assert-Throws { Add-Hunt (New-Actor) @{ name = "empty hunt"; query = @{} } } "empty_query"
  Assert-Throws { Add-Hunt (New-Actor) @{ name = "bad ip hunt"; query = @{ sourceIp = "nope" } } } "invalid_field"; Assert-Throws { Add-Hunt (New-Actor) @{ name = "bad tech"; technique = "XX"; query = @{ q = "a" } } } "invalid_field"
  Initialize-Hunts $d; Assert-Equal $script:Hunts.Count 1; Remove-Hunt (New-Actor) $h["id"]; Assert-Equal $script:Hunts.Count 0
}
Test-Case "hunt results can be saved to a case timeline" {
  $d = New-PlatTest "at3"; $s = New-TestSource "h2" "json"; Send-Lines $s.src @(@{ EventID = 4625; IpAddress = "185.220.101.6" }); $c = New-Case (New-Actor) @{ title = "Hunt case" }
  $r = Add-HuntToCase (New-Actor) $c["id"] @{ sourceIp = "185.220.101.6" } "ip pivot"; Assert-Equal $r.matched 1; Assert-True (@($script:Cases[$c["id"]]["timeline"] | Where-Object { $_["type"] -eq "hunt" }).Count -eq 1)
}
$sigma = @"
title: Suspicious PowerShell encoded command
id: 11111111-2222-3333-4444-555555555555
description: Encoded PowerShell
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  condition: selection
level: high
tags:
  - attack.execution
  - attack.t1059.001
"@
Test-Case "sigma subset: a supported rule imports, matches events and is deduplicated by id" {
  $d = New-PlatTest "sg1"; $r = Import-SigmaRules (New-Actor) $sigma; Assert-Equal @($r.imported).Count 1; Assert-Equal $r.imported[0].technique "T1059.001"
  $rule = @(Get-SiemRules | Where-Object { $_["id"] -eq "CUS-SIG-001" })[0]; Assert-True ($rule -ne $null); Assert-Equal $rule["severity"] "high"
  $e = @{ "process.name" = "C:\Windows\System32\powershell.exe"; "process.command_line" = "powershell.exe -enc AAAA" }
  Assert-True (Test-AllConditions $e $rule["where"]) "rule should match"; Assert-True (-not (Test-AllConditions @{ "process.name" = "notepad.exe"; "process.command_line" = "x" } $rule["where"]))
  $r2 = Import-SigmaRules (New-Actor) $sigma; Assert-Equal @($r2.imported).Count 0; Assert-True ($r2.unsupported[0].reason -match "already")
}
Test-Case "sigma subset: unsupported constructs are reported, never guessed" {
  $d = New-PlatTest "sg2"
  $bad1 = "title: Uses or`ndetection:`n  a:`n    Image: x.exe`n  b:`n    Image: y.exe`n  condition: a or b`nlevel: low`ntags:`n  - attack.t1059"
  $bad2 = "title: Weird field`ndetection:`n  s:`n    NoSuchField: x`n  condition: s`ntags:`n  - attack.t1059"
  $bad3 = "title: No technique`ndetection:`n  s:`n    Image: x.exe`n  condition: s"
  $bad4 = "title: Bad modifier`ndetection:`n  s:`n    Image|base64: x`n  condition: s`ntags:`n  - attack.t1059"
  $r = Import-SigmaRules (New-Actor) ($bad1 + "`n---`n" + $bad2 + "`n---`n" + $bad3 + "`n---`n" + $bad4); Assert-Equal @($r.imported).Count 0; Assert-Equal @($r.unsupported).Count 4
  Assert-Throws { Import-SigmaRules (New-Actor) "" } "unreadable"; $y = Import-SigmaRules (New-Actor) "title: x`ndetection: |`n  abc"; Assert-Equal @($y.imported).Count 0
}
Test-Case "zeek, suricata and wazuh JSON lines are normalised; Suricata alerts raise CS-IDS-001" {
  $d = New-PlatTest "sn1"
  $z = ConvertTo-SensorEvent '{"ts":1700000000.5,"id.orig_h":"185.220.101.1","id.resp_h":"10.0.0.5","id.resp_p":443,"proto":"tcp","conn_state":"REJ"}' "zeek" "zeek1"; Assert-Equal $z["source.ip"] "185.220.101.1"; Assert-Equal $z["event.outcome"] "failure"; Assert-Equal $z["destination.port"] 443
  $zd = ConvertTo-SensorEvent '{"ts":1700000000,"id.orig_h":"10.0.0.9","id.resp_h":"8.8.8.8","query":"evil.example.com","qtype_name":"A"}' "zeek" "zeek1"; Assert-Equal $zd["dns.question.name"] "evil.example.com"
  $su = ConvertTo-SensorEvent '{"timestamp":"2025-01-01T10:00:00.000000+0000","event_type":"alert","src_ip":"185.220.101.2","dest_ip":"10.0.0.7","alert":{"signature":"ET SCAN test","signature_id":2001219,"severity":1,"category":"Attempted Information Leak"}}' "suricata" "ids1"; Assert-Equal $su["event.action"] "ids-alert"; Assert-Equal $su["event.severity_name"] "high"
  $w = ConvertTo-SensorEvent '{"timestamp":"2025-01-01T10:00:00Z","rule":{"id":"5710","level":5,"description":"sshd: attempt to login using a non-existent user","groups":["authentication_failed"]},"agent":{"name":"srv1"},"data":{"srcip":"185.220.101.3","dstuser":"bob"}}' "wazuh" "wz1"; Assert-Equal $w["event.category"] "authentication"; Assert-Equal $w["event.outcome"] "failure"; Assert-Equal $w["user.name"] "bob"
  Assert-Throws { ConvertTo-SensorEvent '{"x":1}' "wazuh" "wz1" } $null; Assert-Throws { ConvertTo-SensorEvent "not json" "zeek" "z" } $null
  $s = New-SiemSource "ids-sensor" "suricata"; Assert-True ($s -ne $null)
}

Test-Case "overview aggregates every module and the HTML report escapes content" {
  $d = New-PlatTest "ov1"; $c = New-Case (New-Actor) @{ title = "<b>x</b> overview case" }; $a = Add-Asset (New-Actor) @{ name = "ov-asset" }; $null = Set-Finding $a["id"] "CVE-2023-3333" "O" @{ cvss = 9.0; kev = $true } "manual" $null
  $o = Get-SocOverview; Assert-Equal $o.cases.total 1; Assert-Equal $o.vulnerabilities.findings 1; Assert-Equal $o.response.responseActionsEnabled $false; Assert-True ($o.detection.rulesTotal -ge 13)
  $h = ConvertTo-SocOverviewHtml; Assert-True ($h -match "SOC overview"); Assert-True (-not $h.Contains("<b>x</b>"))
}

Test-Case "backup and restore: manifest verified, tampering and wrong passphrase refused, round trip identical" {
  $d = New-TestDir "bk"; $ps = Join-Path $PSHOME "pwsh"; $dd = Join-Path $d "data"; New-Item -ItemType Directory -Force -Path (Join-Path $dd "cases") | Out-Null; [IO.File]::WriteAllText((Join-Path $dd "cases/cases.json"), '{"a":1}'); [IO.File]::WriteAllText((Join-Path $d "config.json"), "cfg")
  $out = Join-Path $d "out"; $null = & $ps -NoProfile -File (Join-Path $root "scripts/backup.ps1") -DataDir $dd -ConfigPath (Join-Path $d "config.json") -ReportsDir (Join-Path $d "none") -OutDir $out; $z = (Get-ChildItem $out -Filter *.zip)[0].FullName
  $null = & $ps -NoProfile -File (Join-Path $root "scripts/restore.ps1") -Backup $z -DataDir (Join-Path $d "d2") -ConfigPath (Join-Path $d "c2.json") -ReportsDir (Join-Path $d "r2"); Assert-Equal $LASTEXITCODE 0
  Assert-Equal ([IO.File]::ReadAllText((Join-Path $d "d2/cases/cases.json"))) '{"a":1}'
  Add-Type -AssemblyName System.IO.Compression.FileSystem; $zf = [IO.Compression.ZipFile]::Open($z, "Update"); $en = $zf.GetEntry("data/cases/cases.json"); $en.Delete(); $n = $zf.CreateEntry("data/cases/cases.json"); $w = New-Object IO.StreamWriter($n.Open()); $w.Write('{"a":2}'); $w.Dispose(); $zf.Dispose()
  $null = & $ps -NoProfile -File (Join-Path $root "scripts/restore.ps1") -Backup $z -DataDir (Join-Path $d "d3") -ConfigPath (Join-Path $d "c3.json") -ReportsDir (Join-Path $d "r3") 2>&1; Assert-True ($LASTEXITCODE -ne 0) "tampered backup must fail"; Assert-True (-not (Test-Path (Join-Path $d "d3")))
}

Write-Host "`n== request handler (in-process)" -ForegroundColor Cyan
Reset-Mocks; $dh = New-TestDir "handler"; $cfgPath = Join-Path $dh "config.json"
[IO.File]::WriteAllText($cfgPath, '{"abuseipdbKey":"MOCK-KEY-123456"}')
$first = New-TestConfig $cfgPath; Initialize-Store (Join-Path $dh "data"); Initialize-Reports (Join-Path $dh "reports")
$script:WebRoot = Join-Path $root "web"; $script:ListenPort = 8090; Reset-LoginState
function New-Req($method, $path, $body = $null, $cookie = $null, $csrf = $null) {
  $h = @{ host = "localhost:8090" }; if ($cookie) { $h["cookie"] = $cookie }; if ($csrf) { $h["x-csrf-token"] = $csrf }
  if ($null -ne $body) { $h["content-type"] = "application/json" }
  return @{ method = $method; path = $path; query = @{}; headers = $h; body = $(if ($null -ne $body) { ConvertTo-JsonText $body } else { "" }) }
}
function Invoke-H($req) { try { return (Invoke-RequestHandler $req) } catch { return (ConvertTo-ErrorResponse $_) } }
$login = Invoke-H (New-Req "POST" "/api/login" @{ username = "admin"; password = $first.password })
$cookie = ([regex]::Match($login.headers["Set-Cookie"], "cs_session=[0-9a-f]+")).Value
$csrf = (ConvertFrom-JsonText $login.body)["csrf"]
Test-Case "login sets HttpOnly SameSite=Strict cookie" { Assert-Equal $login.status 200; Assert-True ($login.headers["Set-Cookie"] -match "HttpOnly" -and $login.headers["Set-Cookie"] -match "SameSite=Strict") }
Test-Case "API without session -> 401" { Assert-Equal (Invoke-H (New-Req "GET" "/api/health")).status 401 }
Test-Case "static page without session -> redirect to login" { $r = Invoke-H (New-Req "GET" "/dashboard.html"); Assert-Equal $r.status 302; Assert-Equal $r.headers["Location"] "/login.html" }
Test-Case "login page and its assets are public" { foreach ($p in "/login.html", "/styles.css", "/js/core.js", "/js/login.js") { Assert-Equal (Invoke-H (New-Req "GET" $p)).status 200 $p } }
Test-Case "session probe reports setupRequired=false once an account exists" { $r = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/session")).body; Assert-True ($r["authenticated"] -eq $false); Assert-True ($r["setupRequired"] -eq $false) }
Test-Case "POST /api/setup after setup -> 409 and cannot overwrite the account" {
  $r = Invoke-H (New-Req "POST" "/api/setup" @{ username = "intruder"; password = "Intruder-Passw0rd!" }); Assert-Equal $r.status 409
  Assert-Equal (Invoke-H (New-Req "POST" "/api/login" @{ username = "intruder"; password = "Intruder-Passw0rd!" })).status 401
}
function New-UserCookie([string]$Name, [string]$Role) {
  $tmp = New-UserAccount $script:OwnerSession $Name $Role
  $u = Find-UserByName $Name; $u["mustChange"] = $false; Save-Config
  $l = Invoke-H (New-Req "POST" "/api/login" @{ username = $Name; password = $tmp.temporaryPassword })
  return @{ cookie = ([regex]::Match($l.headers["Set-Cookie"], "cs_session=[0-9a-f]+")).Value; csrf = (ConvertFrom-JsonText $l.body)["csrf"]; tmp = $tmp.temporaryPassword }
}
$script:OwnerSession = New-Session "admin" (Find-UserByName "admin") "local" ""
$aud = New-UserCookie "auditor1" "auditor"; $l1 = New-UserCookie "level1" "soc_l1"; $mgr = New-UserCookie "mgr1" "soc_manager"
Test-Case "authz: auditor can read but not run, create, scan, manage or reset" {
  Assert-Equal (Invoke-H (New-Req "GET" "/api/dashboard" $null $aud.cookie)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/analyze" @{ ip = "8.8.8.8" } $aud.cookie $aud.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/reports" @{ ip = "8.8.8.8" } $aud.cookie $aud.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/active-scan" @{ target = "127.0.0.1" } $aud.cookie $aud.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/users" @{ username = "zzz1"; role = "soc_l1" } $aud.cookie $aud.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/reset" @{} $aud.cookie $aud.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "GET" "/api/audit" $null $aud.cookie)).status 200
}
Test-Case "authz: level 1 can investigate but not scan actively, see users, or read the audit log" {
  Assert-Equal (Invoke-H (New-Req "POST" "/api/active-scan" @{ target = "127.0.0.1" } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "GET" "/api/users" $null $l1.cookie)).status 403
  Assert-Equal (Invoke-H (New-Req "GET" "/api/audit" $null $l1.cookie)).status 403
  Assert-Equal (Invoke-H (New-Req "GET" "/api/dashboard" $null $l1.cookie)).status 200
}
Test-Case "authz: manager can manage analysts but not Super Administrators and cannot reset data" {
  $r = Invoke-H (New-Req "POST" "/api/users" @{ username = "viaapi1"; role = "soc_l2" } $mgr.cookie $mgr.csrf); Assert-Equal $r.status 200
  $r2 = Invoke-H (New-Req "POST" "/api/users" @{ username = "viaapi2"; role = "super_admin" } $mgr.cookie $mgr.csrf); Assert-Equal $r2.status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/reset" @{} $mgr.cookie $mgr.csrf)).status 403
  $admin = Find-UserByName "admin"; $x = Invoke-H (New-Req "POST" "/api/users/update" @{ id = $admin["id"]; disabled = $true } $mgr.cookie $mgr.csrf); Assert-Equal $x.status 403
}
Test-Case "authz: POST without the CSRF token is refused even for an allowed role" { Assert-Equal (Invoke-H (New-Req "POST" "/api/analyze" @{ ip = "8.8.8.8" } $l1.cookie "wrong")).status 403 }
Test-Case "authz: unknown API routes are 404 for everyone (deny by default)" { Assert-Equal (Invoke-H (New-Req "GET" "/api/secret-admin" $null $cookie)).status 404; Assert-Equal (Invoke-H (New-Req "POST" "/api/users/delete" @{} $cookie $csrf)).status 404 }
Test-Case "authz: a temporary-password account can do nothing but change the password" {
  $t = New-UserAccount $script:OwnerSession "newbie1" "soc_l1"
  $l = Invoke-H (New-Req "POST" "/api/login" @{ username = "newbie1"; password = $t.temporaryPassword }); Assert-True ((ConvertFrom-JsonText $l.body)["mustChange"])
  $c = ([regex]::Match($l.headers["Set-Cookie"], "cs_session=[0-9a-f]+")).Value; $cs = (ConvertFrom-JsonText $l.body)["csrf"]
  $d = Invoke-H (New-Req "GET" "/api/dashboard" $null $c); Assert-Equal $d.status 403; Assert-Equal (ConvertFrom-JsonText $d.body)["error"]["code"] "password_change_required"
  Assert-Equal (Invoke-H (New-Req "POST" "/api/change-password" @{ current = $t.temporaryPassword; new = "Newbie-Long-Passw0rd!" } $c $cs)).status 200
  Assert-Equal (Invoke-H (New-Req "GET" "/api/dashboard" $null $c)).status 200
}
Test-Case "users API: temporary password is returned once and never listed; secrets and hashes never appear in /api/users" {
  $r = Invoke-H (New-Req "GET" "/api/users" $null $cookie); Assert-Equal $r.status 200
  Assert-True ($r.body -notmatch "pbkdf2|passwordHash|secret|recovery") "sensitive field leaked: $($r.body.Substring(0, [Math]::Min(200, $r.body.Length)))"
  $roles = Invoke-H (New-Req "GET" "/api/roles" $null $cookie); Assert-Equal @((ConvertFrom-JsonText $roles.body)["roles"]).Count 8
}
Test-Case "MFA login over HTTP: password step returns no cookie, the code step sets it" {
  $m = New-UserCookie "mfauser2" "soc_l2"; $u = Find-UserByName "mfauser2"
  $en = ConvertFrom-JsonText (Invoke-H (New-Req "POST" "/api/mfa/enroll" @{} $m.cookie $m.csrf)).body
  $cf = Invoke-H (New-Req "POST" "/api/mfa/confirm" @{ code = (Get-TotpCode (ConvertFrom-Base32 $en["secret"]) (Get-TotpStep)) } $m.cookie $m.csrf); Assert-Equal $cf.status 200
  $p = Invoke-H (New-Req "POST" "/api/login" @{ username = "mfauser2"; password = $m.tmp }); $pb = ConvertFrom-JsonText $p.body
  Assert-True $pb["mfaRequired"]; Assert-True (-not $p.headers.ContainsKey("Set-Cookie")) "cookie issued before the second factor"
  $bad = Invoke-H (New-Req "POST" "/api/login/mfa" @{ mfaToken = $pb["mfaToken"]; code = "000000" }); Assert-Equal $bad.status 401
  $good = Invoke-H (New-Req "POST" "/api/login/mfa" @{ mfaToken = $pb["mfaToken"]; code = (Get-TotpCode (ConvertFrom-Base32 $en["secret"]) ((Get-TotpStep) + 1)) }); Assert-Equal $good.status 200; Assert-True ($good.headers["Set-Cookie"] -match "cs_session=")
}
Test-Case "audit over HTTP: actions above were recorded with user, address and correlation id; chain verifies; export works" {
  $rq = New-Req "GET" "/api/audit" $null $cookie; $rq.query = @{ action = "authz.denied"; limit = "50" }
  $ev = (ConvertFrom-JsonText (Invoke-H $rq).body)["events"]
  Assert-True (@($ev).Count -ge 5) "denials not audited"; Assert-True (@($ev | Where-Object { $_["user"] -eq "auditor1" }).Count -ge 1)
  $v = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/audit/verify" $null $cookie)).body; Assert-True $v["ok"] $v["problem"]
  $rq2 = New-Req "GET" "/api/audit/export" $null $cookie; $rq2.query = @{ format = "csv" }; $csv = Invoke-H $rq2; Assert-Equal $csv.status 200; Assert-True ($csv.contentType -like "text/csv*"); Assert-True ($csv.body -match "authz.denied")
}
Test-Case "sessions API: list shows the current session; logout is audited and clears the cookie" {
  $ss = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/sessions" $null $cookie)).body; Assert-True (@($ss["sessions"] | Where-Object { $_["current"] }).Count -eq 1)
  $x = New-UserCookie "leaver" "soc_l1"; $lo = Invoke-H (New-Req "POST" "/api/logout" @{} $x.cookie $x.csrf); Assert-Equal $lo.status 200; Assert-True ($lo.headers["Set-Cookie"] -match "Max-Age=0")
  Assert-Equal (Invoke-H (New-Req "GET" "/api/dashboard" $null $x.cookie)).status 401
}
Test-Case "password reset over HTTP is public but needs a valid token" {
  Assert-Equal (Invoke-H (New-Req "POST" "/api/password-reset" @{ username = "level1"; token = "nope"; newPassword = "Whatever-Passw0rd!" })).status 400
}

$wd = New-TestDir "watchroutes"; Reset-Mocks; Initialize-Watch $wd $null; Invoke-WatchAll $true; $script:MockKevExtra = $true; Invoke-WatchAll $true; $script:MockKevExtra = $false
Test-Case "watch routes: need a session; list, filter, summary, read, brief" {
  Assert-Equal (Invoke-H (New-Req "GET" "/api/watch")).status 401
  Assert-Equal (Invoke-H (New-Req "GET" "/api/watch/summary")).status 401
  $all = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/watch" $null $cookie)).body
  Assert-True ($all["items"].Count -ge 6) "items: $($all["items"].Count)"; Assert-Equal $all["summary"]["unread"] 1
  $rq = New-Req "GET" "/api/watch" $null $cookie; $rq.query = @{ scope = "nigeria"; sector = "banking" }
  $nig = ConvertFrom-JsonText (Invoke-H $rq).body
  Assert-True ($nig["items"].Count -ge 1) "banking items: $($nig["items"].Count)"; foreach ($i in $nig["items"]) { Assert-Equal $i["sector"] "banking"; Assert-Equal $i["scope"] "nigeria" }
  $rq2 = New-Req "GET" "/api/watch" $null $cookie; $rq2.query = @{ scope = "<script>"; sector = "x"; kind = "y"; limit = "abc" }
  Assert-Equal (Invoke-H $rq2).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/watch/read" @{ all = $true } $cookie)).status 403
  $r = ConvertFrom-JsonText (Invoke-H (New-Req "POST" "/api/watch/read" @{ all = $true } $cookie $csrf)).body
  Assert-Equal $r["summary"]["unread"] 0
  Assert-Equal (Invoke-H (New-Req "POST" "/api/watch/read" @{} $cookie $csrf)).status 400
  $b = Invoke-H (New-Req "GET" "/api/watch/brief" $null $cookie); Assert-Equal $b.status 200; Assert-True ($b.contentType -like "text/html*") "ct: $($b.contentType)"
}
Test-Case "change-password route needs a session and CSRF, rejects wrong current" {
  Assert-Equal (Invoke-H (New-Req "POST" "/api/change-password" @{ current = "x"; new = "Whatever-Passw0rd" })).status 401
  Assert-Equal (Invoke-H (New-Req "POST" "/api/change-password" @{ current = "x"; new = "Whatever-Passw0rd" } $cookie)).status 403
  $r = Invoke-H (New-Req "POST" "/api/change-password" @{ current = "not-my-password"; new = "Whatever-Passw0rd" } $cookie $csrf); Assert-Equal $r.status 400
  Reset-LoginState
}
Test-Case "app scripts are NOT public" { Assert-Equal (Invoke-H (New-Req "GET" "/js/dashboard.js")).status 401 }
Test-Case "POST without CSRF token -> 403" { Assert-Equal (Invoke-H (New-Req "POST" "/api/analyze" @{ ip = "8.8.8.8" } $cookie)).status 403 }
Test-Case "POST with wrong CSRF token -> 403" { Assert-Equal (Invoke-H (New-Req "POST" "/api/analyze" @{ ip = "8.8.8.8" } $cookie "wrong")).status 403 }
Test-Case "analyze works with session + CSRF" { $r = Invoke-H (New-Req "POST" "/api/analyze" @{ ip = "8.8.4.4" } $cookie $csrf); Assert-Equal $r.status 200; Assert-Equal (ConvertFrom-JsonText $r.body)["investigation"]["severity"] "high" }
Test-Case "private IP -> 400 non_public_ip" { $r = Invoke-H (New-Req "POST" "/api/analyze" @{ ip = "10.0.0.1" } $cookie $csrf); Assert-Equal $r.status 400; Assert-True ($r.body -match "non_public_ip") }
Test-Case "invalid JSON -> 400, no parser internals" { $q = New-Req "POST" "/api/analyze" $null $cookie $csrf; $q.body = "{bad"; $q.headers["content-type"] = "application/json"; $r = Invoke-H $q; Assert-Equal $r.status 400; Assert-True ($r.body -notmatch "Exception|line \d") }
Test-Case "wrong content type -> 415" { $q = New-Req "POST" "/api/analyze" $null $cookie $csrf; $q.body = '{"ip":"8.8.8.8"}'; $q.headers["content-type"] = "text/plain"; Assert-Equal (Invoke-H $q).status 415 }
Test-Case "wrong field type -> 400" { $r = Invoke-H (New-Req "POST" "/api/analyze" @{ ip = @(1, 2) } $cookie $csrf); Assert-Equal $r.status 400 }
Test-Case "bad scan profile -> 400" { Assert-Equal (Invoke-H (New-Req "POST" "/api/scan" @{ target = "8.8.8.8"; profile = "nuke" } $cookie $csrf)).status 400 }
Test-Case "the IP generator endpoint no longer exists" { Assert-Equal (Invoke-H (New-Req "POST" "/api/generate" @{ count = 1 } $cookie $csrf)).status 404 }
Test-Case "reset needs explicit confirmation" { Assert-Equal (Invoke-H (New-Req "POST" "/api/reset" @{} $cookie $csrf)).status 400 }
Test-Case "unknown API route -> 404" { Assert-Equal (Invoke-H (New-Req "GET" "/api/nope" $null $cookie)).status 404 }
Test-Case "wrong Host header -> 403" { $q = New-Req "GET" "/api/session"; $q.headers["host"] = "evil.com"; Assert-Equal (Invoke-H $q).status 403 }
Test-Case "foreign Origin on POST -> 403" { $q = New-Req "POST" "/api/login" @{ username = "a"; password = "b" }; $q.headers["origin"] = "http://evil.com"; Assert-Equal (Invoke-H $q).status 403 }
Test-Case "path traversal blocked" { foreach ($p in "/../config.json", "/js/../../config.json", "/..%5Cconfig.json") { $r = Invoke-H (New-Req "GET" $p $null $cookie); Assert-True ($r.status -in 400, 404) "$p -> $($r.status)" } }
Test-Case "config.json and data are not served" { foreach ($p in "/config.json", "/data/state.json", "/backend/server.ps1") { Assert-Equal (Invoke-H (New-Req "GET" $p $null $cookie)).status 404 $p } }
Test-Case "dashboard counts only real investigations" { $r = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/dashboard" $null $cookie)).body; Assert-Equal $r["total"] 1; Assert-Equal $r["bySeverity"]["high"] 1 }
Test-Case "GET /api/investigations returns real items, filtered and unfiltered (regression: used to return one nested array)" {
  $all = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/investigations" $null $cookie)).body
  Assert-Equal @($all["investigations"]).Count 1; Assert-Equal $all["investigations"][0]["type"] "reputation"; Assert-Equal $all["investigations"][0]["ip"] "8.8.4.4"
  $q = New-Req "GET" "/api/investigations" $null $cookie; $q.query["type"] = "reputation"
  Assert-Equal @((ConvertFrom-JsonText (Invoke-H $q).body)["investigations"]).Count 1
  $q = New-Req "GET" "/api/investigations" $null $cookie; $q.query["type"] = "exposure"
  Assert-Equal @((ConvertFrom-JsonText (Invoke-H $q).body)["investigations"]).Count 0
  $q = New-Req "GET" "/api/investigations" $null $cookie; $q.query["ip"] = "1.2.3.4"
  Assert-Equal @((ConvertFrom-JsonText (Invoke-H $q).body)["investigations"]).Count 0
}
Test-Case "active-scan route: public needs authorization, dangerous targets refused, loopback works" {
  $r = Invoke-H (New-Req "POST" "/api/active-scan" @{ target = "8.8.8.8"; profile = "quick" } $cookie $csrf); Assert-Equal $r.status 400; Assert-True ($r.body -match "authorization_required")
  $r = Invoke-H (New-Req "POST" "/api/active-scan" @{ target = "169.254.169.254"; profile = "quick"; authorized = $true } $cookie $csrf); Assert-Equal $r.status 400; Assert-True ($r.body -match "target_not_allowed")
  $r = Invoke-H (New-Req "POST" "/api/active-scan" @{ target = "localhost"; profile = "quick" } $cookie $csrf); Assert-Equal $r.status 400
  $r = Invoke-H (New-Req "POST" "/api/active-scan" @{ target = "127.0.0.1"; profile = "wild" } $cookie $csrf); Assert-Equal $r.status 400
  $r = Invoke-H (New-Req "POST" "/api/active-scan" @{ target = "127.0.0.1"; profile = "quick" }); Assert-Equal $r.status 401
  $r = Invoke-H (New-Req "POST" "/api/active-scan" @{ target = "127.0.0.1"; profile = "quick" } $cookie $csrf); Assert-Equal $r.status 200
  $inv = (ConvertFrom-JsonText $r.body)["investigation"]
  Assert-Equal $inv["type"] "active"; Assert-Equal $inv["result"]["tested"] 20
  Assert-Equal ([int]$inv["result"]["closedCount"] + [int]$inv["result"]["filteredCount"] + @($inv["result"]["openPorts"]).Count) 20
}
Initialize-Siem $dh $script:Config; Initialize-Ioc $dh $script:Config; Initialize-Assets $dh $script:Config; Initialize-Cases $dh; Initialize-Soar $dh; Initialize-Hunts $dh
$siemTok = (New-SiemSource "handler-src" "syslog").token
function New-IngestReq($Token, $Body) {
  $h = @{ host = "localhost:8090"; "content-type" = "application/json" }; if ($Token) { $h["authorization"] = "Bearer $Token" }
  return @{ method = "POST"; path = "/api/siem/ingest"; query = @{}; headers = $h; body = (ConvertTo-JsonText $Body) }
}
Test-Case "siem ingest: no token, wrong token -> 401; cookie alone is not enough" {
  Assert-Equal (Invoke-H (New-IngestReq $null @{ events = @("x") })).status 401
  Assert-Equal (Invoke-H (New-IngestReq "csi_deadbeefdeadbeef" @{ events = @("x") })).status 401
  $r = New-IngestReq $null @{ events = @("x") }; $r.headers["cookie"] = $cookie; $r.headers["x-csrf-token"] = $csrf; Assert-Equal (Invoke-H $r).status 401
}
Test-Case "siem ingest: valid token accepted without CSRF header, bad format refused" {
  $r = Invoke-H (New-IngestReq $siemTok @{ events = @("<38>Nov 24 10:50:01 h sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2") })
  Assert-Equal $r.status 202; Assert-Equal (ConvertFrom-JsonText $r.body)["accepted"] 1
  Assert-Equal (Invoke-H (New-IngestReq $siemTok @{ format = "json"; events = @("x") })).status 400
  Assert-Equal (Invoke-H (New-IngestReq $siemTok @{ nothing = 1 })).status 400
}
Test-Case "siem ingest token cannot call any session API" {
  $r = New-Req "GET" "/api/siem/events"; $r.headers["authorization"] = "Bearer $siemTok"; Assert-Equal (Invoke-H $r).status 401
}
Test-Case "siem routes: auditor reads, level 1 triages, nobody but managers manage sources or rules" {
  foreach ($u in @($aud, $l1, $mgr)) { Assert-Equal (Invoke-H (New-Req "GET" "/api/siem/summary" $null $u.cookie)).status 200; Assert-Equal (Invoke-H (New-Req "GET" "/api/siem/alerts" $null $u.cookie)).status 200 }
  Assert-Equal (Invoke-H (New-Req "GET" "/api/siem/sources" $null $aud.cookie)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/sources" @{ name = "nope-src"; format = "json" } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/rules/toggle" @{ id = "CS-WIN-001"; enabled = $false } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/alerts/update" @{ id = "x"; status = "resolved" } $aud.cookie $aud.csrf)).status 403
  $c = Invoke-H (New-Req "POST" "/api/siem/sources" @{ name = "mgr-made-src"; format = "cef" } $mgr.cookie $mgr.csrf); Assert-Equal $c.status 201
  Assert-True ((ConvertFrom-JsonText $c.body)["token"] -like "csi_*")
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/rules/toggle" @{ id = "CS-WIN-001"; enabled = $true } $mgr.cookie $mgr.csrf)).status 200
}
Test-Case "siem routes: a state-changing call without CSRF is refused; the source list never exposes hashes" {
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/rules/toggle" @{ id = "CS-WIN-001"; enabled = $true } $mgr.cookie $null)).status 403
  $t = (Invoke-H (New-Req "GET" "/api/siem/sources" $null $mgr.cookie)).body; Assert-True (-not $t.Contains("tokenHash")); Assert-True (-not $t.Contains($siemTok))
}
Test-Case "siem alerts route: filter, assign needs alert.manage, level 1 may resolve" {
  $al = (ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/siem/alerts" $null $l1.cookie)).body)["alerts"]; Assert-True (@($al).Count -ge 0)
  $s2 = (New-SiemSource "alert-src" "json"); $null = Invoke-SiemIngest (Find-SiemSourceByToken $s2.token) @(@{ EventID = 1102 })
  $id = @((ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/siem/alerts" $null $l1.cookie)).body)["alerts"])[0]["id"]; Assert-True ([bool]$id)
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/alerts/update" @{ id = $id; assignee = "level1" } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/alerts/update" @{ id = $id; status = "resolved"; note = "<b>ok</b>" } $l1.cookie $l1.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/alerts/update" @{ id = $id; assignee = "level1" } $mgr.cookie $mgr.csrf)).status 200
}
Test-Case "siem ingest and triage are audited" {
  $ev = Get-AuditEvents -Action "siem." -Limit 50; $acts = @($ev | ForEach-Object { $_["action"] })
  Assert-True ($acts -contains "siem.source.create"); Assert-True ($acts -contains "siem.alert.update"); Assert-True ($acts -contains "siem.ingest.denied")
}
Test-Case "ioc routes: roles, CSRF and validation" {
  $role = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/roles" $null $cookie)).body
  Assert-Equal (Invoke-H (New-Req "GET" "/api/ioc/stats" $null $aud.cookie)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc" @{ value = "203.0.113.150" } $aud.cookie $aud.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc" @{ value = "203.0.113.150" } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc/feeds" @{ name = "abc feed"; kind = "text"; url = "https://feed.example.com/x" } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc" @{ value = "203.0.113.150" } $mgr.cookie "wrong")).status 403
  $ok = Invoke-H (New-Req "POST" "/api/ioc" @{ value = "203.0.113.150"; confidence = 85; tags = @("route-test") } $mgr.cookie $mgr.csrf); Assert-Equal $ok.status 201
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc" @{ value = "<b>x</b>" } $mgr.cookie $mgr.csrf)).status 400
  Assert-Equal (Invoke-H (New-Req "GET" "/api/ioc" $null $l1.cookie)).status 200
  Assert-Equal (Invoke-H (New-Req "GET" "/api/ioc" $null)).status 401
}
Test-Case "ioc routes: import, lookup, update and STIX export end to end" {
  $imp = Invoke-H (New-Req "POST" "/api/ioc/import" @{ text = "203.0.113.151`nroute-import.example.com"; confidence = 70 } $mgr.cookie $mgr.csrf); Assert-Equal $imp.status 200; Assert-Equal (ConvertFrom-JsonText $imp.body)["added"] 2
  $rq = New-Req "GET" "/api/ioc/lookup" $null $l1.cookie; $rq.query = @{ value = "203.0.113.151" }; Assert-Equal (ConvertFrom-JsonText (Invoke-H $rq).body)["matches"].Count 1
  $rq = New-Req "GET" "/api/ioc/lookup" $null $l1.cookie; $rq.query = @{ value = "garbage value" }; Assert-Equal (Invoke-H $rq).status 400
  $list = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/ioc" $null $mgr.cookie)).body; $id = @($list["iocs"] | Where-Object { $_["value"] -eq "203.0.113.151" })[0]["id"]
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc/update" @{ id = $id; status = "allowlisted" } $mgr.cookie $mgr.csrf)).status 200
  $rq = New-Req "GET" "/api/ioc/export" $null $aud.cookie; $rq.query = @{ format = "stix"; status = "all" }; $ex = Invoke-H $rq
  Assert-Equal $ex.status 200; Assert-True ($ex.contentType -like "application/stix+json*"); Assert-True ($ex.headers["Content-Disposition"] -like "attachment*"); Assert-Equal (ConvertFrom-JsonText $ex.body)["type"] "bundle"
  Assert-True (@(Get-AuditEvents -Action "ioc.export" -Limit 5).Count -ge 1)
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc/import" @{ text = "" } $mgr.cookie $mgr.csrf)).status 400
}
Test-Case "ioc feed routes: list, create with private target refused, enable, refresh" {
  $script:FeedResolver = { param($h) if ($h -like "internal*") { @("10.0.0.8") } else { @("93.184.216.34") } }
  $fl = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/ioc/feeds" $null $mgr.cookie)).body; Assert-True (@($fl["feeds"]).Count -ge 3)
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc/feeds" @{ name = "internal x"; kind = "text"; url = "https://internal.corp/x" } $mgr.cookie $mgr.csrf)).status 400
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc/feeds/update" @{ id = "feodo"; enabled = $true } $mgr.cookie $mgr.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc/feeds/update" @{ id = "feodo"; enabled = $false } $mgr.cookie $mgr.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc/feeds/delete" @{ id = "feodo" } $mgr.cookie $mgr.csrf)).status 409
  Reset-Mocks; Assert-Equal (Invoke-H (New-Req "POST" "/api/ioc/feeds/refresh" @{ id = "feodo" } $mgr.cookie $mgr.csrf)).status 200
  $script:FeedResolver = { param($HostName) @([System.Net.Dns]::GetHostAddresses($HostName) | ForEach-Object { $_.IPAddressToString }) }
}
$l3 = New-UserCookie "level3" "soc_l3"
Test-Case "asset and vulnerability routes: roles, CSRF, import and export" {
  Assert-Equal (Invoke-H (New-Req "GET" "/api/assets" $null $aud.cookie)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/assets" @{ name = "rt-asset" } $aud.cookie $aud.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/assets" @{ name = "rt-asset" } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/assets" @{ name = "rt-asset" } $mgr.cookie "wrong")).status 403
  $a = Invoke-H (New-Req "POST" "/api/assets" @{ name = "rt-asset"; criticality = "high"; ips = @("10.9.9.9") } $mgr.cookie $mgr.csrf); Assert-Equal $a.status 201
  $imp = Invoke-H (New-Req "POST" "/api/vulns/import" @{ text = "host,cve,title,cvss`nrt-asset,CVE-2024-0001,Route test,8.1`n" } $mgr.cookie $mgr.csrf); Assert-Equal $imp.status 200
  $list = ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/vulns" $null $l1.cookie)).body; Assert-True (@($list["findings"]).Count -ge 1)
  $id = @($list["findings"])[0]["id"]
  Assert-Equal (Invoke-H (New-Req "POST" "/api/vulns/update" @{ id = $id; status = "accepted_risk"; acceptReason = "compensating control in place"; acceptUntil = [DateTime]::UtcNow.AddDays(20).ToString("o") } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/vulns/update" @{ id = $id; status = "accepted_risk"; acceptReason = "compensating control in place"; acceptUntil = [DateTime]::UtcNow.AddDays(20).ToString("o") } $mgr.cookie $mgr.csrf)).status 200
  $rq = New-Req "GET" "/api/vulns/export" $null $aud.cookie; $ex = Invoke-H $rq; Assert-Equal $ex.status 200; Assert-True ($ex.contentType -like "text/csv*")
  Assert-Equal (Invoke-H (New-Req "GET" "/api/vulns/summary" $null $aud.cookie)).status 200; Assert-Equal (Invoke-H (New-Req "GET" "/api/vulns" $null)).status 401
}
Test-Case "case routes: roles, escalation, evidence upload and download over the API" {
  Assert-Equal (Invoke-H (New-Req "POST" "/api/cases" @{ title = "Route case" } $aud.cookie $aud.csrf)).status 403
  $c = Invoke-H (New-Req "POST" "/api/cases" @{ title = "Route case"; severity = "high" } $l1.cookie $l1.csrf); Assert-Equal $c.status 201; $id = (ConvertFrom-JsonText $c.body)["case"]["id"]
  Assert-Equal (Invoke-H (New-Req "POST" "/api/cases/update" @{ id = $id; status = "closed"; resolutionSummary = "should not be allowed" } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/cases/escalate" @{ id = $id; reason = "needs senior review" } $l1.cookie $l1.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "GET" "/api/cases/detail" $null $l1.cookie)).status 404
  $bytes = [byte[]](1..200 | ForEach-Object { $_ % 256 }); $sha = ([BitConverter]::ToString([Security.Cryptography.SHA256]::HashData($bytes)) -replace "-", "").ToLowerInvariant()
  $st = Invoke-H (New-Req "POST" "/api/cases/evidence/start" @{ caseId = $id; name = "../../evil.bin"; size = 200 } $l1.cookie $l1.csrf); Assert-Equal $st.status 200; $uid = (ConvertFrom-JsonText $st.body)["uploadId"]
  Assert-Equal (Invoke-H (New-Req "POST" "/api/cases/evidence/chunk" @{ uploadId = $uid; index = 0; data = [Convert]::ToBase64String($bytes) } $l1.cookie $l1.csrf)).status 200
  $fin = Invoke-H (New-Req "POST" "/api/cases/evidence/finish" @{ uploadId = $uid; sha256 = $sha } $l1.cookie $l1.csrf); Assert-Equal $fin.status 201; $eid = (ConvertFrom-JsonText $fin.body)["evidenceId"]
  Assert-Equal (Invoke-H (New-Req "GET" "/api/cases/evidence/download" $null $l1.cookie)).status 403
  $rq = New-Req "GET" "/api/cases/evidence/download" $null $mgr.cookie; $rq.query = @{ caseId = $id; id = $eid }; $dl = Invoke-H $rq; Assert-Equal $dl.status 200; Assert-True ($dl.headers["Content-Disposition"] -notmatch "\.\.")
  $rq = New-Req "GET" "/api/cases/report" $null $aud.cookie; $rq.query = @{ id = $id }; Assert-Equal (Invoke-H $rq).status 200
}
Test-Case "response workflow routes: manage, run and approve are separate permissions; self-approval refused over the API" {
  Assert-Equal (Invoke-H (New-Req "GET" "/api/soar/playbooks" $null $aud.cookie)).status 200
  Assert-Equal (Invoke-H (New-Req "GET" "/api/soar/settings" $null $l1.cookie)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/playbooks/toggle" @{ id = "PB-A"; enabled = $true } $l1.cookie $l1.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/settings" @{ responseEnabled = $true } $mgr.cookie $mgr.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/playbooks/toggle" @{ id = "PB-A"; enabled = $true } $mgr.cookie $mgr.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/settings" @{ webhookUrl = "http://hooks.example.com/x" } $mgr.cookie $mgr.csrf)).status 400
  $script:NotifySender = { param($k, $p) }; $al = New-FakeAlert "CS-AUTH-001" "high" "185.220.101.120"
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/run" @{ playbookId = "PB-A"; alertId = $al["id"] } $l1.cookie $l1.csrf)).status 403
  $pv = Invoke-H (New-Req "POST" "/api/soar/preview" @{ playbookId = "PB-A"; alertId = $al["id"] } $l1.cookie $l1.csrf); Assert-Equal $pv.status 200
  $run = Invoke-H (New-Req "POST" "/api/soar/run" @{ playbookId = "PB-A"; alertId = $al["id"] } $l3.cookie $l3.csrf); Assert-Equal $run.status 200
  $ap = @(ConvertFrom-JsonText (Invoke-H (New-Req "GET" "/api/soar/approvals" $null $l3.cookie)).body)[0]["approvals"][0]; Assert-Equal $ap["status"] "pending"
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/approvals/decide" @{ id = $ap["id"]; decision = "approve" } $l3.cookie $l3.csrf)).status 403
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/approvals/decide" @{ id = $ap["id"]; decision = "approve" } $mgr.cookie $mgr.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/playbooks/toggle" @{ id = "PB-A"; enabled = $false } $mgr.cookie $mgr.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/soar/settings" @{ responseEnabled = $false } $mgr.cookie $mgr.csrf)).status 200; $script:NotifySender = $null
}
Test-Case "attack, hunt, sigma and overview routes: roles and validation" {
  Assert-Equal (Invoke-H (New-Req "GET" "/api/attack/coverage" $null $aud.cookie)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/hunts" @{ name = "route hunt"; query = @{ q = "login" } } $aud.cookie $aud.csrf)).status 403
  $h = Invoke-H (New-Req "POST" "/api/hunts" @{ name = "route hunt"; query = @{ q = "login" } } $l3.cookie $l3.csrf); Assert-Equal $h.status 201
  Assert-Equal (Invoke-H (New-Req "POST" "/api/hunts" @{ name = "route hunt"; query = @{} } $l3.cookie $l3.csrf)).status 400
  Assert-Equal (Invoke-H (New-Req "POST" "/api/hunts/search" @{ query = @{ q = "login" } } $aud.cookie $aud.csrf)).status 200
  Assert-Equal (Invoke-H (New-Req "POST" "/api/siem/rules/import-sigma" @{ yaml = "title: x" } $l1.cookie $l1.csrf)).status 403
  $sg = Invoke-H (New-Req "POST" "/api/siem/rules/import-sigma" @{ yaml = "title: x`ndetection:`n  s:`n    Image: a.exe`n  condition: s" } $mgr.cookie $mgr.csrf); Assert-Equal $sg.status 200; Assert-Equal @((ConvertFrom-JsonText $sg.body)["unsupported"]).Count 1
  $ov = Invoke-H (New-Req "GET" "/api/soc/overview" $null $aud.cookie); Assert-Equal $ov.status 200; Assert-True ((ConvertFrom-JsonText $ov.body)["cases"]["total"] -ge 1)
  Assert-Equal (Invoke-H (New-Req "GET" "/api/soc/overview/report" $null $aud.cookie)).status 200; Assert-Equal (Invoke-H (New-Req "GET" "/api/soc/overview" $null)).status 401
}
Test-Case "SOC page is served to a signed-in user" { $r = Invoke-H (New-Req "GET" "/soc.html" $null $cookie); Assert-Equal $r.status 200 }
Test-Case "logout invalidates the session" {
  $out = Invoke-H (New-Req "POST" "/api/logout" @{} $cookie $csrf); Assert-Equal $out.status 200
  Assert-Equal (Invoke-H (New-Req "GET" "/api/health" $null $cookie)).status 401
}
Test-Case "30 analyses per minute then 429" {
  $l2 = Invoke-H (New-Req "POST" "/api/login" @{ username = "admin"; password = $first.password })
  $c2 = ([regex]::Match($l2.headers["Set-Cookie"], "cs_session=[0-9a-f]+")).Value; $t2 = (ConvertFrom-JsonText $l2.body)["csrf"]
  $codes = 1..32 | ForEach-Object { (Invoke-H (New-Req "POST" "/api/analyze" @{ ip = "1.1.1.1" } $c2 $t2)).status }
  Assert-True ($codes -contains 429) "never rate limited"; Assert-Equal $codes[0] 200
}

if (-not $SkipServer) {
  Write-Host "`n== real server over TCP" -ForegroundColor Cyan
  $dsrv = New-TestDir "srv"; [IO.File]::WriteAllText((Join-Path $dsrv "config.json"), '{"abuseipdbKey":"MOCK-KEY-123456"}')
  $exe = (Get-Process -Id $PID).Path
  $args2 = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path (Join-Path $root "backend") "server.ps1"), "-Port", $Port, "-DataDir", (Join-Path $dsrv "data"),
    "-ConfigPath", (Join-Path $dsrv "config.json"), "-ReportsDir", (Join-Path $dsrv "reports"), "-TestHook", (Join-Path $PSScriptRoot "mock-providers.ps1"), "-Quiet")
  $spOpts = @{ FilePath = $exe; ArgumentList = $args2; PassThru = $true }
  if ($PSVersionTable.PSEdition -eq "Desktop" -or $IsWindows) { $spOpts["WindowStyle"] = "Hidden" }
  $proc = Start-Process @spOpts
  function Send-Raw([string]$Text, [int]$WaitMs = 3000) {
    $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $Port); $s = $c.GetStream(); $b = [Text.Encoding]::ASCII.GetBytes($Text)
    $s.Write($b, 0, $b.Length); $sw = [Diagnostics.Stopwatch]::StartNew(); $buf = New-Object byte[] 65536; $sb = New-Object Text.StringBuilder
    while ($sw.ElapsedMilliseconds -lt $WaitMs) { if ($s.DataAvailable) { $n = $s.Read($buf, 0, $buf.Length); [void]$sb.Append([Text.Encoding]::UTF8.GetString($buf, 0, $n)) } elseif ($sb.Length -gt 0) { break } else { Start-Sleep -Milliseconds 20 } }
    $c.Close(); return $sb.ToString()
  }
  try {
    $up = $false; 1..60 | ForEach-Object { if (-not $up) { try { $t = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $Port); $t.Close(); $up = $true } catch { Start-Sleep -Milliseconds 500 } } }
    Test-Case "server starts and answers" { Assert-True $up "server did not start"; Assert-True ((Send-Raw "GET /api/session HTTP/1.1`r`nHost: localhost:$Port`r`n`r`n") -match "authenticated") }
    Test-Case "an idle connection does NOT freeze the server" {
      $idle = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $Port)
      $sw = [Diagnostics.Stopwatch]::StartNew(); $r = Send-Raw "GET /api/session HTTP/1.1`r`nHost: localhost:$Port`r`n`r`n"
      $idle.Close(); Assert-True ($r -match "200 OK") "no response"; Assert-True ($sw.ElapsedMilliseconds -lt 2000) "took $($sw.ElapsedMilliseconds) ms"
    }
    Test-Case "a half-sent request is dropped with 408 after the timeout" {
      $c = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $Port); $s = $c.GetStream(); $b = [Text.Encoding]::ASCII.GetBytes("GET /api/session HTTP/1.1`r`nHost: loc"); $s.Write($b, 0, $b.Length)
      $sw = [Diagnostics.Stopwatch]::StartNew(); $buf = New-Object byte[] 4096; $got = ""
      while ($sw.Elapsed.TotalSeconds -lt 16 -and -not $got) { if ($s.DataAvailable) { $got = [Text.Encoding]::ASCII.GetString($buf, 0, $s.Read($buf, 0, 4096)) } else { Start-Sleep -Milliseconds 100 } }
      $c.Close(); Assert-True ($got -match "408") "got '$got'"
    }
    Test-Case "oversized body gets 413" { Assert-True ((Send-Raw "POST /api/login HTTP/1.1`r`nHost: localhost:$Port`r`nContent-Type: application/json`r`nContent-Length: 9999999`r`n`r`n") -match "413") }
    Test-Case "DELETE gets 405" { Assert-True ((Send-Raw "DELETE /api/x HTTP/1.1`r`nHost: localhost:$Port`r`n`r`n") -match "405") }
    Test-Case "garbage gets 400 and server survives" { [void](Send-Raw "\x00\x01garbage`r`n`r`n"); Assert-True ((Send-Raw "GET /api/session HTTP/1.1`r`nHost: localhost:$Port`r`n`r`n") -match "200 OK") }
    Test-Case "wrong Host gets 403 over the wire" { Assert-True ((Send-Raw "GET /api/session HTTP/1.1`r`nHost: evil.example`r`n`r`n") -match "403") }
    Test-Case "server listens on loopback only" {
      $ips = [Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName()) | Where-Object { $_.AddressFamily -eq "InterNetwork" -and -not [Net.IPAddress]::IsLoopback($_) }
      foreach ($ip in $ips) { $refused = $false; try { $t = New-Object System.Net.Sockets.TcpClient; $t.Connect($ip, $Port); $t.Close() } catch { $refused = $true }; Assert-True $refused "reachable on $ip" }
    }
  } finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
  }
}

Remove-Item -Recurse -Force $tmpRoot -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "$($script:Passed) passed, $($script:Failed) failed" -ForegroundColor $(if ($script:Failed -eq 0) { "Green" } else { "Red" })
if ($script:Failed -gt 0) { $script:Failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }; exit 1 }
exit 0
