# ==============================================================================
# 30-auth.ps1  -  configuration, password hashing, server-side sessions, CSRF
#
# The browser never holds credentials. It posts a password once to /api/login;
# the server verifies a PBKDF2 hash and hands back a random session id in an
# HttpOnly, SameSite=Strict cookie. Every API route checks that session.
# ==============================================================================

$script:ConfigPath   = $null
$script:Config       = @{}
$script:Sessions     = @{}
$script:SessionAbsoluteHours = 8
$script:SessionIdleMinutes   = 60
$script:LoginLockSeconds = 60
$script:Pbkdf2Iterations = 600000      # OWASP guidance for PBKDF2-HMAC-SHA256; older hashes are upgraded at next login
$script:LoginFailures = 0              # legacy variables kept so old scripts do not break; lockout state is $script:LoginState
$script:LoginLockedUntil = [DateTime]::MinValue

# ------------------------------------------------------------------ hashing ---
function New-Pbkdf2Bytes([string]$Password, [byte[]]$Salt, [int]$Iterations, [string]$Algo) {
  $pwBytes = [System.Text.Encoding]::UTF8.GetBytes($Password)
  $kdf = $null
  try {
    if ($Algo -eq "sha256") {
      $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($pwBytes, $Salt, $Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    } else {
      $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $Salt, $Iterations)
    }
    return ,($kdf.GetBytes(32))
  } finally { if ($kdf) { $kdf.Dispose() } }
}

function Test-BytesEqual([byte[]]$A, [byte[]]$B) {
  if ($A.Length -ne $B.Length) { return $false }
  $diff = 0
  for ($i = 0; $i -lt $A.Length; $i++) { $diff = $diff -bor ($A[$i] -bxor $B[$i]) }
  return ($diff -eq 0)
}

function ConvertFrom-HexString([string]$Hex) {
  $bytes = New-Object byte[] ($Hex.Length / 2)
  for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16) }
  return ,$bytes
}

function New-PasswordHash([string]$Password) {
  $salt = New-RandomBytes 16
  $algo = "sha256"
  $hash = New-Pbkdf2Bytes $Password $salt $script:Pbkdf2Iterations "sha256"   # no silent fallback to a weaker hash: fail loudly
  $saltHex = ([BitConverter]::ToString($salt) -replace "-", "").ToLowerInvariant()
  $hashHex = ([BitConverter]::ToString($hash) -replace "-", "").ToLowerInvariant()
  return "pbkdf2-$algo`$$($script:Pbkdf2Iterations)`$$saltHex`$$hashHex"
}

function Test-PasswordHash([string]$Password, [string]$Stored) {
  try {
    $parts = $Stored.Split('$')
    if ($parts.Count -ne 4) { return $false }
    $algo = $parts[0].Replace("pbkdf2-", "")
    $expected = ConvertFrom-HexString $parts[3]
    $actual = New-Pbkdf2Bytes $Password (ConvertFrom-HexString $parts[2]) ([int]$parts[1]) $algo
    return (Test-BytesEqual $actual $expected)
  } catch { return $false }
}


# True when a stored hash uses fewer iterations than today's setting, or the old SHA-1 variant.
function Test-PasswordNeedsRehash([string]$Stored) {
  $parts = $Stored.Split('$')
  if ($parts.Count -ne 4) { return $true }
  return ($parts[0] -ne "pbkdf2-sha256" -or [int]$parts[1] -lt $script:Pbkdf2Iterations)
}

# -------------------------------------------------------------------- config --
# config.json holds settings, API keys and the user accounts (hashes, MFA secrets).
# It is written with owner-only permissions on Linux and is never served or logged.
function Set-PrivateMode([string]$Path) {
  try {
    if ($PSVersionTable.PSVersion.Major -ge 7 -and -not $IsWindows) {
      [System.IO.File]::SetUnixFileMode($Path, [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite)
    }
  } catch { }
}

function Save-Config {
  Write-FileAtomic $script:ConfigPath (ConvertTo-JsonText $script:Config 8)
  Set-PrivateMode $script:ConfigPath
  $script:ConfigStamp = Get-ConfigStamp
}

$script:ConfigStamp = [DateTime]::MinValue
function Get-ConfigStamp {
  try { return (Get-Item -LiteralPath $script:ConfigPath -ErrorAction Stop).LastWriteTimeUtc } catch { return [DateTime]::MinValue }
}

# ------------------------------------------------------------------ accounts --
function Get-Users {
  $u = $script:Config["users"]
  if ($null -eq $u) { return ,@() }
  return ,(ConvertTo-Array $u)
}
function Find-UserByName([string]$Name) {
  if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
  foreach ($u in (Get-Users)) { if ([string]$u["username"] -ieq $Name.Trim()) { return $u } }
  return $null
}
function Find-UserById([string]$Id) {
  if ([string]::IsNullOrWhiteSpace($Id)) { return $null }
  foreach ($u in (Get-Users)) { if ([string]$u["id"] -eq $Id) { return $u } }
  return $null
}
function New-UserRecord([string]$Username, [string]$Hash, [string]$Role, [bool]$MustChange = $false) {
  return @{ id = (New-Id "USR"); username = $Username; role = $Role; passwordHash = $Hash; disabled = $false; mustChange = $MustChange
            createdAt = (Get-NowIso); lastLoginAt = $null; lastLoginIp = $null
            mfa = @{ enabled = $false; secret = $null; pending = $null; lastStep = 0; recovery = @() }
            reset = $null }
}
function Save-Users($List) { $script:Config["users"] = @($List); Save-Config }

function Register-UserSecrets {
  foreach ($u in (Get-Users)) {
    Register-Secret ([string]$u["passwordHash"])
    $m = $u["mfa"]; if ($m -is [System.Collections.IDictionary]) { Register-Secret ([string]$m["secret"]); Register-Secret ([string]$m["pending"]) }
  }
}

# Older config.json files (and set-password.ps1) hold ONE account in "auth". That becomes a
# user, a Super Administrator, and the "auth" block is removed. Returns $true if anything changed.
function Convert-LegacyAuth {
  $a = $script:Config["auth"]
  if (-not ($a -is [System.Collections.IDictionary] -and $a["passwordHash"])) { return $false }
  $name = [string]$a["username"]; if ([string]::IsNullOrWhiteSpace($name)) { $name = "admin" }
  $u = Find-UserByName $name
  if ($u) { $u["passwordHash"] = [string]$a["passwordHash"]; $u["mustChange"] = $false }
  else { $list = New-Object System.Collections.ArrayList; foreach ($x in (Get-Users)) { [void]$list.Add($x) }; [void]$list.Add((New-UserRecord $name ([string]$a["passwordHash"]) "super_admin")); $script:Config["users"] = $list.ToArray() }
  $script:Config.Remove("auth")
  return $true
}

# config.json can be changed behind the server's back (set-password.bat, hand edits).
# Re-read it when its timestamp changed so a reset password works WITHOUT a restart,
# and so saving the API key can never write a stale password hash back.
function Sync-ConfigFromDisk {
  if ([string]::IsNullOrWhiteSpace($script:ConfigPath)) { return }
  $stamp = Get-ConfigStamp
  if ($stamp -eq $script:ConfigStamp) { return }
  try {
    $fresh = ConvertFrom-JsonText ([System.IO.File]::ReadAllText($script:ConfigPath))
    $hasAccounts = ($fresh -is [System.Collections.IDictionary]) -and ((@(ConvertTo-Array $fresh["users"]).Count -gt 0) -or ($fresh["auth"] -is [System.Collections.IDictionary] -and $fresh["auth"]["passwordHash"]))
    if ($hasAccounts) {
      $script:Config = $fresh
      $migrated = Convert-LegacyAuth
      Register-UserSecrets
      $key = [string]$fresh["abuseipdbKey"]
      if ($key -and $key -notlike "PASTE_*") { Register-Secret $key }
      Reset-LoginState
      Write-Log "INFO" "config.json changed on disk; reloaded"
      Write-Audit -Action "config.reload" -Resource "config.json" -Severity "notice" -User "system" -Detail "configuration file changed outside the application"
      if ($migrated) { Save-Config; return }
    }
    $script:ConfigStamp = $stamp
  } catch { Write-Log "WARN" "config.json could not be re-read: $($_.Exception.Message)" }
}

# Loads config.json. On first run (no account yet) the browser asks the user to
# choose a username and password (Complete-Setup); nothing is generated or printed.
function Initialize-Config([string]$Path) {
  $script:ConfigPath = $Path
  $script:Config = @{}
  Reset-LoginState
  if (Test-Path -LiteralPath $Path) {
    try { $script:Config = ConvertFrom-JsonText ([System.IO.File]::ReadAllText($Path)) }
    catch { throw "config.json is not valid JSON. Fix or delete it (a backup is not touched)." }
  }
  if ($script:Config -isnot [System.Collections.IDictionary]) { $script:Config = @{} }
  if (Convert-LegacyAuth) { Save-Config }

  $key = [string]$script:Config["abuseipdbKey"]
  if ($key -and $key -notlike "PASTE_*") { Register-Secret $key }
  $envKey = Get-SecretFromEnv "CYBERSUITE_ABUSEIPDB_KEY"
  if ($envKey) { Register-Secret $envKey }
  Register-UserSecrets
  $needsSetup = Test-SetupRequired
  $script:ConfigStamp = Get-ConfigStamp
  return @{ firstRun = $needsSetup; setupRequired = $needsSetup; users = (Get-Users).Count }
}

function Test-SetupRequired { return ((Get-Users).Count -eq 0) }

$script:MinPasswordLength = 10
$script:WeakPasswords = @("password", "password1", "password12", "password123", "passw0rd123", "1234567890", "12345678910", "0123456789", "qwertyuiop", "qwerty12345",
  "1q2w3e4r5t", "iloveyou123", "admin12345", "administrator", "letmein1234", "welcome1234", "cybersuite", "cybersuite1", "changeme123", "abcdefghij")

# Shared by setup, change-password, admin-created accounts and password reset.
function Assert-NewCredentials([string]$Username, [string]$Password) {
  if ($Username -notmatch '^[A-Za-z0-9._-]{3,40}$') { Throw-ApiError 400 "invalid_username" "Username must be 3 to 40 characters: letters, digits, dot, dash or underscore." }
  if ($Password.Length -lt $script:MinPasswordLength) { Throw-ApiError 400 "weak_password" "Password must be at least $($script:MinPasswordLength) characters." }
  if ($Password.Length -gt 200) { Throw-ApiError 400 "weak_password" "Password is too long (200 characters maximum)." }
  $low = $Password.ToLowerInvariant()
  if ($low -eq $Username.ToLowerInvariant() -or $script:WeakPasswords -contains $low -or ($Password.ToCharArray() | Select-Object -Unique).Count -le 2) {
    Throw-ApiError 400 "weak_password" "That password is too easy to guess. Use a longer phrase or mix of words and characters."
  }
}

function Assert-AbuseKeyFormat([string]$Key) {
  if ($Key -and $Key -notmatch '^[A-Za-z0-9_\-]{20,200}$') { Throw-ApiError 400 "invalid_key" "That does not look like an AbuseIPDB API key (20 to 200 letters and digits)." }
}

# First-run account creation: the first account is the Super Administrator. Only works while NO account exists.
function Complete-Setup([string]$Username, [string]$Password, [string]$AbuseKey, [string]$SourceIp = "local", [string]$UserAgent = "") {
  Sync-ConfigFromDisk
  if (-not (Test-SetupRequired)) { Throw-ApiError 409 "already_configured" "An account already exists. Sign in instead." }
  $Username = $Username.Trim()
  Assert-NewCredentials $Username $Password
  Assert-AbuseKeyFormat $AbuseKey
  $user = New-UserRecord $Username (New-PasswordHash $Password) "super_admin"
  $script:Config["users"] = @($user)
  if ($AbuseKey) { $script:Config["abuseipdbKey"] = $AbuseKey.Trim(); Register-Secret $AbuseKey.Trim() }
  Save-Config
  Register-UserSecrets
  Write-Log "INFO" "first-run account created for '$Username'"
  Write-Audit -Action "user.create" -Resource $Username -Severity "notice" -User $Username -SourceIp $SourceIp -Detail "first-run Super Administrator"
  $user["lastLoginAt"] = Get-NowIso; $user["lastLoginIp"] = $SourceIp; Save-Config
  return (New-Session $Username $user $SourceIp $UserAgent)
}

# Change the password from inside the app. Needs the current password; ends the user's OTHER sessions.
function Set-Password($Session, [string]$Current, [string]$New) {
  Sync-ConfigFromDisk
  $user = Find-UserById $Session.userId
  if (-not $user) { $user = Find-UserByName $Session.username }
  if (-not $user) { Throw-ApiError 400 "bad_credentials" "The current password is not correct." }
  $keys = Get-LoginKeys ([string]$user["username"]) ([string]$Session.ip)
  Assert-LoginNotLocked $keys
  if (-not (Test-PasswordHash $Current ([string]$user["passwordHash"]))) {
    [void](Register-LoginFailure $keys)
    Write-Audit -Action "auth.password.change" -Resource ([string]$user["username"]) -Result "failure" -Severity "warning" -Detail "wrong current password"
    Throw-ApiError 400 "bad_credentials" "The current password is not correct."
  }
  Clear-LoginFailures $keys
  if ($New -ceq $Current) { Throw-ApiError 400 "weak_password" "The new password must be different from the current one." }
  Assert-NewCredentials ([string]$user["username"]) $New
  $user["passwordHash"] = New-PasswordHash $New; $user["mustChange"] = $false
  Save-Config
  Register-UserSecrets
  foreach ($token in @($script:Sessions.Keys)) { if ($token -ne $Session.token -and $script:Sessions[$token].userId -eq $user["id"]) { $script:Sessions.Remove($token) } }
  $Session.mustChange = $false
  Write-Log "INFO" "password changed; other sessions of that user ended"
  Write-Audit -Action "auth.password.change" -Resource ([string]$user["username"]) -Severity "notice" -Detail "other sessions ended"
}

# Provider credentials: an environment variable wins over config.json, so a key can be
# supplied by Docker/systemd secrets without ever touching a file.
# CYBERSUITE_ABUSEIPDB_KEY_FILE points at a file holding the key (Docker/Kubernetes secrets mount one).
function Get-SecretFromEnv([string]$Name) {
  $v = [Environment]::GetEnvironmentVariable($Name)
  if (-not [string]::IsNullOrWhiteSpace($v)) { return $v.Trim() }
  $file = [Environment]::GetEnvironmentVariable($Name + "_FILE")
  if ($file -and (Test-Path -LiteralPath $file -PathType Leaf)) { try { return ([System.IO.File]::ReadAllText($file)).Trim() } catch { return $null } }
  return $null
}

function Get-AbuseKey {
  $key = Get-SecretFromEnv "CYBERSUITE_ABUSEIPDB_KEY"
  if ([string]::IsNullOrWhiteSpace($key)) { $key = [string]$script:Config["abuseipdbKey"] }
  if ([string]::IsNullOrWhiteSpace($key) -or $key -like "PASTE_*") { return $null }
  return $key.Trim()
}

function Set-AbuseKey([string]$Key) {
  Sync-ConfigFromDisk
  $script:Config["abuseipdbKey"] = $Key
  Register-Secret $Key
  Save-Config
  Write-Audit -Action "config.apikey.change" -Resource "abuseipdb" -Severity "notice" -Detail "provider key updated (value not logged)"
}

# ------------------------------------------------------------------ throttling --
# Lockout is keyed by (account + source address) and by source address alone, NOT by account only,
# so someone guessing from elsewhere cannot lock the real owner out. 5 failures for one
# account from one address lock that pair; 25 from one address lock the address. Locks
# double on each further failure up to 15 minutes. Counters fade after 15 quiet minutes.
$script:LoginState = @{}
$script:RateState = @{}
function Reset-LoginState { $script:LoginState = @{} }
function Reset-RateState { $script:RateState = @{} }

function Get-LoginKeys([string]$Username, [string]$Ip) {
  if ([string]::IsNullOrWhiteSpace($Ip)) { $Ip = "local" }
  $n = ([string]$Username).Trim().ToLowerInvariant()
  return @{ pair = "pair|$n|$Ip"; ip = "ip|$Ip"; acct = "acct|$n" }
}

function Assert-LoginNotLocked($Keys) {
  $now = [DateTime]::UtcNow
  foreach ($k in @($Keys.pair, $Keys.ip)) {
    $st = $script:LoginState[$k]
    if ($st -and $now -lt $st.until) {
      $wait = [int][Math]::Ceiling(($st.until - $now).TotalSeconds)
      Throw-ApiError 429 "login_locked" "Too many failed attempts. Try again in $wait seconds." @{ retryAfter = $wait }
    }
  }
}

function Step-FailureCounter([string]$Key, [int]$Max, [bool]$CanLock) {
  $now = [DateTime]::UtcNow
  $st = $script:LoginState[$Key]
  if (-not $st -or ((($now - $st.last).TotalMinutes -gt 15) -and $now -ge $st.until)) { $st = @{ count = 0; last = $now; until = [DateTime]::MinValue } }
  $st.count++; $st.last = $now
  if ($CanLock -and $st.count -ge $Max) {
    $lock = [Math]::Min(900, $script:LoginLockSeconds * [Math]::Pow(2, $st.count - $Max))
    $st.until = $now.AddSeconds($lock)
  }
  $script:LoginState[$Key] = $st
  return $st
}

# Returns how many attempts remain for this account+address before a lock.
function Register-LoginFailure($Keys) {
  $pair = Step-FailureCounter $Keys.pair 5 $true
  [void](Step-FailureCounter $Keys.ip 25 $true)
  $acct = Step-FailureCounter $Keys.acct 0 $false
  if ($acct.count -gt 0 -and ($acct.count % 20) -eq 0) {
    Write-Audit -Action "auth.bruteforce.suspected" -Resource ($Keys.acct -replace '^acct\|', '') -Result "failure" -Severity "high" -Detail "$($acct.count) failed sign-ins for this account across addresses in the recent window"
  }
  return [Math]::Max(0, 5 - $pair.count)
}

function Clear-LoginFailures($Keys) { $script:LoginState.Remove($Keys.pair) }

# Allow at most $Max expensive calls per user per minute. $Bucket keeps separate counters
# (e.g. the live port check must not be starved by ordinary lookups). Counters belong to the
# USER, so signing out and in again does not reset them.
function Assert-RateLimit($Session, [int]$Max = 30, [string]$Bucket = "calls") {
  $now = [DateTime]::UtcNow
  $who = if ($Session.userId) { $Session.userId } else { $Session.username }
  $key = "$who|$Bucket"
  $kept = New-Object System.Collections.ArrayList
  if ($script:RateState.ContainsKey($key)) { foreach ($t in $script:RateState[$key]) { if (($now - $t).TotalSeconds -lt 60) { [void]$kept.Add($t) } } }
  if ($kept.Count -ge $Max) {
    $script:RateState[$key] = $kept
    Throw-ApiError 429 "rate_limited" "Too many requests. Please wait a moment." @{ retryAfter = 30 }
  }
  [void]$kept.Add($now)
  $script:RateState[$key] = $kept
}

# Per-source-address request budget, applied to every request before authentication.
$script:IpBudget = @{}
function Assert-IpBudget([string]$Ip, [int]$PerMinute = 600) {
  if ([string]::IsNullOrWhiteSpace($Ip)) { return }
  $now = [DateTime]::UtcNow
  $b = $script:IpBudget[$Ip]
  if (-not $b -or ($now - $b.start).TotalSeconds -ge 60) { $b = @{ start = $now; n = 0 }; $script:IpBudget[$Ip] = $b }
  $b.n++
  if ($b.n -gt $PerMinute) { Throw-ApiError 429 "rate_limited" "Too many requests from this address. Slow down." @{ retryAfter = 30 } }
  if ($script:IpBudget.Count -gt 5000) { $script:IpBudget = @{} }
}

# ------------------------------------------------------------------ sessions --
function Remove-ExpiredSessions {
  $now = [DateTime]::UtcNow
  foreach ($token in @($script:Sessions.Keys)) {
    $s = $script:Sessions[$token]
    if (($now - $s.created).TotalHours -ge $script:SessionAbsoluteHours -or
        ($now - $s.last).TotalMinutes -ge $script:SessionIdleMinutes) {
      $script:Sessions.Remove($token)
    }
  }
}

function Get-CookieValue([string]$CookieHeader, [string]$Name) {
  if ([string]::IsNullOrEmpty($CookieHeader)) { return $null }
  foreach ($part in $CookieHeader.Split(";")) {
    $kv = $part.Trim().Split("=", 2)
    if ($kv.Count -eq 2 -and $kv[0] -eq $Name) { return $kv[1] }
  }
  return $null
}

$script:CookieName = "cs_session"
function Get-Session($Request) {
  Remove-ExpiredSessions
  $token = Get-CookieValue $Request.headers["cookie"] $script:CookieName
  if ([string]::IsNullOrEmpty($token) -and $script:CookieName -ne "cs_session") { $token = Get-CookieValue $Request.headers["cookie"] "cs_session" }
  if ([string]::IsNullOrEmpty($token) -or -not $script:Sessions.ContainsKey($token)) { return $null }
  $session = $script:Sessions[$token]
  if ($session.userId) {
    $u = Find-UserById $session.userId
    if (-not $u -or $u["disabled"]) { $script:Sessions.Remove($token); return $null }
    $session.role = [string]$u["role"]; $session.username = [string]$u["username"]; $session.mustChange = [bool]$u["mustChange"]
  }
  $session.last = [DateTime]::UtcNow
  return $session
}

function New-Session([string]$Username, $User = $null, [string]$Ip = "", [string]$UserAgent = "") {
  if (-not $User) { $User = Find-UserByName $Username }
  $token = New-RandomHex 32
  $session = @{ token = $token; id = (New-RandomHex 6); csrf = (New-RandomHex 16); username = $Username
                userId = $(if ($User) { [string]$User["id"] } else { $null })
                role = $(if ($User) { [string]$User["role"] } else { "auditor" })    # an unknown user gets the least-privileged role
                mustChange = $(if ($User) { [bool]$User["mustChange"] } else { $false })
                ip = $Ip; userAgent = (Limit-Text (Clean-Text $UserAgent 200) 160)
                created = [DateTime]::UtcNow; last = [DateTime]::UtcNow }
  $script:Sessions[$token] = $session
  return $session
}

function Remove-Session($Request) {
  $token = Get-CookieValue $Request.headers["cookie"] $script:CookieName
  if ($token -and $script:Sessions.ContainsKey($token)) { $script:Sessions.Remove($token) }
}

function Remove-UserSessions([string]$UserId, [string]$ExceptToken = "") {
  $n = 0
  foreach ($t in @($script:Sessions.Keys)) { if ($script:Sessions[$t].userId -eq $UserId -and $t -ne $ExceptToken) { $script:Sessions.Remove($t); $n++ } }
  return $n
}

$script:DummyHash = $null
function Get-DummyHash { if (-not $script:DummyHash) { $script:DummyHash = New-PasswordHash ("dummy-" + (New-RandomHex 8)) }; return $script:DummyHash }

function Complete-Login($User, [string]$Ip, [string]$UserAgent) {
  $User["lastLoginAt"] = Get-NowIso; $User["lastLoginIp"] = $Ip
  Save-Config
  $s = New-Session ([string]$User["username"]) $User $Ip $UserAgent
  Write-Log "INFO" "login ok"
  Write-Audit -Action "auth.login" -Resource ([string]$User["username"]) -User ([string]$User["username"]) -SourceIp $Ip -Detail "session $($s.id)"
  return $s
}

# Password step of sign-in. Returns a session, OR @{ mfaRequired; mfaToken } when the account has MFA.
function Invoke-Login([string]$Username, [string]$Password, [string]$SourceIp = "local", [string]$UserAgent = "") {
  Sync-ConfigFromDisk
  if (Test-SetupRequired) { Throw-ApiError 409 "setup_required" "No account exists yet. Create your username and password first." }
  $keys = Get-LoginKeys $Username $SourceIp
  try { Assert-LoginNotLocked $keys }
  catch { Write-Audit -Action "auth.login" -Resource $Username.Trim() -User $Username.Trim() -SourceIp $SourceIp -Result "locked" -Severity "warning" -Detail "attempt while locked"; throw }
  $user = Find-UserByName $Username
  $hash = if ($user) { [string]$user["passwordHash"] } else { Get-DummyHash }     # same work either way: no timing hint about which names exist
  $okPass = Test-PasswordHash ([string]$Password) $hash
  if (-not ($user -and $okPass -and -not $user["disabled"])) {
    $left = Register-LoginFailure $keys
    $why = if (-not $user) { "unknown account" } elseif ($user["disabled"] -and $okPass) { "account disabled" } else { "wrong password" }
    Write-Log "WARN" "failed login attempt ($why)"
    Write-Audit -Action "auth.login" -Resource $Username.Trim() -User $Username.Trim() -SourceIp $SourceIp -Result "failure" -Severity "warning" -Detail $why
    $hint = if ($left -gt 0) { " ($left attempt(s) left before a temporary lock)." } else { " Login is now locked for a while." }
    Throw-ApiError 401 "bad_credentials" ("Incorrect username or password." + $hint)
  }
  Clear-LoginFailures $keys
  if (Test-PasswordNeedsRehash ([string]$user["passwordHash"])) { $user["passwordHash"] = New-PasswordHash ([string]$Password); Save-Config; Register-UserSecrets }
  $mfa = $user["mfa"]
  if ($mfa -is [System.Collections.IDictionary] -and $mfa["enabled"] -eq $true) {
    $token = New-RandomHex 24
    $script:MfaPending[$token] = @{ userId = [string]$user["id"]; ip = $SourceIp; ua = $UserAgent; expires = [DateTime]::UtcNow.AddMinutes(5); tries = 0 }
    Write-Audit -Action "auth.login.password_ok" -Resource ([string]$user["username"]) -User ([string]$user["username"]) -SourceIp $SourceIp -Detail "second factor required"
    return @{ mfaRequired = $true; mfaToken = $token; username = [string]$user["username"] }
  }
  return (Complete-Login $user $SourceIp $UserAgent)
}
