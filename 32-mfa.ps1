# ==============================================================================
# 32-mfa.ps1  -  time-based one-time passwords (RFC 6238) and recovery codes
#
# HMAC-SHA1, 6 digits, 30-second steps (what Google Authenticator, Microsoft
# Authenticator, Authy and FreeOTP expect). A code is accepted for the current step
# and one step either side (clock drift), and never twice: the last accepted step
# is stored per user, so a stolen, just-used code cannot be replayed.
#
# Limit: the shared secret is stored in config.json (owner-only permissions on Linux),
# not encrypted. Anyone who can read that file can also read the password hashes.
# ==============================================================================

$script:MfaPending = @{}
$script:Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

function ConvertTo-Base32([byte[]]$Bytes) {
  $sb = New-Object System.Text.StringBuilder; $buffer = 0; $bits = 0
  foreach ($b in $Bytes) {
    $buffer = ($buffer -shl 8) -bor $b; $bits += 8
    while ($bits -ge 5) { $bits -= 5; [void]$sb.Append($script:Base32Alphabet[($buffer -shr $bits) -band 31]); $buffer = $buffer -band ((1 -shl $bits) - 1) }
  }
  if ($bits -gt 0) { [void]$sb.Append($script:Base32Alphabet[($buffer -shl (5 - $bits)) -band 31]) }
  return $sb.ToString()
}

function ConvertFrom-Base32([string]$Text) {
  $clean = ($Text.ToUpperInvariant() -replace '[\s=-]', '')
  $out = New-Object System.Collections.ArrayList; $buffer = 0; $bits = 0
  foreach ($c in $clean.ToCharArray()) {
    $v = $script:Base32Alphabet.IndexOf($c); if ($v -lt 0) { throw "not base32" }
    $buffer = ($buffer -shl 5) -bor $v; $bits += 5
    if ($bits -ge 8) { $bits -= 8; [void]$out.Add([byte](($buffer -shr $bits) -band 255)); $buffer = $buffer -band ((1 -shl $bits) - 1) }
  }
  return ,([byte[]]$out.ToArray())
}

function Get-TotpCode([byte[]]$Key, [long]$Step, [int]$Digits = 6) {
  $counter = [BitConverter]::GetBytes([long]$Step); if ([BitConverter]::IsLittleEndian) { [array]::Reverse($counter) }
  $hmac = New-Object System.Security.Cryptography.HMACSHA1(,$Key)
  try { $h = $hmac.ComputeHash($counter) } finally { $hmac.Dispose() }
  $offset = $h[$h.Length - 1] -band 0x0F
  $bin = (([int]($h[$offset] -band 0x7F)) * 16777216) + ([int]$h[$offset + 1] * 65536) + ([int]$h[$offset + 2] * 256) + [int]$h[$offset + 3]
  return ([string]($bin % [Math]::Pow(10, $Digits))).PadLeft($Digits, "0")
}

function Get-TotpStep([DateTime]$At = [DateTime]::UtcNow) { return [long][Math]::Floor(([DateTimeOffset]$At).ToUnixTimeSeconds() / 30) }

# Returns the accepted step (> 0) or 0. $LastStep blocks replays.
function Test-TotpCode([string]$SecretB32, [string]$Code, [long]$LastStep = 0, [DateTime]$At = [DateTime]::UtcNow) {
  $c = ($Code -replace '\s', '')
  if ($c -notmatch '^\d{6}$') { return 0 }
  try { $key = ConvertFrom-Base32 $SecretB32 } catch { return 0 }
  $now = Get-TotpStep $At
  foreach ($d in @(0, -1, 1)) {
    $step = $now + $d
    if ($step -le $LastStep) { continue }
    if ((Get-TotpCode $key $step) -eq $c) { return $step }
  }
  return 0
}

function New-RecoveryCodes([int]$Count = 8) {
  $alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; $codes = @()
  for ($i = 0; $i -lt $Count; $i++) {
    $chars = for ($j = 0; $j -lt 10; $j++) { $alphabet[(New-RandomInt 0 $alphabet.Length)] }
    $t = -join $chars; $codes += ($t.Substring(0, 5) + "-" + $t.Substring(5))
  }
  return ,$codes
}

function ConvertTo-RecoveryHash([string]$Code) { return (Get-Sha256Hex (($Code.ToUpperInvariant() -replace '[\s-]', ''))) }

# --------------------------------------------------------------- enrolment -----
function Start-MfaEnrollment($Session) {
  $u = Find-UserById $Session.userId
  if (-not $u) { Throw-ApiError 400 "no_account" "This session is not linked to an account." }
  if ($u["mfa"]["enabled"] -eq $true) { Throw-ApiError 409 "mfa_enabled" "Two-factor authentication is already on. Turn it off first to enrol a new device." }
  $secret = ConvertTo-Base32 (New-RandomBytes 20)
  $u["mfa"]["pending"] = $secret; Save-Config; Register-Secret $secret
  $label = [Uri]::EscapeDataString("Cyber Suite:" + [string]$u["username"])
  Write-Audit -Action "mfa.enroll.start" -Resource ([string]$u["username"]) -Severity "notice"
  return @{ secret = $secret; uri = "otpauth://totp/${label}?secret=$secret&issuer=Cyber%20Suite&algorithm=SHA1&digits=6&period=30" }
}

function Confirm-MfaEnrollment($Session, [string]$Code) {
  $u = Find-UserById $Session.userId
  if (-not $u -or -not $u["mfa"]["pending"]) { Throw-ApiError 400 "no_enrollment" "Start enrolment first." }
  $step = Test-TotpCode ([string]$u["mfa"]["pending"]) $Code 0
  if ($step -eq 0) { Write-Audit -Action "mfa.enroll.confirm" -Resource ([string]$u["username"]) -Result "failure" -Severity "warning"; Throw-ApiError 400 "bad_code" "That code is not correct. Check your phone's clock and try the newest code." }
  $codes = New-RecoveryCodes 8
  $u["mfa"] = @{ enabled = $true; secret = [string]$u["mfa"]["pending"]; pending = $null; lastStep = $step; recovery = @($codes | ForEach-Object { ConvertTo-RecoveryHash $_ }) }
  Save-Config
  Write-Audit -Action "mfa.enable" -Resource ([string]$u["username"]) -Severity "notice"
  return @{ enabled = $true; recoveryCodes = $codes }     # shown once; only hashes are kept
}

function Disable-Mfa($Session, [string]$Password) {
  $u = Find-UserById $Session.userId
  if (-not $u) { Throw-ApiError 400 "no_account" "This session is not linked to an account." }
  $keys = Get-LoginKeys ([string]$u["username"]) ([string]$Session.ip); Assert-LoginNotLocked $keys
  if (-not (Test-PasswordHash $Password ([string]$u["passwordHash"]))) { [void](Register-LoginFailure $keys); Write-Audit -Action "mfa.disable" -Resource ([string]$u["username"]) -Result "failure" -Severity "warning"; Throw-ApiError 400 "bad_credentials" "The password is not correct." }
  $u["mfa"] = @{ enabled = $false; secret = $null; pending = $null; lastStep = 0; recovery = @() }
  Save-Config
  Write-Audit -Action "mfa.disable" -Resource ([string]$u["username"]) -Severity "warning"
}

# --------------------------------------------------------- second login step -----
function Complete-MfaLogin([string]$Token, [string]$Code, [string]$SourceIp = "local", [string]$UserAgent = "") {
  $p = $script:MfaPending[$Token]
  if (-not $p -or [DateTime]::UtcNow -gt $p.expires) { $script:MfaPending.Remove($Token); Throw-ApiError 401 "mfa_expired" "The sign-in expired. Start again." }
  $u = Find-UserById $p.userId
  if (-not $u -or $u["disabled"]) { $script:MfaPending.Remove($Token); Throw-ApiError 401 "mfa_expired" "The sign-in expired. Start again." }
  $keys = Get-LoginKeys ([string]$u["username"]) $SourceIp
  Assert-LoginNotLocked $keys
  $m = $u["mfa"]; $ok = $false; $how = "totp"
  $step = Test-TotpCode ([string]$m["secret"]) $Code ([long]$m["lastStep"])
  if ($step -gt 0) { $m["lastStep"] = $step; $ok = $true }
  elseif ($Code -match '^[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}$') {
    $h = ConvertTo-RecoveryHash $Code
    $left = New-Object System.Collections.ArrayList; foreach ($r in (ConvertTo-Array $m["recovery"])) { if ([string]$r -ne $h) { [void]$left.Add($r) } else { $ok = $true; $how = "recovery code" } }
    if ($ok) { $m["recovery"] = $left.ToArray() }
  }
  if (-not $ok) {
    $p.tries++; [void](Register-LoginFailure $keys)
    if ($p.tries -ge 5) { $script:MfaPending.Remove($Token) }
    Write-Audit -Action "auth.login.mfa" -Resource ([string]$u["username"]) -User ([string]$u["username"]) -SourceIp $SourceIp -Result "failure" -Severity "warning" -Detail "wrong code"
    Throw-ApiError 401 "bad_code" "That code is not correct."
  }
  $script:MfaPending.Remove($Token); Clear-LoginFailures $keys
  if ($how -eq "recovery code") { Write-Audit -Action "mfa.recovery.used" -Resource ([string]$u["username"]) -User ([string]$u["username"]) -SourceIp $SourceIp -Severity "warning" -Detail "$(@($m['recovery']).Count) recovery codes left" }
  return (Complete-Login $u $SourceIp $UserAgent)
}
