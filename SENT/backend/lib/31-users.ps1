# ==============================================================================
# 31-users.ps1  -  account administration, password reset tokens, session management
#
# Rules enforced here (not only in the UI):
#   * only a Super Administrator can create, change or disable a Super Administrator
#   * the last enabled Super Administrator can never be demoted, disabled or locked out
#   * disabling a user, changing a role or resetting a password ends that user's sessions
#   * temporary passwords and reset tokens are shown once and stored only as hashes
# ==============================================================================

function New-TemporaryPassword {
  $alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
  $chars = for ($i = 0; $i -lt 16; $i++) { $alphabet[(New-RandomInt 0 $alphabet.Length)] }
  return (-join $chars)
}

function Get-UserView($U) {
  $m = $U["mfa"]
  return @{ id = $U["id"]; username = $U["username"]; role = $U["role"]; roleLabel = $script:Roles[[string]$U["role"]].label
            disabled = [bool]$U["disabled"]; mustChange = [bool]$U["mustChange"]; mfaEnabled = [bool]($m -is [System.Collections.IDictionary] -and $m["enabled"] -eq $true)
            createdAt = $U["createdAt"]; lastLoginAt = $U["lastLoginAt"]; lastLoginIp = $U["lastLoginIp"] }
}

function Get-UserViews { return ,@((Get-Users) | ForEach-Object { Get-UserView $_ }) }

function Test-LastSuperAdmin($Target) {
  if ($Target["role"] -ne "super_admin" -or $Target["disabled"]) { return $false }
  $others = @((Get-Users) | Where-Object { $_["role"] -eq "super_admin" -and -not $_["disabled"] -and $_["id"] -ne $Target["id"] })
  return ($others.Count -eq 0)
}

function Assert-CanManageRole($Actor, [string]$Role) {
  if ($Role -eq "super_admin" -and $Actor.role -ne "super_admin") { Write-Audit -Action "authz.denied" -Resource "manage super_admin" -Result "denied" -Severity "warning"; Throw-ApiError 403 "forbidden" "Only a Super Administrator can manage Super Administrator accounts." }
}

function New-UserAccount($Actor, [string]$Username, [string]$Role) {
  Sync-ConfigFromDisk
  $Username = $Username.Trim(); [void](Assert-ValidRole $Role); Assert-CanManageRole $Actor $Role
  if ($Username -notmatch '^[A-Za-z0-9._-]{3,40}$') { Throw-ApiError 400 "invalid_username" "Username must be 3 to 40 characters: letters, digits, dot, dash or underscore." }
  if (Find-UserByName $Username) { Throw-ApiError 409 "user_exists" "That username is already taken." }
  $temp = New-TemporaryPassword
  $u = New-UserRecord $Username (New-PasswordHash $temp) $Role $true
  $list = New-Object System.Collections.ArrayList; foreach ($x in (Get-Users)) { [void]$list.Add($x) }; [void]$list.Add($u)
  Save-Users $list.ToArray(); Register-UserSecrets
  Write-Audit -Action "user.create" -Resource $Username -Severity "notice" -Detail "role $Role; must change password at first sign-in"
  return @{ user = (Get-UserView $u); temporaryPassword = $temp }
}

function Update-UserAccount($Actor, [string]$UserId, $Role, $Disabled) {
  $u = Find-UserById $UserId
  if (-not $u) { Throw-ApiError 404 "not_found" "No such user." }
  Assert-CanManageRole $Actor ([string]$u["role"])
  $changes = @()
  if ($null -ne $Role -and [string]$Role -ne [string]$u["role"]) {
    [void](Assert-ValidRole ([string]$Role)); Assert-CanManageRole $Actor ([string]$Role)
    if (Test-LastSuperAdmin $u) { Throw-ApiError 409 "last_super_admin" "This is the last Super Administrator. Make another one first." }
    $changes += "role $($u['role']) -> $Role"; $u["role"] = [string]$Role
  }
  if ($null -ne $Disabled -and [bool]$Disabled -ne [bool]$u["disabled"]) {
    if ([bool]$Disabled) {
      if ($u["id"] -eq $Actor.userId) { Throw-ApiError 409 "self_disable" "You cannot disable your own account." }
      if (Test-LastSuperAdmin $u) { Throw-ApiError 409 "last_super_admin" "This is the last Super Administrator. Make another one first." }
    }
    $changes += $(if ([bool]$Disabled) { "disabled" } else { "enabled" }); $u["disabled"] = [bool]$Disabled
  }
  if ($changes.Count -eq 0) { return (Get-UserView $u) }
  Save-Config
  $ended = Remove-UserSessions ([string]$u["id"]);
  Write-Audit -Action $(if ($changes -match "role") { "user.role.change" } else { "user.update" }) -Resource ([string]$u["username"]) -Severity "warning" -Detail (($changes -join "; ") + "; $ended session(s) ended")
  return (Get-UserView $u)
}

# Admin-issued, single-use, 60-minute reset token. The admin passes it to the user out of band.
function New-PasswordResetToken($Actor, [string]$UserId) {
  $u = Find-UserById $UserId
  if (-not $u) { Throw-ApiError 404 "not_found" "No such user." }
  Assert-CanManageRole $Actor ([string]$u["role"])
  $token = New-RandomHex 20
  $u["reset"] = @{ hash = (Get-Sha256Hex $token); expires = [DateTime]::UtcNow.AddMinutes(60).ToString("o") }
  Save-Config
  Write-Audit -Action "user.reset.issue" -Resource ([string]$u["username"]) -Severity "warning" -Detail "valid for 60 minutes"
  return @{ token = $token; expiresInMinutes = 60; username = [string]$u["username"] }
}

function Complete-PasswordReset([string]$Username, [string]$Token, [string]$NewPassword, [string]$SourceIp = "local") {
  Sync-ConfigFromDisk
  $keys = Get-LoginKeys $Username $SourceIp; Assert-LoginNotLocked $keys
  $u = Find-UserByName $Username
  $good = $false
  if ($u -and $u["reset"] -is [System.Collections.IDictionary]) {
    $exp = [DateTime]::Parse([string]$u["reset"]["expires"], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
    $good = ([DateTime]::UtcNow -lt $exp.ToUniversalTime()) -and (Test-BytesEqual ([Text.Encoding]::UTF8.GetBytes((Get-Sha256Hex $Token))) ([Text.Encoding]::UTF8.GetBytes([string]$u["reset"]["hash"])))
  }
  if (-not $good) {
    [void](Register-LoginFailure $keys)
    Write-Audit -Action "user.reset.use" -Resource $Username -User $Username -SourceIp $SourceIp -Result "failure" -Severity "warning" -Detail "invalid or expired token"
    Throw-ApiError 400 "bad_reset" "That reset token is not valid or has expired."
  }
  Assert-NewCredentials ([string]$u["username"]) $NewPassword
  $u["passwordHash"] = New-PasswordHash $NewPassword; $u["mustChange"] = $false; $u["reset"] = $null
  Save-Config; Register-UserSecrets; Clear-LoginFailures $keys
  $ended = Remove-UserSessions ([string]$u["id"])
  Write-Audit -Action "user.reset.use" -Resource ([string]$u["username"]) -User ([string]$u["username"]) -SourceIp $SourceIp -Severity "notice" -Detail "password reset; $ended session(s) ended"
}

function Reset-UserMfa($Actor, [string]$UserId) {
  $u = Find-UserById $UserId
  if (-not $u) { Throw-ApiError 404 "not_found" "No such user." }
  Assert-CanManageRole $Actor ([string]$u["role"])
  $u["mfa"] = @{ enabled = $false; secret = $null; pending = $null; lastStep = 0; recovery = @() }
  Save-Config
  [void](Remove-UserSessions ([string]$u["id"]))
  Write-Audit -Action "mfa.reset" -Resource ([string]$u["username"]) -Severity "warning" -Detail "reset by an administrator"
}

# ---------------------------------------------------------------- sessions -----
function Get-SessionViews([string]$UserId, [string]$CurrentToken) {
  $rows = foreach ($t in @($script:Sessions.Keys)) {
    $s = $script:Sessions[$t]
    if ($s.userId -ne $UserId) { continue }
    @{ id = $s.id; ip = $s.ip; userAgent = $s.userAgent; created = $s.created.ToString("o"); lastSeen = $s.last.ToString("o"); current = ($t -eq $CurrentToken) }
  }
  return ,@($rows | Sort-Object { $_.created } -Descending)
}

function Revoke-SessionById($Session, [string]$SessionId) {
  foreach ($t in @($script:Sessions.Keys)) {
    $s = $script:Sessions[$t]
    if ($s.id -eq $SessionId) {
      if ($s.userId -ne $Session.userId) { Throw-ApiError 404 "not_found" "No such session." }   # another user's session looks like a missing one
      $script:Sessions.Remove($t)
      Write-Audit -Action "auth.session.revoke" -Resource $SessionId -Severity "notice"
      return $true
    }
  }
  Throw-ApiError 404 "not_found" "No such session."
}
