# ==============================================================================
# 00-core.ps1  -  shared basics: paths, logging, errors, JSON helpers, ids
#
# Everything in backend/lib is dot-sourced by backend/server.ps1 in file-name
# order, so later files may use functions defined in earlier ones.
# Compatible with Windows PowerShell 5.1 and PowerShell 7+.
# ==============================================================================

$script:AppName    = "Cyber Suite"
$script:AppVersion = "2.0.0"
$script:StartedAt  = [DateTime]::UtcNow

# Values that must never appear in logs or error text (API key, password hash).
$script:Secrets = New-Object System.Collections.ArrayList

# ------------------------------------------------------------------ errors ----
# Handlers throw API errors with this helper. The router turns them into clean
# JSON responses; anything else becomes a generic 500 with an error id.
function New-ApiError {
  param([int]$Status, [string]$Code, [string]$Message, [hashtable]$Extra = @{})
  $ex = New-Object System.Exception($Message)
  $ex.Data["api"]    = $true
  $ex.Data["status"] = $Status
  $ex.Data["code"]   = $Code
  foreach ($key in $Extra.Keys) { $ex.Data["x_$key"] = $Extra[$key] }
  return $ex
}

# Compares two strings without stopping at the first difference.
function Test-ConstantTimeEqual([string]$A, [string]$B) {
  $x = [System.Text.Encoding]::UTF8.GetBytes($A); $y = [System.Text.Encoding]::UTF8.GetBytes($B)
  $diff = $x.Length -bxor $y.Length
  $n = [Math]::Max($x.Length, $y.Length)
  for ($i = 0; $i -lt $n; $i++) {
    $p = 0; $q = 0
    if ($i -lt $x.Length) { $p = $x[$i] }; if ($i -lt $y.Length) { $q = $y[$i] }
    $diff = $diff -bor ($p -bxor $q)
  }
  return ($diff -eq 0)
}

function Throw-ApiError {
  param([int]$Status, [string]$Code, [string]$Message, [hashtable]$Extra = @{})
  throw (New-ApiError -Status $Status -Code $Code -Message $Message -Extra $Extra)
}

# ----------------------------------------------------------------- logging ----
function Register-Secret([string]$Value) {
  if (-not [string]::IsNullOrWhiteSpace($Value) -and $Value.Length -ge 6 -and -not $script:Secrets.Contains($Value)) {
    [void]$script:Secrets.Add($Value)
  }
}

function Hide-Secrets([string]$Text) {
  if ([string]::IsNullOrEmpty($Text)) { return $Text }
  foreach ($secret in $script:Secrets) { $Text = $Text.Replace($secret, "[redacted]") }
  return $Text
}

function Write-Log {
  param([string]$Level = "INFO", [string]$Message)
  if ([string]::IsNullOrWhiteSpace($script:LogPath)) { return }
  try {
    $line = "{0}`t{1}`t{2}" -f ([DateTime]::UtcNow.ToString("o")), $Level, (Hide-Secrets ($Message -replace "[\r\n]+", " "))
    $dir = Split-Path -Parent $script:LogPath
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    if ((Test-Path -LiteralPath $script:LogPath) -and ((Get-Item -LiteralPath $script:LogPath).Length -gt 1048576)) {
      Move-Item -LiteralPath $script:LogPath -Destination ($script:LogPath + ".1") -Force
    }
    [System.IO.File]::AppendAllText($script:LogPath, $line + [Environment]::NewLine)
  } catch { }   # logging must never break the application
}

# ------------------------------------------------------------------- ids ------
function New-RandomBytes([int]$Count) {
  $bytes = New-Object byte[] $Count
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
  return ,$bytes
}

function New-RandomHex([int]$Bytes = 16) {
  return (([System.BitConverter]::ToString((New-RandomBytes $Bytes))) -replace "-", "").ToLowerInvariant()
}

function New-RandomInt([int]$MinInclusive, [int]$MaxExclusive) {
  $range = $MaxExclusive - $MinInclusive
  if ($range -le 0) { return $MinInclusive }
  $buffer = New-RandomBytes 4
  $value = [System.BitConverter]::ToUInt32($buffer, 0)
  return $MinInclusive + [int]($value % [uint32]$range)
}

function New-Id([string]$Prefix) { return "$Prefix-" + (New-RandomHex 5) }

function Get-NowIso { return [DateTime]::UtcNow.ToString("o") }

# Stored times are UTC. Anything written for a person to read (reports, exports) is shown in
# Nigerian time (WAT, UTC+1, no daylight saving) as "03 Dec 2026, 09:53 WAT". The offset can be
# changed with "utcOffsetHours" and "timezoneLabel" in config.json.
function Format-LocalTime($Value) {
  if ($null -eq $Value -or "$Value" -eq "") { return "n/a" }
  $d = [DateTime]::MinValue
  $ok = if ($Value -is [DateTime]) { $d = $Value; $true } else { [DateTime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d) }
  if (-not $ok) { return [string]$Value }
  $off = 1.0; $label = "WAT"
  if ($script:Config -is [System.Collections.IDictionary]) {
    $o = 0.0; if ($null -ne $script:Config["utcOffsetHours"] -and [double]::TryParse([string]$script:Config["utcOffsetHours"], [ref]$o) -and $o -ge -12 -and $o -le 14) { $off = $o }
    if ($script:Config["timezoneLabel"]) { $label = Clean-Text ([string]$script:Config["timezoneLabel"]) 12 }
  }
  return ($d.ToUniversalTime().AddHours($off).ToString("dd MMM yyyy, HH:mm", [Globalization.CultureInfo]::InvariantCulture) + " " + $label)
}

# -------------------------------------------------------------- JSON helpers --
# ConvertFrom-Json differs between Windows PowerShell and PowerShell 7 (objects
# vs hashtables, array unrolling). These helpers give both the same result:
# JSON objects -> hashtables, JSON arrays -> object[].
function ConvertTo-PlainData($Value) {
  if ($null -eq $Value) { return $null }
  if ($Value -is [DateTime]) { return $Value.ToUniversalTime().ToString("o") }
  if ($Value -is [string] -or $Value -is [bool] -or $Value -is [int] -or $Value -is [long] -or
      $Value -is [double] -or $Value -is [decimal]) { return $Value }
  if ($Value -is [System.Collections.IDictionary]) {
    $hash = @{}
    foreach ($key in @($Value.Keys)) { $hash[[string]$key] = ConvertTo-PlainData $Value[$key] }
    return $hash
  }
  if ($Value -is [System.Collections.IEnumerable]) {
    $list = New-Object System.Collections.ArrayList
    foreach ($item in $Value) { [void]$list.Add((ConvertTo-PlainData $item)) }
    return ,($list.ToArray())
  }
  if ($Value -is [System.Management.Automation.PSObject] -or $Value -is [System.Management.Automation.PSCustomObject]) {
    $hash = @{}
    foreach ($prop in $Value.PSObject.Properties) { $hash[$prop.Name] = ConvertTo-PlainData $prop.Value }
    return $hash
  }
  return $Value
}

function ConvertFrom-JsonText([string]$Json) {
  if ([string]::IsNullOrWhiteSpace($Json)) { return @{} }
  $parsed = $null
  if ($PSVersionTable.PSVersion.Major -ge 6) {
    $parsed = ConvertFrom-Json -InputObject $Json -AsHashtable -NoEnumerate
  } else {
    Add-Type -AssemblyName System.Web.Extensions -ErrorAction SilentlyContinue
    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 64
    $parsed = $serializer.DeserializeObject($Json)
  }
  $plain = ConvertTo-PlainData $parsed
  return ,$plain
}

function ConvertTo-JsonText($Value, [int]$Depth = 14) {
  if ($null -eq $Value) { return "null" }
  return (ConvertTo-Json -InputObject $Value -Depth $Depth -Compress)
}

# Safe nested read: Get-Prop $hash "a" "b" "c" -> $hash.a.b.c or $null.
function Get-Prop {
  param($Object)
  $current = $Object
  foreach ($name in $args) {
    if ($null -eq $current) { return $null }
    if ($current -is [System.Collections.IDictionary]) {
      if ($current.Contains($name)) { $current = $current[$name] } else { return $null }
    } else {
      $prop = $current.PSObject.Properties[$name]
      if ($null -eq $prop) { return $null }
      $current = $prop.Value
    }
  }
  return $current
}

function ConvertTo-Array($Value) {
  if ($null -eq $Value) { return ,@() }
  if ($Value -is [string]) { return ,@($Value) }
  if ($Value -is [System.Collections.IDictionary]) { return ,@($Value) }
  if ($Value -is [System.Collections.IEnumerable]) {
    $list = New-Object System.Collections.ArrayList
    foreach ($item in $Value) { [void]$list.Add($item) }
    return ,($list.ToArray())
  }
  return ,@($Value)
}

function Limit-Text([string]$Text, [int]$Max) {
  if ($null -eq $Text) { return $null }
  if ($Text.Length -le $Max) { return $Text }
  return $Text.Substring(0, $Max) + "..."
}

# Strip control characters from provider-supplied text before storing it.
function Clean-Text([string]$Text, [int]$Max = 400) {
  if ($null -eq $Text) { return $null }
  $clean = [regex]::Replace($Text, "[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "")
  return (Limit-Text $clean $Max)
}
