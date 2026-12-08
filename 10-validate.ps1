# ==============================================================================
# 10-validate.ps1  -  input validation: IP addresses, scan profiles, counts
# ==============================================================================

$script:Ipv4Regex = '^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$'

# Returns the canonical IP string, or $null if the text is not an IP address.
# IPv4 is matched strictly (no leading zeros, no short forms like "1.2.3").
function ConvertTo-CanonicalIp([string]$Text) {
  if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
  $value = $Text.Trim()
  if ($value.Length -gt 64) { return $null }
  if ($value.StartsWith("[") -and $value.EndsWith("]")) { $value = $value.Substring(1, $value.Length - 2) }
  $zone = $value.IndexOf("%")
  if ($zone -ge 0) { $value = $value.Substring(0, $zone) }

  if ($value -match $script:Ipv4Regex) { return $value }

  if ($value.Contains(":") -and $value -match '^[0-9A-Fa-f:\.]+$') {
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($value, [ref]$parsed) -and
        $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
      if ($parsed.IsIPv4MappedToIPv6) {
        return $parsed.MapToIPv4().ToString()
      }
      return $parsed.ToString().ToLowerInvariant()
    }
  }
  return $null
}

function Get-IpFamily([string]$Ip) {
  if ($Ip -match $script:Ipv4Regex) { return 4 }
  return 6
}

# IPv4 helpers use plain [long] arithmetic (no bit shifts) so results are identical
# in Windows PowerShell 5.1 and PowerShell 7.
function ConvertTo-IPv4Number([string]$Ip) {
  $o = $Ip.Split(".")
  return ([long]$o[0] * 16777216) + ([long]$o[1] * 65536) + ([long]$o[2] * 256) + [long]$o[3]
}

function Test-InCidr4([long]$Value, [string]$Cidr) {
  $parts = $Cidr.Split("/")
  $block = [long][Math]::Pow(2, 32 - [int]$parts[1])
  $base = ConvertTo-IPv4Number $parts[0]
  return ([Math]::Floor($Value / $block) -eq [Math]::Floor($base / $block))
}

$script:Reserved4 = @(
  "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12",
  "192.0.0.0/24","192.0.2.0/24","192.88.99.0/24","192.168.0.0/16","198.18.0.0/15",
  "198.51.100.0/24","203.0.113.0/24","224.0.0.0/4","240.0.0.0/4"
)

# Only publicly routable addresses are looked up (private/reserved ranges are
# meaningless to threat-intel providers and must never be sent to them).
function Test-PublicIp([string]$Ip) {
  $canonical = ConvertTo-CanonicalIp $Ip
  if ($null -eq $canonical) { return $false }
  if ((Get-IpFamily $canonical) -eq 4) {
    $number = ConvertTo-IPv4Number $canonical
    foreach ($cidr in $script:Reserved4) { if (Test-InCidr4 $number $cidr) { return $false } }
    return $true
  }
  $addr = [System.Net.IPAddress]::Parse($canonical)
  $b = $addr.GetAddressBytes()
  # Global unicast is 2000::/3
  if (($b[0] -band 0xE0) -ne 0x20) { return $false }
  # 2001:db8::/32 documentation, 2001::/23 special, 2002::/16 6to4, 3fff::/20 documentation
  if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0d -and $b[3] -eq 0xb8) { return $false }
  if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -lt 0x02) { return $false }
  if ($b[0] -eq 0x20 -and $b[1] -eq 0x02) { return $false }
  if ($b[0] -eq 0x3f -and $b[1] -eq 0xff -and ($b[2] -band 0xF0) -eq 0x00) { return $false }
  return $true
}

function Assert-PublicIp([string]$Text) {
  $canonical = ConvertTo-CanonicalIp $Text
  if ($null -eq $canonical) {
    Throw-ApiError 400 "invalid_ip" "That is not a valid IPv4 or IPv6 address."
  }
  if (-not (Test-PublicIp $canonical)) {
    Throw-ApiError 400 "non_public_ip" "That address is private or reserved, so public threat-intel providers have no data on it."
  }
  return $canonical
}

$script:ScanProfiles = @("quick", "standard", "deep")
function Assert-ScanProfile([string]$Profile) {
  $value = if ([string]::IsNullOrWhiteSpace($Profile)) { "standard" } else { $Profile.Trim().ToLowerInvariant() }
  if ($script:ScanProfiles -notcontains $value) {
    Throw-ApiError 400 "invalid_profile" "Profile must be one of: quick, standard, deep."
  }
  return $value
}

function Assert-Count($Value, [int]$Min = 1, [int]$Max = 10, [int]$Default = 1) {
  if ($null -eq $Value -or "$Value" -eq "") { return $Default }
  $n = 0
  if (-not [int]::TryParse("$Value", [ref]$n)) { Throw-ApiError 400 "invalid_count" "Count must be a whole number." }
  if ($n -lt $Min -or $n -gt $Max) { Throw-ApiError 400 "invalid_count" "Count must be between $Min and $Max." }
  return $n
}

# Report / investigation ids: letters, digits and dashes only (used in file names).
function Assert-SafeId([string]$Id) {
  if ([string]::IsNullOrWhiteSpace($Id) -or $Id -notmatch '^[A-Za-z0-9\-]{3,40}$') {
    Throw-ApiError 400 "invalid_id" "Invalid identifier."
  }
  return $Id
}
