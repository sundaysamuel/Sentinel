# ==============================================================================
# 20-store.ps1  -  durable JSON state with atomic writes, backup and recovery
#
# State lives in memory and is written to data/state.json after every change:
#   1. write data/state.json.tmp   2. replace state.json (previous kept as .bak)
# A crash mid-write therefore never leaves a half-written state.json. If the
# file is unreadable at startup it is moved to data/corrupt/ and the .bak is
# restored, so the server always starts.
# ==============================================================================

$script:SchemaVersion   = 2
$script:MaxInvestigations = 2000     # kept in memory/state.json; older records move to data/archive/, they are never discarded
$script:State           = $null
$script:StatePath       = $null
$script:DataDir         = $null

function New-EmptyState {
  return @{
    schemaVersion  = $script:SchemaVersion
    createdAt      = (Get-NowIso)
    updatedAt      = (Get-NowIso)
    investigations = @()
    legacyNote     = $null
  }
}

function Write-FileAtomic([string]$Path, [string]$Text) {
  $tmp = "$Path.tmp"
  $utf8 = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($tmp, $Text, $utf8)
  if (Test-Path -LiteralPath $Path) {
    try {
      [System.IO.File]::Replace($tmp, $Path, "$Path.bak")
    } catch {
      Copy-Item -LiteralPath $Path -Destination "$Path.bak" -Force
      Move-Item -LiteralPath $tmp -Destination $Path -Force
    }
  } else {
    Move-Item -LiteralPath $tmp -Destination $Path -Force
  }
}

function Read-StateFile([string]$Path) {
  $text = [System.IO.File]::ReadAllText($Path)
  $data = ConvertFrom-JsonText $text
  if ($data -isnot [System.Collections.IDictionary]) { throw "state file is not a JSON object" }
  return $data
}

# Bring any older/damaged shape up to the current schema without losing data.
function ConvertTo-CurrentState($Data) {
  $state = New-EmptyState
  $version = 1
  if ($Data.Contains("schemaVersion")) { $version = [int]$Data["schemaVersion"] }
  if ($Data.Contains("createdAt") -and $Data["createdAt"]) { $state["createdAt"] = [string]$Data["createdAt"] }

  if ($version -ge 2) {
    $state["investigations"] = ConvertTo-Array $Data["investigations"]
    return $state
  }

  # v1 (Codex-era) layout: scanHistory / reputationHistory / generatedIPs ... kept
  # as flagged legacy records so nothing the user created is silently dropped.
  $legacy = New-Object System.Collections.ArrayList
  foreach ($key in @("reputationHistory", "scanHistory", "history", "timeline")) {
    if ($Data.Contains($key)) {
      foreach ($item in (ConvertTo-Array $Data[$key])) {
        if ($item -is [System.Collections.IDictionary]) {
          $ip = ConvertTo-CanonicalIp ([string]$item["ip"])
          if ($null -eq $ip) { $ip = ConvertTo-CanonicalIp ([string]$item["target"]) }
          if ($null -eq $ip) { continue }
          $type = if ($key -eq "scanHistory") { "exposure" } else { "reputation" }
          [void]$legacy.Add(@{
            id = (New-Id "INV"); type = $type; ip = $ip; legacy = $true
            createdAt = $(if ($item["createdAt"]) { [string]$item["createdAt"] } elseif ($item["timestamp"]) { [string]$item["timestamp"] } else { (Get-NowIso) })
            severity = "unknown"; score = $null; confidence = "none"; priority = "legacy"
            result = @{ note = "Imported from an earlier version; provider evidence was not preserved." }
          })
        }
      }
    }
  }
  $state["investigations"] = $legacy.ToArray()
  if ($legacy.Count -gt 0) { $state["legacyNote"] = "$($legacy.Count) records imported from schema v1." }
  return $state
}

function Initialize-Store([string]$DataDir) {
  $script:DataDir   = $DataDir
  $script:StatePath = Join-Path $DataDir "state.json"
  foreach ($sub in @("", "backups", "corrupt", "logs")) {
    $p = if ($sub) { Join-Path $DataDir $sub } else { $DataDir }
    if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Force -Path $p | Out-Null }
  }

  $loaded = $null
  if (Test-Path -LiteralPath $script:StatePath) {
    try { $loaded = Read-StateFile $script:StatePath }
    catch {
      $stamp = [DateTime]::UtcNow.ToString("yyyyMMdd-HHmmss")
      $quarantine = Join-Path (Join-Path $DataDir "corrupt") "state-$stamp.json"
      Move-Item -LiteralPath $script:StatePath -Destination $quarantine -Force
      Write-Log "WARN" "state.json unreadable; moved to $quarantine"
      $bak = "$($script:StatePath).bak"
      if (Test-Path -LiteralPath $bak) {
        try { $loaded = Read-StateFile $bak; Write-Log "WARN" "restored state from state.json.bak" } catch { $loaded = $null }
      }
    }
  }
  if ($null -eq $loaded) { $script:State = New-EmptyState } else { $script:State = ConvertTo-CurrentState $loaded }
  Save-State
}

function Save-State {
  $script:State["updatedAt"] = Get-NowIso
  Write-FileAtomic $script:StatePath (ConvertTo-JsonText $script:State 16)
}

# Records pushed out of the working set are appended to a monthly archive file, not deleted.
function Add-ToArchive($Record) {
  try {
    $dir = Join-Path $script:DataDir "archive"
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $file = Join-Path $dir ("investigations-" + [DateTime]::UtcNow.ToString("yyyyMM") + ".jsonl")
    [System.IO.File]::AppendAllText($file, (ConvertTo-JsonText $Record 16) + [Environment]::NewLine)
    Write-Log "INFO" "investigation $($Record['id']) moved to the archive (working set is $($script:MaxInvestigations))"
  } catch { Write-Log "ERROR" "archiving an investigation failed: $($_.Exception.Message)" }
}

function Get-State { return $script:State }

function Add-Investigation([hashtable]$Record) {
  $list = New-Object System.Collections.ArrayList
  [void]$list.Add($Record)
  foreach ($item in (ConvertTo-Array $script:State["investigations"])) { [void]$list.Add($item) }
  while ($list.Count -gt $script:MaxInvestigations) {
    $old = $list[$list.Count - 1]; $list.RemoveAt($list.Count - 1)
    Add-ToArchive $old
  }
  $script:State["investigations"] = $list.ToArray()
  Save-State
}

function Get-Investigations { return ,(ConvertTo-Array $script:State["investigations"]) }

function Find-Investigation([string]$Id) {
  foreach ($item in (Get-Investigations)) { if ($item["id"] -eq $Id) { return $item } }
  return $null
}

# Reset: a timestamped copy of the current state is kept first, so even a
# deliberate "clear everything" is recoverable. Keeps the 10 newest backups.
function Reset-State {
  $stamp = [DateTime]::UtcNow.ToString("yyyyMMdd-HHmmss")
  $backup = Join-Path (Join-Path $script:DataDir "backups") "state-$stamp.json"
  if (Test-Path -LiteralPath $script:StatePath) { Copy-Item -LiteralPath $script:StatePath -Destination $backup -Force }
  $old = Get-ChildItem -LiteralPath (Join-Path $script:DataDir "backups") -Filter "state-*.json" | Sort-Object Name -Descending | Select-Object -Skip 10
  foreach ($file in $old) { Remove-Item -LiteralPath $file.FullName -Force }
  $script:State = New-EmptyState
  Save-State
  return (Split-Path -Leaf $backup)
}
