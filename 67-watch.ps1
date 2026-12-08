# ==============================================================================
# 67-watch.ps1  -  Nigeria Threat Watch: new threats and vulnerabilities, with alerts
#
# Collects, on a timer while the server runs:
#   cisakev   CISA "Known Exploited Vulnerabilities" (new CVEs attackers are using now; world-wide)
#   ransomlive  ransomware leak-site victims located in Nigeria (ransomware.live)
#   ngnews    Nigerian cyber-security news (ngCERT / NCC-CSIRT coverage, Nigeria + cyber searches)
#   ioc       malicious IPs from the live feeds that are located in Nigeria
# Everything becomes an "item"; items never seen before raise an unread alert (the bell).
#
# Honest limits, repeated in the UI:
#   * Sector (bank / school / ...) is INFERRED from names and wording, not verified.
#   * Leak-site victims are claims by criminals, not confirmed breaches.
#   * No public feed lists every attack on Nigerian organisations; this shows what is public.
# ==============================================================================

$script:WatchPath = $null
$script:Watch = $null
$script:WatchEnabled = $false
$script:WatchIntervalMin = 30
$script:WatchMaxItems = 400
$script:WatchNext = [DateTime]::MaxValue
$script:WatchStepIndex = -1       # -1 = idle, otherwise the step that runs next
$script:WatchRunning = $false
$script:WatchSteps = @("kev", "victims", "news", "ioc")

$script:ProviderLabels["cisakev"] = "CISA exploited vulnerabilities"
$script:ProviderLabels["ransomlive"] = "ransomware.live (Nigeria)"
$script:ProviderLabels["ngnews"] = "Nigerian cyber news"

$script:SectorLabels = @{ banking = "Banking and finance"; education = "Education"; government = "Government"; telecom = "Telecoms"
  health = "Health"; energy = "Energy and oil"; other = "Other or unknown" }

$script:NewsFeeds = @(
  @{ name = "techeconomy.ng (ngCERT)"; url = "https://techeconomy.ng/tag/ngcert/feed/" },
  @{ name = "techeconomy.ng (NCC-CSIRT)"; url = "https://techeconomy.ng/tag/ncc-csirt/feed/" },
  @{ name = "Google News (Nigeria cyber incidents)"; url = "https://news.google.com/rss/search?q=Nigeria+%28cyberattack+OR+ransomware+OR+%22data+breach%22+OR+hackers+OR+ngCERT%29+%28bank+OR+university+OR+government+OR+telecom%29&hl=en-NG&gl=NG&ceid=NG:en" }
)

# ------------------------------------------------------------------ storage ---
function New-EmptyWatch { return @{ version = 1; items = @(); sources = @{}; lastRun = $null } }

function Initialize-Watch([string]$DataDir, $Config = $null) {
  $script:WatchPath = Join-Path $DataDir "watch.json"
  $script:Watch = New-EmptyWatch
  if (Test-Path -LiteralPath $script:WatchPath) {
    try {
      $d = ConvertFrom-JsonText ([System.IO.File]::ReadAllText($script:WatchPath))
      if ($d -is [System.Collections.IDictionary]) {
        $script:Watch["items"] = ConvertTo-Array $d["items"]
        if ($d["sources"] -is [System.Collections.IDictionary]) { $script:Watch["sources"] = $d["sources"] }
        $script:Watch["lastRun"] = $d["lastRun"]
      }
    } catch { Write-Log "WARN" "watch.json unreadable; starting empty: $($_.Exception.Message)" }
  }
  $w = $null
  if ($Config -is [System.Collections.IDictionary]) { $w = $Config["watch"] }
  if ($w -is [System.Collections.IDictionary]) {
    if ($w["intervalMinutes"]) { $script:WatchIntervalMin = [Math]::Max(5, [Math]::Min(720, [int]$w["intervalMinutes"])) }
  }
}

function Save-Watch {
  if (-not $script:WatchPath) { return }
  try { Write-FileAtomic $script:WatchPath (ConvertTo-JsonText $script:Watch 10) }
  catch { Write-Log "WARN" "could not save watch.json: $($_.Exception.Message)" }
}

# ------------------------------------------------------------ text helpers ----
function ConvertTo-IsoDate($Value) {
  if ($null -eq $Value -or "$Value" -eq "") { return $null }
  $d = [DateTime]::MinValue
  $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
  if ([DateTime]::TryParse("$Value", [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { return $d.ToUniversalTime().ToString("o") }
  return $null
}

function Get-ShortHash([string]$Text) {
  $sha = [System.Security.Cryptography.SHA1]::Create()
  try { return (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text)) | Select-Object -First 7 | ForEach-Object { $_.ToString("x2") }) -join "") }
  finally { $sha.Dispose() }
}

function ConvertFrom-HtmlText([string]$Html, [int]$Max = 400) {
  if ([string]::IsNullOrWhiteSpace($Html)) { return "" }
  $t = [regex]::Replace($Html, '(?is)<script.*?</script>|<style.*?</style>', ' ')
  $t = [regex]::Replace($t, '<[^>]+>', ' ')
  $t = [System.Net.WebUtility]::HtmlDecode($t)
  $t = ($t -replace '\s+', ' ').Trim()
  return (Clean-Text $t $Max)
}

function Get-SafeLink([string]$Url) {
  if ($Url -match '^https?://[^\s<>"]{4,500}$') { return $Url }
  return $null
}

# Sector is a GUESS from words in a name or headline. The UI says so.
function Get-SectorGuess([string]$Text) {
  $t = " " + ([string]$Text).ToLowerInvariant() + " "
  $rules = @(
    @("banking",    'bank|microfinance|fintech|financ|insurance|payment|pension|capital|mortgage|\bpos\b|nibss|interswitch|flutterwave|paystack|opay|moniepoint|\bcbn\b|\batm\b'),
    @("education",  'universit|polytechnic|college|school|academy|institute|\bjamb\b|\bwaec\b|student|campus|education'),
    @("telecom",    'telecom|\bncc\b|\bmtn\b|airtel|\bglo\b|9mobile|etisalat|broadband|\bisp\b|starlink'),
    @("health",     'hospital|clinic|health|pharma|medical|\bnhis\b|laborator'),
    @("energy",     'nnpc|petroleum|\boil\b|\bgas\b|energy|electricity|power plant|\bdisco\b|\btcn\b|nlng'),
    @("government", 'ministry|federal|government|\bstate\b|agency|commission|council|senate|assembly|police|army|military|customs|immigration|\bnitda\b|\bfirs\b|\bcac\b|\binec\b|presidency|governor|local government')
  )
  foreach ($r in $rules) { if ($t -match $r[1]) { return $r[0] } }
  return "other"
}

# Names must match the bundled state outlines (web/vendor/world/nigeria-states.geojson).
# Words that are also ordinary words or other countries (Niger, Delta, Edo, Imo, Ondo, Rivers) only count with "State" or a city.
$script:StateRules = @(
  @("Abia", 'abia|umuahia'), @("Adamawa", 'adamawa|\byola\b'), @("Akwa Ibom", 'akwa ibom|\buyo\b'), @("Anambra", 'anambra|\bawka\b|onitsha|nnewi'),
  @("Bauchi", 'bauchi'), @("Bayelsa", 'bayelsa|yenagoa'), @("Benue", 'benue|makurdi'), @("Borno", 'borno|maiduguri'),
  @("Cross River", 'cross river|calabar'), @("Delta", 'delta state|\basaba\b|\bwarri\b'), @("Ebonyi", 'ebonyi|abakaliki'), @("Edo", 'edo state|benin city'),
  @("Ekiti", 'ekiti|ado-ekiti'), @("Enugu", 'enugu'), @("FCT (Abuja)", 'abuja|\bfct\b|federal capital territory'), @("Gombe", 'gombe'),
  @("Imo", 'imo state|owerri'), @("Jigawa", 'jigawa|\bdutse\b'), @("Kaduna", 'kaduna|\bzaria\b'), @("Kano", '\bkano\b'), @("Katsina", 'katsina'),
  @("Kebbi", 'kebbi'), @("Kogi", 'kogi|lokoja'), @("Kwara", 'kwara|ilorin'), @("Lagos", 'lagos|\bikeja\b|\blekki\b|ikorodu|victoria island'),
  @("Nasarawa", 'nasarawa|nassarawa|\blafia\b'), @("Niger", 'niger state|\bminna\b'), @("Ogun", '\bogun\b|abeokuta'), @("Ondo", 'ondo state|\bakure\b'),
  @("Osun", '\bosun\b|osogbo|ile-ife'), @("Oyo", '\boyo\b|ibadan'), @("Plateau", 'plateau|\bjos\b'), @("Rivers", 'rivers state|port harcourt'),
  @("Sokoto", 'sokoto'), @("Taraba", 'taraba|jalingo'), @("Yobe", '\byobe\b|damaturu'), @("Zamfara", 'zamfara|gusau')
)

# The state a text is about, or $null. Inferred from place names only; two different states named = ambiguous = $null.
function Get-StateGuess([string]$Text) {
  $t = ([string]$Text).ToLowerInvariant()
  $found = @()
  foreach ($r in $script:StateRules) { if ($t -match $r[1]) { $found += $r[0] } }
  if ($found.Count -eq 1) { return $found[0] }
  return $null
}

function Get-NewsSeverity([string]$Text) {
  $t = ([string]$Text).ToLowerInvariant()
  if ($t -match 'ransomware|data breach|breached|hacked|zero-day|actively exploited|leak|stolen|attack|ddos|compromis') { return "high" }
  return "medium"
}

function Test-CyberText([string]$Text) {
  return ([string]$Text -match '(?i)cyber|ransomware|malware|breach|hack|vulnerab|phishing|ddos|fraud|scam|data leak|threat|advisory|csirt|\bcert\b|ngcert|security|exploit|botnet|spyware|trojan')
}

function Test-NigeriaText([string]$Text) {
  return ([string]$Text -match '(?i)nigeria|lagos|abuja|\bncc\b|nitda|ngcert|\bcbn\b|naira|nibss|\bnimc\b|\bfirs\b|port harcourt|kano|ibadan')
}

# ------------------------------------------------------------------- sources --
function ConvertFrom-RssText([string]$Text) {
  $settings = New-Object System.Xml.XmlReaderSettings
  $settings.DtdProcessing = [System.Xml.DtdProcessing]::Ignore   # no DTDs: blocks entity-expansion tricks
  $settings.XmlResolver = $null
  $settings.MaxCharactersFromEntities = 1024
  $sr = New-Object System.IO.StringReader($Text)
  $xr = [System.Xml.XmlReader]::Create($sr, $settings)
  $doc = New-Object System.Xml.XmlDocument
  $doc.XmlResolver = $null
  try { $doc.Load($xr) } finally { $xr.Close(); $sr.Dispose() }
  $out = New-Object System.Collections.ArrayList
  $nodes = @($doc.SelectNodes("//*[local-name()='item' or local-name()='entry']"))
  foreach ($n in $nodes) {
    $get = { param($name) $x = $n.SelectSingleNode("*[local-name()='$name']"); if ($x) { $x.InnerText } else { $null } }
    $link = & $get "link"
    if (-not $link) { $ln = $n.SelectSingleNode("*[local-name()='link']/@href"); if ($ln) { $link = $ln.Value } }
    $date = (& $get "pubDate"); if (-not $date) { $date = (& $get "published") }; if (-not $date) { $date = (& $get "updated") }
    $desc = (& $get "description"); if (-not $desc) { $desc = (& $get "summary") }; if (-not $desc) { $desc = (& $get "content") }
    [void]$out.Add(@{ title = (ConvertFrom-HtmlText (& $get "title") 220); link = (Get-SafeLink ([string]$link).Trim()); date = (ConvertTo-IsoDate $date); summary = (ConvertFrom-HtmlText $desc 420) })
  }
  return ,($out.ToArray())
}

function Get-CisaKevItems {
  Invoke-Provider -Provider "cisakev" -CacheKey "watch:kev" -TtlSec 1500 -BackoffSec 300 -Fetch {
    $resp = Invoke-ProviderHttp "cisakev" "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" @{} 25
    Assert-HttpOk "cisakev" $resp
    $j = Read-ProviderJson "cisakev" $resp
    $rows = Get-Prop $j "vulnerabilities"
    if ($rows -isnot [System.Array]) { throw (New-ProviderError "CISA returned an unexpected response shape (no vulnerabilities list).") }
    $cut = [DateTime]::UtcNow.AddDays(-45)
    $items = New-Object System.Collections.ArrayList
    foreach ($v in $rows) {
      $cve = [string](Get-Prop $v "cveID")
      if ($cve -notmatch '^CVE-\d{4}-\d{4,7}$') { continue }
      $added = ConvertTo-IsoDate (Get-Prop $v "dateAdded")
      if (-not $added -or [DateTime]::Parse($added, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind) -lt $cut) { continue }
      $ransom = ([string](Get-Prop $v "knownRansomwareCampaignUse") -eq "Known")
      $vendor = Clean-Text ([string](Get-Prop $v "vendorProject")) 60; $product = Clean-Text ([string](Get-Prop $v "product")) 60
      $name = Clean-Text ([string](Get-Prop $v "vulnerabilityName")) 120
      $desc = Clean-Text ([string](Get-Prop $v "shortDescription")) 400
      $act = Clean-Text ([string](Get-Prop $v "requiredAction")) 240
      [void]$items.Add(@{ id = "kev:$cve"; kind = "kev"; scope = "global"; sector = $null; cve = $cve
        title = "$cve is being exploited: $vendor $product".Trim(); published = $added
        summary = ($name + ". " + $desc + $(if ($act) { " Recommended action: $act" } else { "" })).Trim()
        link = "https://nvd.nist.gov/vuln/detail/$cve"; source = "CISA KEV"; severity = $(if ($ransom) { "critical" } else { "high" })
        tags = @(@($(if ($ransom) { "used by ransomware" } else { "exploited in the wild" }), $vendor) | Where-Object { $_ }) })
    }
    $sorted = @($items.ToArray() | Sort-Object { $_.published } -Descending | Select-Object -First 40)
    return (New-ProviderResult -Provider "cisakev" -Status "ok" -Summary "$($sorted.Count) recently added exploited vulnerabilities." -Data @{ items = $sorted; count = $sorted.Count })
  }
}

function ConvertFrom-VictimRows($Rows, [bool]$FilterNigeria) {
  $items = New-Object System.Collections.ArrayList
  foreach ($r in $Rows) {
    if ($r -isnot [System.Collections.IDictionary]) { continue }
    if ($FilterNigeria) {
      $c = ([string](Get-Prop $r "country")).Trim().ToUpperInvariant()
      if ($c -ne "NG" -and $c -ne "NIGERIA") { continue }
    }
    $name = ""
    foreach ($k in @("victim", "post_title", "name", "title", "company")) { $v = [string](Get-Prop $r $k); if ($v) { $name = $v; break } }
    if (-not $name) { continue }
    $group = ""; foreach ($k in @("group", "group_name", "gang")) { $v = [string](Get-Prop $r $k); if ($v) { $group = $v; break } }
    $activity = ""; foreach ($k in @("activity", "sector", "industry")) { $v = [string](Get-Prop $r $k); if ($v) { $activity = $v; break } }
    $date = $null; foreach ($k in @("discovered", "published", "attackdate", "date")) { $d = ConvertTo-IsoDate (Get-Prop $r $k); if ($d) { $date = $d; break } }
    $desc = ConvertFrom-HtmlText ([string](Get-Prop $r "description")) 300
    $link = $null; foreach ($k in @("permalink", "url", "claim_url")) { $l = Get-SafeLink ([string](Get-Prop $r $k)); if ($l) { $link = $l; break } }
    $nameC = Clean-Text $name 120; $groupC = Clean-Text $group 40
    [void]$items.Add(@{ id = "victim:" + (Get-ShortHash ($nameC.ToLowerInvariant() + "|" + $groupC.ToLowerInvariant())); kind = "victim"; scope = "nigeria"
      sector = (Get-SectorGuess ($activity + " " + $nameC)); state = (Get-StateGuess ($nameC + " " + $desc)); cve = $null
      title = "Ransomware group$(if ($groupC) { " $groupC" }) lists $nameC" + " as a victim"; published = $date
      summary = ("Posted on the group's leak site (a claim by criminals, not a confirmed breach)." + $(if ($activity) { " Listed activity: $(Clean-Text $activity 60)." } else { "" }) + $(if ($desc) { " $desc" } else { "" })).Trim()
      link = $link; source = "ransomware.live"; severity = "high"; tags = @(@("ransomware", $groupC) | Where-Object { $_ }) })
  }
  return ,($items.ToArray())
}

function Get-RansomwareVictimItems {
  Invoke-Provider -Provider "ransomlive" -CacheKey "watch:victims" -TtlSec 1500 -BackoffSec 300 -Fetch {
    $errors = New-Object System.Collections.ArrayList
    $attempts = @(@{ url = "https://api.ransomware.live/v2/countryvictims/NG"; filter = $false; name = "country list" }, @{ url = "https://api.ransomware.live/v2/recentvictims"; filter = $true; name = "recent victims (filtered to Nigeria)" })
    foreach ($a in $attempts) {
      try {
        $resp = Invoke-ProviderHttp "ransomlive" $a.url @{} 25
        if ([int]$resp.status -in @(401, 403)) { throw (New-ProviderError "ransomware.live refused the request (HTTP $($resp.status)); the free API may now need a key or block this network.") }
        Assert-HttpOk "ransomlive" $resp
        $j = Read-ProviderJson "ransomlive" $resp
        $rows = $j
        if ($j -is [System.Collections.IDictionary]) { foreach ($k in @("victims", "data", "results")) { if ($j[$k] -is [System.Array]) { $rows = $j[$k]; break } } }
        if ($rows -isnot [System.Array]) { throw (New-ProviderError "unexpected response shape (not a list of victims).") }
        $items = ConvertFrom-VictimRows $rows $a.filter   # no @(): the function already returns a whole array
        $cut = [DateTime]::UtcNow.AddDays(-180)
        $items = @($items | Where-Object { -not $_.published -or [DateTime]::Parse($_.published, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind) -ge $cut } | Sort-Object { [string]$_.published } -Descending | Select-Object -First 60)
        return (New-ProviderResult -Provider "ransomlive" -Status "ok" -Summary "$($items.Count) Nigerian organisations listed by ransomware groups (from the $($a.name))." -Data @{ items = $items; count = $items.Count })
      } catch { [void]$errors.Add("$($a.name): $(Clean-Text $_.Exception.Message 200)") }
    }
    throw (New-ProviderError ("ransomware.live could not be read. " + ($errors -join " | ")))
  }
}

function Get-NigerianNewsItems {
  Invoke-Provider -Provider "ngnews" -CacheKey "watch:news" -TtlSec 1500 -BackoffSec 300 -Fetch {
    $errors = New-Object System.Collections.ArrayList
    $items = New-Object System.Collections.ArrayList
    $seen = @{}
    $ok = 0
    $cut = [DateTime]::UtcNow.AddDays(-60)
    foreach ($f in $script:NewsFeeds) {
      try {
        $resp = Invoke-ProviderHttp "ngnews" $f.url @{ Accept = "application/rss+xml, application/xml, text/xml" } 20
        Assert-HttpOk "ngnews" $resp
        if ([string]$resp.content -notmatch '^\s*(<\?xml|<rss|<feed)') { throw (New-ProviderError "did not return an RSS feed: `"$(Get-BodySnippet $resp.content)`".") }
        $rows = ConvertFrom-RssText $resp.content
        $ok++
        foreach ($r in $rows) {
          if (-not $r.title -or -not $r.link) { continue }
          $text = $r.title + " " + $r.summary
          if (-not (Test-CyberText $text)) { continue }
          if ($r.date -and [DateTime]::Parse($r.date, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind) -lt $cut) { continue }
          $key = $r.link
          if ($seen.ContainsKey($key)) { continue }
          $seen[$key] = $true
          $publisher = $null; $title = $r.title
          if ($f.name -like "Google News*" -and $title -match '^(.*)\s-\s([^-]{2,60})$') { $title = $Matches[1]; $publisher = $Matches[2] }
          $ng = Test-NigeriaText $text
          [void]$items.Add(@{ id = "news:" + (Get-ShortHash $key); kind = "news"; scope = $(if ($ng) { "nigeria" } else { "global" })
            sector = (Get-SectorGuess $text); state = (Get-StateGuess $text); cve = $null; title = $title; published = $r.date; summary = $r.summary
            link = $r.link; source = $(if ($publisher) { $publisher } else { $f.name }); severity = (Get-NewsSeverity $text); tags = @("news") })
        }
      } catch { [void]$errors.Add("$($f.name): $(Clean-Text $_.Exception.Message 160)") }
    }
    if ($ok -eq 0) { throw (New-ProviderError ("No news feed could be read. " + ($errors -join " | "))) }
    $sorted = @($items.ToArray() | Sort-Object { [string]$_.published } -Descending | Select-Object -First 60)
    $summary = "$($sorted.Count) relevant headlines from $ok of $($script:NewsFeeds.Count) feeds." + $(if ($errors.Count) { " Not reachable: " + ($errors -join " | ") } else { "" })
    return (New-ProviderResult -Provider "ngnews" -Status "ok" -Summary $summary -Data @{ items = $sorted; count = $sorted.Count; partial = ($errors.Count -gt 0) })
  }
}

# Malicious addresses from the live feeds that sit in Nigeria.
function Get-NigerianIndicatorItems {
  $bundle = Get-FeedBundle $false
  $items = New-Object System.Collections.ArrayList
  foreach ($i in @($bundle.indicators)) {
    $cc = ([string]$i.countryCode).ToUpperInvariant()
    if ($cc -ne "NG" -and ([string]$i.country) -ne "Nigeria") { continue }
    $where = (@($i.city, "Nigeria") | Where-Object { $_ }) -join ", "
    [void]$items.Add(@{ id = "ioc:$($i.ip)"; kind = "ioc"; scope = "nigeria"; sector = $null; cve = $null
      title = "Malicious address in Nigeria: $($i.ip)"; published = $(if ($i.lastSeen) { ConvertTo-IsoDate $i.lastSeen } else { $null })
      summary = "$($i.detail) Location: $where."; link = $null; ip = [string]$i.ip; source = [string]$i.source; severity = [string]$i.severity; tags = @("indicator") })
  }
  return @{ ok = $true; items = @($items.ToArray()); error = $null; sourcesDown = @($bundle.sources.Values | Where-Object { $_.status -eq "failed" }).Count }
}

# ----------------------------------------------------------- merge + alerts ---
# Adds items that have not been seen. A source's FIRST successful load is the baseline: its items
# fill the list but do not raise alerts, so the bell does not start with hundreds of "new" entries.
function Merge-WatchItems([string]$Source, $Items, [string]$Error = $null) {
  $state = $script:Watch["sources"][$Source]
  if ($null -eq $state) { $state = @{ baselined = $false } }
  $state["lastAttempt"] = Get-NowIso
  if ($Error) { $state["status"] = "failed"; $state["error"] = $Error; $script:Watch["sources"][$Source] = $state; return 0 }
  $state["status"] = "ok"; $state["error"] = $null; $state["lastOk"] = Get-NowIso; $state["count"] = @($Items).Count
  $existing = @{}
  foreach ($it in @($script:Watch["items"])) { $existing[[string]$it.id] = $true }
  $baseline = -not [bool]$state["baselined"]
  $added = 0
  $list = New-Object System.Collections.ArrayList
  foreach ($it in @($script:Watch["items"])) { [void]$list.Add($it) }
  foreach ($it in @($Items)) {
    if ($existing.ContainsKey([string]$it.id)) { continue }
    $it["detected"] = Get-NowIso
    $it["read"] = $baseline
    $it["new"] = (-not $baseline)
    [void]$list.Add($it); $added++
  }
  $state["baselined"] = $true
  $script:Watch["sources"][$Source] = $state
  # newest first, capped; unread items are never dropped before read ones
  $sorted = @($list.ToArray() | Sort-Object @{ Expression = { -not $_.read }; Descending = $true }, @{ Expression = { [string]$(if ($_.published) { $_.published } else { $_.detected }) }; Descending = $true })
  $script:Watch["items"] = @($sorted | Select-Object -First $script:WatchMaxItems)
  return $added
}

function Invoke-WatchStepNamed([string]$Step) {
  switch ($Step) {
    "kev"     { $r = Get-CisaKevItems;           $src = "cisakev" }
    "victims" { $r = Get-RansomwareVictimItems;  $src = "ransomlive" }
    "news"    { $r = Get-NigerianNewsItems;      $src = "ngnews" }
    "ioc"     {
      try {
        $o = Get-NigerianIndicatorItems
        if ($o.sourcesDown -ge 3) { [void](Merge-WatchItems "ioc" @() "All live feeds are unavailable, so Nigerian addresses cannot be listed.") }
        else { [void](Merge-WatchItems "ioc" $o.items $null) }
      }
      catch { [void](Merge-WatchItems "ioc" @() (Clean-Text $_.Exception.Message 200)) }
      return
    }
  }
  if ($r.status -eq "ok") { [void](Merge-WatchItems $src $r.data.items $null) }
  else { [void](Merge-WatchItems $src @() ([string]$r.error)) }
}

# Runs every source now (blocking). Used by "Check now" and by tests.
function Invoke-WatchAll([bool]$Force = $false) {
  if ($Force) { foreach ($k in @("watch:kev", "watch:victims", "watch:news")) { $script:Cache.Remove($k) }; foreach ($p in @("cisakev", "ransomlive", "ngnews")) { $script:Backoff.Remove($p) } }
  foreach ($s in $script:WatchSteps) { Invoke-WatchStepNamed $s }
  $script:Watch["lastRun"] = Get-NowIso
  Save-Watch
}

# Called by the HTTP loop when nothing else is happening: one source per call, so a slow
# provider only ever holds the server for one request timeout.
function Invoke-WatchIdle {
  if (-not $script:WatchEnabled) { return }
  $now = [DateTime]::UtcNow
  if ($script:WatchStepIndex -lt 0) {
    if ($now -lt $script:WatchNext) { return }
    $script:WatchStepIndex = 0
  }
  $step = $script:WatchSteps[$script:WatchStepIndex]
  try { Invoke-WatchStepNamed $step } catch { Write-Log "WARN" "watch step $step failed: $($_.Exception.Message)" }
  $script:WatchStepIndex++
  if ($script:WatchStepIndex -ge $script:WatchSteps.Count) {
    $script:WatchStepIndex = -1
    $script:Watch["lastRun"] = Get-NowIso
    $script:WatchNext = [DateTime]::UtcNow.AddMinutes($script:WatchIntervalMin)
    Save-Watch
    Write-Log "INFO" "watch cycle finished; next in $($script:WatchIntervalMin) min"
  }
}

function Start-Watch { $script:WatchEnabled = $true; $script:WatchNext = [DateTime]::UtcNow.AddSeconds(8) }

# ------------------------------------------------------------------- queries --
function Get-WatchItems([string]$Scope = "all", [string]$Sector = "all", [string]$Kind = "all", [bool]$UnreadOnly = $false, [int]$Limit = 100) {
  $items = @($script:Watch["items"])
  $f = @($items | Where-Object {
    ($Scope -eq "all" -or $_.scope -eq $Scope) -and ($Sector -eq "all" -or $_.sector -eq $Sector) -and ($Kind -eq "all" -or $_.kind -eq $Kind) -and (-not $UnreadOnly -or -not $_.read) })
  $sorted = @($f | Sort-Object { [string]$(if ($_.published) { $_.published } else { $_.detected }) } -Descending)
  return ,@($sorted | Select-Object -First $Limit)
}

function Get-WatchSummary {
  $items = @($script:Watch["items"])
  $unread = @($items | Where-Object { -not $_.read })
  $bySector = @{}; foreach ($k in $script:SectorLabels.Keys) { $bySector[$k] = @($items | Where-Object { $_.scope -eq "nigeria" -and $_.sector -eq $k }).Count }
  $latest = @($unread | Select-Object -First 3 | ForEach-Object { @{ id = $_.id; title = $_.title; severity = $_.severity; kind = $_.kind } })
  $src = @{}
  foreach ($k in @($script:Watch["sources"].Keys)) {
    $s = $script:Watch["sources"][$k]
    $label = if ($k -eq "ioc") { "Nigerian addresses in the live feeds" } else { $script:ProviderLabels[$k] }
    $src[$k] = @{ label = $label; status = $s["status"]; error = $s["error"]; count = $s["count"]; lastOk = $s["lastOk"] }
  }
  return @{
    unread = $unread.Count; total = $items.Count; nigeria = @($items | Where-Object { $_.scope -eq "nigeria" }).Count
    sectors = $bySector; sectorLabels = $script:SectorLabels; latest = $latest; sources = $src
    lastRun = $script:Watch["lastRun"]; enabled = $script:WatchEnabled; intervalMinutes = $script:WatchIntervalMin
  }
}

function Set-WatchRead([string]$Id, [bool]$All) {
  $n = 0
  foreach ($it in @($script:Watch["items"])) {
    if (($All -or $it.id -eq $Id) -and -not $it.read) { $it["read"] = $true; $n++ }
  }
  if ($n -gt 0) { Save-Watch }
  return $n
}

# Printable briefing (HTML). The browser can print it to PDF.
function Format-WatchBrief {
  $esc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
  $s = Get-WatchSummary
  $nig = Get-WatchItems "nigeria" "all" "all" $false 40
  $glob = Get-WatchItems "global" "all" "all" $false 25
  $row = { param($it)
    $when = if ($it.published) { ([string]$it.published).Substring(0, [Math]::Min(10, ([string]$it.published).Length)) } else { "" }
    $sec = if ($it.sector -and $script:SectorLabels[$it.sector]) { " &middot; sector (inferred): " + (& $esc $script:SectorLabels[$it.sector]) } else { "" }
    $lnk = if ($it.link) { " <a href=`"$(& $esc $it.link)`">source</a>" } else { "" }
    "<li><strong>[$(& $esc ([string]$it.severity).ToUpper())]</strong> $(& $esc $it.title)<br><span class=m>$(& $esc $it.source) &middot; $when$sec$lnk</span><br>$(& $esc $it.summary)</li>" }
  $nl = (@($nig | ForEach-Object { & $row $_ }) -join "`n"); $gl = (@($glob | ForEach-Object { & $row $_ }) -join "`n")
  if (-not $nl) { $nl = "<li>No Nigeria-related items collected yet.</li>" }; if (-not $gl) { $gl = "<li>No global items collected yet.</li>" }
  $sec = (@($script:SectorLabels.Keys | Sort-Object | ForEach-Object { "$(& $esc $script:SectorLabels[$_]): $($s.sectors[$_])" }) -join " &middot; ")
  return @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Cyber Suite - Threat brief</title>
<style>body{font:14px/1.5 Arial,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;color:#111}h1{margin:0}h2{border-bottom:1px solid #999;padding-bottom:4px;margin-top:28px}li{margin:0 0 12px}.m{color:#555;font-size:12px}.note{background:#f3f3f3;padding:8px 12px;font-size:12px}</style></head><body>
<h1>Threat brief: Nigeria and global</h1><p class="m">Generated $([DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm")) UTC by Cyber Suite &middot; $($s.total) items collected &middot; $($s.unread) unread</p>
<p class="note">Sectors are inferred from names and wording, not verified. Ransomware victims are claims by criminals, not confirmed breaches. This brief lists public information only.</p>
<p class="m">Nigeria by sector (inferred): $sec</p>
<h2>Nigeria</h2><ul>$nl</ul><h2>Vulnerabilities and threats worldwide</h2><ul>$gl</ul></body></html>
"@
}
