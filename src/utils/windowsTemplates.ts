// Native Windows 10 PowerShell 5.1+ runtime scripts embedded into install-hisn-windows.ps1
// Every script uses built-in Windows 10 .NET/PowerShell APIs with zero external dependencies.

export const HISN_COMMON_PS1 = `# حصن ويندوز — دوال مساعدة مشتركة (PBKDF2-SHA256 + ACL + Logs + Time)
$script:HisnRoot = "C:\\ProgramData\\HisnWindows"
$script:PolicyPath = Join-Path $script:HisnRoot "policy.json"
$script:PublicViewPath = Join-Path $script:HisnRoot "public-view.json"
$script:HostsOrigPath = Join-Path $script:HisnRoot "hosts.orig"
$script:HostsBackupPath = Join-Path $script:HisnRoot "hosts.hisn"
$script:LogsPath = Join-Path $script:HisnRoot "logs.jsonl"
$script:UsagePath = Join-Path $script:HisnRoot "usage.json"
$script:StatePath = Join-Path $script:HisnRoot "daemon-state.json"
$script:NotifyPath = Join-Path $script:HisnRoot "notify.json"
$script:FwScriptPath = Join-Path $script:HisnRoot "apply-firewall.ps1"
$script:HostsPath = "$env:SystemRoot\\System32\\drivers\\etc\\hosts"
$script:FwGroup = "HisnWindowsGuard"

$script:ProtectedFiles = @(
  $script:HostsPath,
  $script:PolicyPath,
  $script:HostsBackupPath,
  (Join-Path $script:HisnRoot "hisn-daemon.ps1"),
  (Join-Path $script:HisnRoot "hisn-ctl.ps1"),
  (Join-Path $script:HisnRoot "apply-firewall.ps1")
)

function Get-HisnNowMs {
  return [int64][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
}

function Load-HisnPolicy {
  if (-not (Test-Path $script:PolicyPath)) { return $null }
  try {
    $raw = Get-Content -Path $script:PolicyPath -Raw -Encoding UTF8
    return ($raw | ConvertFrom-Json)
  } catch {
    return $null
  }
}

function Set-HisnFileLock {
  param([bool]$Enable)
  foreach ($f in $script:ProtectedFiles) {
    if (-not (Test-Path $f)) { continue }
    try {
      if ($Enable) {
        attrib +R "$f" 2>$null | Out-Null
        icacls "$f" /grant "*S-1-5-18:(F)" /grant "*S-1-5-32-544:(RX)" /grant "*S-1-5-32-545:(RX)" /deny "*S-1-5-32-545:(W,D,WD,AD)" /deny "*S-1-5-32-544:(DE,WD,AD)" /Q 2>$null | Out-Null
      } else {
        icacls "$f" /remove:d "*S-1-5-32-545" /remove:d "*S-1-5-32-544" /Q 2>$null | Out-Null
        attrib -R -S -H "$f" 2>$null | Out-Null
      }
    } catch { }
  }
}

function Save-HisnPolicy {
  param($Policy)
  $immutable = $false
  try { $immutable = [bool]$Policy.tamper.immutableConfigs } catch { }
  Set-HisnFileLock -Enable $false
  try {
    $Policy.updatedAt = (Get-Date).ToUniversalTime().ToString("o")
    $json = $Policy | ConvertTo-Json -Depth 12
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($script:PolicyPath, $json, $utf8Bom)
  } finally {
    if ($immutable) { Set-HisnFileLock -Enable $true }
  }
}

function Write-HisnLog {
  param(
    [string]$Type,
    [string]$Target,
    [string]$Detail,
    [string]$Layer = "HisnWindows",
    [string]$Severity = "warn"
  )
  try {
    if (-not (Test-Path $script:HisnRoot)) { New-Item -ItemType Directory -Path $script:HisnRoot -Force | Out-Null }
    $entry = [ordered]@{
      id = "log-" + (Get-HisnNowMs) + "-" + (Get-Random -Maximum 9999)
      timestamp = (Get-Date).ToUniversalTime().ToString("o")
      type = $Type
      target = $Target
      detail = $Detail
      layer = $Layer
      severity = $Severity
    } | ConvertTo-Json -Compress
    [System.IO.File]::AppendAllText($script:LogsPath, $entry + [Environment]::NewLine, [System.Text.Encoding]::UTF8)
  } catch { }
}

function Get-HisnLogs {
  param([int]$Limit = 200)
  $items = @()
  if (-not (Test-Path $script:LogsPath)) { return $items }
  try {
    $lines = Get-Content -Path $script:LogsPath -Encoding UTF8 -Tail $Limit
    [Array]::Reverse($lines)
    foreach ($ln in $lines) {
      if ([string]::IsNullOrWhiteSpace($ln)) { continue }
      try { $items += ($ln | ConvertFrom-Json) } catch { }
    }
  } catch { }
  return $items
}

function Queue-HisnNotification {
  param([string]$Title, [string]$Body, $Policy)
  try {
    if ($Policy -and $Policy.tamper -and ($Policy.tamper.desktopNotifications -eq $false)) { return }
    $payload = [ordered]@{
      id = Get-HisnNowMs
      title = $Title
      body = $Body
    } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText($script:NotifyPath, $payload, [System.Text.Encoding]::UTF8)
  } catch { }
}

function ConvertFrom-Hex {
  param([string]$Hex)
  $clean = $Hex.Trim()
  $bytes = New-Object byte[] ($clean.Length / 2)
  for ($i = 0; $i -lt $bytes.Length; $i++) {
    $bytes[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16)
  }
  return $bytes
}

function ConvertTo-Hex {
  param([byte[]]$Bytes)
  return -join ($Bytes | ForEach-Object { $_.ToString("x2") })
}

function Test-TimingSafeEqualHex {
  param([string]$A, [string]$B)
  if ([string]::IsNullOrEmpty($A) -or [string]::IsNullOrEmpty($B) -or $A.Length -ne $B.Length) {
    return $false
  }
  $diff = 0
  for ($i = 0; $i -lt $A.Length; $i++) {
    $diff = $diff -bor ([int][char]$A[$i] -bxor [int][char]$B[$i])
  }
  return ($diff -eq 0)
}

function Get-Pbkdf2Sha256Hex {
  param([string]$Secret, [string]$SaltHex, [int]$Iterations = 120000)
  $pwBytes = [System.Text.Encoding]::UTF8.GetBytes($Secret)
  $saltBytes = ConvertFrom-Hex -Hex $SaltHex
  $pbkdf2 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
    $pwBytes,
    $saltBytes,
    $Iterations,
    [System.Security.Cryptography.HashAlgorithmName]::SHA256
  )
  $derived = $pbkdf2.GetBytes(32)
  $pbkdf2.Dispose()
  return (ConvertTo-Hex -Bytes $derived)
}

function New-HisnAdminAuth {
  param([string]$Password, [string]$RecoveryKey = "")
  $salt = New-Object byte[] 16
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $rng.GetBytes($salt)
  $rng.Dispose()
  $saltHex = ConvertTo-Hex -Bytes $salt
  $iters = 120000
  $hashHex = Get-Pbkdf2Sha256Hex -Secret $Password -SaltHex $saltHex -Iterations $iters
  $recHash = ""
  if ($RecoveryKey -and $RecoveryKey.Trim().Length -ge 8) {
    $recHash = Get-Pbkdf2Sha256Hex -Secret $RecoveryKey.Trim() -SaltHex $saltHex -Iterations $iters
  }
  return [ordered]@{
    algorithm = "PBKDF2-HMAC-SHA256"
    iterations = $iters
    saltHex = $saltHex
    hashHex = $hashHex
    recoveryHashHex = $recHash
    hasPassword = $true
  }
}

function Test-HisnHardLockActive {
  param($Policy)
  try {
    if ($null -eq $Policy.hardLockUntil) { return $false }
    return ([int64]$Policy.hardLockUntil -gt (Get-HisnNowMs))
  } catch {
    return $false
  }
}

function Test-HisnAdminSecret {
  param($Policy, [string]$Secret, [bool]$RequireRecovery = $false)
  if (-not $Policy -or -not $Policy.adminAuth -or -not $Policy.adminAuth.hasPassword -or -not $Policy.adminAuth.hashHex) {
    return $true
  }
  if ([string]::IsNullOrWhiteSpace($Secret)) { return $false }
  $auth = $Policy.adminAuth
  $iters = if ($auth.iterations) { [int]$auth.iterations } else { 120000 }
  $derived = Get-Pbkdf2Sha256Hex -Secret $Secret.Trim() -SaltHex ([string]$auth.saltHex) -Iterations $iters
  $ok = $false
  if (-not $RequireRecovery) {
    $ok = Test-TimingSafeEqualHex -A $derived -B ([string]$auth.hashHex)
  }
  if (-not $ok -and -not [string]::IsNullOrEmpty($auth.recoveryHashHex)) {
    $ok = Test-TimingSafeEqualHex -A $derived -B ([string]$auth.recoveryHashHex)
  }
  return $ok
}

function Apply-HisnHostsAndDns {
  param($Policy, [switch]$SkipLock)
  if (-not $Policy) { return }
  $immutable = $false
  try { $immutable = [bool]$Policy.tamper.immutableConfigs } catch { }
  Set-HisnFileLock -Enable $false

  $lines = @()
  if (Test-Path $script:HostsOrigPath) {
    $lines += (Get-Content -Path $script:HostsOrigPath -Encoding UTF8)
  } elseif (Test-Path $script:HostsPath) {
    $existing = Get-Content -Path $script:HostsPath -Encoding UTF8
    $inBlock = $false
    foreach ($ln in $existing) {
      if ($ln -match "BEGIN HISN WINDOWS BLOCKLIST") { $inBlock = $true; continue }
      if ($ln -match "END HISN WINDOWS BLOCKLIST") { $inBlock = $false; continue }
      if (-not $inBlock) { $lines += $ln }
    }
    [System.IO.File]::WriteAllLines($script:HostsOrigPath, $lines, [System.Text.Encoding]::ASCII)
  }

  $enabledDomains = @()
  foreach ($s in $Policy.sites) {
    if ($s.enabled -and $s.domain) {
      $d = ([string]$s.domain).Trim().ToLower() -replace "^https?://","" -replace "^www\\.",""
      $d = ($d -split "[/?#]")[0]
      if ($d -and ($enabledDomains -notcontains $d)) { $enabledDomains += $d }
    }
  }
  $enabledDomains = $enabledDomains | Sort-Object
  # In allowlist mode, browser URL policies enforce the default-deny rule.
  # Do not also sinkhole explicitly allowed domains through hosts.
  if ($Policy.allowlistMode) { $enabledDomains = @() }

  $lines += ""
  $lines += "# --- BEGIN HISN WINDOWS BLOCKLIST ---"
  foreach ($d in $enabledDomains) {
    $lines += "0.0.0.0 $d"
    $lines += "0.0.0.0 www.$d"
    $lines += ":: $d"
  }
  if ($Policy.vpn.blockDohDot) {
    $lines += "# Canary Domains DoH"
    $lines += "0.0.0.0 use-application-dns.net"
    $lines += "0.0.0.0 mask.icloud.com"
    $lines += "0.0.0.0 mask-h2.icloud.com"
  }
  if ($Policy.vpn.enforceSafeSearch) {
    $lines += "# SafeSearch VIPs"
    $lines += "216.239.38.120 www.google.com"
    $lines += "216.239.38.120 google.com"
    $lines += "204.79.197.220 www.bing.com"
    if ($enabledDomains -notcontains "youtube.com") {
      $lines += "216.239.38.120 www.youtube.com"
      $lines += "216.239.38.120 m.youtube.com"
    }
  }
  $lines += "# --- END HISN WINDOWS BLOCKLIST ---"

  [System.IO.File]::WriteAllLines($script:HostsPath, $lines, [System.Text.Encoding]::ASCII)
  Copy-Item -Path $script:HostsPath -Destination $script:HostsBackupPath -Force
  ipconfig /flushdns | Out-Null

  if ($Policy.vpn.familyDnsEnabled) {
    try {
      Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.HardwareInterface -eq $true } | ForEach-Object {
        Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @("1.1.1.3","1.0.0.3","9.9.9.11") -ErrorAction SilentlyContinue
      }
    } catch { }
  }

  if ($immutable -and (-not $SkipLock)) { Set-HisnFileLock -Enable $true }
}

function Apply-HisnBrowserPolicies {
  param($Policy)
  if (-not $Policy) { return }
  $enabledDomains = @()
  foreach ($s in $Policy.sites) {
    if ($s.enabled -and $s.domain) { $enabledDomains += ([string]$s.domain).Trim().ToLower() }
  }
  $enabledDomains = $enabledDomains | Sort-Object -Unique

  $allowDomains = @()
  foreach ($d in $Policy.allowlistDomains) {
    if ($d) { $allowDomains += ([string]$d).Trim().ToLower() }
  }
  $allowDomains = $allowDomains | Sort-Object -Unique

  $blockPatterns = @()
  $allowPatterns = @()
  if ($Policy.allowlistMode) {
    $blockPatterns = @("*")
    foreach ($d in $allowDomains) {
      $allowPatterns += "*://$d/*"
      $allowPatterns += "*://*.$d/*"
    }
    $allowPatterns += "http://127.0.0.1:47820/*"
    $allowPatterns += "http://localhost:47820/*"
  } else {
    foreach ($d in $enabledDomains) {
      $blockPatterns += "*://$d/*"
      $blockPatterns += "*://*.$d/*"
    }
  }

  $extIds = @(
    "jplgfhpmjnbigmhklmmbgecoobifkmpa",
    "fjoaledfpmneenckfbpdfhkmimnjocfa",
    "omghfjlpggmjjaagoclmmobgdodcjboh",
    "gjknjjomckknofjidppipffbpoekiipm",
    "majdfhpaihoncoakbjgbdhglocklcgno",
    "oofgbpoabipfcfjapgnbbjjaenockbdp",
    "hnmpcagpplmpfojmgmnngilcnanddlhb"
  )

  $regRoots = @(
    "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome",
    "HKLM:\\SOFTWARE\\Policies\\Chromium",
    "HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave"
  )
  if ($Policy.vpn.applyEdgePolicy -ne $false) {
    $regRoots += "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge"
  }

  foreach ($root in $regRoots) {
    try {
      New-Item -Path $root -Force | Out-Null
      Set-ItemProperty -Path $root -Name "DnsOverHttpsMode" -Value $(if ($Policy.vpn.blockDohDot) { "off" } else { "automatic" }) -Type String
      Set-ItemProperty -Path $root -Name "ProxyMode" -Value $(if ($Policy.vpn.blockBrowserVpnFlags) { "direct" } else { "system" }) -Type String
      Set-ItemProperty -Path $root -Name "IncognitoModeAvailability" -Value $(if ($Policy.vpn.blockBrowserVpnFlags) { 1 } else { 0 }) -Type DWord
      Set-ItemProperty -Path $root -Name "InPrivateModeAvailability" -Value $(if ($Policy.vpn.blockBrowserVpnFlags) { 1 } else { 0 }) -Type DWord
      Set-ItemProperty -Path $root -Name "BrowserGuestModeEnabled" -Value $(if ($Policy.vpn.blockBrowserVpnFlags) { 0 } else { 1 }) -Type DWord
      Set-ItemProperty -Path $root -Name "DeveloperToolsAvailability" -Value $(if ($Policy.tamper.immutableConfigs) { 2 } else { 1 }) -Type DWord
      if ($Policy.vpn.enforceSafeSearch) {
        Set-ItemProperty -Path $root -Name "ForceGoogleSafeSearch" -Value 1 -Type DWord
        Set-ItemProperty -Path $root -Name "ForceYouTubeRestrict" -Value 2 -Type DWord
      } else {
        Remove-ItemProperty -Path $root -Name "ForceGoogleSafeSearch" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $root -Name "ForceYouTubeRestrict" -ErrorAction SilentlyContinue
      }

      $blKey = Join-Path $root "URLBlocklist"
      if (Test-Path $blKey) { Remove-Item -Path $blKey -Recurse -Force -ErrorAction SilentlyContinue }
      New-Item -Path $blKey -Force | Out-Null
      $idx = 1
      foreach ($pat in $blockPatterns) {
        New-ItemProperty -Path $blKey -Name "$idx" -Value $pat -PropertyType String -Force | Out-Null
        $idx++
      }

      $alKey = Join-Path $root "URLAllowlist"
      if (Test-Path $alKey) { Remove-Item -Path $alKey -Recurse -Force -ErrorAction SilentlyContinue }
      if ($allowPatterns.Count -gt 0) {
        New-Item -Path $alKey -Force | Out-Null
        $idx = 1
        foreach ($pat in $allowPatterns) {
          New-ItemProperty -Path $alKey -Name "$idx" -Value $pat -PropertyType String -Force | Out-Null
          $idx++
        }
      }

      $extKey = Join-Path $root "ExtensionInstallBlocklist"
      if (Test-Path $extKey) { Remove-Item -Path $extKey -Recurse -Force -ErrorAction SilentlyContinue }
      if ($Policy.vpn.blockProxyExtensions) {
        New-Item -Path $extKey -Force | Out-Null
        $idx = 1
        foreach ($id in $extIds) {
          New-ItemProperty -Path $extKey -Name "$idx" -Value $id -PropertyType String -Force | Out-Null
          $idx++
        }
      }
    } catch { }
  }

  # Firefox Enterprise policies.json
  $ffPaths = @(
    "C:\\Program Files\\Mozilla Firefox\\distribution",
    "C:\\Program Files (x86)\\Mozilla Firefox\\distribution"
  )
  $ffExtSettings = @{}
  if ($Policy.vpn.blockProxyExtensions) {
    foreach ($fid in @("vpn@proton.ch","nordvpnproxy@nordvpn.com","browsec@browsec.com","support@windscribe.com","{d19a89b9-76c1-4a61-bcd4-49e8de916403}")) {
      $ffExtSettings[$fid] = @{ installation_mode = "blocked" }
    }
  }
  $ffFilter = if ($Policy.allowlistMode) {
    @{ Block = @("<all_urls>"); Exceptions = $allowPatterns }
  } else {
    @{ Block = $blockPatterns }
  }
  $ffPolicyObj = @{
    policies = @{
      DNSOverHTTPS = @{ Enabled = (-not $Policy.vpn.blockDohDot); Locked = [bool]$Policy.vpn.blockDohDot }
      DisablePrivateBrowsing = [bool]$Policy.vpn.blockBrowserVpnFlags
      DisableDeveloperTools = [bool]$Policy.tamper.immutableConfigs
      Proxy = @{ Mode = $(if ($Policy.vpn.blockBrowserVpnFlags) { "none" } else { "system" }); Locked = [bool]$Policy.vpn.blockBrowserVpnFlags }
      WebsiteFilter = $ffFilter
      ExtensionSettings = $ffExtSettings
    }
  }
  if ($Policy.vpn.blockDohDot) {
    $ffPolicyObj.policies.Preferences = @{ "network.trr.mode" = @{ Value = 5; Status = "locked" } }
  }
  $ffJson = $ffPolicyObj | ConvertTo-Json -Depth 10
  foreach ($fp in $ffPaths) {
    $parent = Split-Path $fp -Parent
    if (Test-Path $parent) {
      try {
        New-Item -Path $fp -Force | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $fp "policies.json"), $ffJson, [System.Text.Encoding]::UTF8)
      } catch { }
    }
  }
}

function Apply-HisnIfeoLocks {
  param($Policy)
  if (-not $Policy) { return }
  $ifeoBase = "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"
  foreach ($app in $Policy.apps) {
    $exe = if ($app.exeName) { [string]$app.exeName } else { ([string]$app.processName) + ".exe" }
    $exe = $exe.Trim()
    if (-not $exe -or $exe -notmatch "^[a-zA-Z0-9._-]+\\.exe$") { continue }
    $keyPath = Join-Path $ifeoBase $exe
    try {
      if ($app.enabled -and $app.enforceMask -and $app.mode -eq "always" -and ($Policy.tamper.blockIfeoBypass -ne $false)) {
        New-Item -Path $keyPath -Force | Out-Null
        Set-ItemProperty -Path $keyPath -Name "Debugger" -Value "cmd.exe /c exit 1" -Type String
      } elseif (Test-Path $keyPath) {
        $dbg = (Get-ItemProperty -Path $keyPath -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
        if ($dbg -eq "cmd.exe /c exit 1") {
          Remove-ItemProperty -Path $keyPath -Name "Debugger" -ErrorAction SilentlyContinue
        }
      }
    } catch { }
  }
}
`;

export const HISN_DAEMON_PS1 = `# حصن ويندوز — خدمة الخلفية الصارمة (Windows 10 Scheduled Task Daemon)
$ErrorActionPreference = "SilentlyContinue"
. "C:\\ProgramData\\HisnWindows\\hisn-common.ps1"

$script:NotifyCooldown = @{}

function Send-DaemonNotify {
  param($Policy, [string]$Title, [string]$Body, [string]$Key)
  $now = Get-Date
  $last = $script:NotifyCooldown[$Key]
  if ($last -and (($now - $last).TotalSeconds -lt 30)) { return }
  $script:NotifyCooldown[$Key] = $now
  Queue-HisnNotification -Title $Title -Body $Body -Policy $Policy
}

function Test-TempException {
  param($Policy, [string]$TargetType, [string]$Target)
  $nowMs = Get-HisnNowMs
  $tNorm = $Target.Trim().ToLower()
  $tBase = $tNorm -replace "\\.exe$",""
  foreach ($ex in $Policy.tempExceptions) {
    if ($ex.targetType -ne $TargetType) { continue }
    if ([int64]$ex.expiresAt -le $nowMs) { continue }
    $exT = ([string]$ex.target).Trim().ToLower() -replace "\\.exe$",""
    if ($exT -and ($exT -eq $tBase -or $tNorm -eq $exT -or $tNorm.EndsWith(".$exT"))) {
      return $true
    }
  }
  return $false
}

function Test-SleepLockActive {
  param($Policy)
  if (-not $Policy.sleepLockEnabled) { return $false }
  try {
    $now = Get-Date
    $nowMins = $now.Hour * 60 + $now.Minute
    $sp = ([string]$Policy.sleepLockStart).Split(":")
    $ep = ([string]$Policy.sleepLockEnd).Split(":")
    $start = [int]$sp[0] * 60 + [int]$sp[1]
    $end = [int]$ep[0] * 60 + [int]$ep[1]
    return ($start -le $end -and $nowMins -ge $start -and $nowMins -le $end) -or ($start -gt $end -and ($nowMins -ge $start -or $nowMins -le $end))
  } catch { return $false }
}

function Test-ScheduleActive {
  param($Policy)
  $now = Get-Date
  $dayIdx = [int]$now.DayOfWeek # Sunday=0 .. Saturday=6
  $previousDayIdx = ($dayIdx + 6) % 7
  $nowMins = $now.Hour * 60 + $now.Minute
  foreach ($slot in $Policy.schedules) {
    if (-not $slot.enabled -or $slot.mode -eq "break") { continue }
    try {
      $sp = ([string]$slot.startTime).Split(":")
      $ep = ([string]$slot.endTime).Split(":")
      $start = [int]$sp[0] * 60 + [int]$sp[1]
      $end = [int]$ep[0] * 60 + [int]$ep[1]
      if ($start -le $end) {
        if (($slot.days -contains $dayIdx) -and $nowMins -ge $start -and $nowMins -le $end) { return $true }
      } else {
        # Overnight slot: before end time belongs to the previous day's slot.
        if ((($slot.days -contains $dayIdx) -and $nowMins -ge $start) -or (($slot.days -contains $previousDayIdx) -and $nowMins -le $end)) { return $true }
      }
    } catch { }
  }
  return $false
}

function Load-UsageMap {
  if (-not (Test-Path $script:UsagePath)) { return @{} }
  try {
    $obj = Get-Content -Path $script:UsagePath -Raw -Encoding UTF8 | ConvertFrom-Json
    $map = @{}
    foreach ($p in $obj.PSObject.Properties) { $map[$p.Name] = [int]$p.Value }
    return $map
  } catch { return @{} }
}

function Save-UsageMap {
  param($Map)
  try {
    $json = $Map | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText($script:UsagePath, $json, [System.Text.Encoding]::UTF8)
  } catch { }
}

function Enforce-Apps {
  param($Policy, [bool]$SchedActive)
  $enabledApps = @($Policy.apps | Where-Object { $_.enabled })
  if ($enabledApps.Count -eq 0) { return }
  $nowMs = Get-HisnNowMs
  $escalated = ($Policy.strictLockUntil -and [int64]$Policy.strictLockUntil -gt $nowMs)
  $hardActive = Test-HisnHardLockActive -Policy $Policy
  $sleepActive = Test-SleepLockActive -Policy $Policy
  $today = (Get-Date).ToString("yyyy-MM-dd")
  $usage = Load-UsageMap
  $usageChanged = $false
  # Count wall-clock usage once per app per daemon tick, not once per process instance.
  $budgetSeen = @{}

  $procs = Get-Process -ErrorAction SilentlyContinue
  foreach ($proc in $procs) {
    $pName = $proc.ProcessName.ToLower()
    if ($pName -in @("idle","system","registry","smss","csrss","wininit","services","lsass")) { continue }
    foreach ($app in $enabledApps) {
      $targetProc = ([string]$app.processName).Trim().ToLower() -replace "\\.exe$",""
      $targetExe = ([string]$app.exeName).Trim().ToLower() -replace "\\.exe$",""
      if ($pName -ne $targetProc -and ($targetExe -eq "" -or $pName -ne $targetExe)) { continue }

      if (Test-TempException -Policy $Policy -TargetType "app" -Target $targetProc) { break }

      $shouldKill = $false
      $reason = ""
      $mode = [string]$app.mode
      if ($mode -eq "always") {
        $shouldKill = $true
        $reason = "حظر دائم صارم للتطبيق"
      } elseif ($mode -eq "schedule" -and ($SchedActive -or $escalated -or $hardActive -or $sleepActive)) {
        $shouldKill = $true
        $reason = "محظور أثناء جدول التركيز / القفل الصارم"
      } elseif ($mode -eq "budget") {
        $uKey = "$today|$($app.id)"
        if (-not $budgetSeen.ContainsKey([string]$app.id)) {
          $usedSec = if ($usage.ContainsKey($uKey)) { [int]$usage[$uKey] + 1 } else { 1 }
          $usage[$uKey] = $usedSec
          $budgetSeen[[string]$app.id] = $true
          $usageChanged = $true
        } else {
          $usedSec = [int]$usage[$uKey]
        }
        $limitSec = ([int]$app.dailyLimitMinutes) * 60
        if ($usedSec -ge $limitSec) {
          $shouldKill = $true
          $reason = "تجاوز الحد اليومي ($($app.dailyLimitMinutes) دقيقة)"
        }
      }

      if ($shouldKill) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $label = if ($app.name) { [string]$app.name } else { $proc.ProcessName }
        Write-HisnLog -Type "app_blocked" -Target "$label (PID $($proc.Id))" -Detail $reason -Layer "Process Watchdog" -Severity "warn"
        Send-DaemonNotify -Policy $Policy -Title "تم حظر $label" -Body $reason -Key "app:$($app.id)"
      }
      break
    }
  }
  if ($usageChanged) { Save-UsageMap -Map $usage }
}

function Enforce-AltBrowsersAndPortable {
  param($Policy)
  $blockAlt = [bool]$Policy.tamper.blockAltBrowsers
  $blockPort = [bool]$Policy.tamper.blockPortableApps
  if (-not $blockAlt -and -not $blockPort) { return }

  $allowed = @("firefox","chrome","brave","msedge")
  if ($Policy.tamper.allowedBrowsers) {
    $allowed = @($Policy.tamper.allowedBrowsers | ForEach-Object { ([string]$_).Trim().ToLower() })
  }
  $allAlt = @("tor","opera","opera_gx","vivaldi","librewolf","waterfox","zen","browser","yandex","maxthon","midori","chromium")
  $blockedBrowsers = @($allAlt | Where-Object { $allowed -notcontains $_ })

  $procs = Get-Process -ErrorAction SilentlyContinue
  foreach ($proc in $procs) {
    $pName = $proc.ProcessName.ToLower()
    if ($blockAlt -and ($blockedBrowsers -contains $pName)) {
      Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
      Write-HisnLog -Type "app_blocked" -Target "$pName.exe (PID $($proc.Id))" -Detail "حظر متصفح بديل غير مصرّح به." -Layer "Alt-Browser Guard" -Severity "warn"
      Send-DaemonNotify -Policy $Policy -Title "متصفح غير مصرّح" -Body "تم إغلاق $pName.exe لمنع تجاوز الحماية." -Key "alt:$pName"
      continue
    }
    if ($blockPort) {
      $exePath = ""
      try { $exePath = [string]$proc.Path } catch { }
      if (-not $exePath) { continue }
      $lp = $exePath.ToLower()
      if ($lp.Contains("hisnwindows")) { continue }
      $isTemp = $lp.Contains("\\appdata\\local\\temp\\") -or $lp.StartsWith("c:\\windows\\temp\\")
      if ($isTemp -and ($lp -match "vpn|proxy|tor|psiphon|portable|browser|wireguard|openvpn")) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $fn = Split-Path $exePath -Leaf
        Write-HisnLog -Type "app_blocked" -Target "$fn (PID $($proc.Id))" -Detail "منع تشغيل برنامج VPN أو متصفح محمول من مجلد مؤقت." -Layer "Portable Guard" -Severity "critical"
        Send-DaemonNotify -Policy $Policy -Title "منع برنامج محمول" -Body "تم إيقاف $fn لحماية النظام." -Key "port:$fn"
      }
    }
  }
}

function Enforce-VpnInterfaces {
  param($Policy)
  if (-not $Policy.vpn.killTunnelInterfaces) { return }
  $prefixes = @("tun","tap","wg","ppp","proton","nordlynx","mullvad","wintun","warp")
  if ($Policy.vpn.blockedInterfaces -and $Policy.vpn.blockedInterfaces.Count -gt 0) {
    $prefixes = @($Policy.vpn.blockedInterfaces | ForEach-Object { ([string]$_).Trim().ToLower() } | Where-Object { $_ })
  }
  $escaped = ($prefixes | ForEach-Object { [Regex]::Escape($_) }) -join "|"
  $pattern = "^($escaped)"
  try {
    $adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" }
    foreach ($ad in $adapters) {
      $n = ([string]$ad.Name).ToLower()
      $d = ([string]$ad.InterfaceDescription).ToLower()
      if (($n -match $pattern) -or ($d -match "wireguard|openvpn|protonvpn|nordlynx|mullvad|wintun|tap-windows|cloudflare warp|psiphon")) {
        Disable-NetAdapter -Name $ad.Name -Confirm:$false -ErrorAction SilentlyContinue
        Write-HisnLog -Type "vpn_blocked" -Target $ad.Name -Detail "تم تعطيل محول VPN/نفق ($($ad.InterfaceDescription)) تلقائيًا." -Layer "NetAdapter Guard" -Severity "critical"
        Send-DaemonNotify -Policy $Policy -Title "تم قطع اتصال VPN" -Body "تم تعطيل المحول $($ad.Name) تلقائيًا." -Key "vpn:$($ad.Name)"
      }
    }
  } catch { }
}

function Guard-HostsIntegrity {
  param($Policy)
  if (-not $Policy.tamper.preventHostsEdit) { return }
  if (-not (Test-Path $script:HostsBackupPath) -or -not (Test-Path $script:HostsPath)) { return }
  try {
    $h1 = (Get-FileHash -Path $script:HostsPath -Algorithm SHA256).Hash
    $h2 = (Get-FileHash -Path $script:HostsBackupPath -Algorithm SHA256).Hash
    if ($h1 -ne $h2) {
      Set-HisnFileLock -Enable $false
      Copy-Item -Path $script:HostsBackupPath -Destination $script:HostsPath -Force
      ipconfig /flushdns | Out-Null
      if ($Policy.tamper.immutableConfigs) { Set-HisnFileLock -Enable $true }
      Write-HisnLog -Type "tamper_attempt" -Target "hosts" -Detail "تم رصد تعديل غير مصرح به في ملف hosts واستعادته فورًا." -Layer "Integrity Watchdog" -Severity "critical"
      Send-DaemonNotify -Policy $Policy -Title "محاولة تجاوز" -Body "تم تعديل ملف hosts واستعادته فورًا للحالة المحمية." -Key "tamper:hosts"
    }
  } catch { }
}

function Check-ClockTamper {
  param($Policy)
  if (-not $Policy.tamper.preventClockTamper) { return }
  try {
    $nowWall = [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $nowMono = [double]([Environment]::TickCount -band 0x7FFFFFFF) / 1000.0
    try { $nowMono = [double][Environment]::TickCount64 / 1000.0 } catch { }
    if (Test-Path $script:StatePath) {
      $st = Get-Content -Path $script:StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
      $prevWall = [double]$st.lastWall
      $prevMono = [double]$st.lastMono
      $monoDelta = $nowMono - $prevMono
      $wallDelta = $nowWall - $prevWall
      if ($monoDelta -ge 0 -and ($wallDelta -lt -120 -or [Math]::Abs($wallDelta - $monoDelta) -gt 300)) {
        Write-HisnLog -Type "clock_tamper" -Target "system-clock" -Detail "انحراف غير طبيعي في ساعة النظام ($([int]($wallDelta - $monoDelta)) ث). تفعيل المزامنة NTP." -Layer "Clock Guard" -Severity "critical"
        Send-DaemonNotify -Policy $Policy -Title "تحذير: تلاعب بالساعة" -Body "تم رصد تغيير ساعة النظام وجاري إعادة المزامنة." -Key "clock_tamper"
        Start-Service -Name "w32time" -ErrorAction SilentlyContinue
        w32tm /resync /force | Out-Null
      }
    }
    $newSt = @{ lastWall = $nowWall; lastMono = $nowMono } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText($script:StatePath, $newSt, [System.Text.Encoding]::UTF8)
  } catch { }
}

function Check-AutoEscalation {
  param($Policy)
  if (-not $Policy.tamper.autoEscalateEnabled) { return }
  $nowMs = Get-HisnNowMs
  if ($Policy.strictLockUntil -and [int64]$Policy.strictLockUntil -gt $nowMs) { return }
  $threshold = [Math]::Max(1, [int]$Policy.tamper.autoEscalateThreshold)
  $lockMinutes = [Math]::Max(5, [int]$Policy.tamper.autoEscalateMinutes)
  $cutoff = (Get-Date).ToUniversalTime().AddHours(-1)
  $logs = Get-HisnLogs -Limit 300
  $cnt = 0
  foreach ($ev in $logs) {
    if ($ev.type -in @("app_blocked","vpn_blocked","tamper_attempt")) {
      try {
        if ([DateTime]::Parse($ev.timestamp).ToUniversalTime() -ge $cutoff) { $cnt++ }
      } catch { }
    }
  }
  if ($cnt -ge $threshold) {
    $Policy | Add-Member -NotePropertyName "strictLockUntil" -NotePropertyValue ($nowMs + ($lockMinutes * 60000)) -Force
    Save-HisnPolicy -Policy $Policy
    $msg = "تم تفعيل القفل الصارم تلقائيًا لمدة $lockMinutes دقيقة بعد $cnt محاولات تجاوز."
    Write-HisnLog -Type "auto_escalation" -Target "hisn-daemon" -Detail $msg -Layer "Auto-Escalation" -Severity "critical"
    Send-DaemonNotify -Policy $Policy -Title "تصعيد الحماية" -Body $msg -Key "auto_escalation"
  }
}

function Ensure-FirewallRules {
  param($Policy)
  if (-not (Test-Path $script:FwScriptPath)) { return }
  try {
    if (-not $Policy.vpn.enforceWindowsFirewall) {
      Remove-NetFirewallRule -Group $script:FwGroup -ErrorAction SilentlyContinue
      $script:LastFirewallPolicyFingerprint = $null
      return
    }

    # Re-apply rules whenever VPN/firewall settings change, not only when
    # the entire firewall group is empty. This keeps added/removed IPs in sync.
    $fingerprint = $Policy.vpn | ConvertTo-Json -Depth 8 -Compress
    $ruleCount = (Get-NetFirewallRule -Group $script:FwGroup -ErrorAction SilentlyContinue | Measure-Object).Count
    $blockedIpCount = @($Policy.vpn.blockedIps | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }).Count
    $customIpRuleCount = (Get-NetFirewallRule -DisplayName "Hisn Block Custom IPs" -ErrorAction SilentlyContinue | Measure-Object).Count
    $ipRuleMissing = ($blockedIpCount -gt 0 -and $customIpRuleCount -eq 0)

    if ($ruleCount -eq 0 -or $ipRuleMissing -or $script:LastFirewallPolicyFingerprint -ne $fingerprint) {
      & $script:FwScriptPath
      $script:LastFirewallPolicyFingerprint = $fingerprint
    }
  } catch {
    Write-HisnLog -Type "policy_change" -Target "Windows Firewall" -Detail ("فشل تحديث قواعد جدار الحماية: " + $_.Exception.Message) -Layer "Firewall" -Severity "critical"
  }
}

# Main loop
$initPolicy = Load-HisnPolicy
if ($initPolicy) { Ensure-FirewallRules -Policy $initPolicy }
Write-HisnLog -Type "policy_change" -Target "hisn-daemon" -Detail "بدأ تشغيل خدمة حصن ويندوز بنجاح." -Layer "TaskScheduler" -Severity "info"

$tick = 0
while ($true) {
  $policy = Load-HisnPolicy
  if ($policy) {
    $schedActive = Test-ScheduleActive -Policy $policy
    Enforce-Apps -Policy $policy -SchedActive $schedActive
    Enforce-VpnInterfaces -Policy $policy
    if ($tick % 3 -eq 0) { Enforce-AltBrowsersAndPortable -Policy $policy }
    if ($tick % 5 -eq 0) { Guard-HostsIntegrity -Policy $policy }
    if ($tick % 10 -eq 0) {
      Check-ClockTamper -Policy $policy
      Check-AutoEscalation -Policy $policy
    }
    if ($tick % 15 -eq 0) { Ensure-FirewallRules -Policy $policy }
  }
  $tick++
  Start-Sleep -Seconds 1
}
`;

export const HISN_TRAY_PS1 = `# حصن ويندوز — أيقونة شريط النظام وإشعارات BalloonTip
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$notifyPath = "C:\\ProgramData\\HisnWindows\\notify.json"
$lastSeenId = 0

$icon = New-Object System.Windows.Forms.NotifyIcon
$icon.Icon = [System.Drawing.SystemIcons]::Shield
$icon.Text = "حصن ويندوز — الحماية نشطة"
$icon.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$openItem = $menu.Items.Add("فتح لوحة حصن ويندوز")
$openItem.add_Click({ Start-Process "http://127.0.0.1:47820/" })

$statusItem = $menu.Items.Add("عرض الحالة السريعة")
$statusItem.add_Click({
  $icon.BalloonTipTitle = "حصن ويندوز"
  $icon.BalloonTipText = "الحماية نشطة على Windows 10. افتح اللوحة أو نفّذ hisn-ctl status."
  $icon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Info
  $icon.ShowBalloonTip(4000)
})

$exitItem = $menu.Items.Add("إخفاء الأيقونة")
$exitItem.add_Click({
  $icon.Visible = $false
  $timer.Stop()
  [System.Windows.Forms.Application]::Exit()
})

$icon.ContextMenuStrip = $menu
$icon.add_DoubleClick({ Start-Process "http://127.0.0.1:47820/" })

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 2000
$timer.add_Tick({
  try {
    if (Test-Path $notifyPath) {
      $obj = Get-Content -Path $notifyPath -Raw -Encoding UTF8 | ConvertFrom-Json
      if ($obj.id -and ([int64]$obj.id -gt $script:lastSeenId)) {
        $script:lastSeenId = [int64]$obj.id
        $icon.BalloonTipTitle = [string]$obj.title
        $icon.BalloonTipText = [string]$obj.body
        $icon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning
        $icon.ShowBalloonTip(4500)
      }
    }
  } catch { }
})
$timer.Start()

[System.Windows.Forms.Application]::Run()
`;

export const HISN_CTL_PS1 = `# حصن ويندوز — أداة سطر الأوامر المحمية بكلمة مرور المشرف (hisn-ctl)
param(
  [Parameter(Position=0)]
  [ValidateSet("status","diagnose","logs","export-logs","unlock","lock","uninstall","open")]
  [string]$Command = "status",
  [string]$Format = "text"
)

. "C:\\ProgramData\\HisnWindows\\hisn-common.ps1"

function Test-IsAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-SecretPlain {
  param([string]$Prompt)
  $sec = Read-Host -Prompt $Prompt -AsSecureString
  $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
  try { return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
  finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

switch ($Command) {
  "open" {
    Start-Process "http://127.0.0.1:47820/"
  }

  "status" {
    $policy = Load-HisnPolicy
    if (-not $policy) { Write-Host "ملف السياسة غير موجود: $script:PolicyPath" -ForegroundColor Red; exit 1 }
    $siteCnt = @($policy.sites | Where-Object { $_.enabled }).Count
    $appCnt = @($policy.apps | Where-Object { $_.enabled }).Count
    $daemonTask = Get-ScheduledTask -TaskName "HisnWindowsDaemon" -ErrorAction SilentlyContinue
    $wdTask = Get-ScheduledTask -TaskName "HisnWindowsWatchdog" -ErrorAction SilentlyContinue
    $fwCnt = (Get-NetFirewallRule -Group $script:FwGroup -ErrorAction SilentlyContinue | Measure-Object).Count

    Write-Host "=== حالة حصن ويندوز ===" -ForegroundColor Cyan
    Write-Host "الملف الشخصي: $($policy.profileName)"
    Write-Host "المواقع المحظورة: $siteCnt"
    Write-Host "التطبيقات المراقبة: $appCnt"
    Write-Host "مهمة الحارس: $(if ($daemonTask) { $daemonTask.State } else { 'غير مثبّتة' })"
    Write-Host "مهمة Watchdog: $(if ($wdTask) { $wdTask.State } else { 'غير مثبّتة' })"
    Write-Host "قواعد جدار الحماية: $fwCnt قاعدة نشطة"
    Write-Host "وضع القائمة البيضاء: $(if ($policy.allowlistMode) { 'مفعّل' } else { 'معطّل' })"
    if (Test-HisnHardLockActive -Policy $policy) {
      $rem = [Math]::Max(1, [Math]::Ceiling(([int64]$policy.hardLockUntil - (Get-HisnNowMs)) / 60000.0))
      Write-Host "القفل الزمني النهائي: نشط (متبقي $rem دقيقة)" -ForegroundColor Yellow
    }
    Write-Host "رصيد المكافأة: $([int]$policy.earnedRewardMinutes) دقيقة"
  }

  "diagnose" {
    $os = Get-CimInstance Win32_OperatingSystem
    Write-Host "=== تشخيص حصن ويندوز ===" -ForegroundColor Cyan
    Write-Host "- النظام: $($os.Caption) ($($os.Version))"
    Write-Host "- PowerShell: $($PSVersionTable.PSVersion)"
    $fwCnt = (Get-NetFirewallRule -Group $script:FwGroup -ErrorAction SilentlyContinue | Measure-Object).Count
    Write-Host "- قواعد Firewall ($script:FwGroup): $fwCnt"
    foreach ($tn in @("HisnWindowsDaemon","HisnWindowsUiServer","HisnWindowsWatchdog")) {
      $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
      Write-Host "- مهمة $tn : $(if ($t) { $t.State } else { 'مفقودة' })"
    }
    Write-Host "- فحص الملفات:"
    foreach ($f in @($script:PolicyPath, $script:HostsPath, $script:HostsBackupPath, $script:LogsPath, $script:FwScriptPath)) {
      $mark = if (Test-Path $f) { "OK" } else { "MISSING" }
      Write-Host "  [$mark] $f"
    }
    Write-Host "- آخر 10 أحداث:"
    Get-HisnLogs -Limit 10 | ForEach-Object {
      Write-Host "  [$($_.timestamp)] [$($_.severity)] $($_.type) | $($_.target) - $($_.detail)"
    }
  }

  { $_ -in @("logs","export-logs") } {
    $logs = Get-HisnLogs -Limit 500
    if ($Format -eq "json" -or ($Command -eq "export-logs" -and $Format -eq "text")) {
      $logs | ConvertTo-Json -Depth 6
    } elseif ($Format -eq "csv") {
      $logs | ConvertTo-Csv -NoTypeInformation
    } else {
      $logs | Select-Object -First 40 | ForEach-Object {
        Write-Host "[$($_.timestamp)] [$($_.severity)] $($_.type) | $($_.target) — $($_.detail)"
      }
    }
  }

  "unlock" {
    if (-not (Test-IsAdmin)) { Write-Host "يلزم التشغيل كمسؤول (Run as Administrator)." -ForegroundColor Red; exit 1 }
    $policy = Load-HisnPolicy
    if (-not $policy) { Write-Host "ملف السياسة غير موجود." -ForegroundColor Red; exit 1 }
    if ($policy.tamper.preventUninstall) {
      Write-HisnLog -Type "tamper_attempt" -Target "hisn-ctl unlock" -Detail "رفض فك القفل لأن ميزة منع إلغاء التثبيت المطلق مفعّلة." -Layer "Anti-Uninstall Guard" -Severity "critical"
      Write-Host "مرفوض: ميزة منع إلغاء التثبيت المطلق مفعّلة في السياسة." -ForegroundColor Red
      exit 2
    }
    $hard = Test-HisnHardLockActive -Policy $policy
    if ($policy.adminAuth.hasPassword) {
      $prompt = if ($hard) { "القفل النهائي نشط — أدخل مفتاح الاسترداد فقط" } else { "أدخل كلمة مرور المشرف أو مفتاح الاسترداد" }
      $secret = Read-SecretPlain -Prompt $prompt
      if (-not (Test-HisnAdminSecret -Policy $policy -Secret $secret -RequireRecovery $hard)) {
        Write-HisnLog -Type "auth_failed" -Target "hisn-ctl" -Detail "فشل التحقق من كلمة مرور المشرف عند فك القفل." -Layer "PBKDF2 Gate" -Severity "critical"
        Write-Host "كلمة المرور أو مفتاح الاسترداد غير صحيح." -ForegroundColor Red
        exit 1
      }
    }
    $cooldown = [int]$policy.tamper.cooldownMinutes
    if ($cooldown -gt 0) {
      Write-Host "فترة التهدئة الإلزامية: الانتظار $cooldown دقيقة (Ctrl+C للإلغاء)..." -ForegroundColor Yellow
      Start-Sleep -Seconds ($cooldown * 60)
    }
    Set-HisnFileLock -Enable $false
    Stop-ScheduledTask -TaskName "HisnWindowsWatchdog" -ErrorAction SilentlyContinue
    Stop-ScheduledTask -TaskName "HisnWindowsDaemon" -ErrorAction SilentlyContinue
    Disable-ScheduledTask -TaskName "HisnWindowsWatchdog" -ErrorAction SilentlyContinue | Out-Null
    Write-HisnLog -Type "auth_unlocked" -Target "hisn-ctl" -Detail "فك القفل المؤقت للمشرف." -Layer "PBKDF2 Gate" -Severity "warn"
    Write-Host "تم فك القفل المؤقت. أعد التفعيل بأمر: hisn-ctl lock" -ForegroundColor Green
  }

  "lock" {
    if (-not (Test-IsAdmin)) { Write-Host "يلزم التشغيل كمسؤول (Run as Administrator)." -ForegroundColor Red; exit 1 }
    Set-HisnFileLock -Enable $true
    Enable-ScheduledTask -TaskName "HisnWindowsWatchdog" -ErrorAction SilentlyContinue | Out-Null
    Start-ScheduledTask -TaskName "HisnWindowsDaemon" -ErrorAction SilentlyContinue
    Start-ScheduledTask -TaskName "HisnWindowsWatchdog" -ErrorAction SilentlyContinue
    Write-Host "تم إعادة تفعيل القفل الصارم وحارس الخلفية." -ForegroundColor Green
  }

  "uninstall" {
    if (-not (Test-IsAdmin)) { Write-Host "يلزم التشغيل كمسؤول (Run as Administrator)." -ForegroundColor Red; exit 1 }
    $policy = Load-HisnPolicy
    if ($policy -and $policy.tamper.preventUninstall) {
      Write-HisnLog -Type "tamper_attempt" -Target "hisn-ctl uninstall" -Detail "رفض إلغاء التثبيت لأن ميزة منع إلغاء التثبيت المطلق مفعّلة." -Layer "Anti-Uninstall Guard" -Severity "critical"
      Write-Host "مرفوض: ميزة منع إلغاء التثبيت المطلق مفعّلة في السياسة." -ForegroundColor Red
      exit 2
    }
    if ($policy -and $policy.adminAuth.hasPassword) {
      $hard = Test-HisnHardLockActive -Policy $policy
      $secret = Read-SecretPlain -Prompt $(if ($hard) { "أدخل مفتاح الاسترداد لإزالة البرنامج" } else { "أدخل كلمة مرور المشرف لإزالة البرنامج" })
      if (-not (Test-HisnAdminSecret -Policy $policy -Secret $secret -RequireRecovery $hard)) {
        Write-HisnLog -Type "auth_failed" -Target "hisn-ctl uninstall" -Detail "محاولة إزالة بكلمة مرور خاطئة." -Layer "PBKDF2 Gate" -Severity "critical"
        Write-Host "كلمة المرور غير صحيحة." -ForegroundColor Red
        exit 1
      }
    }
    Write-Host "جاري إزالة حصن ويندوز بالكامل..." -ForegroundColor Yellow
    Set-HisnFileLock -Enable $false

    foreach ($tn in @("HisnWindowsDaemon","HisnWindowsUiServer","HisnWindowsWatchdog")) {
      Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
      Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
    }
    Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match "hisn-daemon\\.ps1|hisn-ui-server\\.ps1|hisn-tray\\.ps1" } | ForEach-Object {
      Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }

    Remove-NetFirewallRule -Group $script:FwGroup -ErrorAction SilentlyContinue

    # Clean browser policies
    foreach ($rp in @(
      "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome",
      "HKLM:\\SOFTWARE\\Policies\\Chromium",
      "HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave",
      "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge"
    )) {
      if (Test-Path $rp) {
        foreach ($sub in @("URLBlocklist","URLAllowlist","ExtensionInstallBlocklist")) {
          Remove-Item -Path (Join-Path $rp $sub) -Recurse -Force -ErrorAction SilentlyContinue
        }
        foreach ($prop in @("DnsOverHttpsMode","ProxyMode","IncognitoModeAvailability","InPrivateModeAvailability","BrowserGuestModeEnabled","DeveloperToolsAvailability","ForceGoogleSafeSearch","ForceYouTubeRestrict")) {
          Remove-ItemProperty -Path $rp -Name $prop -ErrorAction SilentlyContinue
        }
      }
    }
    foreach ($ff in @("C:\\Program Files\\Mozilla Firefox\\distribution\\policies.json","C:\\Program Files (x86)\\Mozilla Firefox\\distribution\\policies.json")) {
      Remove-Item -Path $ff -Force -ErrorAction SilentlyContinue
    }

    # Clean IFEO locks
    if ($policy) {
      foreach ($app in $policy.apps) {
        $exe = if ($app.exeName) { [string]$app.exeName } else { ([string]$app.processName) + ".exe" }
        $kp = "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\$exe"
        if (Test-Path $kp) {
          $dbg = (Get-ItemProperty -Path $kp -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
          if ($dbg -eq "cmd.exe /c exit 1") {
            Remove-ItemProperty -Path $kp -Name "Debugger" -ErrorAction SilentlyContinue
          }
        }
      }
    }

    # Restore original hosts
    if (Test-Path $script:HostsOrigPath) {
      Copy-Item -Path $script:HostsOrigPath -Destination $script:HostsPath -Force
      ipconfig /flushdns | Out-Null
    }

    # Remove tray autostart & shortcuts
    Remove-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" -Name "HisnWindowsTray" -ErrorAction SilentlyContinue
    Remove-Item -Path "$env:Public\\Desktop\\حصن ويندوز.lnk" -Force -ErrorAction SilentlyContinue
    Remove-Item -Path "$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\حصن ويندوز.lnk" -Force -ErrorAction SilentlyContinue

    Write-Host "تمت إزالة حصن ويندوز بالكامل واستعادة ملف hosts وإعدادات المتصفحات." -ForegroundColor Green
  }
}
`;

export const HISN_UI_SERVER_PS1 = `# حصن ويندوز — خادم لوحة التحكم المحلية (127.0.0.1:47820 فقط)
$ErrorActionPreference = "SilentlyContinue"
. "C:\\ProgramData\\HisnWindows\\hisn-common.ps1"

$uiHtmlPath = "C:\\ProgramData\\HisnWindows\\ui.html"
$listener = New-Object System.Net.HttpListener
$prefix = "http://127.0.0.1:47820/"
$listener.Prefixes.Add($prefix)
try {
  $listener.Start()
} catch {
  exit 1
}

$script:ActiveToken = ""
$script:TokenExpiry = [int64]0

function Send-Json {
  param($Resp, $Obj, [int]$Status = 200)
  $json = $Obj | ConvertTo-Json -Depth 12
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  $Resp.StatusCode = $Status
  $Resp.ContentType = "application/json; charset=utf-8"
  $Resp.ContentLength64 = $bytes.Length
  $Resp.OutputStream.Write($bytes, 0, $bytes.Length)
  $Resp.OutputStream.Close()
}

function Send-Html {
  param($Resp, [string]$Html, [int]$Status = 200)
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($Html)
  $Resp.StatusCode = $Status
  $Resp.ContentType = "text/html; charset=utf-8"
  $Resp.ContentLength64 = $bytes.Length
  $Resp.OutputStream.Write($bytes, 0, $bytes.Length)
  $Resp.OutputStream.Close()
}

function Read-BodyJson {
  param($Req)
  $sr = New-Object System.IO.StreamReader($Req.InputStream, [System.Text.Encoding]::UTF8)
  $txt = $sr.ReadToEnd()
  $sr.Close()
  if ([string]::IsNullOrWhiteSpace($txt)) { return $null }
  return ($txt | ConvertFrom-Json)
}

function Test-SessionToken {
  param($Req)
  $tok = $Req.Headers["X-Hisn-Token"]
  return ($script:ActiveToken -and $tok -eq $script:ActiveToken -and (Get-HisnNowMs) -lt $script:TokenExpiry)
}

while ($listener.IsListening) {
  try {
    $ctx = $listener.GetContext()
    $req = $ctx.Request
    $resp = $ctx.Response
    $path = $req.Url.AbsolutePath

    if ($path -eq "/" -or $path -eq "/index.html") {
      $html = if (Test-Path $uiHtmlPath) { Get-Content -Path $uiHtmlPath -Raw -Encoding UTF8 } else { "<h1>Hisn Windows</h1>" }
      Send-Html -Resp $resp -Html $html
      continue
    }

    if ($path -eq "/blocked") {
      $policy = Load-HisnPolicy
      $domain = [System.Net.WebUtility]::HtmlEncode([string]$req.QueryString["domain"])
      $msg = if ($policy -and $policy.tamper.blockPageMessage) { [System.Net.WebUtility]::HtmlEncode([string]$policy.tamper.blockPageMessage) } else { "هذا الموقع محظور لحماية تركيزك." }
      $bp = "<!doctype html><html lang='ar' dir='rtl'><head><meta charset='utf-8'><title>موقع محظور — حصن ويندوز</title><style>body{font-family:'Segoe UI',Tahoma,sans-serif;background:#0B111B;color:#F1F5F9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}.card{max-width:460px;background:#121B29;border:1px solid #223047;border-radius:12px;padding:32px;text-align:center}h1{font-size:22px;margin:0 0 10px}p{color:#CBD5E1;font-size:14px;line-height:1.6}.dom{font-family:Consolas,monospace;color:#5B8AD6;direction:ltr;display:inline-block;margin:8px 0}</style></head><body><div class='card'><h1>حصن ويندوز — موقع محظور</h1><div class='dom'>$domain</div><p>$msg</p></div></body></html>"
      Send-Html -Resp $resp -Html $bp
      continue
    }

    if ($path -eq "/api/state" -and $req.HttpMethod -eq "GET") {
      $policy = Load-HisnPolicy
      $os = Get-CimInstance Win32_OperatingSystem
      $fwCnt = (Get-NetFirewallRule -Group $script:FwGroup -ErrorAction SilentlyContinue | Measure-Object).Count
      $dt = Get-ScheduledTask -TaskName "HisnWindowsDaemon" -ErrorAction SilentlyContinue
      $unlocked = Test-SessionToken -Req $req
      Send-Json -Resp $resp -Obj ([ordered]@{
        windowsCaption = $os.Caption
        windowsVersion = $os.Version
        serviceActive = ($null -ne $dt)
        serviceState = if ($dt) { [string]$dt.State } else { "Missing" }
        firewallRuleCount = $fwCnt
        hasPassword = [bool]($policy.adminAuth.hasPassword)
        unlocked = $unlocked
        policy = $policy
        logs = Get-HisnLogs -Limit 100
      })
      continue
    }

    if ($path -eq "/api/auth/setup" -and $req.HttpMethod -eq "POST") {
      $policy = Load-HisnPolicy
      if ($policy.adminAuth.hasPassword) {
        Send-Json -Resp $resp -Obj @{ error = "كلمة المرور مضبوطة بالفعل." } -Status 403
        continue
      }
      $body = Read-BodyJson -Req $req
      if (-not $body.password -or $body.password.Length -lt 8) {
        Send-Json -Resp $resp -Obj @{ error = "كلمة المرور يجب أن تكون 8 أحرف على الأقل." } -Status 400
        continue
      }
      $policy.adminAuth = New-HisnAdminAuth -Password ([string]$body.password)
      Save-HisnPolicy -Policy $policy
      Write-HisnLog -Type "policy_change" -Target "adminAuth" -Detail "تم تعيين كلمة مرور المشرف من اللوحة المحلية." -Layer "Local UI" -Severity "info"
      Send-Json -Resp $resp -Obj @{ ok = $true }
      continue
    }

    if ($path -eq "/api/auth/unlock" -and $req.HttpMethod -eq "POST") {
      $policy = Load-HisnPolicy
      $body = Read-BodyJson -Req $req
      $hard = Test-HisnHardLockActive -Policy $policy
      if (Test-HisnAdminSecret -Policy $policy -Secret ([string]$body.secret) -RequireRecovery $hard) {
        $script:ActiveToken = [Guid]::NewGuid().ToString("N")
        $script:TokenExpiry = (Get-HisnNowMs) + (15 * 60000)
        Write-HisnLog -Type "auth_unlocked" -Target "local-ui" -Detail "فتح جلسة المشرف مؤقتًا (15 دقيقة)." -Layer "PBKDF2 Gate" -Severity "warn"
        Send-Json -Resp $resp -Obj @{ ok = $true; token = $script:ActiveToken }
      } else {
        Write-HisnLog -Type "auth_failed" -Target "local-ui" -Detail "محاولة دخول مشرف خاطئة من اللوحة المحلية." -Layer "PBKDF2 Gate" -Severity "critical"
        Send-Json -Resp $resp -Obj @{ error = "كلمة المرور أو مفتاح الاسترداد غير صحيح." } -Status 401
      }
      continue
    }

    if ($path -eq "/api/auth/logout" -and $req.HttpMethod -eq "POST") {
      $script:ActiveToken = ""
      $script:TokenExpiry = 0
      Send-Json -Resp $resp -Obj @{ ok = $true }
      continue
    }

    if ($path -eq "/api/policy/toggle-site" -and $req.HttpMethod -eq "POST") {
      $policy = Load-HisnPolicy
      if ($policy.adminAuth.hasPassword -and -not (Test-SessionToken -Req $req)) {
        Send-Json -Resp $resp -Obj @{ error = "يلزم فتح جلسة المشرف أولًا." } -Status 401
        continue
      }
      $body = Read-BodyJson -Req $req
      foreach ($s in $policy.sites) {
        if ($s.id -eq $body.id) { $s.enabled = -not [bool]$s.enabled }
      }
      Save-HisnPolicy -Policy $policy
      Apply-HisnHostsAndDns -Policy $policy
      Apply-HisnBrowserPolicies -Policy $policy
      Write-HisnLog -Type "policy_change" -Target ([string]$body.id) -Detail "تبديل حالة موقع من اللوحة المحلية." -Layer "Local UI" -Severity "info"
      Send-Json -Resp $resp -Obj @{ ok = $true }
      continue
    }

    if ($path -eq "/api/policy/add-site" -and $req.HttpMethod -eq "POST") {
      $policy = Load-HisnPolicy
      if ($policy.adminAuth.hasPassword -and -not (Test-SessionToken -Req $req)) {
        Send-Json -Resp $resp -Obj @{ error = "يلزم فتح جلسة المشرف أولًا." } -Status 401
        continue
      }
      $body = Read-BodyJson -Req $req
      $dom = ([string]$body.domain).Trim().ToLower() -replace "^https?://","" -replace "^www\\.",""
      $dom = ($dom -split "[/?#]")[0]
      if (-not $dom -or $dom -notmatch "^[a-z0-9.-]+\\.[a-z]{2,}$") {
        Send-Json -Resp $resp -Obj @{ error = "نطاق غير صالح." } -Status 400
        continue
      }
      $newSite = [pscustomobject]@{
        id = "site-" + (Get-HisnNowMs)
        domain = $dom
        category = "custom"
        enabled = $true
        mode = if ($body.mode) { [string]$body.mode } else { "always" }
        dailyLimitMinutes = 0
        usedTodayMinutes = 0
        includeSubdomains = $true
      }
      $policy.sites = @($newSite) + @($policy.sites)
      Save-HisnPolicy -Policy $policy
      Apply-HisnHostsAndDns -Policy $policy
      Apply-HisnBrowserPolicies -Policy $policy
      Write-HisnLog -Type "policy_change" -Target $dom -Detail "إضافة موقع محظور من اللوحة المحلية." -Layer "Local UI" -Severity "info"
      Send-Json -Resp $resp -Obj @{ ok = $true }
      continue
    }

    Send-Json -Resp $resp -Obj @{ error = "Not Found" } -Status 404
  } catch { }
}
`;

export const HISN_UI_HTML = `<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>حصن ويندوز — لوحة التحكم المحلية</title>
  <style>
    :root {
      --bg: #F6F7F9; --surface: #FFFFFF; --surface-alt: #F1F5F9; --border: #E2E6EC;
      --text: #0F172A; --text-2: #475569; --muted: #64748B;
      --accent: #2B5091; --accent-fg: #FFFFFF; --ok: #15803D; --warn: #B45309; --bad: #B91C1C;
    }
    html.dark {
      --bg: #0B111B; --surface: #121B29; --surface-alt: #1A263A; --border: #223047;
      --text: #F1F5F9; --text-2: #CBD5E1; --muted: #94A3B8;
      --accent: #5B8AD6; --accent-fg: #0B111B; --ok: #4ADE80; --warn: #FBBF24; --bad: #F87171;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: "Segoe UI", Tahoma, Arial, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }
    .mono { font-family: Consolas, ui-monospace, monospace; direction: ltr; unicode-bidi: isolate; }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 24px; display: flex; flex-direction: column; gap: 18px; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 12px; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 20px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
    .kpis { display: grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap: 12px; }
    .kpi-v { font-size: 24px; font-weight: 700; margin-top: 6px; }
    .btn { border: 1px solid var(--border); background: var(--surface); color: var(--text); padding: 7px 14px; border-radius: 8px; cursor: pointer; font-family: inherit; font-size: 13px; }
    .btn-primary { background: var(--accent); border-color: var(--accent); color: var(--accent-fg); }
    input, select { padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-family: inherit; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: start; padding: 9px 8px; border-bottom: 1px solid var(--border); }
    .ok { color: var(--ok); font-weight: 600; } .warn { color: var(--warn); font-weight: 600; } .bad { color: var(--bad); font-weight: 600; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    @media (max-width: 760px) { .kpis { grid-template-columns: repeat(2,1fr); } }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div><strong>حصن ويندوز</strong> <span style="color:var(--muted);font-size:13px">/ لوحة التحكم المحلية (Windows 10)</span></div>
      <div class="row">
        <button class="btn" id="authBtn">فتح / قفل المشرف</button>
        <button class="btn" id="themeBtn">الوضع الداكن</button>
        <button class="btn btn-primary" id="refreshBtn">تحديث</button>
      </div>
    </header>
    <div id="toast" style="display:none" class="card"></div>
    <section class="kpis" id="kpis"></section>
    <section class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:12px">
        <h2 style="margin:0;font-size:16px">المواقع المحظورة</h2>
        <div class="row">
          <input id="newDom" placeholder="example.com" dir="ltr" />
          <select id="newMode"><option value="always">دائم</option><option value="schedule">مجدول</option></select>
          <button class="btn btn-primary" id="addSiteBtn">إضافة موقع</button>
        </div>
      </div>
      <table><thead><tr><th>النطاق</th><th>النمط</th><th>الحالة</th></tr></thead><tbody id="sitesBody"></tbody></table>
    </section>
    <section class="card">
      <h2 style="margin:0 0 12px;font-size:16px">آخر سجلات النشاط</h2>
      <table><thead><tr><th>الوقت</th><th>الحدث</th><th>الهدف</th><th>التفاصيل</th></tr></thead><tbody id="logsBody"></tbody></table>
    </section>
  </div>
  <script>
    (function(){
      var token = "";
      function toast(msg){ var el=document.getElementById("toast"); el.textContent=msg; el.style.display=msg?"block":"none"; }
      function api(path, opts){
        opts = opts || {};
        opts.headers = Object.assign({"Content-Type":"application/json"}, token ? {"X-Hisn-Token": token} : {}, opts.headers || {});
        return fetch(path, opts).then(function(r){ return r.json().then(function(d){ if(!r.ok) throw new Error(d.error||"خطأ"); return d; }); });
      }
      function load(){
        api("/api/state").then(function(d){
          var p = d.policy || {sites:[], apps:[]};
          var activeSites = (p.sites||[]).filter(function(s){return s.enabled;}).length;
          document.getElementById("kpis").innerHTML =
            '<div class="card"><div style="font-size:12px;color:var(--muted)">النظام</div><div class="kpi-v" style="font-size:16px">'+ (d.windowsCaption||"Windows 10") +'</div></div>'+
            '<div class="card"><div style="font-size:12px;color:var(--muted)">خدمة الحارس</div><div class="kpi-v '+(d.serviceActive?"ok":"bad")+'" style="font-size:18px">'+ (d.serviceActive?"نشطة":"متوقفة") +'</div></div>'+
            '<div class="card"><div style="font-size:12px;color:var(--muted)">قواعد Firewall</div><div class="kpi-v mono">'+ (d.firewallRuleCount||0) +'</div></div>'+
            '<div class="card"><div style="font-size:12px;color:var(--muted)">المواقع المحظورة</div><div class="kpi-v mono">'+ activeSites +'</div></div>';
          document.getElementById("authBtn").textContent = d.unlocked ? "قفل جلسة المشرف" : (d.hasPassword ? "فتح جلسة المشرف" : "بدون كلمة مرور");
          var sb = document.getElementById("sitesBody"); sb.textContent = "";
          (p.sites||[]).forEach(function(s){
            var tr = document.createElement("tr");
            var td1 = document.createElement("td"); td1.className="mono"; td1.textContent=s.domain;
            var td2 = document.createElement("td"); td2.textContent=s.mode==="always"?"دائم":(s.mode==="budget"?"حد يومي":"مجدول");
            var td3 = document.createElement("td");
            var btn = document.createElement("button"); btn.className="btn"; btn.textContent=s.enabled?"مفعّل":"متوقف";
            btn.onclick = function(){ api("/api/policy/toggle-site",{method:"POST",body:JSON.stringify({id:s.id})}).then(function(){toast("تم التحديث.");load();}).catch(function(e){toast(e.message);}); };
            td3.appendChild(btn); tr.append(td1,td2,td3); sb.appendChild(tr);
          });
          var lb = document.getElementById("logsBody"); lb.textContent = "";
          (d.logs||[]).slice(0,25).forEach(function(ev){
            var tr = document.createElement("tr");
            [ev.timestamp.slice(0,19).replace("T"," "), ev.type, ev.target, ev.detail].forEach(function(v,i){
              var td = document.createElement("td"); if(i===0||i===2) td.className="mono"; td.textContent=v; tr.appendChild(td);
            });
            lb.appendChild(tr);
          });
        }).catch(function(e){ toast("تعذّر الاتصال بخدمة حصن ويندوز: "+e.message); });
      }
      document.getElementById("refreshBtn").onclick = load;
      document.getElementById("themeBtn").onclick = function(){ document.documentElement.classList.toggle("dark"); };
      document.getElementById("addSiteBtn").onclick = function(){
        var dom = document.getElementById("newDom").value.trim();
        var mode = document.getElementById("newMode").value;
        api("/api/policy/add-site",{method:"POST",body:JSON.stringify({domain:dom,mode:mode})}).then(function(){
          document.getElementById("newDom").value=""; toast("تمت إضافة "+dom); load();
        }).catch(function(e){ toast(e.message); });
      };
      document.getElementById("authBtn").onclick = function(){
        if(token){ api("/api/auth/logout",{method:"POST"}).then(function(){token="";toast("تم قفل الجلسة.");load();}); return; }
        var sec = window.prompt("أدخل كلمة مرور المشرف أو مفتاح الاسترداد:");
        if(!sec) return;
        api("/api/auth/unlock",{method:"POST",body:JSON.stringify({secret:sec})}).then(function(d){ token=d.token; toast("تم فتح جلسة المشرف لمدة 15 دقيقة."); load(); }).catch(function(e){ toast(e.message); });
      };
      load();
    })();
  </script>
</body>
</html>`;
