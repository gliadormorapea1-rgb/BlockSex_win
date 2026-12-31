import type { HisnPolicy } from '../types/policy';
import {
  HISN_COMMON_PS1,
  HISN_CTL_PS1,
  HISN_DAEMON_PS1,
  HISN_TRAY_PS1,
  HISN_UI_HTML,
  HISN_UI_SERVER_PS1,
} from './windowsTemplates';

function toCrlf(text: string): string {
  return text.replace(/\r?\n/g, '\r\n');
}

function safeHereString(text: string): string {
  // Prevent accidental closure of PowerShell single-quoted here-string @' ... '@
  return text.replace(/^'@/gm, " '@");
}

function buildFirewallRulesPs1(policy: HisnPolicy): string {
  const vpn = policy.vpn;
  const lines: string[] = [
    '# حصن ويندوز — قواعد جدار حماية Windows Defender Firewall',
    '$group = "HisnWindowsGuard"',
    'Remove-NetFirewallRule -Group $group -ErrorAction SilentlyContinue',
    '',
  ];

  if (!vpn.enforceWindowsFirewall) {
    lines.push('# Windows Firewall rules disabled by policy');
    return lines.join('\n');
  }

  const addPortRule = (name: string, proto: 'TCP' | 'UDP', ports: string) => {
    lines.push(
      `New-NetFirewallRule -DisplayName "${name}" -Group $group -Direction Outbound -Action Block -Protocol ${proto} -RemotePort ${ports} -Profile Any | Out-Null`
    );
  };

  if (vpn.blockOpenVpn) {
    addPortRule('Hisn Block OpenVPN UDP', 'UDP', '1194');
    addPortRule('Hisn Block OpenVPN TCP', 'TCP', '1194');
  }
  if (vpn.blockWireGuard) {
    addPortRule('Hisn Block WireGuard', 'UDP', '51820');
  }
  if (vpn.blockIpsec) {
    addPortRule('Hisn Block IPsec IKEv2', 'UDP', '500,4500');
  }
  if (vpn.blockPptpL2tp) {
    addPortRule('Hisn Block PPTP', 'TCP', '1723');
    addPortRule('Hisn Block L2TP', 'UDP', '1701');
  }
  if (vpn.blockWarp) {
    addPortRule('Hisn Block Cloudflare WARP', 'UDP', '2408');
  }
  if (vpn.blockTor) {
    addPortRule('Hisn Block Tor Network', 'TCP', '9001,9030,9050,9150');
  }
  if (vpn.blockShadowsocks) {
    addPortRule('Hisn Block Shadowsocks SOCKS5', 'TCP', '1080,8388,8443');
  }
  if (vpn.blockQuic) {
    addPortRule('Hisn Block QUIC HTTP3', 'UDP', '443');
  }
  if (vpn.blockDohDot) {
    addPortRule('Hisn Block DoT TCP', 'TCP', '853');
    addPortRule('Hisn Block DoT UDP', 'UDP', '853');
    lines.push(
      `New-NetFirewallRule -DisplayName "Hisn Block Public DoH Resolvers" -Group $group -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress @("1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","9.9.9.9","149.112.112.112","208.67.222.222","208.67.220.220","2606:4700:4700::1111","2606:4700:4700::1001","2001:4860:4860::8888","2001:4860:4860::8844","2620:fe::fe") -Profile Any | Out-Null`
    );
  }

  const blockedIps = Array.from(new Set((vpn.blockedIps || []).map((ip) => ip.trim()).filter((ip) => { const parts = ip.split('.'); return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255); })));
  if (blockedIps.length > 0) {
    lines.push(`New-NetFirewallRule -DisplayName "Hisn Block Custom IPs" -Group $group -Direction Outbound -Action Block -RemoteAddress @(${blockedIps.map((ip) => `"${ip}"`).join(',')}) -Profile Any | Out-Null`);
  }

  const extraPorts = Array.from(
    new Set(
      vpn.extraBlockedPorts
        .map((p) => Number(p))
        .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
    )
  );
  if (extraPorts.length > 0) {
    addPortRule('Hisn Block Extra Proxy Ports', 'TCP', extraPorts.join(','));
  }

  return lines.join('\n');
}

export function generateInstallerScript(policy: HisnPolicy): string {
  const nowIso = new Date().toISOString();
  const safePolicy: HisnPolicy = {
    ...policy,
    updatedAt: nowIso,
  };
  const policyJson = JSON.stringify(safePolicy, null, 2);
  const fwScript = buildFirewallRulesPs1(safePolicy);
  const profileSafe = policy.profileName.replace(/["`$]/g, '');

  const watchdogTaskSection = policy.tamper.taskWatchdog
    ? `$wdAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \`"if (-not (Get-CimInstance Win32_Process | Where-Object { \`$_.CommandLine -match 'hisn-daemon\\.ps1' })) { Start-ScheduledTask -TaskName 'HisnWindowsDaemon' -ErrorAction SilentlyContinue }; & 'C:\\ProgramData\\HisnWindows\\hisn-daemon-check.ps1'\`""
$wdTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "HisnWindowsWatchdog" -Action $wdAction -Trigger $wdTrigger -Principal $sysPrincipal -Settings $taskSettings -Force | Out-Null`
    : `# Watchdog disabled by policy`;

  const traySection = policy.tamper.installSystemTray
    ? `Set-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" -Name "HisnWindowsTray" -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \`"C:\\ProgramData\\HisnWindows\\hisn-tray.ps1\`"" -Type String
Start-Process "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \`"C:\\ProgramData\\HisnWindows\\hisn-tray.ps1\`"" -ErrorAction SilentlyContinue`
    : `# System tray disabled by policy`;

  const clockSection = policy.tamper.preventClockTamper
    ? `Set-Service -Name "w32time" -StartupType Automatic -ErrorAction SilentlyContinue
Start-Service -Name "w32time" -ErrorAction SilentlyContinue
w32tm /resync /force | Out-Null`
    : `# NTP sync skipped`;

  const lockSection = policy.tamper.immutableConfigs
    ? `Write-Host "[7/8] تفعيل حماية الملفات ضد التعديل والحذف (icacls + ReadOnly)..." -ForegroundColor Cyan
Set-HisnFileLock -Enable $true`
    : `Write-Host "[7/8] تم تخطي قفل الملفات وفق إعدادات السياسة." -ForegroundColor Yellow`;

  const script = `# ==============================================================================
# حصن ويندوز (Hisn Windows) — مثبّت الحظر الصارم ومضاد الـ VPN لنظام Windows 10
# التشغيل: كليك يمين -> تشغيل باستخدام PowerShell (كمسؤول) أو عبر install-hisn-windows.bat
# متوافق مع: Windows 10 (64-bit / PowerShell 5.1+)
# الملف الشخصي: ${profileSafe}
# ==============================================================================

# Self-elevate to Administrator automatically if needed
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host "جاري طلب صلاحيات المسؤول (UAC)..." -ForegroundColor Yellow
  Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File \`"$PSCommandPath\`"" -Verb RunAs
  exit
}

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "=== بدء تثبيت حصن ويندوز (${profileSafe}) ===" -ForegroundColor Green

$root = "C:\\ProgramData\\HisnWindows"
$binDir = Join-Path $root "bin"
New-Item -ItemType Directory -Path $root -Force | Out-Null
New-Item -ItemType Directory -Path $binDir -Force | Out-Null

# فك أي قفل سابق قبل التحديث
foreach ($oldFile in @(
  (Join-Path $root "policy.json"),
  (Join-Path $root "hosts.hisn"),
  (Join-Path $root "hisn-daemon.ps1"),
  (Join-Path $root "hisn-ctl.ps1"),
  (Join-Path $root "apply-firewall.ps1")
)) {
  if (Test-Path $oldFile) {
    takeown /F "$oldFile" /A 2>$null | Out-Null
    icacls "$oldFile" /remove:d "*S-1-5-32-545" /remove:d "*S-1-5-32-544" /Q 2>$null | Out-Null
    icacls "$oldFile" /grant "*S-1-5-32-544:(F)" /Q 2>$null | Out-Null
    attrib -R -S -H "$oldFile" 2>$null | Out-Null
  }
}

# Repair only legacy explicit DENY ACEs previously added to hosts by Hisn.
# Do not take ownership or replace the Windows file's existing ACL.
$legacyHosts = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
if (Test-Path $legacyHosts) {
  icacls "$legacyHosts" /remove:d "*S-1-5-32-545" /remove:d "*S-1-5-32-544" /Q 2>$null | Out-Null
  attrib -R "$legacyHosts" 2>$null | Out-Null
}

Write-Host "[1/8] كتابة ملفات النظام المشتركة وأداة hisn-ctl..." -ForegroundColor Cyan
$utf8Bom = New-Object System.Text.UTF8Encoding($true)

[System.IO.File]::WriteAllText((Join-Path $root "hisn-common.ps1"), @'
${safeHereString(HISN_COMMON_PS1)}
'@, $utf8Bom)

[System.IO.File]::WriteAllText((Join-Path $root "hisn-daemon.ps1"), @'
${safeHereString(HISN_DAEMON_PS1)}
'@, $utf8Bom)

[System.IO.File]::WriteAllText((Join-Path $root "hisn-ctl.ps1"), @'
${safeHereString(HISN_CTL_PS1)}
'@, $utf8Bom)

[System.IO.File]::WriteAllText((Join-Path $root "hisn-ui-server.ps1"), @'
${safeHereString(HISN_UI_SERVER_PS1)}
'@, $utf8Bom)

[System.IO.File]::WriteAllText((Join-Path $root "hisn-tray.ps1"), @'
${safeHereString(HISN_TRAY_PS1)}
'@, $utf8Bom)

[System.IO.File]::WriteAllText((Join-Path $root "ui.html"), @'
${safeHereString(HISN_UI_HTML)}
'@, (New-Object System.Text.UTF8Encoding($false)))

[System.IO.File]::WriteAllText((Join-Path $root "apply-firewall.ps1"), @'
${safeHereString(fwScript)}
'@, $utf8Bom)

[System.IO.File]::WriteAllText((Join-Path $root "hisn-daemon-check.ps1"), @'
. "C:\\ProgramData\\HisnWindows\\hisn-common.ps1"
$p = Load-HisnPolicy
if ($p -and $p.vpn.enforceWindowsFirewall) {
  $cnt = (Get-NetFirewallRule -Group "HisnWindowsGuard" -ErrorAction SilentlyContinue | Measure-Object).Count
  if ($cnt -eq 0 -and (Test-Path "C:\\ProgramData\\HisnWindows\\apply-firewall.ps1")) {
    & "C:\\ProgramData\\HisnWindows\\apply-firewall.ps1" | Out-Null
  }
}
if ($p -and $p.tamper.preventHostsEdit -and (Test-Path "C:\\ProgramData\\HisnWindows\\hosts.hisn")) {
  $h1 = (Get-FileHash -Path "$env:SystemRoot\\System32\drivers\\etc\\hosts" -Algorithm SHA256).Hash
  $h2 = (Get-FileHash -Path "C:\\ProgramData\\HisnWindows\\hosts.hisn" -Algorithm SHA256).Hash
  if ($h1 -ne $h2) {
    Set-HisnFileLock -Enable $false
    Copy-Item -Path "C:\\ProgramData\\HisnWindows\\hosts.hisn" -Destination "$env:SystemRoot\\System32\drivers\\etc\\hosts" -Force
    ipconfig /flushdns | Out-Null
    if ($p.tamper.immutableConfigs) { Set-HisnFileLock -Enable $true }
  }
}
'@, $utf8Bom)

# Create CLI wrapper hisn-ctl.cmd and add to Machine PATH
$cmdWrapper = '@echo off' + "\`r\`n" + 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\\ProgramData\\HisnWindows\\hisn-ctl.ps1" %*' + "\`r\`n"
[System.IO.File]::WriteAllText((Join-Path $binDir "hisn-ctl.cmd"), $cmdWrapper, [System.Text.Encoding]::ASCII)

$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($machinePath -notlike "*$binDir*") {
  [Environment]::SetEnvironmentVariable("Path", "$machinePath;$binDir", "Machine")
}

Write-Host "[2/8] حفظ ملف السياسة المشفّرة (policy.json)..." -ForegroundColor Cyan
[System.IO.File]::WriteAllText((Join-Path $root "policy.json"), @'
${safeHereString(policyJson)}
'@, $utf8Bom)

. (Join-Path $root "hisn-common.ps1")
$policy = Load-HisnPolicy

Write-Host "[3/8] تطبيق حظر ملف hosts وإعدادات DNS العائلي..." -ForegroundColor Cyan
Apply-HisnHostsAndDns -Policy $policy -SkipLock
${clockSection}

Write-Host "[4/8] تطبيق قواعد جدار حماية Windows Defender Firewall..." -ForegroundColor Cyan
$fwContent = @'
${safeHereString(fwScript)}
'@
try {
  Invoke-Expression $fwContent
} catch {
  & (Join-Path $root "apply-firewall.ps1")
}

Write-Host "[5/8] تثبيت سياسات المتصفحات (Chrome / Edge / Brave / Chromium / Firefox) وقفل IFEO..." -ForegroundColor Cyan
Apply-HisnBrowserPolicies -Policy $policy
Apply-HisnIfeoLocks -Policy $policy

Write-Host "[6/8] تسجيل مهام الخلفية التلقائية (Task Scheduler) وأيقونة شريط النظام..." -ForegroundColor Cyan
$taskSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 3650)
$sysPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest

$daemonAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \`"C:\\ProgramData\\HisnWindows\\hisn-daemon.ps1\`""
$bootTrigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "HisnWindowsDaemon" -Action $daemonAction -Trigger $bootTrigger -Principal $sysPrincipal -Settings $taskSettings -Force | Out-Null

$uiAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \`"C:\\ProgramData\\HisnWindows\\hisn-ui-server.ps1\`""
Register-ScheduledTask -TaskName "HisnWindowsUiServer" -Action $uiAction -Trigger $bootTrigger -Principal $sysPrincipal -Settings $taskSettings -Force | Out-Null

${watchdogTaskSection}

Start-ScheduledTask -TaskName "HisnWindowsDaemon" -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName "HisnWindowsUiServer" -ErrorAction SilentlyContinue

# Create Desktop and Start Menu shortcuts
try {
  $wsh = New-Object -ComObject WScript.Shell
  foreach ($lnkPath in @("$env:Public\\Desktop\\حصن ويندوز.lnk", "$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\حصن ويندوز.lnk")) {
    $sc = $wsh.CreateShortcut($lnkPath)
    $sc.TargetPath = "http://127.0.0.1:47820/"
    $sc.Description = "حصن ويندوز — لوحة التحكم المحلية"
    $sc.IconLocation = "imageres.dll,102"
    $sc.Save()
  }
} catch { }

${traySection}

${lockSection}

Write-Host "[8/8] اكتمل تثبيت حصن ويندوز بنجاح!" -ForegroundColor Green
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor DarkGray
Write-Host "مهم: أعد تشغيل المتصفحات (Chrome / Edge / Firefox / Brave) لتفعيل السياسات الجديدة."
Write-Host "لوحة التحكم المحلية: http://127.0.0.1:47820/"
Write-Host "عرض الحالة:         hisn-ctl status"
Write-Host "تشخيص شامل:         hisn-ctl diagnose"
Write-Host "عرض السجلات:        hisn-ctl logs"
Write-Host "فك القفل مؤقتًا:    hisn-ctl unlock  (كمسؤول)"
Write-Host "إعادة القفل:        hisn-ctl lock    (كمسؤول)"
Write-Host "إزالة البرنامج:     hisn-ctl uninstall (كمسؤول)"
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor DarkGray

Start-Sleep -Seconds 2
Start-Process "http://127.0.0.1:47820/" -ErrorAction SilentlyContinue
Read-Host "اضغط Enter لإغلاق هذه النافذة"
`;

  // Prepend UTF-8 BOM and convert to CRLF for Windows PowerShell 5.1 Arabic compatibility
  return '\uFEFF' + toCrlf(script);
}

export function generateBatchLauncher(): string {
  const bat = `@echo off
chcp 65001 >nul
title حصن ويندوز — مثبّت Windows 10

net session >nul 2>&1
if %errorLevel% neq 0 (
  echo جاري طلب صلاحيات المسؤول (Run as Administrator)...
  powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs"
  exit /b
)

if not exist "%~dp0install-hisn-windows.ps1" (
  echo [خطأ] لم يتم العثور على ملف install-hisn-windows.ps1 في نفس المجلد!
  echo تأكد من وضع الملفين install-hisn-windows.bat و install-hisn-windows.ps1 معاً.
  pause
  exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-hisn-windows.ps1"
`;
  return toCrlf(bat);
}

export function generateUninstallerBatch(): string {
  const bat = `@echo off
chcp 65001 >nul
title حصن ويندوز — إزالة البرنامج

net session >nul 2>&1
if %errorLevel% neq 0 (
  powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs"
  exit /b
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\\ProgramData\\HisnWindows\\hisn-ctl.ps1" uninstall
pause
`;
  return toCrlf(bat);
}
