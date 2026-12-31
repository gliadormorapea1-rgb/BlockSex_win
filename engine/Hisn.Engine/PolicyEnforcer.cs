using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Runtime.InteropServices;

namespace Hisn.Engine;

/// <summary>
/// Applies the always-on portion of the user's policy using Windows hosts
/// and process controls. Scheduled/budget rules are intentionally not treated
/// as always-on rules.
/// </summary>
public sealed class PolicyEnforcer
{
    private readonly ILogger<PolicyEnforcer> _logger;
    private const string BeginMarker = "# BEGIN HISN WINDOWS MANAGED BLOCK";
    private const string EndMarker = "# END HISN WINDOWS MANAGED BLOCK";
    private static readonly HashSet<string> ProtectedProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "csrss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "smss.exe", "svchost.exe",
        "dwm.exe", "fontdrvhost.exe", "explorer.exe", "taskmgr.exe", "msiexec.exe", "userinit.exe", "hisn.engine.exe", "hisn.uninstallguard.exe"
    };
    private readonly object _sync = new();
    private readonly string _directory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HisnWindows", "Policy");
    private readonly string _file;
    private string[] _blockedDomains = [];
    private string[] _blockedExecutables = [];
    private JsonElement _siteRules;
    private JsonElement _appRules;
    private JsonElement _schedules;
    private JsonElement _exceptions;
    private bool _enforceDomains;
    private Dictionary<string, double> _appUsageSeconds = new(StringComparer.OrdinalIgnoreCase);
    private string _usageDate = DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd");
    private DateTime _lastUsageSampleUtc = DateTime.UtcNow;

    public string[] BlockedDomains { get { lock (_sync) return _blockedDomains.ToArray(); } }

    public PolicyEnforcer(ILogger<PolicyEnforcer> logger)
    {
        _logger = logger;
        _file = Path.Combine(_directory, "policy.bin");
        LoadSavedPolicy();
        ApplyHostsFile();
    }

    public object Apply(JsonElement root)
    {
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var executables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hasVpnPolicy = root.TryGetProperty("vpn", out var vpnPolicy) && vpnPolicy.ValueKind == JsonValueKind.Object;
        var enforceDomains = hasVpnPolicy && vpnPolicy.TryGetProperty("enforceDnsSinkhole", out var dnsToggle) && dnsToggle.ValueKind == JsonValueKind.True;
        _enforceDomains = enforceDomains;
        _siteRules = root.TryGetProperty("sites", out var siteArray) && siteArray.ValueKind == JsonValueKind.Array ? siteArray.Clone() : default;
        _appRules = root.TryGetProperty("apps", out var appArray) && appArray.ValueKind == JsonValueKind.Array ? appArray.Clone() : default;
        _schedules = root.TryGetProperty("schedules", out var scheduleArray) && scheduleArray.ValueKind == JsonValueKind.Array ? scheduleArray.Clone() : default;
        _exceptions = root.TryGetProperty("tempExceptions", out var exceptionArray) && exceptionArray.ValueKind == JsonValueKind.Array ? exceptionArray.Clone() : default;

        _lastUsageSampleUtc = DateTime.UtcNow;
        var scheduleActive = IsBlockingScheduleActive(_schedules, DateTime.Now);
        if (enforceDomains && _siteRules.ValueKind == JsonValueKind.Array)
        {
            foreach (var site in _siteRules.EnumerateArray())
            {
                if (!GetBool(site, "enabled") || IsTemporarilyExcepted(site, "site")) continue;
                var mode = GetString(site, "mode");
                var limit = GetInt(site, "dailyLimitMinutes");
                var used = GetInt(site, "usedTodayMinutes");
                var shouldBlock = mode == "always" || (mode == "schedule" && scheduleActive) ||
                    (mode == "budget" && limit > 0 && used >= limit);
                if (!shouldBlock) continue;
                var domain = NormalizeDomain(GetString(site, "domain"));
                if (domain is not null) domains.Add(domain);
            }
        }

        if (_appRules.ValueKind == JsonValueKind.Array)
        {
            foreach (var app in _appRules.EnumerateArray())
            {
                if (!GetBool(app, "enabled") || IsTemporarilyExcepted(app, "app")) continue;
                var mode = GetString(app, "mode");
                var limit = GetInt(app, "dailyLimitMinutes");
                var used = GetInt(app, "usedTodayMinutes");
                var shouldBlock = mode == "always" || (mode == "schedule" && scheduleActive) ||
                    (mode == "budget" && limit > 0 && used >= limit);
                if (!shouldBlock) continue;
                var fullPath = GetString(app, "executablePath");
                if (!string.IsNullOrWhiteSpace(fullPath))
                {
                    try
                    {
                        var normalizedPath = Path.GetFullPath(fullPath.Trim());
                        if (Path.IsPathFullyQualified(normalizedPath) &&
                            normalizedPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                            !ProtectedProcesses.Contains(Path.GetFileName(normalizedPath)))
                            executables.Add(normalizedPath);
                    }
                    catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                    {
                        _logger.LogWarning("Ignoring invalid executable path in policy: {Path}", fullPath);
                    }
                }
                else
                {
                    var exe = GetString(app, "exeName");
                    if (string.IsNullOrWhiteSpace(exe)) exe = GetString(app, "processName");
                    var clean = Path.GetFileName((exe ?? string.Empty).Trim());
                    if (clean.Length is > 0 and <= 128 && !clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) clean += ".exe";
                    if (clean.Length is > 0 and <= 128 && clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                        !ProtectedProcesses.Contains(clean))
                        executables.Add(clean);
                }
            }
        }

        if (hasVpnPolicy)
        {
            void AddProcesses(string flag, params string[] names)
            {
                if (vpnPolicy.TryGetProperty(flag, out var enabled) && enabled.ValueKind == JsonValueKind.True)
                    foreach (var name in names) executables.Add(name);
            }
            AddProcesses("blockOpenVpn", "openvpn.exe", "openvpn-gui.exe");
            AddProcesses("blockWireGuard", "wireguard.exe");
            AddProcesses("blockWarp", "warp-svc.exe", "Cloudflare WARP.exe");
            AddProcesses("blockTor", "tor.exe");
            AddProcesses("blockShadowsocks", "Shadowsocks.exe", "shadowsocks-rust.exe", "v2ray.exe", "xray.exe", "sing-box.exe", "clash.exe", "mihomo.exe", "nekoray.exe", "v2rayN.exe", "Hiddify.exe");
        }

        lock (_sync)
        {
            _blockedDomains = domains.Order(StringComparer.OrdinalIgnoreCase).ToArray();
            _blockedExecutables = executables.Order(StringComparer.OrdinalIgnoreCase).ToArray();
            SavePolicy();
            ApplyHostsFile();
        }

        return new
        {
            ok = true,
            blockedDomains = _blockedDomains.Length,
            blockedExecutables = _blockedExecutables.Length,
            appliedModes = new[] { "always", "schedule", "app-runtime-budget", "site-budget-ui-counter" },
            activeSchedule = scheduleActive,
            temporaryExceptions = _exceptions.ValueKind == JsonValueKind.Array ? _exceptions.GetArrayLength() : 0,
            limitations = new[] { "App budgets are metered from matching running Windows processes and persisted per local calendar day.", "Site budgets use the configured usedTodayMinutes counter because browser domain time requires browser telemetry.", "Hosts-file domain blocks can be bypassed by VPN, encrypted DNS, or direct IP access." }
        };
    }

    public object Clear()
    {
        lock (_sync)
        {
            _blockedDomains = [];
            _blockedExecutables = [];
            _appUsageSeconds.Clear();
            _usageDate = DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd");
            _lastUsageSampleUtc = DateTime.UtcNow;
            _siteRules = default;
            _appRules = default;
            _schedules = default;
            _exceptions = default;
            _enforceDomains = false;
            SavePolicy();
            ApplyHostsFile();
        }
        return new { ok = true, message = "Managed host entries and process rules cleared." };
    }

    public async Task ReassertAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                ReevaluateDynamicRules();
                lock (_sync) ApplyHostsFile();
                EnforceBlockedProcesses();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    private void ReevaluateDynamicRules()
    {
        JsonElement root = default;
        var hasVpnPolicy = false;
        var vpnPolicy = default(JsonElement);
        // Rebuild the effective sets from the last authenticated policy snapshot.
        lock (_sync)
        {
            if (_siteRules.ValueKind != JsonValueKind.Array && _appRules.ValueKind != JsonValueKind.Array) return;
            var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var executables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var scheduleActive = IsBlockingScheduleActive(_schedules, DateTime.Now);
            UpdateAppUsageCounters();
            foreach (var site in _enforceDomains && _siteRules.ValueKind == JsonValueKind.Array ? _siteRules.EnumerateArray().ToArray() : Array.Empty<JsonElement>())
            {
                if (!GetBool(site, "enabled") || IsTemporarilyExcepted(site, "site")) continue;
                var mode = GetString(site, "mode");
                var limit = GetInt(site, "dailyLimitMinutes");
                var used = GetInt(site, "usedTodayMinutes");
                if (mode != "always" && !(mode == "schedule" && scheduleActive) && !(mode == "budget" && limit > 0 && used >= limit)) continue;
                var domain = NormalizeDomain(GetString(site, "domain"));
                if (domain is not null) domains.Add(domain);
            }
            foreach (var app in _appRules.ValueKind == JsonValueKind.Array ? _appRules.EnumerateArray().ToArray() : Array.Empty<JsonElement>())
            {
                if (!GetBool(app, "enabled") || IsTemporarilyExcepted(app, "app")) continue;
                var mode = GetString(app, "mode");
                var limit = GetInt(app, "dailyLimitMinutes");
                var used = Math.Max(GetInt(app, "usedTodayMinutes"),
                    (int)(_appUsageSeconds.GetValueOrDefault(GetString(app, "id") ?? string.Empty) / 60));
                if (mode != "always" && !(mode == "schedule" && scheduleActive) && !(mode == "budget" && limit > 0 && used >= limit)) continue;
                var fullPath = GetString(app, "executablePath");
                if (!string.IsNullOrWhiteSpace(fullPath))
                {
                    try { var normalized = Path.GetFullPath(fullPath.Trim()); if (Path.IsPathFullyQualified(normalized) && normalized.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !ProtectedProcesses.Contains(Path.GetFileName(normalized))) executables.Add(normalized); }
                    catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { _logger.LogWarning("Ignoring invalid executable path: {Path}", fullPath); }
                }
                else
                {
                    var exe = GetString(app, "exeName");
                    if (string.IsNullOrWhiteSpace(exe)) exe = GetString(app, "processName");
                    var clean = Path.GetFileName((exe ?? string.Empty).Trim());
                    if (clean.Length > 0 && !clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) clean += ".exe";
                    if (clean.Length is > 0 and <= 128 && !ProtectedProcesses.Contains(clean)) executables.Add(clean);
                }
            }
            _blockedDomains = domains.Order(StringComparer.OrdinalIgnoreCase).ToArray();
            _blockedExecutables = executables.Order(StringComparer.OrdinalIgnoreCase).ToArray();
            SavePolicy();
        }
    }

    private bool IsTemporarilyExcepted(JsonElement rule, string type)
    {
        if (_exceptions.ValueKind != JsonValueKind.Array) return false;
        var id = GetString(rule, "id");
        var domain = GetString(rule, "domain");
        var exe = GetString(rule, "exeName");
        var path = GetString(rule, "executablePath");
        var process = GetString(rule, "processName");
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (var exception in _exceptions.EnumerateArray())
        {
            if (GetString(exception, "targetType") != type) continue;
            if (GetLong(exception, "expiresAt") <= now) continue;
            var target = GetString(exception, "target") ?? string.Empty;
            if (string.Equals(target, id, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target, domain, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target, exe, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target, process, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrWhiteSpace(path) && string.Equals(target, Path.GetFileNameWithoutExtension(path), StringComparison.OrdinalIgnoreCase)))
                return true;
        }
        return false;
    }

    private static bool IsBlockingScheduleActive(JsonElement schedules, DateTime now)
    {
        if (schedules.ValueKind != JsonValueKind.Array) return false;
        foreach (var slot in schedules.EnumerateArray())
        {
            if (!GetBool(slot, "enabled") || GetString(slot, "mode") == "break") continue;
            if (!TimeSpan.TryParse(GetString(slot, "startTime"), out var start) ||
                !TimeSpan.TryParse(GetString(slot, "endTime"), out var end)) continue;
            if (!slot.TryGetProperty("days", out var days) || days.ValueKind != JsonValueKind.Array) continue;
            var current = now.TimeOfDay;
            var day = (int)now.DayOfWeek;
            var active = start <= end
                ? days.EnumerateArray().Any(d => d.TryGetInt32(out var n) && n == day) && current >= start && current < end
                : (days.EnumerateArray().Any(d => d.TryGetInt32(out var n) && n == day) && current >= start) ||
                  (days.EnumerateArray().Any(d => d.TryGetInt32(out var n) && n == (day + 6) % 7) && current < end);
            if (active) return true;
        }
        return false;
    }

    private static bool GetBool(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;
    private static string? GetString(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    private static int GetInt(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.TryGetInt32(out var n) ? n : 0;
    private static long GetLong(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.TryGetInt64(out var n) ? n : 0;

    private void EnforceBlockedProcesses()
    {
        string[] targets;
        lock (_sync) targets = _blockedExecutables;
        foreach (var exe in targets)
        {
            var name = Path.GetFileNameWithoutExtension(exe);
            foreach (var process in Process.GetProcessesByName(name))
            {
                using (process)
                {
                    try
                    {
                        var actualPath = process.MainModule?.FileName;
                        if (actualPath is null) continue;
                        var matches = Path.IsPathFullyQualified(exe)
                            ? string.Equals(Path.GetFullPath(actualPath), exe, StringComparison.OrdinalIgnoreCase)
                            : string.Equals(Path.GetFileName(actualPath), exe, StringComparison.OrdinalIgnoreCase);
                        if (!matches) continue;
                        process.Kill(entireProcessTree: true);
                        _logger.LogWarning("Blocked process {Executable} with PID {ProcessId}.", exe, process.Id);
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
                    {
                        _logger.LogDebug("Could not terminate blocked process {Executable}: {Reason}", exe, ex.Message);
                    }
                }
            }
        }
    }

    private void ApplyHostsFile()
    {
        try
        {
            var hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
            if (File.Exists(hostsPath))
                RepairLegacyHostsAcl(hostsPath);
            var current = File.Exists(hostsPath) ? File.ReadAllText(hostsPath) : string.Empty;
            var start = current.IndexOf(BeginMarker, StringComparison.Ordinal);
            if (start >= 0)
            {
                var end = current.IndexOf(EndMarker, start, StringComparison.Ordinal);
                if (end >= 0)
                {
                    end += EndMarker.Length;
                    current = current.Remove(start, end - start);
                }
            }

            var clean = current.TrimEnd();
            if (_blockedDomains.Length > 0)
            {
                var block = new StringBuilder().AppendLine(BeginMarker);
                foreach (var domain in _blockedDomains)
                {
                    block.Append("0.0.0.0 ").AppendLine(domain);
                    block.Append("::1 ").AppendLine(domain);
                    block.Append("0.0.0.0 www.").AppendLine(domain);
                    block.Append("::1 www.").AppendLine(domain);
                }
                block.Append(EndMarker);
                clean = clean.Length == 0 ? block.ToString() : clean + Environment.NewLine + Environment.NewLine + block;
            }

            var desired = clean + Environment.NewLine;
            if (!string.Equals(current, desired, StringComparison.Ordinal))
                {
                    File.WriteAllText(hostsPath, desired, new UTF8Encoding(false));
                    _ = DnsFlushResolverCache();
                }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            _logger.LogError(ex, "Unable to apply managed Windows hosts policy.");
        }
    }

    // Older generated builds applied explicit DENY ACEs to the hosts file for
    // BUILTIN\Users and BUILTIN\Administrators. Repair those legacy entries while
    // preserving unrelated ACEs and the existing file owner.
    private static void RepairLegacyHostsAcl(string path)
    {
        var info = new FileInfo(path);
        var security = info.GetAccessControl();
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var changed = false;

        var rules = security.GetAccessRules(true, false, typeof(SecurityIdentifier));
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Deny ||
                rule.IdentityReference is not SecurityIdentifier sid ||
                (!sid.Equals(usersSid) && !sid.Equals(adminsSid)))
                continue;

            var legacyRights = sid.Equals(usersSid)
                ? FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.WriteData | FileSystemRights.AppendData
                : FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                  FileSystemRights.WriteData | FileSystemRights.AppendData;
            if ((rule.FileSystemRights & legacyRights) != 0)
            {
                security.RemoveAccessRuleSpecific(rule);
                changed = true;
            }
        }

        var hasSystemFullControl = false;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                rule.IdentityReference is SecurityIdentifier sid &&
                sid.Equals(systemSid) &&
                (rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
            {
                hasSystemFullControl = true;
                break;
            }
        }

        if (!hasSystemFullControl)
        {
            security.SetAccessRule(new FileSystemAccessRule(systemSid,
                FileSystemRights.FullControl, AccessControlType.Allow));
            changed = true;
        }

        if (changed)
            info.SetAccessControl(security);
    }

    private void SavePolicy()
    {
        Directory.CreateDirectory(_directory);
        RestrictDirectory();
        var json = JsonSerializer.SerializeToUtf8Bytes(new PolicySnapshot(
            _blockedDomains, _blockedExecutables, _appUsageSeconds, _usageDate,
            _siteRules.ValueKind == JsonValueKind.Undefined ? null : _siteRules,
            _appRules.ValueKind == JsonValueKind.Undefined ? null : _appRules,
            _schedules.ValueKind == JsonValueKind.Undefined ? null : _schedules,
            _exceptions.ValueKind == JsonValueKind.Undefined ? null : _exceptions,
            _enforceDomains));
        var protectedBytes = ProtectedData.Protect(json, null, DataProtectionScope.LocalMachine);
        var temp = _file + ".new";
        File.WriteAllBytes(temp, protectedBytes);
        RestrictFile(temp);
        File.Move(temp, _file, overwrite: true);
        CryptographicOperations.ZeroMemory(json);
    }

    private void LoadSavedPolicy()
    {
        try
        {
            if (!File.Exists(_file)) return;
            var json = ProtectedData.Unprotect(File.ReadAllBytes(_file), null, DataProtectionScope.LocalMachine);
            var saved = JsonSerializer.Deserialize<PolicySnapshot>(json);
            CryptographicOperations.ZeroMemory(json);
            _blockedDomains = saved?.Domains ?? [];
            _blockedExecutables = saved?.Executables ?? [];
            _appUsageSeconds = saved?.AppUsageSeconds ?? new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            _usageDate = saved?.UsageDate ?? DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd");
            _siteRules = saved?.SiteRules ?? default;
            _appRules = saved?.AppRules ?? default;
            _schedules = saved?.Schedules ?? default;
            _exceptions = saved?.Exceptions ?? default;
            _enforceDomains = saved?.EnforceDomains ?? false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            _logger.LogError(ex, "Unable to load protected policy state; starting with no managed rules.");
            _blockedDomains = [];
            _blockedExecutables = [];
            _appUsageSeconds = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
            _usageDate = DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd");
        }
    }

    private void UpdateAppUsageCounters()
    {
        var today = DateOnly.FromDateTime(DateTime.Now).ToString("yyyy-MM-dd");
        if (!string.Equals(today, _usageDate, StringComparison.Ordinal))
        {
            _appUsageSeconds.Clear();
            _usageDate = today;
        }

        var now = DateTime.UtcNow;
        var elapsed = Math.Clamp((now - _lastUsageSampleUtc).TotalSeconds, 0, 30);
        _lastUsageSampleUtc = now;
        if (elapsed <= 0 || _appRules.ValueKind != JsonValueKind.Array) return;

        foreach (var app in _appRules.EnumerateArray())
        {
            if (!GetBool(app, "enabled") || GetString(app, "mode") != "budget" ||
                IsTemporarilyExcepted(app, "app")) continue;
            var limit = GetInt(app, "dailyLimitMinutes");
            var id = GetString(app, "id");
            if (limit <= 0 || string.IsNullOrWhiteSpace(id) ||
                _appUsageSeconds.GetValueOrDefault(id) >= limit * 60) continue;

            var exe = GetString(app, "exeName");
            if (string.IsNullOrWhiteSpace(exe)) exe = GetString(app, "processName");
            var processName = Path.GetFileNameWithoutExtension(exe ?? string.Empty);
            if (string.IsNullOrWhiteSpace(processName)) continue;

            var running = false;
            foreach (var process in Process.GetProcessesByName(processName))
            {
                using (process)
                {
                    try
                    {
                        var actualPath = process.MainModule?.FileName;
                        var configuredPath = GetString(app, "executablePath");
                        if (actualPath is null) continue;
                        if (!string.IsNullOrWhiteSpace(configuredPath) &&
                            !string.Equals(Path.GetFullPath(actualPath), Path.GetFullPath(configuredPath), StringComparison.OrdinalIgnoreCase))
                            continue;
                        running = true;
                        break;
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException or ArgumentException)
                    {
                        _logger.LogDebug("Unable to meter process {Process}: {Reason}", processName, ex.Message);
                    }
                }
            }

            if (running) _appUsageSeconds[id] = _appUsageSeconds.GetValueOrDefault(id) + elapsed;
        }
    }

    private void RestrictDirectory()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(_directory).SetAccessControl(security);
    }

    private static void RestrictFile(string path)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }

    [DllImport("dnsapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DnsFlushResolverCache();

    private static string? NormalizeDomain(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var domain = value.Trim().Trim('.').ToLowerInvariant();
        if (domain.Length > 253 || domain.Contains('/') || domain.Contains(':') || domain.Contains(' ')) return null;
        return Uri.CheckHostName(domain) == UriHostNameType.Dns ? domain : null;
    }

    private sealed record PolicySnapshot(
        string[] Domains,
        string[] Executables,
        Dictionary<string, double>? AppUsageSeconds = null,
        string? UsageDate = null,
        JsonElement? SiteRules = null,
        JsonElement? AppRules = null,
        JsonElement? Schedules = null,
        JsonElement? Exceptions = null,
        bool? EnforceDomains = null);
}
