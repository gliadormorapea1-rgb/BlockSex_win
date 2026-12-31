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

        if (enforceDomains && root.TryGetProperty("sites", out var sites) && sites.ValueKind == JsonValueKind.Array)
        {
            foreach (var site in sites.EnumerateArray())
            {
                if (!site.TryGetProperty("enabled", out var enabled) || !enabled.GetBoolean()) continue;
                if (!site.TryGetProperty("mode", out var mode) || mode.GetString() != "always") continue;
                if (!site.TryGetProperty("domain", out var domainElement)) continue;
                var domain = NormalizeDomain(domainElement.GetString());
                if (domain is not null) domains.Add(domain);
            }
        }

        if (root.TryGetProperty("apps", out var apps) && apps.ValueKind == JsonValueKind.Array)
        {
            foreach (var app in apps.EnumerateArray())
            {
                if (!app.TryGetProperty("enabled", out var enabled) || !enabled.GetBoolean()) continue;
                if (!app.TryGetProperty("mode", out var mode) || mode.GetString() != "always") continue;
                var fullPath = app.TryGetProperty("executablePath", out var pathElement) ? pathElement.GetString() : null;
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
                    var exe = app.TryGetProperty("exeName", out var exeElement) ? exeElement.GetString() : null;
                    if (string.IsNullOrWhiteSpace(exe) && app.TryGetProperty("processName", out var processElement))
                        exe = processElement.GetString();
                    var clean = Path.GetFileName((exe ?? string.Empty).Trim());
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
            appliedModes = new[] { "always" },
            limitations = new[] { "Scheduled and daily-budget rules are not enforced by this engine build.", "Hosts-file domain blocks can be bypassed by VPN, encrypted DNS, or direct IP access." }
        };
    }

    public object Clear()
    {
        lock (_sync)
        {
            _blockedDomains = [];
            _blockedExecutables = [];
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
                lock (_sync) ApplyHostsFile();
                EnforceBlockedProcesses();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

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
                    block.Append(":: ").AppendLine(domain);
                    block.Append("0.0.0.0 www.").AppendLine(domain);
                    block.Append(":: www.").AppendLine(domain);
                }
                block.Append(EndMarker);
                clean = clean.Length == 0 ? block.ToString() : clean + Environment.NewLine + Environment.NewLine + block;
            }

            var desired = clean + Environment.NewLine;
            if (!string.Equals(current, desired, StringComparison.Ordinal))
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

    private void SavePolicy()
    {
        Directory.CreateDirectory(_directory);
        RestrictDirectory();
        var json = JsonSerializer.SerializeToUtf8Bytes(new PolicySnapshot(_blockedDomains, _blockedExecutables));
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
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            _logger.LogError(ex, "Unable to load protected policy state; starting with no managed rules.");
            _blockedDomains = [];
            _blockedExecutables = [];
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

    private sealed record PolicySnapshot(string[] Domains, string[] Executables);
}
