using Microsoft.Win32;
using System.Text.Json;

namespace Hisn.Engine;

public sealed class BrowserPolicyManager(ILogger<BrowserPolicyManager> logger)
{
    private const string BackupPrefix = "HisnWindowsOriginal_";
    private string[] _blockedDomains = [];
    private string[] _allowlistDomains = [];
    private bool _allowlistMode;
    private bool _blockVpnExtensions;
    private bool _familyDnsEnabled;
    private bool _blockBrowserProxy;
    private bool _blockDoh;
    private static readonly string[] ChromeVpnExtensionIds =
    [
        "jplgfhpmjnbigmhklmmbgecoobifkmpa",
        "fjoaledfpmneenckfbpdfhkmimnjocfa",
        "omghfjlpggmjjaagoclmmobgdodcjboh",
        "gjknjjomckknofjidppipffbpoekiipm",
        "majdfhpaihoncoakbjgbdhglocklcgno",
        "oofgbpoabipfcfjapgnbbjjaenockbdp",
        "hnmpcagpplmpfojmgmnngilcnanddlhb"
    ];
    private static readonly string[] FirefoxVpnExtensionIds =
    [
        "vpn@proton.ch",
        "nordvpnproxy@nordvpn.com",
        "browsec@browsec.com",
        "support@windscribe.com",
        "{d19a89b9-76c1-4a61-bcd4-49e8de916403}"
    ];
    private static readonly (string Name, string RegistryPath)[] ChromiumBrowsers =
    [
        ("Google Chrome", @"SOFTWARE\Policies\Google\Chrome"),
        ("Microsoft Edge", @"SOFTWARE\Policies\Microsoft\Edge")
    ];
    private const string FirefoxPath = @"SOFTWARE\Policies\Mozilla\Firefox";

    public void SetBlockedDomains(IEnumerable<string> domains) =>
        SetPolicy(domains, false, [], false);

    public void SetPolicy(IEnumerable<string> blockedDomains, bool allowlistMode,
        IEnumerable<string> allowlistDomains, bool blockVpnExtensions, bool familyDnsEnabled = false, bool blockBrowserProxy = false, bool blockDoh = true)
    {
        _blockedDomains = blockedDomains.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        _allowlistMode = allowlistMode;
        _allowlistDomains = allowlistDomains.Select(NormalizeDomain).Where(x => x is not null)
            .Cast<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        _blockVpnExtensions = blockVpnExtensions;
        _familyDnsEnabled = familyDnsEnabled;
        _blockBrowserProxy = blockBrowserProxy;
        _blockDoh = blockDoh;
        EnforceStrictYouTubeMode();
    }

    public void EnforceStrictYouTubeMode()
    {
        foreach (var browser in ChromiumBrowsers)
        {
            try
            {
                using var key = Registry.LocalMachine.CreateSubKey(browser.RegistryPath, writable: true);
                if (key is null) continue;
                foreach (var name in new[] { "ForceYouTubeRestrict", "ForceGoogleSafeSearch", "DnsOverHttpsMode",
                             "URLBlocklist", "URLAllowlist", "ExtensionInstallBlocklist", "DnsOverHttpsTemplates", "ProxyMode" })
                    BackupValueIfNeeded(key, name);

                key.SetValue("ForceYouTubeRestrict", 2, RegistryValueKind.DWord);
                key.SetValue("ForceGoogleSafeSearch", 1, RegistryValueKind.DWord);
                if (_familyDnsEnabled)
                {
                    key.SetValue("DnsOverHttpsMode", "secure", RegistryValueKind.String);
                    key.SetValue("DnsOverHttpsTemplates", "https://family.cloudflare-dns.com/dns-query", RegistryValueKind.String);
                }
                else if (_blockDoh)
                {
                    key.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                    key.DeleteValue("DnsOverHttpsTemplates", false);
                }
                else
                {
                    RestoreValue(key, "DnsOverHttpsMode");
                    RestoreValue(key, "DnsOverHttpsTemplates");
                }
                ApplyChromiumUrlPolicies(key);
                ApplyChromiumExtensionPolicy(key);
                if (_blockBrowserProxy) key.SetValue("ProxyMode", "direct", RegistryValueKind.String);
                else key.DeleteValue("ProxyMode", false);
                logger.LogInformation("Enforced managed YouTube, SafeSearch, URL and extension policies for {Browser}.", browser.Name);
            }
            catch (Exception ex) { logger.LogError(ex, "Failed to enforce browser policy for {Browser}.", browser.Name); }
        }

        EnforceFirefoxPolicies();
    }

    public void RestoreManagedPolicies()
    {
        _blockedDomains = [];
        _allowlistDomains = [];
        _allowlistMode = false;
        _blockVpnExtensions = false;
        _familyDnsEnabled = false;
        _blockBrowserProxy = false;
        _blockDoh = true;
        foreach (var browser in ChromiumBrowsers)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(browser.RegistryPath, writable: true);
                if (key is null) continue;
                foreach (var name in new[] { "ForceYouTubeRestrict", "ForceGoogleSafeSearch", "DnsOverHttpsMode",
                             "URLBlocklist", "URLAllowlist", "ExtensionInstallBlocklist", "DnsOverHttpsTemplates", "ProxyMode" })
                    RestoreValue(key, name);
            }
            catch (Exception ex) { logger.LogError(ex, "Failed to restore original browser policy for {Browser}.", browser.Name); }
        }

        try
        {
            using var firefox = Registry.LocalMachine.OpenSubKey(FirefoxPath, writable: true);
            if (firefox is not null)
            {
                RestoreValue(firefox, "ExtensionSettings");
                RestoreValue(firefox, "DNSOverHTTPS");
                RestoreValue(firefox, "Proxy");
                using var filter = firefox.OpenSubKey("WebsiteFilter", writable: true);
                if (filter is not null)
                {
                    RestoreValue(filter, "Block");
                    RestoreValue(filter, "Exceptions");
                }
            }
        }
        catch (Exception ex) { logger.LogError(ex, "Failed to restore Firefox policy."); }
    }

    private void ApplyChromiumUrlPolicies(RegistryKey key)
    {
        var originalBlock = key.GetValue(BackupPrefix + "URLBlocklist_Data") as string[] ?? [];
        var managedBlock = _allowlistMode
            ? new[] { "*" }
            : _blockedDomains.Select(domain => $"*://[*.]{domain}/*");
        var combinedBlock = originalBlock.Concat(managedBlock).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (combinedBlock.Length > 0) key.SetValue("URLBlocklist", combinedBlock, RegistryValueKind.MultiString);
        else key.DeleteValue("URLBlocklist", false);

        var originalAllow = key.GetValue(BackupPrefix + "URLAllowlist_Data") as string[] ?? [];
        var managedAllow = _allowlistMode
            ? _allowlistDomains.Select(domain => $"*://[*.]{domain}/*")
            : Array.Empty<string>();
        var combinedAllow = originalAllow.Concat(managedAllow).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (combinedAllow.Length > 0) key.SetValue("URLAllowlist", combinedAllow, RegistryValueKind.MultiString);
        else key.DeleteValue("URLAllowlist", false);
    }

    private void ApplyChromiumExtensionPolicy(RegistryKey key)
    {
        var original = key.GetValue(BackupPrefix + "ExtensionInstallBlocklist_Data") as string[] ?? [];
        IEnumerable<string> managed = _blockVpnExtensions ? ChromeVpnExtensionIds : Array.Empty<string>();
        var combined = original.Concat(managed).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (combined.Length > 0) key.SetValue("ExtensionInstallBlocklist", combined, RegistryValueKind.MultiString);
        else key.DeleteValue("ExtensionInstallBlocklist", false);
    }

    private void EnforceFirefoxPolicies()
    {
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(FirefoxPath, writable: true);
            if (key is null) return;
            BackupValueIfNeeded(key, "ExtensionSettings");
            BackupValueIfNeeded(key, "DNSOverHTTPS");
            BackupValueIfNeeded(key, "Proxy");
            if (_blockBrowserProxy)
                key.SetValue("Proxy", JsonSerializer.Serialize(new { Mode = "none", Locked = true }), RegistryValueKind.String);
            else
                RestoreValue(key, "Proxy");
            if (_familyDnsEnabled)
                key.SetValue("DNSOverHTTPS", JsonSerializer.Serialize(new { Enabled = true, ProviderURL = "https://family.cloudflare-dns.com/dns-query", Locked = true }), RegistryValueKind.String);
            else if (_blockDoh)
                key.SetValue("DNSOverHTTPS", JsonSerializer.Serialize(new { Enabled = false, Locked = true }), RegistryValueKind.String);
            else
                RestoreValue(key, "DNSOverHTTPS");
            var settings = new Dictionary<string, object>();
            if (_blockVpnExtensions)
                foreach (var id in FirefoxVpnExtensionIds)
                    settings[id] = new { installation_mode = "blocked" };
            if (settings.Count > 0)
                key.SetValue("ExtensionSettings", JsonSerializer.Serialize(settings), RegistryValueKind.String);
            else
                key.DeleteValue("ExtensionSettings", false);

            using var filter = key.CreateSubKey("WebsiteFilter", writable: true);
            if (filter is null) return;
            BackupValueIfNeeded(filter, "Block");
            BackupValueIfNeeded(filter, "Exceptions");
            var originalBlock = filter.GetValue(BackupPrefix + "Block_Data") as string[] ?? [];
            var managedBlock = _allowlistMode ? new[] { "*" } : _blockedDomains.Select(d => $"*://*.{d}/*");
            var blocks = originalBlock.Concat(managedBlock).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (blocks.Length > 0) filter.SetValue("Block", blocks, RegistryValueKind.MultiString);
            else filter.DeleteValue("Block", false);

            var originalExceptions = filter.GetValue(BackupPrefix + "Exceptions_Data") as string[] ?? [];
            var managedExceptions = _allowlistMode ? _allowlistDomains.Select(d => $"*://*.{d}/*") : Array.Empty<string>();
            var exceptions = originalExceptions.Concat(managedExceptions).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            if (exceptions.Length > 0) filter.SetValue("Exceptions", exceptions, RegistryValueKind.MultiString);
            else filter.DeleteValue("Exceptions", false);
        }
        catch (Exception ex) { logger.LogError(ex, "Failed to enforce Firefox managed policies."); }
    }

    private static string? NormalizeDomain(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var domain = value.Trim().Trim('.').ToLowerInvariant();
        return domain.Length <= 253 && Uri.CheckHostName(domain) == UriHostNameType.Dns ? domain : null;
    }

    private static void BackupValueIfNeeded(RegistryKey key, string valueName)
    {
        var capturedName = BackupPrefix + valueName + "_Captured";
        if (key.GetValue(capturedName) is not null) return;
        var original = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        key.SetValue(capturedName, 1, RegistryValueKind.DWord);
        key.SetValue(BackupPrefix + valueName + "_HadValue", original is null ? 0 : 1, RegistryValueKind.DWord);
        if (original is not null)
        {
            var kind = key.GetValueKind(valueName);
            key.SetValue(BackupPrefix + valueName + "_Kind", kind.ToString(), RegistryValueKind.String);
            key.SetValue(BackupPrefix + valueName + "_Data", original, kind);
        }
    }

    private static void RestoreValue(RegistryKey key, string valueName)
    {
        var capturedName = BackupPrefix + valueName + "_Captured";
        if (key.GetValue(capturedName) is null) return;
        var hadValue = Convert.ToInt32(key.GetValue(BackupPrefix + valueName + "_HadValue", 0)) == 1;
        if (hadValue)
        {
            var kindText = key.GetValue(BackupPrefix + valueName + "_Kind") as string;
            if (Enum.TryParse<RegistryValueKind>(kindText, out var kind))
            {
                var original = key.GetValue(BackupPrefix + valueName + "_Data", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (original is not null) key.SetValue(valueName, original, kind);
            }
        }
        else key.DeleteValue(valueName, false);
        key.DeleteValue(capturedName, false);
        key.DeleteValue(BackupPrefix + valueName + "_HadValue", false);
        key.DeleteValue(BackupPrefix + valueName + "_Kind", false);
        key.DeleteValue(BackupPrefix + valueName + "_Data", false);
    }
}
