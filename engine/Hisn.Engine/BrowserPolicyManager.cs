using Microsoft.Win32;

namespace Hisn.Engine;

public sealed class BrowserPolicyManager(ILogger<BrowserPolicyManager> logger)
{
    private const string BackupPrefix = "HisnWindowsOriginal_";
    private string[] _blockedDomains = [];
    private static readonly (string Name, string RegistryPath)[] ManagedBrowsers =
    [
        ("Google Chrome", @"SOFTWARE\Policies\Google\Chrome"),
        ("Microsoft Edge", @"SOFTWARE\Policies\Microsoft\Edge")
    ];

    public void SetBlockedDomains(IEnumerable<string> domains)
    {
        _blockedDomains = domains.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        EnforceStrictYouTubeMode();
    }

    public void EnforceStrictYouTubeMode()
    {
        foreach (var browser in ManagedBrowsers)
        {
            try
            {
                using var key = Registry.LocalMachine.CreateSubKey(browser.RegistryPath, writable: true);
                if (key is null)
                {
                    logger.LogError("Could not open machine policy registry for {Browser}.", browser.Name);
                    continue;
                }

                BackupValueIfNeeded(key, "ForceYouTubeRestrict");
                BackupValueIfNeeded(key, "ForceGoogleSafeSearch");
                BackupValueIfNeeded(key, "DnsOverHttpsMode");
                BackupValueIfNeeded(key, "URLBlocklist");

                // Chromium enterprise policies: strict YouTube Restricted Mode
                // and forced Google SafeSearch. These are defense-in-depth
                // controls for managed Chrome/Edge, not universal content filters.
                key.SetValue("ForceYouTubeRestrict", 2, RegistryValueKind.DWord);
                key.SetValue("ForceGoogleSafeSearch", 1, RegistryValueKind.DWord);
                key.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                ApplyUrlBlocklist(key);
                logger.LogInformation("Enforced managed YouTube, Google SafeSearch, DNS and URL policies for {Browser}.", browser.Name);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Failed to enforce browser policy for {Browser}.", browser.Name);
            }
        }
    }

    public void RestoreManagedPolicies()
    {
        _blockedDomains = [];
        foreach (var browser in ManagedBrowsers)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(browser.RegistryPath, writable: true);
                if (key is null) continue;
                RestoreValue(key, "ForceYouTubeRestrict");
                RestoreValue(key, "ForceGoogleSafeSearch");
                RestoreValue(key, "DnsOverHttpsMode");
                RestoreValue(key, "URLBlocklist");
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Failed to restore original browser policy for {Browser}.", browser.Name);
            }
        }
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
        else
        {
            key.DeleteValue(valueName, throwOnMissingValue: false);
        }

        key.DeleteValue(capturedName, throwOnMissingValue: false);
        key.DeleteValue(BackupPrefix + valueName + "_HadValue", throwOnMissingValue: false);
        key.DeleteValue(BackupPrefix + valueName + "_Kind", throwOnMissingValue: false);
        key.DeleteValue(BackupPrefix + valueName + "_Data", throwOnMissingValue: false);
    }

    private void ApplyUrlBlocklist(RegistryKey key)
    {
        var original = key.GetValue(BackupPrefix + "URLBlocklist_Data") as string[] ?? [];
        var managed = _blockedDomains.Select(domain => $"*://[*.]{domain}/*");
        var combined = original.Concat(managed).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (combined.Length > 0)
            key.SetValue("URLBlocklist", combined, RegistryValueKind.MultiString);
        else
            key.DeleteValue("URLBlocklist", throwOnMissingValue: false);
    }
}
