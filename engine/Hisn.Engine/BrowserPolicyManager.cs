using Microsoft.Win32;

namespace Hisn.Engine;

public sealed class BrowserPolicyManager(ILogger<BrowserPolicyManager> logger)
{
    private const string OriginalBlocklistValue = "HisnWindowsOriginalURLBlocklist";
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

                key.SetValue("ForceYouTubeRestrict", 2, RegistryValueKind.DWord);
                key.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                key.SetValue("ForceGoogleSafeSearch", 1, RegistryValueKind.DWord);
                key.SetValue("ForceBingSafeSearch", 1, RegistryValueKind.DWord);
                ApplyUrlBlocklist(key);
                logger.LogInformation("Enforced managed YouTube, DNS, SafeSearch and URL policies for {Browser}.", browser.Name);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Failed to enforce browser policy for {Browser}.", browser.Name);
            }
        }
    }

    private void ApplyUrlBlocklist(RegistryKey key)
    {
        var original = key.GetValue(OriginalBlocklistValue) as string[];
        if (original is null)
        {
            original = key.GetValue("URLBlocklist") as string[] ?? [];
            key.SetValue(OriginalBlocklistValue, original, RegistryValueKind.MultiString);
        }

        var managed = _blockedDomains.Select(domain => $"*://[*.]{domain}/*");
        var combined = original.Concat(managed).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (combined.Length > 0)
            key.SetValue("URLBlocklist", combined, RegistryValueKind.MultiString);
        else
            key.DeleteValue("URLBlocklist", throwOnMissingValue: false);
    }
}
