using Microsoft.Win32;

namespace Hisn.Engine;

public sealed class BrowserPolicyManager(ILogger<BrowserPolicyManager> logger)
{
    private static readonly (string Name, string RegistryPath)[] ManagedBrowsers =
    [
        ("Google Chrome", @"SOFTWARE\Policies\Google\Chrome"),
        ("Microsoft Edge", @"SOFTWARE\Policies\Microsoft\Edge")
    ];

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

                // 2 = Strict Restricted Mode. This is a managed browser policy,
                // not a content-classification guarantee for every video.
                key.SetValue("ForceYouTubeRestrict", 2, RegistryValueKind.DWord);
                key.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                key.SetValue("ForceGoogleSafeSearch", 1, RegistryValueKind.DWord);
                key.SetValue("ForceBingSafeSearch", 1, RegistryValueKind.DWord);
                logger.LogInformation("Enforced YouTube Restricted Mode, browser DoH-off, and SafeSearch for {Browser}.", browser.Name);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Failed to enforce YouTube Restricted Mode for {Browser}.", browser.Name);
            }
        }
    }
}
