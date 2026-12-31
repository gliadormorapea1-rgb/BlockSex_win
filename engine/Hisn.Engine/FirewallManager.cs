using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Hisn.Engine;

public sealed class FirewallManager(ILogger logger)
{
    private const string RulePrefix = "HisnWindows Managed IP ";

    public async Task<object> BlockIpAsync(string? rawIp, CancellationToken ct)
    {
        if (!IPAddress.TryParse(rawIp, out var address))
            return new { ok = false, error = "Invalid IPv4 or IPv6 address." };

        var ip = address.ToString();
        var ruleName = GetRuleName(ip);
        var result = await RunNetshAsync(
            ["advfirewall", "firewall", "add", "rule",
             $"name={ruleName}", "dir=out", "action=block",
             $"remoteip={ip}", "profile=any", "enable=yes"], ct);

        if (result.ExitCode != 0)
        {
            logger.LogError("Firewall rejected IP block for {IP}: {Error}", ip, result.Error);
            return new { ok = false, error = "Windows Firewall rejected the rule.", details = result.Error };
        }

        return new { ok = true, ip, rule = ruleName, message = "Outbound IP block rule installed." };
    }

    public async Task<object> UnblockIpAsync(string? rawIp, CancellationToken ct)
    {
        if (!IPAddress.TryParse(rawIp, out var address))
            return new { ok = false, error = "Invalid IPv4 or IPv6 address." };

        var ip = address.ToString();
        var result = await RunNetshAsync(
            ["advfirewall", "firewall", "delete", "rule", $"name={GetRuleName(ip)}"], ct);

        if (result.ExitCode == 0)
            return new { ok = true, ip, error = (string?)null, details = (string?)null, message = "Managed IP rule removed." };

        return new { ok = false, ip, error = "Could not remove the managed rule.", details = result.Error, message = (string?)null };
    }

    private static string GetRuleName(string ip)
    {
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(ip)))[..16];
        return RulePrefix + digest;
    }

    private static async Task<(int ExitCode, string Error)> RunNetshAsync(
        IEnumerable<string> arguments, CancellationToken ct)
    {
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "netsh.exe"),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);

        using var process = Process.Start(start);
        if (process is null) return (-1, "Unable to start netsh.exe.");
        var stderr = process.StandardError.ReadToEndAsync(ct);
        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        var error = await stderr;
        _ = await stdout;
        return (process.ExitCode, error);
    }
}
