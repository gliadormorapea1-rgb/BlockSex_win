using System.Diagnostics;
using System.Text.Json;

namespace Hisn.Engine;

/// <summary>
/// Adds outbound Windows Firewall rules for common VPN transport defaults.
/// This is a practical deterrent, not a WFP callout and not a guarantee against
/// custom ports, TLS tunnels, or administrator-controlled bypasses.
/// </summary>
public sealed class VpnFirewallManager(ILogger<VpnFirewallManager> logger)
{
    private const string Prefix = "HisnWindows VPN Guard ";

    public async Task<object> ApplyAsync(JsonElement vpn, CancellationToken ct)
    {
        if (!GetBool(vpn, "enforceWindowsFirewall"))
        {
            await ClearAsync(ct);
            return new { ok = true, appliedRules = Array.Empty<string>(), message = "Managed VPN firewall rules are disabled by policy." };
        }

        var rules = new List<(string Name, string Protocol, string Port)>();
        void Add(string label, string protocol, string port) => rules.Add((label, protocol, port));

        if (GetBool(vpn, "blockOpenVpn")) { Add("OpenVPN UDP", "UDP", "1194"); Add("OpenVPN TCP", "TCP", "1194"); }
        if (GetBool(vpn, "blockWireGuard")) Add("WireGuard", "UDP", "51820");
        if (GetBool(vpn, "blockIpsec")) { Add("IPsec IKE", "UDP", "500"); Add("IPsec NAT-T", "UDP", "4500"); }
        if (GetBool(vpn, "blockPptpL2tp")) { Add("PPTP", "TCP", "1723"); Add("L2TP", "UDP", "1701"); }
        if (GetBool(vpn, "blockWarp")) Add("Cloudflare WARP", "UDP", "2408");
        if (GetBool(vpn, "blockShadowsocks")) { Add("Shadowsocks TCP", "TCP", "8388"); Add("Shadowsocks UDP", "UDP", "8388"); }
        if (GetBool(vpn, "blockQuic")) Add("QUIC", "UDP", "443");
        if (GetBool(vpn, "blockDohDot")) Add("DNS over TLS", "TCP", "853");

        if (vpn.TryGetProperty("extraBlockedPorts", out var extra) && extra.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in extra.EnumerateArray())
                if (item.TryGetInt32(out var port) && port is >= 1 and <= 65535)
                    Add("Custom TCP " + port, "TCP", port.ToString());
        }

        // Replace only our own named rules; do not touch other firewall policy.
        await RunNetshAsync(["advfirewall", "firewall", "delete", "rule", "group=HisnWindows VPN Guard"], ct);

        if (vpn.TryGetProperty("blockedIps", out var ips) && ips.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in ips.EnumerateArray())
            {
                var ip = item.GetString();
                if (System.Net.IPAddress.TryParse(ip, out var address))
                    await AddIpRuleAsync(address.ToString(), ct);
            }
        }

        var applied = new List<string>();
        foreach (var rule in rules)
        {
            var name = Prefix + rule.Name;
            var result = await RunNetshAsync(
                ["advfirewall", "firewall", "add", "rule",
                 $"name={name}", "group=HisnWindows VPN Guard", "dir=out", "action=block", $"protocol={rule.Protocol}",
                 $"remoteport={rule.Port}", "profile=any", "enable=yes"], ct);
            if (result.ExitCode == 0) applied.Add(rule.Name);
            else logger.LogWarning("Unable to install VPN guard rule {Rule}: {Error}", rule.Name, result.Error);
        }

        if (GetBool(vpn, "blockIpsec"))
        {
            var result = await RunNetshAsync(
                ["advfirewall", "firewall", "add", "rule", $"name={Prefix}IPsec ESP", "group=HisnWindows VPN Guard",
                 "dir=out", "action=block", "protocol=50", "profile=any", "enable=yes"], ct);
            if (result.ExitCode == 0) applied.Add("IPsec ESP");
        }

        if (GetBool(vpn, "blockPptpL2tp"))
        {
            var result = await RunNetshAsync(
                ["advfirewall", "firewall", "add", "rule", $"name={Prefix}PPTP GRE", "group=HisnWindows VPN Guard",
                 "dir=out", "action=block", "protocol=47", "profile=any", "enable=yes"], ct);
            if (result.ExitCode == 0) applied.Add("PPTP GRE");
        }

        return new
        {
            ok = true,
            appliedRules = applied,
            limitations = new[]
            {
                "Only common default ports and configured IPs are blocked; custom ports and TLS-based tunnels may bypass these rules.",
                "DoH over HTTPS cannot be safely blocked by port without breaking ordinary HTTPS; managed Chrome and Edge receive a DoH-off policy separately.",
                "This is Windows Firewall enforcement, not a signed WFP kernel callout driver."
            }
        };
    }

    public async Task ClearAsync(CancellationToken ct)
    {
        await RunNetshAsync(["advfirewall", "firewall", "delete", "rule", "group=HisnWindows VPN Guard"], ct);
    }

    private async Task AddIpRuleAsync(string ip, CancellationToken ct)
    {
        var digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(ip)))[..16];
        await RunNetshAsync(["advfirewall", "firewall", "add", "rule", $"name=HisnWindows VPN Guard IP {digest}", "group=HisnWindows VPN Guard",
            "dir=out", "action=block", $"remoteip={ip}", "profile=any", "enable=yes"], ct);
    }

    private static bool GetBool(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;

    private static async Task<(int ExitCode, string Error)> RunNetshAsync(IEnumerable<string> arguments, CancellationToken ct)
    {
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "netsh.exe"),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        foreach (var arg in arguments) start.ArgumentList.Add(arg);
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
