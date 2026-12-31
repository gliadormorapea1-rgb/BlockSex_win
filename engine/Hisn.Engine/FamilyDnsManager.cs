using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Hisn.Engine;

/// <summary>
/// Applies Cloudflare Family DNS to active Windows network adapters and restores
/// the exact pre-existing DNS server lists during disable/uninstall.
/// This is DNS-layer filtering, not a VPN-proof network filter.
/// </summary>
public sealed class FamilyDnsManager(ILogger<FamilyDnsManager> logger)
{
    private readonly string _directory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HisnWindows", "Policy");
    private string BackupPath => Path.Combine(_directory, "family-dns.bin");

    public async Task<object> ApplyAsync(bool enabled, CancellationToken ct)
    {
        if (enabled)
        {
            Directory.CreateDirectory(_directory);
            RestrictDirectory();
            if (!File.Exists(BackupPath))
            {
                var capture = await RunPowerShellAsync(
                    "$ErrorActionPreference='Stop'; $rows=@(Get-DnsClientServerAddress | Where-Object { $_.InterfaceIndex -gt 0 } | Select-Object InterfaceIndex,AddressFamily,ServerAddresses); ConvertTo-Json -InputObject $rows -Depth 4 -Compress",
                    ct);
                if (capture.ExitCode != 0 || string.IsNullOrWhiteSpace(capture.Output))
                    return new { ok = false, message = "Could not back up existing DNS settings; Family DNS was not changed.", error = capture.Error };

                try
                {
                    using var parsed = JsonDocument.Parse(capture.Output);
                    var protectedBytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(capture.Output), null, DataProtectionScope.LocalMachine);
                    File.WriteAllBytes(BackupPath, protectedBytes);
                }
                catch (Exception ex) when (ex is JsonException or CryptographicException or IOException or UnauthorizedAccessException)
                {
                    logger.LogError(ex, "Unable to protect original DNS configuration.");
                    return new { ok = false, message = "Could not securely save original DNS settings; Family DNS was not changed." };
                }
            }

            var apply = await RunPowerShellAsync(
                "$ErrorActionPreference='Stop'; $errors=@(); $adapters=@(Get-NetAdapter -IncludeHidden | Where-Object { $_.Status -eq 'Up' -and $_.ifIndex -gt 0 }); foreach($n in $adapters){ try { Set-DnsClientServerAddress -InterfaceIndex $n.ifIndex -AddressFamily IPv4 -ServerAddresses @('1.1.1.3','1.0.0.3') -ErrorAction Stop } catch { $errors += ($n.Name + ' IPv4: ' + $_.Exception.Message) }; try { Set-DnsClientServerAddress -InterfaceIndex $n.ifIndex -AddressFamily IPv6 -ServerAddresses @('2606:4700:4700::1113','2606:4700:4700::1003') -ErrorAction Stop } catch { $errors += ($n.Name + ' IPv6: ' + $_.Exception.Message) } }; if($errors.Count){ $errors -join '; '; exit 2 }; 'Family DNS applied to ' + $adapters.Count + ' active adapters.'",
                ct);
            if (apply.ExitCode != 0)
                logger.LogWarning("Family DNS partially failed: {Error}", apply.Error + " " + apply.Output);
            return new { ok = apply.ExitCode == 0, enabled = true, message = apply.Output.Trim(), error = apply.Error };
        }

        if (!File.Exists(BackupPath))
            return new { ok = true, enabled = false, message = "No saved DNS configuration needs restoring." };

        try
        {
            var protectedBytes = await File.ReadAllBytesAsync(BackupPath, ct);
            var originalJson = Encoding.UTF8.GetString(ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.LocalMachine));
            using var parsed = JsonDocument.Parse(originalJson);
            var safeJson = "'" + originalJson.Replace("'", "''", StringComparison.Ordinal) + "'";
            var restoreScript = "$ErrorActionPreference='Stop'; $rows=ConvertFrom-Json -InputObject " + safeJson +
                "; $errors=@(); $adapters=@(Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -gt 0 }); " +
                "foreach($n in $adapters){ foreach($family in @(@{Name='IPv4';Code=2},@{Name='IPv6';Code=23})){ " +
                "$r=$rows | Where-Object { [int]$_.InterfaceIndex -eq [int]$n.ifIndex -and [int]$_.AddressFamily -eq [int]$family.Code } | Select-Object -First 1; " +
                "try { if($r -and @($r.ServerAddresses).Count -gt 0){ Set-DnsClientServerAddress -InterfaceIndex $n.ifIndex -AddressFamily $family.Name -ServerAddresses @($r.ServerAddresses) -ErrorAction Stop } else { Set-DnsClientServerAddress -InterfaceIndex $n.ifIndex -AddressFamily $family.Name -ResetServerAddresses -ErrorAction Stop } } catch { $errors += ($n.Name + ' ' + $family.Name + ': ' + $_.Exception.Message) } } }; " +
                "if($errors.Count){ $errors -join '; '; exit 2 }; 'Original DNS settings restored.'";
            var restore = await RunPowerShellAsync(restoreScript, ct);
            if (restore.ExitCode != 0)
                return new { ok = false, enabled = true, message = "Could not fully restore original DNS settings; backup was retained for retry.", error = restore.Error + " " + restore.Output };
            File.Delete(BackupPath);
            return new { ok = true, enabled = false, message = restore.Output.Trim() };
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or IOException or UnauthorizedAccessException)
        {
            logger.LogError(ex, "Unable to restore original DNS settings.");
            return new { ok = false, enabled = true, message = "DNS backup could not be read; it was retained.", error = ex.Message };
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

    private static async Task<(int ExitCode, string Output, string Error)> RunPowerShellAsync(string script, CancellationToken ct)
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var executable = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var start = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-ExecutionPolicy");
        start.ArgumentList.Add("Bypass");
        start.ArgumentList.Add("-EncodedCommand");
        start.ArgumentList.Add(encoded);
        using var process = Process.Start(start);
        if (process is null) return (-1, "", "Unable to start Windows PowerShell.");
        var outputTask = process.StandardOutput.ReadToEndAsync(ct);
        var errorTask = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        return (process.ExitCode, await outputTask, await errorTask);
    }
}
