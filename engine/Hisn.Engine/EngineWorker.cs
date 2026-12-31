using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Hisn.Engine;

public sealed class EngineWorker(ILogger<EngineWorker> logger, ILogger<BrowserPolicyManager> browserLogger) : BackgroundService
{
    private const string PipeName = "HisnWindows.Control";
    private readonly FirewallManager _firewall = new(logger);
    private readonly BrowserPolicyManager _browserPolicies = new(browserLogger);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("Hisn Windows Engine started.");

        // Apply at startup and reassert periodically so ordinary users cannot
        // silently relax managed Chrome/Edge YouTube restrictions.
        _browserPolicies.EnforceStrictYouTubeMode();
        var policyTask = ReassertBrowserPoliciesAsync(stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var pipe = CreateServer();
                await pipe.WaitForConnectionAsync(stoppingToken);
                await HandleClientAsync(pipe, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Control-pipe request failed.");
                await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken);
            }
        }

        await policyTask;
    }

    private async Task ReassertBrowserPoliciesAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(2));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
                _browserPolicies.EnforceStrictYouTubeMode();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal service shutdown.
        }
    }

    private static NamedPipeServerStream CreateServer()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(
            PipeName, PipeDirection.InOut, 8, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, 4096, 4096, security);
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 4096, leaveOpen: true);
        await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };

        var line = await reader.ReadLineAsync(ct);
        if (string.IsNullOrWhiteSpace(line) || line.Length > 16_384)
        {
            await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = "Invalid request." }));
            return;
        }

        using var document = JsonDocument.Parse(line);
        var root = document.RootElement;
        var command = root.TryGetProperty("command", out var cmd) ? cmd.GetString() : null;

        if (string.Equals(command, "status", StringComparison.Ordinal))
        {
            await writer.WriteLineAsync(JsonSerializer.Serialize(new
            {
                ok = true,
                service = "running",
                youtubeRestrictedMode = "strict",
                managedBrowsers = new[] { "Google Chrome", "Microsoft Edge" },
                engineVersion = typeof(EngineWorker).Assembly.GetName().Version?.ToString()
            }));
            return;
        }

        if (!IsAdministratorClient(pipe))
        {
            await writer.WriteLineAsync(JsonSerializer.Serialize(new
            {
                ok = false,
                error = "Administrator approval is required for policy changes."
            }));
            return;
        }

        if (string.Equals(command, "blockIp", StringComparison.Ordinal))
        {
            var value = root.TryGetProperty("ip", out var ipElement) ? ipElement.GetString() : null;
            var result = await _firewall.BlockIpAsync(value, ct);
            await writer.WriteLineAsync(JsonSerializer.Serialize(result));
            return;
        }

        if (string.Equals(command, "unblockIp", StringComparison.Ordinal))
        {
            var value = root.TryGetProperty("ip", out var ipElement) ? ipElement.GetString() : null;
            var result = await _firewall.UnblockIpAsync(value, ct);
            await writer.WriteLineAsync(JsonSerializer.Serialize(result));
            return;
        }

        await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = "Unknown command." }));
    }

    private static bool IsAdministratorClient(NamedPipeServerStream pipe)
    {
        var isAdministrator = false;
        pipe.RunAsClient(() =>
        {
            using var identity = WindowsIdentity.GetCurrent();
            isAdministrator = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        });
        return isAdministrator;
    }
}
