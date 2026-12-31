using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using System.Collections.Concurrent;

namespace Hisn.Engine;

public sealed class EngineWorker(ILogger<EngineWorker> logger, ILogger<BrowserPolicyManager> browserLogger, ILogger<PolicyEnforcer> policyLogger, ILogger<VpnFirewallManager> vpnLogger, ILogger<FamilyDnsManager> familyDnsLogger) : BackgroundService
{
    private const string PipeName = "HisnWindows.Control";
    private readonly FirewallManager _firewall = new(logger);
    private readonly BrowserPolicyManager _browserPolicies = new(browserLogger);
    private readonly PasswordVault _passwordVault = new();
    private readonly PolicyEnforcer _policyEnforcer = new(policyLogger);
    private readonly VpnFirewallManager _vpnFirewall = new(vpnLogger);
    private readonly FamilyDnsManager _familyDns = new(familyDnsLogger);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _sessions = new();
    private readonly SemaphoreSlim _requestGate = new SemaphoreSlim(1, 1);
    private readonly string _settingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "HisnWindows", "Policy", "engine-settings.bin");
    private readonly string _monitorLogPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "HisnWindows", "Logs", "protection-monitor.jsonl");
    private readonly object _monitorSync = new();
    private DateTimeOffset? _lastMonitorCheckUtc;
    private string _monitorState = "starting";
    private string _monitorDetails = "Protection monitor is starting.";
    private string _monitorChecksJson = "{}";
    private JsonElement _vpnPolicy;
    private bool _hasPersistedSettings;
    private bool _allowlistMode;
    private string[] _allowlistDomains = [];
    private bool _blockVpnExtensions;
    private bool _familyDnsEnabled;
    private bool _blockBrowserProxy;
    private bool _blockDoh = true;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("Hisn Windows Engine started.");

        LoadPersistedSettings();
        if (_hasPersistedSettings)
        {
            _browserPolicies.SetPolicy(_policyEnforcer.BlockedDomains, _allowlistMode, _allowlistDomains,
                _blockVpnExtensions, _familyDnsEnabled, _blockBrowserProxy, _blockDoh);
            if (_vpnPolicy.ValueKind == JsonValueKind.Object)
                await _vpnFirewall.ApplyAsync(_vpnPolicy, stoppingToken);
            if (_familyDnsEnabled)
                await _familyDns.ApplyAsync(true, stoppingToken);
        }
        else
        {
            // Older installations have no persisted engine-settings snapshot.
            // Leave their already-applied browser/DNS/firewall policy artifacts
            // untouched until the desktop app sends a fresh applyPolicy command.
            logger.LogInformation("No persisted engine settings found; leaving existing machine policy artifacts untouched.");
        }
        var policyTask = ReassertBrowserPoliciesAsync(stoppingToken);
        var enforcementTask = _policyEnforcer.ReassertAsync(stoppingToken);
        var watchdogTask = RunProtectionWatchdogAsync(stoppingToken);
        var activeClients = new ConcurrentDictionary<int, Task>();
        using var clientSlots = new SemaphoreSlim(8, 8);
        var nextClientId = 0;

        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            var slotAcquired = false;
            try
            {
                await clientSlots.WaitAsync(stoppingToken);
                slotAcquired = true;
                pipe = CreateServer();
                await pipe.WaitForConnectionAsync(stoppingToken);

                var clientId = Interlocked.Increment(ref nextClientId);
                var connectedPipe = pipe;
                pipe = null;
                var clientTask = HandleClientSafelyAsync(connectedPipe, stoppingToken, clientSlots);
                activeClients[clientId] = clientTask;
                _ = clientTask.ContinueWith(
                    _ => activeClients.TryRemove(clientId, out _),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                slotAcquired = false;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                pipe?.Dispose();
                if (slotAcquired) clientSlots.Release();
                break;
            }
            catch (Exception ex)
            {
                pipe?.Dispose();
                if (slotAcquired) clientSlots.Release();
                logger.LogError(ex, "Control-pipe accept failed.");
                try { await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken); }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            }
        }

        await Task.WhenAll(activeClients.Values);
        await Task.WhenAll(policyTask, enforcementTask, watchdogTask);
    }

    private async Task HandleClientSafelyAsync(
        NamedPipeServerStream pipe,
        CancellationToken ct,
        SemaphoreSlim clientSlots)
    {
        using (pipe)
        {
            var requestGateEntered = false;
            try
            {
                await _requestGate.WaitAsync(ct);
                requestGateEntered = true;
                await HandleClientAsync(pipe, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Normal service shutdown.
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Control-pipe client request failed.");
            }
            finally
            {
                if (requestGateEntered) _requestGate.Release();
                clientSlots.Release();
            }
        }
    }


    private async Task RunProtectionWatchdogAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                await _requestGate.WaitAsync(ct);
                try
                {
                    if (!_hasPersistedSettings)
                    {
                        RecordMonitorResult("not_configured", "No saved protection policy; waiting for the first policy setup.", new
                        {
                            service = "running",
                            policy = "not_configured"
                        });
                        continue;
                    }

                    var checks = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["service"] = "running",
                        ["hosts_and_process_rules"] = "enforced_by_5_second_worker"
                    };

                    try
                    {
                        _browserPolicies.SetPolicy(_policyEnforcer.BlockedDomains, _allowlistMode, _allowlistDomains,
                            _blockVpnExtensions, _familyDnsEnabled, _blockBrowserProxy, _blockDoh);
                        checks["browser_policies"] = "reapplied";
                    }
                    catch (Exception ex)
                    {
                        checks["browser_policies"] = "failed";
                        logger.LogError(ex, "Protection watchdog could not reapply browser policies.");
                    }

                    if (_vpnPolicy.ValueKind == JsonValueKind.Object)
                    {
                        try
                        {
                            var vpnResult = await _vpnFirewall.ApplyAsync(_vpnPolicy, ct);
                            var vpnOk = JsonSerializer.SerializeToElement(vpnResult).TryGetProperty("ok", out var ok) &&
                                ok.ValueKind == JsonValueKind.True;
                            checks["vpn_firewall"] = vpnOk ? "reapplied" : "failed";
                        }
                        catch (Exception ex)
                        {
                            checks["vpn_firewall"] = "failed";
                            logger.LogError(ex, "Protection watchdog could not reapply VPN firewall policy.");
                        }
                    }
                    else checks["vpn_firewall"] = "not_configured";

                    try
                    {
                        var dnsResult = await _familyDns.ApplyAsync(_familyDnsEnabled, ct);
                        var dnsOk = JsonSerializer.SerializeToElement(dnsResult).TryGetProperty("ok", out var ok) &&
                            ok.ValueKind == JsonValueKind.True;
                        checks["family_dns"] = !_familyDnsEnabled && dnsOk ? "not_enabled" : dnsOk ? "reapplied" : "failed";
                    }
                    catch (Exception ex)
                    {
                        checks["family_dns"] = "failed";
                        logger.LogError(ex, "Protection watchdog could not reapply Family DNS policy.");
                    }

                    var failed = checks.Values.Any(value => value == "failed");
                    RecordMonitorResult(failed ? "degraded" : "healthy",
                        failed ? "One or more protection components could not be reapplied." : "Scheduled protection check completed.",
                        checks);
                }
                finally
                {
                    _requestGate.Release();
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Normal service shutdown.
        }
    }

    private void RecordMonitorResult(string state, string details, object checks)
    {
        var timestamp = DateTimeOffset.UtcNow;
        lock (_monitorSync)
        {
            _lastMonitorCheckUtc = timestamp;
            _monitorState = state;
            _monitorDetails = details;
            _monitorChecksJson = JsonSerializer.Serialize(checks);
        }

        try
        {
            var directory = Path.GetDirectoryName(_monitorLogPath)!;
            Directory.CreateDirectory(directory);
            if (File.Exists(_monitorLogPath) && new FileInfo(_monitorLogPath).Length > 2 * 1024 * 1024)
            {
                var previous = _monitorLogPath + ".1";
                File.Copy(_monitorLogPath, previous, overwrite: true);
                File.WriteAllText(_monitorLogPath, string.Empty);
            }
            var entry = JsonSerializer.Serialize(new { timestamp, state, details, checks });
            File.AppendAllText(_monitorLogPath, entry + Environment.NewLine, new UTF8Encoding(false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogError(ex, "Unable to persist protection monitor log.");
        }

        if (state == "degraded")
            logger.LogWarning("Protection watchdog reported degraded protection: {Details}", details);
        else
            logger.LogInformation("Protection watchdog state: {State}. {Details}", state, details);
    }

    private object GetMonitorSnapshot()
    {
        lock (_monitorSync)
        {
            return new
            {
                intervalSeconds = 30,
                lastCheckUtc = _lastMonitorCheckUtc,
                state = _monitorState,
                details = _monitorDetails,
                checks = JsonSerializer.Deserialize<JsonElement>(_monitorChecksJson),
                logPath = _monitorLogPath
            };
        }
    }

    private async Task ReassertBrowserPoliciesAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(2));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                if (_hasPersistedSettings)
                    _browserPolicies.SetPolicy(_policyEnforcer.BlockedDomains, _allowlistMode, _allowlistDomains,
                        _blockVpnExtensions, _familyDnsEnabled, _blockBrowserProxy, _blockDoh);
            }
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
        if (string.IsNullOrWhiteSpace(line) || line.Length > 1_048_576)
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
                administratorPasswordConfigured = _passwordVault.IsConfigured,
                managedBrowsers = new[] { "Google Chrome", "Microsoft Edge" },
                monitor = GetMonitorSnapshot(),
                engineVersion = typeof(EngineWorker).Assembly.GetName().Version?.ToString()
            }));
            return;
        }

        if (string.Equals(command, "setPassword", StringComparison.Ordinal))
        {
            if (!IsAdministratorClient(pipe))
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = "Administrator approval is required to initialize the password." }));
                return;
            }
            var newPassword = root.TryGetProperty("password", out var newPasswordElement) ? newPasswordElement.GetString() : null;
            try
            {
                if (_passwordVault.IsConfigured)
                    throw new InvalidOperationException("Administrator password is already configured.");
                _passwordVault.SetPassword(newPassword ?? string.Empty);
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = true, configured = true, sessionToken = CreateSessionToken() }));
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException or CryptographicException)
            {
                logger.LogWarning(ex, "Administrator password initialization failed.");
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = ex.Message }));
            }
            return;
        }

        if (string.Equals(command, "verifyPassword", StringComparison.Ordinal))
        {
            var candidate = root.TryGetProperty("password", out var candidateElement) ? candidateElement.GetString() : null;
            var valid = _passwordVault.IsConfigured && _passwordVault.Verify(candidate ?? string.Empty);
            await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = true, valid, sessionToken = valid ? CreateSessionToken() : null }));
            return;
        }

        if (string.Equals(command, "changePassword", StringComparison.Ordinal))
        {
            var currentPassword = root.TryGetProperty("currentPassword", out var currentElement) ? currentElement.GetString() : null;
            var newPassword = root.TryGetProperty("newPassword", out var newElement) ? newElement.GetString() : null;
            try
            {
                if (!_passwordVault.ChangePassword(currentPassword ?? string.Empty, newPassword ?? string.Empty))
                {
                    await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = "كلمة المرور الحالية غير صحيحة أو تم إيقاف المحاولات مؤقتًا." }));
                    return;
                }
                _sessions.Clear();
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = true, message = "تم تغيير كلمة المرور. سجّل الدخول مرة أخرى." }));
            }
            catch (ArgumentException ex)
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = ex.Message }));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
            {
                logger.LogError(ex, "Administrator password change failed.");
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = "تعذر حفظ كلمة المرور الجديدة." }));
            }
            return;
        }

        if (string.Equals(command, "refreshSession", StringComparison.Ordinal))
        {
            var token = root.TryGetProperty("sessionToken", out var tokenElement) ? tokenElement.GetString() : null;
            if (!IsValidSessionToken(token))
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = "Administrator session expired." }));
                return;
            }
            _sessions[token!] = DateTimeOffset.UtcNow.AddMinutes(10);
            await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = true }));
            return;
        }

        if (string.Equals(command, "applyPolicy", StringComparison.Ordinal) ||
            string.Equals(command, "clearPolicy", StringComparison.Ordinal))
        {
            var token = root.TryGetProperty("sessionToken", out var tokenElement) ? tokenElement.GetString() : null;
            if (!IsValidSessionToken(token))
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = "An active administrator session is required." }));
                return;
            }
            if (string.Equals(command, "applyPolicy", StringComparison.Ordinal))
            {
                var siteAndAppResult = _policyEnforcer.Apply(root);
                var vpnResult = root.TryGetProperty("vpn", out var vpnPolicy) && vpnPolicy.ValueKind == JsonValueKind.Object
                    ? await _vpnFirewall.ApplyAsync(vpnPolicy, ct)
                    : null;
                _allowlistMode = root.TryGetProperty("allowlistMode", out var allowMode) && allowMode.ValueKind == JsonValueKind.True;
                _allowlistDomains = root.TryGetProperty("allowlistDomains", out var allowDomains) && allowDomains.ValueKind == JsonValueKind.Array
                    ? allowDomains.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToArray()
                    : Array.Empty<string>();
                _blockVpnExtensions = vpnPolicy.ValueKind == JsonValueKind.Object &&
                    vpnPolicy.TryGetProperty("blockProxyExtensions", out var extensionToggle) && extensionToggle.ValueKind == JsonValueKind.True;
                _familyDnsEnabled = vpnPolicy.ValueKind == JsonValueKind.Object &&
                    vpnPolicy.TryGetProperty("familyDnsEnabled", out var familyDns) && familyDns.ValueKind == JsonValueKind.True;
                _blockBrowserProxy = vpnPolicy.ValueKind == JsonValueKind.Object &&
                    vpnPolicy.TryGetProperty("blockBrowserVpnFlags", out var browserVpn) && browserVpn.ValueKind == JsonValueKind.True;
                _blockDoh = vpnPolicy.ValueKind == JsonValueKind.Object &&
                    vpnPolicy.TryGetProperty("blockDohDot", out var dohToggle) && dohToggle.ValueKind == JsonValueKind.True;
                _vpnPolicy = vpnPolicy.ValueKind == JsonValueKind.Object ? vpnPolicy.Clone() : default;
                _hasPersistedSettings = true;
                SavePersistedSettings();
                _browserPolicies.SetPolicy(_policyEnforcer.BlockedDomains, _allowlistMode, _allowlistDomains, _blockVpnExtensions, _familyDnsEnabled, _blockBrowserProxy, _blockDoh);
                var familyDnsResult = await _familyDns.ApplyAsync(_familyDnsEnabled, ct);
                var familyDnsOk = JsonSerializer.SerializeToElement(familyDnsResult).GetProperty("ok").GetBoolean();
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = familyDnsOk, siteAndApp = siteAndAppResult, vpn = vpnResult, familyDns = familyDnsResult }));
            }
            else
            {
                var clearResult = _policyEnforcer.Clear();
                _allowlistMode = false;
                _allowlistDomains = [];
                _blockVpnExtensions = false;
                _familyDnsEnabled = false;
                _blockBrowserProxy = false;
                _blockDoh = true;
                _vpnPolicy = default;
                _hasPersistedSettings = true;
                SavePersistedSettings();
                _browserPolicies.RestoreManagedPolicies();
                await _vpnFirewall.ClearAsync(ct);
                var familyDnsResult = await _familyDns.ApplyAsync(false, ct);
                var familyDnsOk = JsonSerializer.SerializeToElement(familyDnsResult).GetProperty("ok").GetBoolean();
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = familyDnsOk, message = "Managed policies and firewall rules cleared.", familyDns = familyDnsResult }));
            }
            return;
        }

        if (string.Equals(command, "blockIp", StringComparison.Ordinal) ||
            string.Equals(command, "unblockIp", StringComparison.Ordinal))
        {
            var candidate = root.TryGetProperty("password", out var candidateElement) ? candidateElement.GetString() : null;
            var token = root.TryGetProperty("sessionToken", out var tokenElement) ? tokenElement.GetString() : null;
            if (!IsValidSessionToken(token) && (!_passwordVault.IsConfigured || !_passwordVault.Verify(candidate ?? string.Empty)))
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(new { ok = false, error = "A valid administrator password or active session is required." }));
                return;
            }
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

    private void LoadPersistedSettings()
    {
        try
        {
            if (!File.Exists(_settingsPath)) return;
            var protectedBytes = File.ReadAllBytes(_settingsPath);
            var payload = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.LocalMachine);
            var saved = JsonSerializer.Deserialize<EngineSettingsSnapshot>(payload);
            CryptographicOperations.ZeroMemory(payload);
            if (saved is null) return;
            _hasPersistedSettings = true;
            _allowlistMode = saved.AllowlistMode;
            _allowlistDomains = saved.AllowlistDomains ?? [];
            _blockVpnExtensions = saved.BlockVpnExtensions;
            _familyDnsEnabled = saved.FamilyDnsEnabled;
            _blockBrowserProxy = saved.BlockBrowserProxy;
            _blockDoh = saved.BlockDoh;
            _vpnPolicy = saved.VpnPolicy ?? default;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            logger.LogError(ex, "Unable to load persisted engine settings; preserving the existing on-machine policy artifacts.");
        }
    }

    private void SavePersistedSettings()
    {
        try
        {
            var directory = Path.GetDirectoryName(_settingsPath)!;
            Directory.CreateDirectory(directory);
            var payload = JsonSerializer.SerializeToUtf8Bytes(new EngineSettingsSnapshot(
                _allowlistMode, _allowlistDomains, _blockVpnExtensions, _familyDnsEnabled,
                _blockBrowserProxy, _blockDoh, _vpnPolicy.ValueKind == JsonValueKind.Undefined ? null : _vpnPolicy));
            var protectedBytes = ProtectedData.Protect(payload, null, DataProtectionScope.LocalMachine);
            var temporaryPath = _settingsPath + ".new";
            File.WriteAllBytes(temporaryPath, protectedBytes);

            var fileSecurity = new FileSecurity();
            fileSecurity.SetAccessRuleProtection(true, false);
            fileSecurity.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, AccessControlType.Allow));
            fileSecurity.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, AccessControlType.Allow));
            new FileInfo(temporaryPath).SetAccessControl(fileSecurity);
            File.Move(temporaryPath, _settingsPath, overwrite: true);
            _hasPersistedSettings = true;
            CryptographicOperations.ZeroMemory(payload);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException or InvalidOperationException)
        {
            logger.LogError(ex, "Unable to persist engine settings.");
        }
    }

    private sealed record EngineSettingsSnapshot(
        bool AllowlistMode,
        string[]? AllowlistDomains,
        bool BlockVpnExtensions,
        bool FamilyDnsEnabled,
        bool BlockBrowserProxy,
        bool BlockDoh,
        JsonElement? VpnPolicy);

    private string CreateSessionToken()
    {
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        _sessions[token] = DateTimeOffset.UtcNow.AddMinutes(10);
        return token;
    }

    private bool IsValidSessionToken(string? token)
    {
        if (string.IsNullOrWhiteSpace(token) || !_sessions.TryGetValue(token, out var expires)) return false;
        if (expires > DateTimeOffset.UtcNow) return true;
        _sessions.TryRemove(token, out _);
        return false;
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
