using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace Hisn.Engine;

/// <summary>
/// Machine-scoped administrator credential verifier. The verifier file is
/// protected with DPAPI LocalMachine and an ACL limited to SYSTEM/Admins.
/// Passwords are never persisted or passed to child processes.
/// </summary>
public sealed class PasswordVault
{
    private const int Iterations = 600_000;
    private const int SaltBytes = 32;
    private const int HashBytes = 32;
    private static readonly TimeSpan BaseLockout = TimeSpan.FromSeconds(5);
    private readonly object _sync = new();
    private readonly string _directory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "HisnWindows", "Security");
    private readonly string _file;
    private int _failedAttempts;
    private DateTimeOffset _lockedUntil = DateTimeOffset.MinValue;

    public PasswordVault() => _file = Path.Combine(_directory, "credential.bin");

    public bool IsConfigured => File.Exists(_file);

    public void SetPassword(string password)
    {
        ValidatePassword(password);
        lock (_sync)
        {
            if (File.Exists(_file))
                throw new InvalidOperationException("Administrator password is already configured.");

            EnsureProtectedDirectory();
            var salt = RandomNumberGenerator.GetBytes(SaltBytes);
            var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashBytes);
            var payload = JsonSerializer.SerializeToUtf8Bytes(new CredentialRecord(
                Convert.ToBase64String(salt), Convert.ToBase64String(hash), Iterations));
            var protectedPayload = ProtectedData.Protect(payload, null, DataProtectionScope.LocalMachine);
            WriteProtectedFile(protectedPayload);
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    public bool ChangePassword(string currentPassword, string newPassword)
    {
        ValidatePassword(newPassword);
        lock (_sync)
        {
            if (!Verify(currentPassword)) return false;
            EnsureProtectedDirectory();
            var salt = RandomNumberGenerator.GetBytes(SaltBytes);
            var hash = Rfc2898DeriveBytes.Pbkdf2(newPassword, salt, Iterations, HashAlgorithmName.SHA256, HashBytes);
            var payload = JsonSerializer.SerializeToUtf8Bytes(new CredentialRecord(
                Convert.ToBase64String(salt), Convert.ToBase64String(hash), Iterations));
            try
            {
                var protectedPayload = ProtectedData.Protect(payload, null, DataProtectionScope.LocalMachine);
                WriteProtectedFile(protectedPayload);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
                CryptographicOperations.ZeroMemory(hash);
                CryptographicOperations.ZeroMemory(salt);
            }
        }
    }

    public bool Verify(string password)
    {
        lock (_sync)
        {
            var now = DateTimeOffset.UtcNow;
            if (now < _lockedUntil) return false;
            if (!File.Exists(_file)) return false;

            try
            {
                var protectedPayload = File.ReadAllBytes(_file);
                var payload = ProtectedData.Unprotect(protectedPayload, null, DataProtectionScope.LocalMachine);
                var record = JsonSerializer.Deserialize<CredentialRecord>(payload);
                CryptographicOperations.ZeroMemory(payload);
                if (record is null || record.Iterations < 100_000 || record.Iterations > 2_000_000)
                    return RegisterFailure();

                var salt = Convert.FromBase64String(record.Salt);
                var expected = Convert.FromBase64String(record.Hash);
                var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, record.Iterations, HashAlgorithmName.SHA256, expected.Length);
                var valid = CryptographicOperations.FixedTimeEquals(actual, expected);
                CryptographicOperations.ZeroMemory(actual);
                CryptographicOperations.ZeroMemory(expected);
                if (valid)
                {
                    _failedAttempts = 0;
                    _lockedUntil = DateTimeOffset.MinValue;
                    return true;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException or FormatException)
            {
                return RegisterFailure();
            }

            return RegisterFailure();
        }
    }

    private bool RegisterFailure()
    {
        _failedAttempts = Math.Min(_failedAttempts + 1, 10);
        if (_failedAttempts >= 5)
        {
            var multiplier = Math.Pow(2, Math.Min(_failedAttempts - 5, 6));
            _lockedUntil = DateTimeOffset.UtcNow + TimeSpan.FromMilliseconds(BaseLockout.TotalMilliseconds * multiplier);
        }
        return false;
    }

    private static void ValidatePassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 10 || password.Length > 256)
            throw new ArgumentException("Password must contain between 10 and 256 characters.", nameof(password));
    }

    private void EnsureProtectedDirectory()
    {
        Directory.CreateDirectory(_directory);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(_directory).SetAccessControl(security);
    }

    private void WriteProtectedFile(byte[] bytes)
    {
        var temp = _file + ".new";
        File.WriteAllBytes(temp, bytes);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(temp).SetAccessControl(security);
        File.Move(temp, _file, overwrite: true);
    }

    private sealed record CredentialRecord(string Salt, string Hash, int Iterations);
}
