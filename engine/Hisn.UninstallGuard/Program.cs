using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace Hisn.UninstallGuard;

internal static class Program
{
    [STAThread]
    private static int Main()
    {
        ApplicationConfiguration.Initialize();
        try
        {
            var credentialConfigured = HasConfiguredCredential();
            JsonElement status;
            try
            {
                status = SendStatusWithServiceRecovery();
            }
            catch (Exception) when (!credentialConfigured)
            {
                MessageBox.Show("لم يتم إنشاء كلمة مرور لحصن على هذا الجهاز. ستتم متابعة الإزالة باستخدام صلاحيات مسؤول Windows.",
                    "حصن ويندوز", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }

            if (status.ValueKind != JsonValueKind.Object ||
                !status.TryGetProperty("administratorPasswordConfigured", out var configured) ||
                !configured.GetBoolean())
            {
                if (credentialConfigured)
                {
                    MessageBox.Show("ملف كلمة المرور موجود لكن خدمة الحماية لا تؤكد حالته. لم تتم الإزالة حفاظًا على الحماية.",
                        "حصن ويندوز", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 4;
                }
                MessageBox.Show("لم يتم إعداد كلمة مرور المشرف. ستتطلب الإزالة صلاحيات مسؤول Windows فقط.",
                    "حصن ويندوز", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }

            using var dialog = new PasswordDialog();
            if (dialog.ShowDialog() != DialogResult.OK) return 2;
            var password = dialog.Password;
            dialog.ClearPassword();
            var result = SendCommand(new { command = "verifyPassword", password });
            password = string.Empty;
            if (!result.TryGetProperty("valid", out var valid) || !valid.GetBoolean()) return 3;
            if (!result.TryGetProperty("sessionToken", out var tokenElement) || string.IsNullOrWhiteSpace(tokenElement.GetString())) return 4;
            var cleanup = SendCommand(new { command = "clearPolicy", sessionToken = tokenElement.GetString() });
            if (!cleanup.TryGetProperty("ok", out var cleanupOk) || !cleanupOk.GetBoolean()) return 4;
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show("تعذر التحقق من كلمة المرور عبر خدمة الحماية. لم تتم الإزالة.\n" + ex.Message,
                "حصن ويندوز", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 4;
        }
    }

    private static bool HasConfiguredCredential()
    {
        var credentialPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "HisnWindows", "Security", "credential.bin");
        return File.Exists(credentialPath);
    }

    private static JsonElement SendStatusWithServiceRecovery()
    {
        try
        {
            return SendCommand(new { command = "status" });
        }
        catch (Exception ex) when (ex is IOException or TimeoutException)
        {
            // The uninstaller is elevated. If the service is installed but stopped,
            // start it and retry before deciding whether password verification is possible.
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "sc.exe"),
                Arguments = "start HisnWindowsEngine",
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            });
            process?.WaitForExit(5000);

            Exception? lastError = null;
            for (var attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    return SendCommand(new { command = "status" });
                }
                catch (Exception retryException) when (retryException is IOException or TimeoutException)
                {
                    lastError = retryException;
                    Thread.Sleep(1000);
                }
            }

            throw new IOException("تعذر تشغيل خدمة حصن أو الاتصال بها للتحقق من حالة كلمة المرور.", lastError);
        }
    }

    private static JsonElement SendCommand(object command)
    {
        using var pipe = new NamedPipeClientStream(".", "HisnWindows.Control", PipeDirection.InOut, PipeOptions.None);
        pipe.Connect(5000);
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 4096, leaveOpen: true);
        writer.WriteLine(JsonSerializer.Serialize(command));
        var line = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(line)) throw new IOException("No response from protection service.");
        using var doc = JsonDocument.Parse(line);
        return doc.RootElement.Clone();
    }
}

internal sealed class PasswordDialog : Form
{
    private readonly TextBox _password = new() { UseSystemPasswordChar = true, Dock = DockStyle.Top, MaxLength = 256 };
    public string Password => _password.Text;

    public PasswordDialog()
    {
        Text = "تأكيد كلمة مرور المشرف";
        Width = 420;
        Height = 190;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterScreen;
        MaximizeBox = false;
        MinimizeBox = false;
        RightToLeft = RightToLeft.Yes;
        RightToLeftLayout = true;

        var label = new Label { Text = "أدخل كلمة مرور حصن ويندوز للسماح بإلغاء التثبيت:", Dock = DockStyle.Top, Height = 48, TextAlign = ContentAlignment.MiddleRight };
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 48, FlowDirection = FlowDirection.LeftToRight };
        var confirm = new Button { Text = "تأكيد الإزالة", DialogResult = DialogResult.OK, Width = 110 };
        var cancel = new Button { Text = "إلغاء", DialogResult = DialogResult.Cancel, Width = 90 };
        buttons.Controls.Add(confirm);
        buttons.Controls.Add(cancel);
        Controls.Add(buttons);
        Controls.Add(_password);
        Controls.Add(label);
        AcceptButton = confirm;
        CancelButton = cancel;
    }

    public void ClearPassword() => _password.Clear();
}
