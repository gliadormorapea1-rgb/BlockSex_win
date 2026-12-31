using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;

namespace Hisn.Engine;

internal static class UninstallAuthorization
{
    public static int RunUpgrade()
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
                MessageBox.Show("لا توجد كلمة مرور مشرف مهيأة على هذا الجهاز. ستتم متابعة التحديث بصلاحيات مسؤول Windows.",
                    "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }

            if (status.ValueKind != JsonValueKind.Object ||
                !status.TryGetProperty("administratorPasswordConfigured", out var configured) ||
                !configured.GetBoolean())
            {
                if (credentialConfigured)
                {
                    MessageBox.Show("ملف كلمة المرور موجود لكن خدمة الحماية لا تؤكد حالته. أُوقف التحديث حفاظًا على الحماية.",
                        "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 4;
                }
                return 0;
            }

            using var dialog = new PasswordDialog(isUpgrade: true);
            if (dialog.ShowDialog() != DialogResult.OK) return 2;
            var password = dialog.Password;
            dialog.ClearPassword();
            var result = SendCommand(new { command = "verifyPassword", password });
            password = string.Empty;
            if (!result.TryGetProperty("valid", out var valid) || !valid.GetBoolean())
            {
                MessageBox.Show("كلمة مرور المشرف غير صحيحة، أو أن المحاولات متوقفة مؤقتًا. لم يتم تحديث البرنامج.",
                    "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 3;
            }
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show("تعذر التحقق من كلمة المرور عبر خدمة الحماية. لم يتم تحديث Hisn Windows.\\n" + ex.Message,
                "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 4;
        }
    }

    public static int Run()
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
                    "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }

            if (status.ValueKind != JsonValueKind.Object ||
                !status.TryGetProperty("administratorPasswordConfigured", out var configured) ||
                !configured.GetBoolean())
            {
                if (credentialConfigured)
                {
                    MessageBox.Show("ملف كلمة المرور موجود لكن خدمة الحماية لا تؤكد حالته. لم تتم الإزالة حفاظًا على الحماية.",
                        "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 4;
                }
                MessageBox.Show("لم يتم إعداد كلمة مرور المشرف. ستتطلب الإزالة صلاحيات مسؤول Windows فقط.",
                    "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }

            using var dialog = new PasswordDialog();
            if (dialog.ShowDialog() != DialogResult.OK) return 2;
            var password = dialog.Password;
            dialog.ClearPassword();
            var result = SendCommand(new { command = "verifyPassword", password });
            password = string.Empty;
            if (!result.TryGetProperty("valid", out var valid) || !valid.GetBoolean())
            {
                MessageBox.Show("كلمة مرور المشرف غير صحيحة، أو أن المحاولات متوقفة مؤقتًا. استخدم كلمة المرور الحالية التي تعمل بها داخل التطبيق.",
                    "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 3;
            }
            if (!result.TryGetProperty("sessionToken", out var tokenElement) || string.IsNullOrWhiteSpace(tokenElement.GetString()))
            {
                MessageBox.Show("تم قبول كلمة المرور، لكن خدمة الحماية لم تُصدر جلسة إزالة. أعد تشغيل الجهاز وحاول مرة أخرى.",
                    "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 4;
            }

            var cleanup = SendCommand(new { command = "clearPolicy", sessionToken = tokenElement.GetString() });
            if (!cleanup.TryGetProperty("ok", out var cleanupOk) || !cleanupOk.GetBoolean())
            {
                var detail = "تعذر استرجاع بعض إعدادات الحماية إلى حالتها السابقة.";
                if (cleanup.TryGetProperty("familyDns", out var dnsResult) &&
                    dnsResult.ValueKind == JsonValueKind.Object &&
                    dnsResult.TryGetProperty("message", out var dnsMessage) &&
                    !string.IsNullOrWhiteSpace(dnsMessage.GetString()))
                    detail += "\n" + dnsMessage.GetString();

                var choice = MessageBox.Show(
                    "تم قبول كلمة المرور بنجاح، لكن حدثت مشكلة أثناء تنظيف بعض إعدادات الحماية.\n\n" +
                    detail +
                    "\n\nيمكنك إلغاء الإزالة للمحاولة لاحقًا، أو المتابعة مع الاحتفاظ بنسخة إعدادات DNS الاحتياطية في ProgramData\\\\HisnWindows\\\\Policy.",
                    "Hisn Windows - تنبيه قبل الإزالة",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2);
                return choice == DialogResult.Yes ? 0 : 5;
            }
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show("تعذر التحقق من كلمة المرور عبر خدمة الحماية. لم تتم الإزالة.\n" + ex.Message,
                "Hisn Windows", MessageBoxButtons.OK, MessageBoxIcon.Error);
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

            throw new IOException("تعذر تشغيل خدمة Hisn Windows أو الاتصال بها للتحقق من حالة كلمة المرور.", lastError);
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

    public PasswordDialog(bool isUpgrade = false)
    {
        Text = isUpgrade ? "تأكيد كلمة مرور المشرف للتحديث" : "تأكيد كلمة مرور المشرف";
        Width = 420;
        Height = 190;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterScreen;
        MaximizeBox = false;
        MinimizeBox = false;
        RightToLeft = RightToLeft.Yes;
        RightToLeftLayout = true;

        var label = new Label { Text = isUpgrade ? "أدخل كلمة مرور Hisn Windows للسماح بتحديث البرنامج:" : "أدخل كلمة مرور Hisn Windows للسماح بإلغاء التثبيت:", Dock = DockStyle.Top, Height = 48, TextAlign = ContentAlignment.MiddleRight };
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 48, FlowDirection = FlowDirection.LeftToRight };
        var confirm = new Button { Text = isUpgrade ? "تأكيد التحديث" : "تأكيد الإزالة", DialogResult = DialogResult.OK, Width = 110 };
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
