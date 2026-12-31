import { useMemo, useRef, useState } from 'react';
import { Copy, Download, Package, RotateCcw, Upload } from 'lucide-react';
import type { HisnPolicy } from '../types/policy';
import { createAdminAuth, downloadTextFile, verifyAdminPassword } from '../utils/crypto';
import {
  generateBatchLauncher,
  generateInstallerScript,
  generateUninstallerBatch,
} from '../utils/installerGenerator';
import {
  downloadRustProjectZip,
  generateRustProjectFiles,
} from '../utils/rustProjectGenerator';

interface SecurityExportViewProps {
  policy: HisnPolicy;
  onUpdatePolicy: (
    updater: (prev: HisnPolicy) => HisnPolicy,
    log?: { type: 'policy_change'; target: string; detail: string; severity?: 'info' | 'warn' }
  ) => void;
  onReplacePolicy: (next: HisnPolicy) => void;
  onResetPolicy: () => void;
  onNotify: (msg: string) => void;
}

const CTL_COMMANDS = [
  { cmd: 'HisnWindows-Setup.exe --install', desc: 'تثبيت نسخة Rust الأصلية كمسؤول' },
  { cmd: 'hisn-windows.exe --status', desc: 'عرض الحالة السريعة وحالة منع إلغاء التثبيت' },
  { cmd: 'hisn-windows.exe --logs', desc: 'عرض آخر السجلات المحفوظة' },
  { cmd: 'hisn-windows.exe --open', desc: 'فتح لوحة التحكم المحلية (127.0.0.1:47820)' },
  { cmd: 'hisn-windows.exe --lock', desc: 'إعادة القفل الصارم وتشغيل المهام' },
  { cmd: 'powershell -ExecutionPolicy Bypass -File .\\install-hisn-windows.ps1', desc: 'التثبيت الفوري بدون بناء (PowerShell)' },
  { cmd: 'hisn-ctl status', desc: 'حالة نسخة PowerShell السريعة' },
  { cmd: 'hisn-ctl diagnose', desc: 'تشخيص شامل للنظام والملفات والمهام' },
];

type PreviewTab = 'src/main.rs' | 'src/anti_uninstall.rs' | 'src/daemon.rs' | 'Cargo.toml' | 'build-exe.bat' | 'ps1';

export function SecurityExportView({
  policy,
  onUpdatePolicy,
  onReplacePolicy,
  onResetPolicy,
  onNotify,
}: SecurityExportViewProps) {
  const [pw1, setPw1] = useState('');
  const [pw2, setPw2] = useState('');
  const [recoveryKey, setRecoveryKey] = useState('');
  const [hashing, setHashing] = useState(false);
  const [zipping, setZipping] = useState(false);
  const [showPreview, setShowPreview] = useState(false);
  const [previewTab, setPreviewTab] = useState<PreviewTab>('src/anti_uninstall.rs');
  const fileRef = useRef<HTMLInputElement | null>(null);

  const scriptText = useMemo(() => generateInstallerScript(policy), [policy]);
  const rustFiles = useMemo(() => generateRustProjectFiles(policy), [policy]);
  const scriptLines = useMemo(() => scriptText.split(/\r?\n/).length, [scriptText]);

  const previewContent =
    previewTab === 'ps1' ? scriptText : rustFiles[previewTab] || '';

  const confirmCurrentPassword = async (action: string): Promise<boolean> => {
    if (!policy.adminAuth.hasPassword) return true;
    const entered = window.prompt(`أدخل كلمة مرور المشرف الحالية للسماح بـ ${action}:`);
    if (entered === null) return false;
    const valid = await verifyAdminPassword(entered, policy.adminAuth);
    if (!valid) onNotify('كلمة المرور الحالية غير صحيحة. تم رفض العملية.');
    return valid;
  };

  const handleSetPassword = async () => {
    if (!(await confirmCurrentPassword('تغيير كلمة المرور'))) return;
    if (pw1.length < 8) {
      onNotify('كلمة مرور المشرف يجب أن تكون 8 أحرف على الأقل.');
      return;
    }
    if (pw1 !== pw2) {
      onNotify('كلمتا المرور غير متطابقتين.');
      return;
    }
    if (recoveryKey && recoveryKey.trim().length > 0 && recoveryKey.trim().length < 8) {
      onNotify('مفتاح الاسترداد يجب أن يكون 8 أحرف على الأقل أو اتركه فارغًا.');
      return;
    }
    setHashing(true);
    try {
      const auth = await createAdminAuth(pw1, recoveryKey);
      onUpdatePolicy(
        (prev) => ({ ...prev, adminAuth: auth }),
        {
          type: 'policy_change',
          target: 'adminAuth',
          detail: auth.recoveryHashHex
            ? 'تم تشفير وتضمين كلمة مرور المشرف ومفتاح الاسترداد (PBKDF2-SHA256).'
            : 'تم تشفير وتضمين كلمة مرور المشرف (PBKDF2-SHA256).',
        }
      );
      setPw1('');
      setPw2('');
      setRecoveryKey('');
      onNotify('تم حفظ تجزئة PBKDF2-SHA256 داخل السياسة (متوافقة 100% مع Rust و .NET).');
    } finally {
      setHashing(false);
    }
  };

  const handleClearPassword = async () => {
    if (!(await confirmCurrentPassword('إزالة كلمة المرور'))) return;
    onUpdatePolicy(
      (prev) => ({
        ...prev,
        adminAuth: {
          algorithm: 'PBKDF2-HMAC-SHA256',
          iterations: 120000,
          saltHex: '',
          hashHex: '',
          recoveryHashHex: '',
          hasPassword: false,
        },
      }),
      {
        type: 'policy_change',
        target: 'adminAuth',
        detail: 'إزالة كلمة مرور المشرف من السياسة المُصدَّرة.',
        severity: 'warn',
      }
    );
    onNotify('تمت إزالة كلمة المرور من السياسة.');
  };

  const handleCopy = async (text: string, msg: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onNotify(msg);
    } catch {
      onNotify('تعذّر النسخ التلقائي — يمكنك التحديد والنسخ يدويًا.');
    }
  };

  const handleDownloadRustZip = async () => {
    setZipping(true);
    try {
      await downloadRustProjectZip(policy);
      onNotify('تم تحميل hisn-windows-rust.zip — فك الضغط وشغّل build-exe.bat لبناء HisnWindows-Setup.exe.');
    } catch {
      onNotify('تعذّر إنشاء ملف ZIP.');
    } finally {
      setZipping(false);
    }
  };

  const handleDownloadInstaller = () => {
    downloadTextFile('install-hisn-windows.ps1', scriptText, 'text/plain;charset=utf-8');
    onNotify('تم تحميل install-hisn-windows.ps1 المُصلَّح — شغّله بجانب install-hisn-windows.bat كمسؤول.');
  };

  const handleDownloadBatch = () => {
    downloadTextFile('install-hisn-windows.bat', generateBatchLauncher(), 'text/plain;charset=utf-8');
    onNotify('تم تحميل مشغّل التثبيت install-hisn-windows.bat.');
  };

  const handleDownloadUninstaller = () => {
    downloadTextFile('uninstall-hisn-windows.bat', generateUninstallerBatch(), 'text/plain;charset=utf-8');
    onNotify('تم تحميل أداة الإزالة uninstall-hisn-windows.bat.');
  };

  const handleExportPolicy = () => {
    downloadTextFile(
      'hisn-windows-policy.json',
      JSON.stringify(policy, null, 2),
      'application/json;charset=utf-8'
    );
    onNotify('تم تصدير ملف hisn-windows-policy.json.');
  };

  const handleImportPolicy = async (file: File | undefined) => {
    if (!file) return;
    try {
      if (!(await confirmCurrentPassword('استيراد سياسة جديدة'))) return;
      const text = await file.text();
      const parsed = JSON.parse(text) as Partial<HisnPolicy>;
      if (!Array.isArray(parsed.sites) || !Array.isArray(parsed.apps)) {
        onNotify('ملف السياسة غير صالح.');
        return;
      }
      onReplacePolicy({
        ...policy,
        ...parsed,
        vpn: { ...policy.vpn, ...(parsed.vpn || {}) },
        tamper: { ...policy.tamper, ...(parsed.tamper || {}) },
        adminAuth: { ...policy.adminAuth, ...(parsed.adminAuth || {}) },
        updatedAt: new Date().toISOString(),
      });
      onNotify('تم استيراد السياسة بنجاح.');
    } catch {
      onNotify('تعذّر قراءة ملف JSON.');
    } finally {
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold text-[#0F172A] dark:text-[#F1F5F9]">
          أمان المشرف وتوليد EXE بلغة Rust والمثبّت الفوري
        </h1>
        <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
          حمّل مشروع <strong>Rust</strong> الكامل لبناء <span className="font-mono-ltr">HisnWindows-Setup.exe</span> فائق السرعة مع حماية ضد إلغاء التثبيت، أو استخدم مثبّت PowerShell الفوري المُصلَّح.
        </p>
      </div>

      {/* Primary Rust EXE Export Card */}
      <section className="rounded-xl border border-[#2B5091]/40 dark:border-[#5B8AD6]/40 bg-white dark:bg-[#121B29] p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-5 border-b border-[#E2E6EC] dark:border-[#223047]">
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base font-bold text-[#0F172A] dark:text-[#F1F5F9]">
                مشروع Rust الأصلي لبناء ملف HisnWindows-Setup.exe
              </h2>
              <span className="rounded-md bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 px-2 py-0.5 text-[11px] font-semibold text-[#2B5091] dark:text-[#5B8AD6]">
                الأسرع والأقوى
              </span>
            </div>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
              <span className="font-mono-ltr">opt-level=3 · lto=fat · strip=true</span>
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span>
                منع إلغاء التثبيت المطلق:{' '}
                <strong className={policy.tamper.preventUninstall ? 'text-[#15803D] dark:text-[#4ADE80]' : 'text-[#B45309] dark:text-[#FBBF24]'}>
                  {policy.tamper.preventUninstall ? 'مفعّل' : 'معطّل'}
                </strong>
              </span>
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span>يتضمن <span className="font-mono-ltr">build-exe.bat</span> و GitHub Actions</span>
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5 shrink-0">
            <button
              type="button"
              disabled={zipping}
              onClick={handleDownloadRustZip}
              className="inline-flex items-center gap-2 rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2.5 text-sm font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
            >
              <Package className="w-4 h-4" aria-hidden="true" />
              {zipping ? 'جاري التجهيز...' : 'تحميل مشروع Rust (.zip)'}
            </button>
            <button
              type="button"
              onClick={() => setShowPreview((v) => !v)}
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3.5 py-2 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
            >
              {showPreview ? 'إخفاء المعاينة' : 'معاينة الكود'}
            </button>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs text-[#475569] dark:text-[#CBD5E1]">
          <div className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] p-3.5 leading-relaxed">
            <strong className="text-[#0F172A] dark:text-[#F1F5F9]">طريقة 1 — بناء محلي على Windows 10:</strong>
            <br />
            فك ضغط <span className="font-mono-ltr">hisn-windows-rust.zip</span> ثم شغّل{' '}
            <span className="font-mono-ltr">build-exe.bat</span> لبناء{' '}
            <span className="font-mono-ltr">dist\HisnWindows-Setup.exe</span> تلقائيًا (يثبّت Rust تلقائيًا إن لم يكن موجودًا).
          </div>
          <div className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] p-3.5 leading-relaxed">
            <strong className="text-[#0F172A] dark:text-[#F1F5F9]">طريقة 2 — بناء سحابي بدون تثبيت Rust:</strong>
            <br />
            ارفع المجلد إلى GitHub وافتح تبويب <span className="font-mono-ltr">Actions</span> ← سيتم بناء وتحميل{' '}
            <span className="font-mono-ltr">HisnWindows-Setup.exe</span> جاهزًا مباشرةً.
          </div>
        </div>

        <div className="mt-3 rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 px-4 py-2.5 text-xs text-amber-800 dark:text-amber-200 leading-relaxed">
          <strong>ملاحظة تقنية:</strong> هذه اللوحة تعمل داخل متصفح/خادم Linux، لذلك لا يمكنها ترجمة ملف{' '}
          <span className="font-mono-ltr">.exe</span> مباشرة هنا — يتم تصدير مشروع Rust الكامل جاهزًا للبناء بنقرة واحدة عبر{' '}
          <span className="font-mono-ltr">build-exe.bat</span> أو GitHub Actions، مع تطبيق منع إلغاء التثبيت عبر قفل{' '}
          <span className="font-mono-ltr">NoRemove=1</span> و <span className="font-mono-ltr">Service DACL</span> و{' '}
          <span className="font-mono-ltr">icacls</span> والحارس المزدوج وحظر أوامر <span className="font-mono-ltr">sc delete / taskkill</span>.
        </div>

        {showPreview && (
          <div className="mt-4">
            <div className="flex flex-wrap gap-1.5 mb-2">
              {([
                ['src/anti_uninstall.rs', 'anti_uninstall.rs'],
                ['src/main.rs', 'main.rs'],
                ['src/daemon.rs', 'daemon.rs'],
                ['Cargo.toml', 'Cargo.toml'],
                ['build-exe.bat', 'build-exe.bat'],
                ['ps1', 'install-hisn-windows.ps1'],
              ] as Array<[PreviewTab, string]>).map(([k, label]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setPreviewTab(k)}
                  className={`rounded-md border px-2.5 py-1 text-xs font-mono-ltr cursor-pointer ${
                    previewTab === k
                      ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                      : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                  }`}
                >
                  {label}
                </button>
              ))}
              <button
                type="button"
                onClick={() => handleCopy(previewContent, 'تم نسخ الملف الحالي.')}
                className="rounded-md border border-[#E2E6EC] dark:border-[#223047] px-2.5 py-1 text-xs text-[#0F172A] dark:text-[#F1F5F9] ms-auto cursor-pointer"
              >
                نسخ الكود
              </button>
            </div>
            <pre
              dir="ltr"
              className="max-h-96 overflow-auto rounded-lg bg-[#0F172A] text-[#E2E8F0] p-4 text-xs leading-relaxed font-mono-ltr"
            >
              {previewContent.slice(0, 14000)}
              {previewContent.length > 14000 ? '\n\n... (تم اختصار المعاينة — التحميل والنسخ يشملان الملف بالكامل)' : ''}
            </pre>
          </div>
        )}
      </section>

      {/* Instant PowerShell Installer Card (Fixed) */}
      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              المثبّت الفوري بدون بناء (PowerShell 5.1 — تم إصلاح خطأ apply-firewall.ps1)
            </h2>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
              <span className="font-mono-ltr tabular-nums">{scriptLines}</span> سطر
              <span className="mx-1.5" aria-hidden="true">·</span>
              <span>يتم تنفيذ قواعد جدار الحماية قبل تفعيل قفل الملفات <span className="font-mono-ltr">icacls</span> لمنع خطأ Access denied.</span>
            </p>
          </div>
          <div className="flex flex-wrap gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDownloadInstaller}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2B5091] dark:border-[#5B8AD6] px-3.5 py-2 text-xs font-medium text-[#2B5091] dark:text-[#5B8AD6] hover:bg-[#2B5091]/10 dark:hover:bg-[#5B8AD6]/15 whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              install-hisn-windows.ps1
            </button>
            <button
              type="button"
              onClick={handleDownloadBatch}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3.5 py-2 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              مشغّل (.bat)
            </button>
            <button
              type="button"
              onClick={handleDownloadUninstaller}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3.5 py-2 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              أداة الإزالة (.bat)
            </button>
          </div>
        </div>

        <div className="pt-4 flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleExportPolicy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            تصدير policy.json
          </button>
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" aria-hidden="true" />
            استيراد policy.json
          </button>
          <input
            ref={fileRef}
            type="file"
            accept="application/json,.json"
            className="hidden"
            onChange={(e) => handleImportPolicy(e.target.files?.[0])}
          />
          <button
            type="button"
            onClick={async () => {
              if (await confirmCurrentPassword('استعادة السياسة الأصلية')) onResetPolicy();
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30 whitespace-nowrap cursor-pointer ms-auto"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            استعادة السياسة الأصلية
          </button>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Admin password setup */}
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="flex items-center justify-between gap-4 pb-4 mb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
            <div>
              <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                كلمة مرور المشرف ومفتاح الاسترداد
              </h2>
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                تُشفَّر محليًا عبر <span className="font-mono-ltr">PBKDF2-HMAC-SHA256</span> وتتطابق مباشرةً مع Rust و .NET.
              </p>
            </div>
            <span
              className={`text-xs font-semibold shrink-0 ${
                policy.adminAuth.hasPassword
                  ? 'text-[#15803D] dark:text-[#4ADE80]'
                  : 'text-[#B45309] dark:text-[#FBBF24]'
              }`}
            >
              {policy.adminAuth.hasPassword ? 'مضبوطة' : 'غير مضبوطة'}
            </span>
          </div>

          <div className="flex flex-col gap-3">
            <input
              type="password"
              value={pw1}
              onChange={(e) => setPw1(e.target.value)}
              placeholder="كلمة مرور المشرف (8 أحرف فأكثر)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <input
              type="password"
              value={pw2}
              onChange={(e) => setPw2(e.target.value)}
              placeholder="تأكيد كلمة المرور"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <input
              type="password"
              value={recoveryKey}
              onChange={(e) => setRecoveryKey(e.target.value)}
              placeholder="مفتاح الاسترداد للقفل النهائي (اختياري، 8+ أحرف)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={hashing}
                onClick={handleSetPassword}
                className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] disabled:opacity-50 cursor-pointer"
              >
                {hashing
                  ? 'جاري التشفير...'
                  : policy.adminAuth.hasPassword
                  ? 'تحديث كلمة المرور'
                  : 'تشفير وتضمين كلمة المرور'}
              </button>
              {policy.adminAuth.hasPassword && (
                <button
                  type="button"
                  onClick={handleClearPassword}
                  className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3.5 py-2 text-xs font-medium text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer"
                >
                  إزالة كلمة المرور
                </button>
              )}
            </div>
          </div>
        </section>

        {/* CLI reference */}
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="pb-4 mb-2 border-b border-[#E2E6EC] dark:border-[#223047]">
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              أوامر CMD / PowerShell بعد التثبيت
            </h2>
          </div>
          <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
            {CTL_COMMANDS.map((item) => (
              <div
                key={item.cmd}
                className="flex items-center justify-between gap-3 py-2.5"
              >
                <div className="min-w-0">
                  <div className="font-mono-ltr text-xs text-[#0F172A] dark:text-[#F1F5F9] truncate">
                    {item.cmd}
                  </div>
                  <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                    {item.desc}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopy(item.cmd, 'تم نسخ الأمر.')}
                  className="rounded-md border border-[#E2E6EC] dark:border-[#223047] p-1.5 text-[#475569] dark:text-[#94A3B8] hover:text-[#0F172A] dark:hover:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] shrink-0 cursor-pointer"
                  aria-label={`نسخ ${item.cmd}`}
                >
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
