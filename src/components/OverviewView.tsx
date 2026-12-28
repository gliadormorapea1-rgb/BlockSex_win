import { Download } from 'lucide-react';
import { DAY_LABELS } from '../data/defaultPolicy';
import type { HisnPolicy, LogEvent, NavTab } from '../types/policy';

interface OverviewViewProps {
  policy: HisnPolicy;
  logs: LogEvent[];
  onNavigate: (tab: NavTab) => void;
  onDownloadInstaller: () => void;
  onUpdateProfileName: (name: string) => void;
}

export function OverviewView({
  policy,
  logs,
  onNavigate,
  onDownloadInstaller,
  onUpdateProfileName,
}: OverviewViewProps) {
  const activeSites = policy.sites.filter((s) => s.enabled).length;
  const activeApps = policy.apps.filter((a) => a.enabled).length;
  const activeVpnFlags = [
    policy.vpn.blockOpenVpn,
    policy.vpn.blockWireGuard,
    policy.vpn.blockIpsec,
    policy.vpn.blockPptpL2tp,
    policy.vpn.blockWarp,
    policy.vpn.blockTor,
    policy.vpn.blockShadowsocks,
    policy.vpn.blockQuic,
    policy.vpn.blockDohDot,
    policy.vpn.blockProxyExtensions,
    policy.vpn.blockBrowserVpnFlags,
    policy.vpn.applyEdgePolicy,
    policy.vpn.killTunnelInterfaces,
    policy.vpn.enforceDnsSinkhole,
    policy.vpn.enforceWindowsFirewall,
    policy.vpn.enforceSafeSearch,
    policy.vpn.familyDnsEnabled,
  ].filter(Boolean).length;

  const activeSchedules = policy.schedules.filter((s) => s.enabled);

  const layers = [
    {
      title: 'مهمة الحارس الخلفية (Task Scheduler)',
      desc: 'مراقبة عمليات .exe وملف hosts ومحولات الـ VPN كل ثانية بصلاحية SYSTEM',
      enabled: policy.strictModeActive,
    },
    {
      title: 'جدار حماية Windows Defender Firewall',
      desc: 'حظر منافذ OpenVPN و WireGuard و IPsec و DoT/DoH قبل مغادرة الجهاز',
      enabled: policy.vpn.enforceWindowsFirewall,
    },
    {
      title: 'قاطع محولات النفق (NetAdapter Guard)',
      desc: `تعطيل محولات ${policy.vpn.blockedInterfaces.slice(0, 4).join(' / ')} فور محاولة الاتصال`,
      enabled: policy.vpn.killTunnelInterfaces,
    },
    {
      title: 'سياسات المتصفحات (Registry & Firefox)',
      desc: 'Chrome و Edge و Brave و Chromium و Firefox مع تعطيل DoH والتصفح الخفي',
      enabled: policy.vpn.blockDohDot || policy.vpn.blockBrowserVpnFlags,
    },
    {
      title: 'حماية الملفات (icacls + ReadOnly)',
      desc: 'منع تعديل أو حذف ملف hosts والسياسة والسكريبتات من قِبل المستخدمين أو المسؤولين',
      enabled: policy.tamper.immutableConfigs,
    },
    {
      title: 'منع إلغاء التثبيت المطلق (Anti-Uninstall)',
      desc: 'رفض --uninstall، إخفاء زر الإزالة (NoRemove=1)، قفل Service DACL، وحارس مزدوج',
      enabled: policy.tamper.preventUninstall,
    },
    {
      title: 'كلمة مرور المشرف (PBKDF2-SHA256)',
      desc: policy.adminAuth.hasPassword
        ? 'مضبوطة ومشفّرة داخل policy.json (120,000 دورة — متوافقة مع Rust و .NET)'
        : 'غير مضبوطة بعد — يمكنك تعيينها قبل تحميل المثبّت',
      enabled: policy.adminAuth.hasPassword,
    },
  ];

  const hardActive =
    typeof policy.hardLockUntil === 'number' && policy.hardLockUntil > Date.now();
  const hardRemMin = hardActive
    ? Math.max(1, Math.ceil((policy.hardLockUntil! - Date.now()) / 60000))
    : 0;

  return (
    <div className="flex flex-col gap-6">
      {hardActive && (
        <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 px-4 py-3 text-sm text-red-800 dark:text-red-200">
          القفل الزمني النهائي نشط الآن
          {policy.hardLockReason ? ` (${policy.hardLockReason})` : ''} — متبقي{' '}
          <span className="font-mono-ltr tabular-nums font-semibold">{hardRemMin}</span> دقيقة.
        </div>
      )}

      {policy.allowlistMode && (
        <div className="rounded-xl border border-amber-200 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 px-4 py-3 text-sm text-amber-800 dark:text-amber-200">
          وضع القائمة البيضاء مفعّل: سيُحظر كل الإنترنت داخل المتصفحات ما عدا{' '}
          <span className="font-mono-ltr tabular-nums font-semibold">
            {policy.allowlistDomains.length}
          </span>{' '}
          نطاق مسموح.
        </div>
      )}

      {/* Hero card */}
      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#64748B] dark:text-[#94A3B8]">
              <span>Windows 10 (64-bit)</span>
              <span aria-hidden="true">·</span>
              <span>Rust Native EXE + PowerShell Fallback</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">الإصدار {policy.version}</span>
            </div>
            <h1 className="mt-2 text-2xl font-bold tracking-tight text-[#0F172A] dark:text-[#F1F5F9] [text-wrap:balance]">
              حظر صارم فائق السرعة بلغة Rust ضد الـ VPN وإلغاء التثبيت
            </h1>
            <p className="mt-2 text-sm text-[#475569] dark:text-[#CBD5E1] max-w-2xl leading-relaxed">
              عدّل قواعد المواقع والتطبيقات ومضاد الـ VPN، ثم حمّل مشروع <span className="font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]">hisn-windows-rust.zip</span> لبناء ملف <span className="font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]">HisnWindows-Setup.exe</span> بنقرة واحدة عبر <span className="font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]">build-exe.bat</span> أو GitHub Actions، مع خيار المثبّت الفوري PowerShell المُصلَّح.
            </p>
            <div className="mt-4 flex flex-wrap items-center gap-2 max-w-md">
              <label
                htmlFor="profile-name-input"
                className="text-xs text-[#64748B] dark:text-[#94A3B8] shrink-0"
              >
                اسم الملف الشخصي:
              </label>
              <input
                id="profile-name-input"
                type="text"
                value={policy.profileName}
                onChange={(e) => onUpdateProfileName(e.target.value)}
                className="flex-1 min-w-[200px] rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-1.5 text-sm text-[#0F172A] dark:text-[#F1F5F9] focus:outline-none focus:border-[#2B5091] dark:focus:border-[#5B8AD6]"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onDownloadInstaller}
              className="inline-flex items-center gap-2 rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-5 py-2.5 text-sm font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-4 h-4" aria-hidden="true" />
              تحميل مثبّت ويندوز 10
            </button>
            <button
              type="button"
              onClick={() => onNavigate('rules')}
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] px-4 py-2.5 text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              إدارة القواعد
            </button>
          </div>
        </div>
      </section>

      {/* 4 KPI Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-5">
          <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">المواقع المحظورة</div>
          <div className="mt-2 text-3xl font-bold font-mono-ltr tabular-nums text-[#0F172A] dark:text-[#F1F5F9] text-start">
            {activeSites}
          </div>
          <div className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8] tabular-nums">
            من أصل {policy.sites.length} قاعدة
          </div>
        </div>
        <div className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-5">
          <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">التطبيقات المراقبة</div>
          <div className="mt-2 text-3xl font-bold font-mono-ltr tabular-nums text-[#0F172A] dark:text-[#F1F5F9] text-start">
            {activeApps}
          </div>
          <div className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
            ملفات .exe و IFEO Registry
          </div>
        </div>
        <div className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-5">
          <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">طبقات مضاد الـ VPN</div>
          <div className="mt-2 text-3xl font-bold font-mono-ltr tabular-nums text-[#0F172A] dark:text-[#F1F5F9] text-start">
            {activeVpnFlags}
          </div>
          <div className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
            {policy.vpn.enforceWindowsFirewall ? 'Windows Firewall مفعّل' : 'Firewall معطّل'}
          </div>
        </div>
        <div className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-5">
          <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">الجداول النشطة</div>
          <div className="mt-2 text-3xl font-bold font-mono-ltr tabular-nums text-[#0F172A] dark:text-[#F1F5F9] text-start">
            {activeSchedules.length}
          </div>
          <div className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8] tabular-nums">
            رصيد المكافأة: {policy.earnedRewardMinutes} د
          </div>
        </div>
      </section>

      {/* Main 2-column grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <section className="lg:col-span-7 rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="flex items-center justify-between gap-4 pb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
            <div>
              <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                طبقات الحماية المُضمَّنة في المثبّت
              </h2>
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                تعكس إعدادات السياسة الحالية التي ستُطبَّق على Windows 10
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('antivpn')}
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              تخصيص الحماية
            </button>
          </div>
          <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
            {layers.map((layer) => (
              <div
                key={layer.title}
                className="flex items-center justify-between gap-4 py-3.5"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                    {layer.title}
                  </div>
                  <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                    {layer.desc}
                  </div>
                </div>
                <span
                  className={`text-xs font-semibold whitespace-nowrap shrink-0 ${
                    layer.enabled
                      ? 'text-[#15803D] dark:text-[#4ADE80]'
                      : 'text-[#B45309] dark:text-[#FBBF24]'
                  }`}
                >
                  {layer.enabled ? 'مفعّلة' : 'اختيارية'}
                </span>
              </div>
            ))}
          </div>
        </section>

        <div className="lg:col-span-5 flex flex-col gap-5">
          <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
            <div className="flex items-center justify-between gap-4 pb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
              <div>
                <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                  الجداول الأسبوعية
                </h2>
                <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                  أوقات تطبيق الحظر المجدول تلقائيًا
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('productivity')}
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                إدارة
              </button>
            </div>
            <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
              {policy.schedules.length === 0 ? (
                <p className="py-4 text-xs text-[#64748B] dark:text-[#94A3B8]">
                  لا توجد جداول مضافة بعد.
                </p>
              ) : (
                policy.schedules.slice(0, 4).map((slot) => (
                  <div
                    key={slot.id}
                    className="flex items-center justify-between gap-3 py-3"
                  >
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9] truncate">
                        {slot.name}
                      </div>
                      <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                        <span className="font-mono-ltr">
                          {slot.startTime} – {slot.endTime}
                        </span>
                        <span className="mx-1.5" aria-hidden="true">
                          ·
                        </span>
                        <span>
                          {slot.days.length === 7
                            ? 'يوميًا'
                            : slot.days
                                .map((d) => DAY_LABELS.find((x) => x.idx === d)?.short)
                                .filter(Boolean)
                                .join('، ')}
                        </span>
                      </div>
                    </div>
                    <span
                      className={`text-xs font-semibold whitespace-nowrap shrink-0 ${
                        slot.enabled
                          ? 'text-[#15803D] dark:text-[#4ADE80]'
                          : 'text-[#64748B] dark:text-[#94A3B8]'
                      }`}
                    >
                      {slot.enabled ? 'مفعّل' : 'متوقف'}
                    </span>
                  </div>
                ))
              )}
            </div>
          </section>

          <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
            <div className="flex items-center justify-between gap-4 pb-3 border-b border-[#E2E6EC] dark:border-[#223047]">
              <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                أمر التثبيت السريع على ويندوز 10
              </h2>
              <button
                type="button"
                onClick={() => onNavigate('security')}
                className="text-xs font-medium text-[#2B5091] dark:text-[#5B8AD6] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                معاينة السكريبت
              </button>
            </div>
            <div className="mt-3 rounded-lg bg-[#0F172A] text-[#E2E8F0] px-3.5 py-2.5 text-xs font-mono-ltr overflow-x-auto">
              powershell -ExecutionPolicy Bypass -File .\install-hisn-windows.ps1
            </div>
            <p className="mt-2.5 text-xs text-[#64748B] dark:text-[#94A3B8]">
              آخر تحديث للسياسة:{' '}
              <span className="font-mono-ltr">
                {new Date(policy.updatedAt).toLocaleString('en-GB', {
                  year: 'numeric',
                  month: '2-digit',
                  day: '2-digit',
                  hour: '2-digit',
                  minute: '2-digit',
                })}
              </span>
              {logs.length > 0 ? ` · ${logs.length} سجل تعديل محلي` : ''}
            </p>
          </section>
        </div>
      </div>
    </div>
  );
}
