import type { HisnPolicy } from '../types/policy';

interface SecurityExportViewProps {
  policy: HisnPolicy;
  engineConnected: boolean;
  engineVersion?: string;
}

export function SecurityExportView({ policy, engineConnected, engineVersion }: SecurityExportViewProps) {
  const activeSites = policy.sites.filter((rule) => rule.enabled).length;
  const activeApps = policy.apps.filter((rule) => rule.enabled).length;

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold text-[#0F172A] dark:text-[#F1F5F9]">أمان المشرف وحالة المحرك</h1>
        <p className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
          هذه الصفحة تعرض اتصال المحرك وحالة التطوير، ولا تنشئ ملفات تثبيت أو أوامر PowerShell منفصلة.
        </p>
      </div>

      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">خدمة الحماية الأصلية</h2>
            <p className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">HisnWindowsEngine — .NET Windows Service</p>
          </div>
          <span className={`rounded-lg border px-3 py-1.5 text-xs font-semibold ${engineConnected ? 'border-emerald-300 text-emerald-700 dark:border-emerald-900 dark:text-emerald-300' : 'border-amber-300 text-amber-700 dark:border-amber-900 dark:text-amber-300'}`}>
            {engineConnected ? 'متصلة' : 'غير متصلة'}
          </span>
        </div>
        <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="rounded-lg bg-[#F6F7F9] dark:bg-[#0B111B] p-3">
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">إصدار المحرك</div>
            <div className="mt-1 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]">{engineVersion || 'غير متاح'}</div>
          </div>
          <div className="rounded-lg bg-[#F6F7F9] dark:bg-[#0B111B] p-3">
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">قواعد الواجهة المحفوظة</div>
            <div className="mt-1 text-sm text-[#0F172A] dark:text-[#F1F5F9]">{activeSites} موقع · {activeApps} تطبيق</div>
          </div>
        </div>
      </section>

      <section className="rounded-xl border border-amber-300 dark:border-amber-900 bg-amber-50/60 dark:bg-amber-950/20 p-5">
        <h2 className="text-sm font-semibold text-amber-900 dark:text-amber-200">مهم: إعدادات الواجهة ليست كلها مطبقة بعد</h2>
        <p className="mt-2 text-xs leading-6 text-amber-900 dark:text-amber-100">
          الاتصال بالخدمة يثبت أن المحرك يعمل فقط؛ لا يعني أن كل قواعد المواقع والتطبيقات وVPN قد تم تطبيقها. ربط السياسات، التحكم في تشغيل التطبيقات، حماية المسارات، وفلترة DNS/WFP ما زالت مراحل تنفيذ مستقلة.
        </p>
      </section>

      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">نموذج حماية المسؤول</h2>
        <ul className="mt-3 list-disc space-y-2 ps-5 text-xs leading-6 text-[#475569] dark:text-[#CBD5E1]">
          <li>لن نعتمد على كلمة مرور محفوظة في localStorage لمنح صلاحيات Windows.</li>
          <li>سيُنقل التحقق إلى الخدمة مع تخزين محمي باستخدام Windows DPAPI وصلاحيات ملفات مقيدة.</li>
          <li>الهدف هو منع الحسابات العادية من إيقاف خدمة الحماية أو تغيير إعداداتها الإدارية.</li>
          <li>سيظل هناك مسار استرداد وإزالة موثوق يتطلب موافقة مسؤول الجهاز؛ لا يمكن ضمان منع مالك الجهاز أو مسؤول Windows من الإزالة المطلقة.</li>
        </ul>
      </section>
    </div>
  );
}
