import type { HisnPolicy } from '../types/policy';

interface SecurityExportViewProps {
  policy: HisnPolicy;
  engineConnected: boolean;
  engineVersion?: string;
  administratorPasswordConfigured?: boolean;
}

export function SecurityExportView({ policy, engineConnected, engineVersion, administratorPasswordConfigured }: SecurityExportViewProps) {
  const activeSites = policy.sites.filter((rule) => rule.enabled).length;
  const activeApps = policy.apps.filter((rule) => rule.enabled).length;

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold text-[#0F172A] dark:text-[#F1F5F9]">أمان المشرف وحالة المحرك</h1>
        <p className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
          حالة المصادقة والميزات التي يطبقها محرك Windows فعليًا، مع توضيح حدود كل طبقة.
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
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">كلمة مرور المشرف</div>
            <div className="mt-1 text-sm text-[#0F172A] dark:text-[#F1F5F9]">{administratorPasswordConfigured ? 'مُعدّة ومخزنة عبر DPAPI' : 'لم تُعد بعد'}</div>
          </div>
          <div className="rounded-lg bg-[#F6F7F9] dark:bg-[#0B111B] p-3">
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">قواعد المواقع النشطة</div>
            <div className="mt-1 text-sm text-[#0F172A] dark:text-[#F1F5F9]">{activeSites} نطاق</div>
          </div>
          <div className="rounded-lg bg-[#F6F7F9] dark:bg-[#0B111B] p-3">
            <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">قواعد التطبيقات النشطة</div>
            <div className="mt-1 text-sm text-[#0F172A] dark:text-[#F1F5F9]">{activeApps} تطبيق</div>
          </div>
        </div>
      </section>

      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">الميزات المطبقة</h2>
        <ul className="mt-3 list-disc space-y-2 ps-5 text-xs leading-6 text-[#475569] dark:text-[#CBD5E1]">
          <li>شاشة إعداد كلمة مرور المشرف وتسجيل الدخول، مع قفل تلقائي بعد 10 دقائق من عدم النشاط.</li>
          <li>تخزين مُتحقق كلمة المرور عبر DPAPI LocalMachine وPBKDF2-SHA256، مع صلاحيات ملفات محصورة على SYSTEM والمسؤولين.</li>
          <li>المزيل الرسمي يطلب كلمة مرور المشرف ويتحقق منها عبر الخدمة دون تمريرها في سطر الأوامر، ثم ينظف قواعد حصن قبل الإزالة.</li>
          <li>الحسابات العادية لا تملك صلاحية إيقاف خدمة Windows أو حذفها أو تغيير إعداداتها.</li>
          <li>حظر المواقع والتطبيقات وفق القواعد الدائمة والجداول الأسبوعية، مع استثناءات مؤقتة تنتهي تلقائيًا.</li>
          <li>قياس وقت تشغيل التطبيقات المقيدة بحد يومي وتخزين العدادات محليًا بصورة مشفرة؛ قياس وقت تصفح كل موقع غير متاح بعد.</li>
          <li>تطبيق القائمة البيضاء في Chrome وEdge وFirefox، وحظر مجموعة من إضافات VPN المعروفة وسياسات البروكسي في المتصفحات المدارة.</li>
          <li>YouTube Restricted Mode Strict وGoogle SafeSearch في Chrome وEdge.</li>
          <li>Family DNS عبر Cloudflare على محولات Windows النشطة، مع حفظ إعدادات DNS السابقة واستعادتها عند الإيقاف أو الإزالة.</li>
          <li>قواعد Windows Firewall للمنافذ الشائعة لـ OpenVPN وWireGuard وIPsec وPPTP/L2TP وWARP وShadowsocks وQUIC وDoT، عند تفعيلها.</li>
        </ul>
      </section>

      <section className="rounded-xl border border-amber-300 dark:border-amber-900 bg-amber-50/60 dark:bg-amber-950/20 p-5">
        <h2 className="text-sm font-semibold text-amber-900 dark:text-amber-200">الحدود الأمنية المهمة</h2>
        <ul className="mt-2 list-disc space-y-2 ps-5 text-xs leading-6 text-amber-900 dark:text-amber-100">
          <li>حظر منافذ VPN الشائعة ليس حظرًا شاملًا: الأنفاق على منافذ مخصصة أو TLS/HTTPS قد تتجاوز القواعد. لا يوجد WFP kernel callout driver موقّع في هذا الإصدار.</li>
          <li>قواعد المواقع تعتمد على hosts وسياسات المتصفح؛ DNS أو VPN خارجي أو اتصال مباشر بعنوان IP قد يتجاوز الحظر.</li>
          <li>حدود وقت المواقع تعتمد حاليًا على عداد محفوظ، ولا تقيس وقت التصفح تلقائيًا. حد وقت التطبيقات يقيس تشغيل العملية، لكنه ينهيها بعد اكتشافها ولا يمنع أول لحظة من التشغيل.</li>
          <li>YouTube Strict وSafeSearch يطبقان على Chrome وEdge فقط، ولا يضمنان تصنيف كل فيديو أو صورة مصغرة. Firefox يحصل على WebsiteFilter وإدارة الإضافات والبروكسي فقط.</li>
          <li>Family DNS يضبط DNS على المحولات النشطة ويعيد الإعدادات المحفوظة عند الإيقاف؛ لا يمنع VPN أو مسؤول النظام من تجاوزه.</li>
          <li>لا يوجد WFP kernel callout driver موقّع؛ وتعطيل محولات الأنفاق تلقائيًا وAppLocker/WDAC وسجل تدقيق مقاوم للعبث ما زالت غير مطبقة.</li>
          <li>كلمة المرور تحمي مسار الإزالة الرسمي. مالك الجهاز أو مسؤول Windows يستطيع تجاوز ذلك بتغيير النظام أو حذف الملفات يدويًا؛ لا يمكن ضمان منع المسؤول مطلقًا.</li>
        </ul>
      </section>
    </div>
  );
}
