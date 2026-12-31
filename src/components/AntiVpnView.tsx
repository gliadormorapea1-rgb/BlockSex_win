import { useState } from 'react';
import type { HisnPolicy, TamperConfig, VpnConfig } from '../types/policy';

interface AntiVpnViewProps {
  policy: HisnPolicy;
  onUpdatePolicy: (updater: (prev: HisnPolicy) => HisnPolicy, log?: { type: 'policy_change'; target: string; detail: string; severity?: 'info' | 'warn' }) => void;
  onNotify: (msg: string) => void;
}

type BooleanVpnKey = {
  [K in keyof VpnConfig]: VpnConfig[K] extends boolean ? K : never;
}[keyof VpnConfig];

type BooleanTamperKey = {
  [K in keyof TamperConfig]: TamperConfig[K] extends boolean ? K : never;
}[keyof TamperConfig];

const VPN_TOGGLES: Array<{ key: BooleanVpnKey; title: string; desc: string }> = [
  { key: 'enforceWindowsFirewall', title: 'جدار حماية Windows Defender Firewall', desc: 'قواعد Windows Firewall لمنافذ VPN القياسية وعناوين IP المحددة؛ لا تمنع الأنفاق المخصصة بالكامل' },
  { key: 'blockWireGuard', title: 'حظر WireGuard (UDP 51820)', desc: 'حظر منفذ WireGuard الافتراضي وإيقاف عملية WireGuard المعروفة؛ المنافذ المخصصة قد تتجاوز' },
  { key: 'blockOpenVpn', title: 'حظر OpenVPN (UDP/TCP 1194)', desc: 'حظر TCP/UDP 1194 وإيقاف عمليات OpenVPN المعروفة' },
  { key: 'blockIpsec', title: 'حظر IPsec / IKEv2 (500, 4500)', desc: 'حظر UDP 500/4500 وحزم ESP القياسية' },
  { key: 'blockPptpL2tp', title: 'حظر PPTP / L2TP (1723, 1701)', desc: 'حظر TCP 1723 وUDP 1701 وبروتوكول GRE' },
  { key: 'blockWarp', title: 'حظر Cloudflare WARP (UDP 2408)', desc: 'حظر UDP 2408 وإيقاف خدمات WARP المعروفة' },
  { key: 'blockTor', title: 'حظر شبكة Tor (9001/9030/9050/9150)', desc: 'إيقاف عملية tor.exe المعروفة فقط؛ لا يضمن حظر Tor Browser أو كل مرحلات Tor' },
  { key: 'blockShadowsocks', title: 'حظر Shadowsocks / SOCKS5', desc: 'حظر المنفذ الافتراضي 8388 وإيقاف بعض عمليات Shadowsocks/V2Ray المعروفة' },
  { key: 'blockQuic', title: 'حظر بروتوكول QUIC (UDP 443)', desc: 'حظر UDP 443؛ قد يتراجع المتصفح إلى TCP' },
  { key: 'blockDohDot', title: 'منع DoH / DoT', desc: 'DoH-off مفروض في Chrome وEdge دائمًا؛ عند تفعيل الخيار يُحظر أيضًا TCP 853 الخاص بـ DoT' },
  { key: 'blockProxyExtensions', title: 'حظر إضافات الـ VPN في المتصفحات', desc: 'غير مطبق بعد: لا يوجد حظر موثوق لإضافات VPN في هذا الإصدار' },
  { key: 'blockBrowserVpnFlags', title: 'تعطيل البروكسي والتصفح الخفي', desc: 'غير مطبق بعد: لا يتم فرض إعدادات البروكسي أو التصفح الخفي' },
  { key: 'applyEdgePolicy', title: 'تطبيق السياسات على Microsoft Edge', desc: 'سياسات الجهاز مطبقة على Chrome وEdge فقط؛ هذا الخيار لا يضيف متصفحات أخرى' },
  { key: 'killTunnelInterfaces', title: 'تعطيل محولات الأنفاق تلقائيًا', desc: 'غير مطبق بعد؛ لم يتم تعطيل محولات الشبكة لتجنب قطع اتصال الجهاز' },
  { key: 'enforceDnsSinkhole', title: 'حظر DNS عبر ملف hosts + Canary Domains', desc: 'تطبيق النطاقات المحظورة عبر hosts وURLBlocklist في Chrome وEdge؛ لا يوجد Canary DNS' },
  { key: 'enforceSafeSearch', title: 'فرض البحث الآمن (SafeSearch)', desc: 'Restricted Mode ليوتيوب مطبق؛ فرض SafeSearch العام غير مطبق بعد' },
  { key: 'familyDnsEnabled', title: 'تفعيل DNS عائلي مصفّى', desc: 'غير مطبق بعد: لم يتم تغيير DNS الشبكة تلقائيًا' },
];

const TAMPER_TOGGLES: Array<{ key: BooleanTamperKey; title: string; desc: string }> = [
  { key: 'preventUninstall', title: 'منع الإزالة من الحسابات العادية', desc: 'المزيل الرسمي يطلب كلمة مرور المشرف بعد إعدادها؛ مسؤول Windows يستطيع تجاوز الحماية يدويًا' },
  { key: 'serviceDaclLock', title: 'قفل صلاحيات الخدمة (Service DACL)', desc: 'مطبق عبر Service DACL: الحسابات العادية لا تستطيع الإيقاف أو الحذف أو تغيير الإعدادات' },
  { key: 'mutualWatchdog', title: 'الحارس المزدوج (Mutual Watchdog)', desc: 'غير مطبق بعد' },
  { key: 'hideFromControlPanel', title: 'حماية قائمة البرامج (NoRemove=1)', desc: 'غير مطبق بعد؛ المزيل الرسمي محمي بكلمة المرور بدل إخفائه' },
  { key: 'blockTaskMgrTamper', title: 'إيقاف أوامر التعطيل (taskkill / sc delete)', desc: 'رصد محاولات العبث بالخدمة وتسجيلها؛ لا توجد حماية مطبقة بعد' },
  { key: 'immutableConfigs', title: 'قفل الملفات (icacls Deny + ReadOnly)', desc: 'حماية ملفات السياسة بصلاحيات Windows بعد تثبيت المحرك' },
  { key: 'taskWatchdog', title: 'الحارس التبادلي (Task Scheduler Watchdog)', desc: 'Windows Service Recovery يعيد تشغيل الخدمة عند فشلها؛ لا يوجد Task Scheduler watchdog مستقل' },
  { key: 'preventHostsEdit', title: 'استعادة ملف hosts تلقائيًا', desc: 'الخدمة تعيد تطبيق مدخلات hosts المُدارة كل 5 ثوانٍ؛ لا تفحص SHA256 للملف بالكامل' },
  { key: 'preventClockTamper', title: 'مانع التلاعب بساعة النظام', desc: 'رصد القفزات الزمنية وتفعيل المزامنة التلقائية w32time' },
  { key: 'blockAltBrowsers', title: 'حظر المتصفحات البديلة غير المصرّح بها', desc: 'غير مطبق كقائمة متصفحات عامة؛ يمكن إضافة ملف تنفيذي محدد لقائمة التطبيقات المحظورة' },
  { key: 'blockPortableApps', title: 'حظر برامج VPN المحمولة من Temp', desc: 'غير مطبق بعد' },
  { key: 'blockIfeoBypass', title: 'قفل التطبيقات عبر IFEO Registry', desc: 'غير مطبق بعد؛ المحرك ينهي العملية بعد اكتشافها ولا يمنع بدايتها' },
  { key: 'customBlockPageEnabled', title: 'شاشة الحظر المحلية العربية (/blocked)', desc: 'عرض رسالة تذكير محلية على منفذ 47820' },
  { key: 'desktopNotifications', title: 'إشعارات ويندوز الفورية (BalloonTip)', desc: 'عرض تنبيه فوري عند الحظر أو محاولة التجاوز' },
  { key: 'installSystemTray', title: 'تثبيت أيقونة شريط المهام (System Tray)', desc: 'تشغيل أيقونة الحماية عند تسجيل الدخول لويندوز' },
  { key: 'autoEscalateEnabled', title: 'التصعيد التلقائي عند التكرار', desc: 'تفعيل القفل الصارم تلقائيًا بعد محاولات تجاوز متكررة' },
];

const BROWSER_CHOICES = ['firefox', 'chrome', 'brave', 'msedge'];

export function AntiVpnView({ policy, onUpdatePolicy, onNotify }: AntiVpnViewProps) {
  const [portInput, setPortInput] = useState('');
  const [ifaceInput, setIfaceInput] = useState('');
  const [ipInput, setIpInput] = useState('');

  const handleAddPort = () => {
    const p = Number(portInput.trim());
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      onNotify('يرجى إدخال رقم منفذ صحيح بين 1 و 65535.');
      return;
    }
    if (policy.vpn.extraBlockedPorts.includes(p)) return;
    onUpdatePolicy((prev) => ({
      ...prev,
      vpn: { ...prev.vpn, extraBlockedPorts: [...prev.vpn.extraBlockedPorts, p] },
    }));
    setPortInput('');
  };

  const handleAddIp = () => {
    const value = ipInput.trim(); const parts = value.split('.');
    const valid = parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
    if (!valid) { onNotify('أدخل عنوان IPv4 صحيحًا مثل 192.168.1.1.'); return; }
    const normalized = parts.map((part) => String(Number(part))).join('.');
    if ((policy.vpn.blockedIps || []).includes(normalized)) { onNotify('عنوان IP محظور بالفعل.'); return; }
    onUpdatePolicy((prev) => ({ ...prev, vpn: { ...prev.vpn, blockedIps: [...(prev.vpn.blockedIps || []), normalized] } }), { type: 'policy_change', target: 'vpn.blockedIps', detail: 'إضافة عنوان IP إلى قائمة الحظر.' }); setIpInput('');
  };

  const handleAddIface = () => {
    const val = ifaceInput.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
    if (!val) return;
    if (policy.vpn.blockedInterfaces.includes(val)) return;
    onUpdatePolicy((prev) => ({
      ...prev,
      vpn: { ...prev.vpn, blockedInterfaces: [...prev.vpn.blockedInterfaces, val] },
    }));
    setIfaceInput('');
  };

  const toggleAllowedBrowser = (browser: string) => {
    onUpdatePolicy((prev) => {
      const exists = prev.tamper.allowedBrowsers.includes(browser);
      const next = exists
        ? prev.tamper.allowedBrowsers.filter((b) => b !== browser)
        : [...prev.tamper.allowedBrowsers, browser];
      return {
        ...prev,
        tamper: { ...prev.tamper, allowedBrowsers: next.length ? next : ['msedge'] },
      };
    });
  };

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold text-[#0F172A] dark:text-[#F1F5F9]">
          مضاد الـ VPN والحماية ضد التلاعب
        </h1>
        <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
          الخدمة تطبق الميزات المدعومة بعد تسجيل دخول المشرف. حظر المنافذ القياسية لا يمنع كل VPN أو أنفاق TLS أو المنافذ المخصصة.
        </p>
      </div>

      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">حظر عناوين IP محددة</h2>
        <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1 mb-3">قائمة عناوين IP المطلوبة للحظر. تُرسل القائمة إلى خدمة Windows بعد تسجيل دخول المشرف، وتُطبّق كقواعد حظر صادرة.</p>
        <div className="flex flex-wrap gap-2"><input dir="ltr" value={ipInput} onChange={(e) => setIpInput(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") handleAddIp(); }} placeholder="192.168.1.1" className="min-w-0 flex-1 rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]" /><button type="button" onClick={handleAddIp} className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] cursor-pointer">إضافة للقائمة</button></div>
        <div className="mt-3 flex flex-wrap gap-2">{(policy.vpn.blockedIps || []).map((ip) => <span key={ip} dir="ltr" className="inline-flex items-center gap-2 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]">{ip}<button type="button" onClick={() => onUpdatePolicy((prev) => ({ ...prev, vpn: { ...prev.vpn, blockedIps: (prev.vpn.blockedIps || []).filter((x) => x !== ip) } }), { type: "policy_change", target: "vpn.blockedIps", detail: "إزالة عنوان IP من قائمة الحظر." })} className="text-red-600 dark:text-red-400 cursor-pointer">×</button></span>)}{(policy.vpn.blockedIps || []).length === 0 && <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">لا توجد عناوين IP محظورة حاليًا.</p>}</div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="pb-4 mb-2 border-b border-[#E2E6EC] dark:border-[#223047]">
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              طبقات منع الـ VPN وتجاوز DNS
            </h2>
          </div>
          <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
            {VPN_TOGGLES.map((item) => {
              const active = policy.vpn[item.key];
              return (
                <div key={item.key} className="flex items-center justify-between gap-4 py-3">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                      {item.title}
                    </div>
                    <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                      {item.desc}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      onUpdatePolicy(
                        (prev) => ({
                          ...prev,
                          vpn: { ...prev.vpn, [item.key]: !prev.vpn[item.key] },
                        }),
                        {
                          type: 'policy_change',
                          target: `vpn.${item.key}`,
                          detail: `${!active ? 'تفعيل' : 'تعطيل'} ${item.title}.`,
                        }
                      )
                    }
                    className={`rounded-md border px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                        : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                    }`}
                  >
                    {active ? 'مطلوب' : 'غير مطلوب'}
                  </button>
                </div>
              );
            })}
          </div>
        </section>

        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="pb-4 mb-2 border-b border-[#E2E6EC] dark:border-[#223047]">
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              مانع تجاوز الإعدادات
            </h2>
          </div>
          <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
            {TAMPER_TOGGLES.map((item) => {
              const active = policy.tamper[item.key];
              return (
                <div key={item.key} className="flex items-center justify-between gap-4 py-3">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                      {item.title}
                    </div>
                    <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                      {item.desc}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      onUpdatePolicy(
                        (prev) => ({
                          ...prev,
                          tamper: { ...prev.tamper, [item.key]: !prev.tamper[item.key] },
                        }),
                        {
                          type: 'policy_change',
                          target: `tamper.${item.key}`,
                          detail: `${!active ? 'تفعيل' : 'تعطيل'} ${item.title}.`,
                        }
                      )
                    }
                    className={`rounded-md border px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                        : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                    }`}
                  >
                    {active ? 'مفعّل' : 'معطّل'}
                  </button>
                </div>
              );
            })}
          </div>

          <div className="mt-5 pt-4 border-t border-[#E2E6EC] dark:border-[#223047] flex flex-col gap-3">
            <div className="flex items-center justify-between gap-4">
              <label
                htmlFor="cooldown-min"
                className="text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9]"
              >
                فترة التهدئة قبل فك القفل (دقيقة)
              </label>
              <input
                id="cooldown-min"
                type="number"
                min={0}
                max={120}
                value={policy.tamper.cooldownMinutes}
                onChange={(e) =>
                  onUpdatePolicy((prev) => ({
                    ...prev,
                    tamper: {
                      ...prev.tamper,
                      cooldownMinutes: Math.max(0, Math.min(120, Number(e.target.value) || 0)),
                    },
                  }))
                }
                className="w-24 rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-1.5 text-sm tabular-nums text-[#0F172A] dark:text-[#F1F5F9]"
              />
            </div>

            {policy.tamper.autoEscalateEnabled && (
              <div className="grid grid-cols-2 gap-3">
                <label className="flex flex-col gap-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
                  حد محاولات التجاوز
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={policy.tamper.autoEscalateThreshold}
                    onChange={(e) =>
                      onUpdatePolicy((prev) => ({
                        ...prev,
                        tamper: {
                          ...prev.tamper,
                          autoEscalateThreshold: Math.max(1, Math.min(20, Number(e.target.value) || 3)),
                        },
                      }))
                    }
                    className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-1.5 text-sm tabular-nums text-[#0F172A] dark:text-[#F1F5F9]"
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
                  مدة التصعيد (دقيقة)
                  <input
                    type="number"
                    min={5}
                    max={720}
                    value={policy.tamper.autoEscalateMinutes}
                    onChange={(e) =>
                      onUpdatePolicy((prev) => ({
                        ...prev,
                        tamper: {
                          ...prev.tamper,
                          autoEscalateMinutes: Math.max(5, Math.min(720, Number(e.target.value) || 60)),
                        },
                      }))
                    }
                    className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-1.5 text-sm tabular-nums text-[#0F172A] dark:text-[#F1F5F9]"
                  />
                </label>
              </div>
            )}

            {policy.tamper.blockAltBrowsers && (
              <div>
                <div className="text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] mb-2">
                  المتصفحات المسموح بها فقط
                </div>
                <div className="flex flex-wrap gap-2">
                  {BROWSER_CHOICES.map((b) => {
                    const checked = policy.tamper.allowedBrowsers.includes(b);
                    return (
                      <button
                        key={b}
                        type="button"
                        onClick={() => toggleAllowedBrowser(b)}
                        className={`rounded-md border px-2.5 py-1 text-xs font-mono-ltr transition-colors cursor-pointer ${
                          checked
                            ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                            : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                        }`}
                      >
                        {b}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </section>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
            منافذ البروكسي الإضافية المحظورة (TCP)
          </h2>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1 mb-3">
            تطبقها خدمة Windows داخل مجموعة <span className="font-mono-ltr">HisnWindows VPN Guard</span> في Windows Firewall.
          </p>
          <div className="flex gap-2 mb-3">
            <input
              type="number"
              min={1}
              max={65535}
              value={portInput}
              onChange={(e) => setPortInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleAddPort()}
              placeholder="مثال: 8888"
              className="flex-1 rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <button
              type="button"
              onClick={handleAddPort}
              className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] cursor-pointer"
            >
              إضافة
            </button>
          </div>
          <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
            {policy.vpn.extraBlockedPorts.map((port) => (
              <div key={port} className="flex items-center justify-between py-2">
                <span className="font-mono-ltr text-sm text-[#0F172A] dark:text-[#F1F5F9]">
                  TCP {port}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    onUpdatePolicy((prev) => ({
                      ...prev,
                      vpn: {
                        ...prev.vpn,
                        extraBlockedPorts: prev.vpn.extraBlockedPorts.filter((p) => p !== port),
                      },
                    }))
                  }
                  className="text-xs text-[#B91C1C] dark:text-[#F87171] hover:underline cursor-pointer"
                >
                  إزالة
                </button>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
            بادئات محولات النفق المحظورة
          </h2>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1 mb-3">
            هذه بادئات محفوظة ضمن السياسة فقط؛ التعطيل التلقائي لمحولات الشبكة غير مطبق في هذا الإصدار.
          </p>
          <div className="flex gap-2 mb-3">
            <input
              type="text"
              dir="ltr"
              value={ifaceInput}
              onChange={(e) => setIfaceInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleAddIface()}
              placeholder="مثال: tailscale"
              className="flex-1 rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <button
              type="button"
              onClick={handleAddIface}
              className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] cursor-pointer"
            >
              إضافة
            </button>
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-2 text-sm">
            {policy.vpn.blockedInterfaces.map((iface) => (
              <span
                key={iface}
                className="inline-flex items-center gap-1.5 font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
              >
                {iface}*
                <button
                  type="button"
                  onClick={() =>
                    onUpdatePolicy((prev) => ({
                      ...prev,
                      vpn: {
                        ...prev.vpn,
                        blockedInterfaces: prev.vpn.blockedInterfaces.filter((x) => x !== iface),
                      },
                    }))
                  }
                  className="text-xs text-[#B91C1C] dark:text-[#F87171] hover:underline cursor-pointer"
                >
                  ×
                </button>
              </span>
            ))}
          </div>
        </section>
      </div>

      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
          رسالة شاشة الحظر المحلية (/blocked)
        </h2>
        <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1 mb-3">
          تظهر على العنوان المحلي{' '}
          <span className="font-mono-ltr">http://127.0.0.1:47820/blocked?domain=example.com</span>
        </p>
        <input
          type="text"
          value={policy.tamper.blockPageMessage}
          onChange={(e) =>
            onUpdatePolicy((prev) => ({
              ...prev,
              tamper: { ...prev.tamper, blockPageMessage: e.target.value.slice(0, 300) },
            }))
          }
          className="w-full rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
        />
      </section>
    </div>
  );
}
