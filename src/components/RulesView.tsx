import { useState } from 'react';
import { SITE_PRESETS } from '../data/defaultPolicy';
import type { AppRule, HisnPolicy, RuleMode, SiteRule } from '../types/policy';
import { normalizeDomain } from '../utils/crypto';

interface RulesViewProps {
  policy: HisnPolicy;
  onUpdatePolicy: (updater: (prev: HisnPolicy) => HisnPolicy, log?: { type: 'policy_change' | 'temp_exception'; target: string; detail: string; severity?: 'info' | 'warn' }) => void;
  onNotify: (msg: string) => void;
}

type RulesSubTab = 'sites' | 'apps' | 'allowlist';

export function RulesView({ policy, onUpdatePolicy, onNotify }: RulesViewProps) {
  const [subTab, setSubTab] = useState<RulesSubTab>('sites');
  const [search, setSearch] = useState('');

  // Site form
  const [newDomain, setNewDomain] = useState('');
  const [newSiteMode, setNewSiteMode] = useState<RuleMode>('always');
  const [newSiteLimit, setNewSiteLimit] = useState(30);
  const [importText, setImportText] = useState('');
  const [importMode, setImportMode] = useState<'always' | 'schedule'>('always');

  // App form
  const [appName, setAppName] = useState('');
  const [procName, setProcName] = useState('');
  const [exeName, setExeName] = useState('');
  const [appPath, setAppPath] = useState('');
  const [appMode, setAppMode] = useState<RuleMode>('always');
  const [appLimit, setAppLimit] = useState(30);
  const [appMask, setAppMask] = useState(true);

  // Allowlist & exceptions
  const [allowInput, setAllowInput] = useState('');
  const [exTarget, setExTarget] = useState('');
  const [exType, setExType] = useState<'site' | 'app'>('site');
  const [exMinutes, setExMinutes] = useState(10);

  const handleAddSite = () => {
    const dom = normalizeDomain(newDomain);
    if (!dom) {
      onNotify('يرجى إدخال نطاق صحيح مثل youtube.com');
      return;
    }
    if (policy.sites.some((s) => s.domain === dom)) {
      onNotify(`النطاق ${dom} مضاف بالفعل.`);
      return;
    }
    const rule: SiteRule = {
      id: `site-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      domain: dom,
      category: 'custom',
      enabled: true,
      mode: newSiteMode,
      dailyLimitMinutes: newSiteMode === 'budget' ? Math.max(1, Math.min(720, newSiteLimit)) : 0,
      usedTodayMinutes: 0,
      includeSubdomains: true,
    };
    onUpdatePolicy(
      (prev) => ({ ...prev, sites: [rule, ...prev.sites] }),
      { type: 'policy_change', target: dom, detail: 'إضافة موقع محظور جديد للسياسة.' }
    );
    setNewDomain('');
    onNotify(`تم حظر ${dom}.`);
  };

  const handleApplyPreset = (presetKey: keyof typeof SITE_PRESETS) => {
    const preset = SITE_PRESETS[presetKey];
    let added = 0;
    onUpdatePolicy((prev) => {
      const existing = new Set(prev.sites.map((s) => s.domain));
      const additions: SiteRule[] = [];
      for (const dom of preset.domains) {
        if (!existing.has(dom)) {
          additions.push({
            id: `site-${Date.now()}-${added}-${Math.random().toString(36).slice(2, 5)}`,
            domain: dom,
            category: preset.category,
            enabled: true,
            mode: 'always',
            dailyLimitMinutes: 0,
            usedTodayMinutes: 0,
            includeSubdomains: true,
          });
          added++;
        }
      }
      return { ...prev, sites: [...additions, ...prev.sites] };
    }, {
      type: 'policy_change',
      target: `preset:${presetKey}`,
      detail: `إضافة حزمة ${preset.label}.`,
    });
    onNotify(`تمت إضافة مواقع حزمة ${preset.label}.`);
  };

  const handleImportList = () => {
    if (!importText.trim()) return;
    const existing = new Set(policy.sites.map((s) => s.domain));
    const additions: SiteRule[] = [];
    for (const line of importText.split(/\r?\n/)) {
      if (additions.length >= 500) break;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) continue;
      const hostsMatch = trimmed.match(/^(?:0\.0\.0\.0|127\.0\.0\.1|::)\s+(\S+)/);
      const rawCand = hostsMatch ? hostsMatch[1] : trimmed.replace(/^\|\||\^.*$/g, '');
      const dom = normalizeDomain(rawCand);
      if (dom && !existing.has(dom)) {
        existing.add(dom);
        additions.push({
          id: `site-${Date.now()}-${additions.length}`,
          domain: dom,
          category: 'custom',
          enabled: true,
          mode: importMode,
          dailyLimitMinutes: 0,
          usedTodayMinutes: 0,
          includeSubdomains: true,
        });
      }
    }
    if (additions.length === 0) {
      onNotify('لم يتم العثور على نطاقات جديدة صالحة للاستيراد.');
      return;
    }
    onUpdatePolicy(
      (prev) => ({ ...prev, sites: [...additions, ...prev.sites] }),
      {
        type: 'policy_change',
        target: `import:${additions.length}`,
        detail: `استيراد ${additions.length} نطاقات من قائمة حظر / ملف hosts.`,
      }
    );
    setImportText('');
    onNotify(`تم استيراد ${additions.length} نطاق جديد.`);
  };

  const handleAddApp = () => {
    const proc = procName.trim().toLowerCase().replace(/\.exe$/i, '');
    if (!proc) {
      onNotify('اسم العملية مطلوب، مثل steam أو Discord.');
      return;
    }
    const exeClean = (exeName.trim() || `${proc}.exe`).replace(/[^a-zA-Z0-9._-]/g, '');
    const exeFinal = exeClean.toLowerCase().endsWith('.exe') ? exeClean : `${exeClean}.exe`;
    const fullPath = appPath.trim();
    if (fullPath && (!/^[a-zA-Z]:[\\/]/.test(fullPath) || !fullPath.toLowerCase().endsWith('.exe'))) {
      onNotify('مسار الملف يجب أن يكون مسار Windows كاملًا وينتهي بـ .exe.');
      return;
    }
    const rule: AppRule = {
      id: `app-${Date.now()}`,
      name: appName.trim() || proc,
      processName: proc,
      exeName: exeFinal,
      executablePath: fullPath || undefined,
      packageType: 'win32',
      category: 'custom',
      enabled: true,
      mode: appMode,
      dailyLimitMinutes: appMode === 'budget' ? Math.max(1, Math.min(720, appLimit)) : 0,
      usedTodayMinutes: 0,
      enforceMask: appMask,
    };
    onUpdatePolicy(
      (prev) => ({ ...prev, apps: [rule, ...prev.apps] }),
      { type: 'policy_change', target: exeFinal, detail: `إضافة التطبيق ${rule.name} إلى قائمة الحظر.` }
    );
    setAppName('');
    setProcName('');
    setExeName('');
    setAppPath('');
    onNotify(`تمت إضافة التطبيق ${rule.name}.`);
  };

  const handleAddAllow = () => {
    const dom = normalizeDomain(allowInput);
    if (!dom) {
      onNotify('يرجى إدخال نطاق صحيح للقائمة البيضاء.');
      return;
    }
    if (policy.allowlistDomains.includes(dom)) {
      onNotify(`${dom} موجود بالفعل في القائمة البيضاء.`);
      return;
    }
    onUpdatePolicy(
      (prev) => ({ ...prev, allowlistDomains: [...prev.allowlistDomains, dom] }),
      { type: 'policy_change', target: dom, detail: 'إضافة نطاق مسموح إلى القائمة البيضاء.' }
    );
    setAllowInput('');
    onNotify(`تم السماح بـ ${dom}.`);
  };

  const handleAddException = () => {
    const target =
      exType === 'site' ? normalizeDomain(exTarget) : exTarget.trim().toLowerCase();
    if (!target) {
      onNotify('يرجى إدخال نطاق أو اسم عملية صحيح.');
      return;
    }
    const now = Date.now();
    onUpdatePolicy(
      (prev) => ({
        ...prev,
        tempExceptions: [
          {
            id: `ex-${now}`,
            target,
            targetType: exType,
            durationMinutes: exMinutes,
            createdAt: now,
            expiresAt: now + exMinutes * 60000,
          },
          ...prev.tempExceptions.filter((ex) => ex.expiresAt > now),
        ],
      }),
      {
        type: 'temp_exception',
        target,
        detail: `منح استثناء مؤقت لمدة ${exMinutes} دقيقة.`,
        severity: 'warn',
      }
    );
    setExTarget('');
    onNotify(`تم منح استثناء مؤقت لـ ${target}.`);
  };

  const q = search.trim().toLowerCase();
  const filteredSites = policy.sites.filter(
    (s) => !q || s.domain.toLowerCase().includes(q) || (s.note ?? '').toLowerCase().includes(q)
  );
  const filteredApps = policy.apps.filter(
    (a) =>
      !q ||
      a.name.toLowerCase().includes(q) ||
      a.processName.toLowerCase().includes(q) ||
      (a.exeName ?? '').toLowerCase().includes(q)
  );
  const activeExceptions = policy.tempExceptions.filter((ex) => ex.expiresAt > Date.now());

  return (
    <div className="flex flex-col gap-6">
      {/* Header & segmented control */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A] dark:text-[#F1F5F9]">
            إدارة المواقع والتطبيقات المحظورة
          </h1>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
            يطبّق المحرك الحظر الدائم والجداول والاستثناءات المؤقتة. حدود التطبيقات تُحسب من زمن تشغيل العملية؛ حد المواقع يعتمد حاليًا على عداد الاستخدام المحفوظ ولا يقيس زمن التصفح تلقائيًا.
          </p>
        </div>

        <div className="inline-flex items-center gap-1 rounded-lg bg-[#E2E6EC]/70 dark:bg-[#1A263A] p-1 self-start shrink-0">
          {(
            [
              ['sites', `المواقع (${policy.sites.length})`],
              ['apps', `التطبيقات (${policy.apps.length})`],
              ['allowlist', 'القائمة البيضاء'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setSubTab(key)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                subTab === key
                  ? 'bg-white dark:bg-[#121B29] text-[#0F172A] dark:text-[#F1F5F9]'
                  : 'text-[#475569] dark:text-[#94A3B8] hover:text-[#0F172A] dark:hover:text-[#F1F5F9]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {subTab === 'sites' && (
        <>
          <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
            <div className="flex flex-wrap items-center gap-2 pb-4 mb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
              <span className="text-xs text-[#64748B] dark:text-[#94A3B8]">حزم جاهزة:</span>
              {(Object.keys(SITE_PRESETS) as Array<keyof typeof SITE_PRESETS>).map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => handleApplyPreset(key)}
                  className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  + {SITE_PRESETS[key].label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap gap-2.5 mb-4">
              <input
                type="text"
                dir="ltr"
                value={newDomain}
                onChange={(e) => setNewDomain(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleAddSite()}
                placeholder="example.com"
                className="flex-1 min-w-[200px] rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9] focus:outline-none focus:border-[#2B5091] dark:focus:border-[#5B8AD6]"
              />
              <select
                value={newSiteMode}
                onChange={(e) => setNewSiteMode(e.target.value as RuleMode)}
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9] focus:outline-none focus:border-[#2B5091]"
              >
                <option value="always">حظر دائم</option>
                <option value="schedule">حسب الجدول</option>
                <option value="budget">حد يومي</option>
              </select>
              {newSiteMode === 'budget' && (
                <input
                  type="number"
                  min={1}
                  max={720}
                  value={newSiteLimit}
                  onChange={(e) => setNewSiteLimit(Number(e.target.value) || 0)}
                  aria-label="الحد اليومي بالدقائق"
                  className="w-24 rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm tabular-nums text-[#0F172A] dark:text-[#F1F5F9]"
                />
              )}
              <button
                type="button"
                onClick={handleAddSite}
                className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-sm font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                إضافة الموقع
              </button>
            </div>

            <div className="mb-3">
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="تصفية المواقع بالاسم أو الملاحظة..."
                className="w-full sm:max-w-xs rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-1.5 text-xs text-[#0F172A] dark:text-[#F1F5F9] focus:outline-none focus:border-[#2B5091]"
              />
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-sm border-collapse">
                <thead>
                  <tr className="border-b border-[#E2E6EC] dark:border-[#223047] text-xs font-medium text-[#64748B] dark:text-[#94A3B8]">
                    <th className="py-2.5 px-2 text-start">النطاق</th>
                    <th className="py-2.5 px-2 text-start">النمط</th>
                    <th className="py-2.5 px-2 text-start">الحد (دقيقة)</th>
                    <th className="py-2.5 px-2 text-start">الحالة</th>
                    <th className="py-2.5 px-2 text-end">إجراء</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
                  {filteredSites.length === 0 ? (
                    <tr>
                      <td
                        colSpan={5}
                        className="py-6 text-center text-xs text-[#64748B] dark:text-[#94A3B8]"
                      >
                        لا توجد مواقع مطابقة.
                      </td>
                    </tr>
                  ) : (
                    filteredSites.map((site) => (
                      <tr
                        key={site.id}
                        className="hover:bg-[#F6F7F9] dark:hover:bg-[#1A263A]/50 transition-colors"
                      >
                        <td className="py-2.5 px-2">
                          <div className="font-mono-ltr font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                            {site.domain}
                          </div>
                          {site.note && (
                            <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                              {site.note}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-2">
                          <select
                            value={site.mode}
                            onChange={(e) => {
                              const nextMode = e.target.value as RuleMode;
                              onUpdatePolicy((prev) => ({
                                ...prev,
                                sites: prev.sites.map((s) =>
                                  s.id === site.id
                                    ? {
                                        ...s,
                                        mode: nextMode,
                                        dailyLimitMinutes:
                                          nextMode === 'budget' && s.dailyLimitMinutes === 0
                                            ? 30
                                            : s.dailyLimitMinutes,
                                      }
                                    : s
                                ),
                              }));
                            }}
                            className="rounded-md border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-2 py-1 text-xs text-[#0F172A] dark:text-[#F1F5F9]"
                          >
                            <option value="always">دائم</option>
                            <option value="schedule">مجدول</option>
                            <option value="budget">حد يومي</option>
                          </select>
                        </td>
                        <td className="py-2.5 px-2">
                          {site.mode === 'budget' ? (
                            <input
                              type="number"
                              min={0}
                              max={720}
                              value={site.dailyLimitMinutes}
                              onChange={(e) => {
                                const val = Math.max(0, Math.min(720, Number(e.target.value) || 0));
                                onUpdatePolicy((prev) => ({
                                  ...prev,
                                  sites: prev.sites.map((s) =>
                                    s.id === site.id ? { ...s, dailyLimitMinutes: val } : s
                                  ),
                                }));
                              }}
                              className="w-20 rounded-md border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-2 py-1 text-xs tabular-nums text-[#0F172A] dark:text-[#F1F5F9]"
                            />
                          ) : (
                            <span className="text-xs text-[#64748B] dark:text-[#94A3B8]">—</span>
                          )}
                        </td>
                        <td className="py-2.5 px-2">
                          <button
                            type="button"
                            onClick={() =>
                              onUpdatePolicy((prev) => ({
                                ...prev,
                                sites: prev.sites.map((s) =>
                                  s.id === site.id ? { ...s, enabled: !s.enabled } : s
                                ),
                              }))
                            }
                            className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                              site.enabled
                                ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                                : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                            }`}
                          >
                            {site.enabled ? 'مفعّل' : 'متوقف'}
                          </button>
                        </td>
                        <td className="py-2.5 px-2 text-end">
                          <button
                            type="button"
                            onClick={() =>
                              onUpdatePolicy(
                                (prev) => ({
                                  ...prev,
                                  sites: prev.sites.filter((s) => s.id !== site.id),
                                }),
                                {
                                  type: 'policy_change',
                                  target: site.domain,
                                  detail: 'حذف موقع من قائمة الحظر.',
                                  severity: 'warn',
                                }
                              )
                            }
                            className="rounded-md border border-[#E2E6EC] dark:border-[#223047] px-2.5 py-1 text-xs font-medium text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors whitespace-nowrap cursor-pointer"
                          >
                            حذف
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              استيراد قوائم حظر وملفات hosts
            </h2>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1 mb-3">
              الصق أسطر بصيغة <span className="font-mono-ltr">0.0.0.0 example.com</span> أو{' '}
              <span className="font-mono-ltr">||ads.example.net^</span> أو نطاقات مباشرة (حتى 500 نطاق بالدفعة).
            </p>
            <textarea
              rows={4}
              dir="ltr"
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder={'0.0.0.0 example-tracker.com\n||ads.example.net^\nsnapchat.com'}
              className="w-full rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] p-3 text-xs font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9] focus:outline-none focus:border-[#2B5091]"
            />
            <div className="mt-3 flex flex-wrap items-center gap-2.5">
              <select
                value={importMode}
                onChange={(e) => setImportMode(e.target.value as 'always' | 'schedule')}
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-xs text-[#0F172A] dark:text-[#F1F5F9]"
              >
                <option value="always">حظر دائم</option>
                <option value="schedule">حسب الجدول</option>
              </select>
              <button
                type="button"
                onClick={handleImportList}
                className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap cursor-pointer"
              >
                استيراد النطاقات
              </button>
            </div>
          </section>
        </>
      )}

      {subTab === 'apps' && (
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 mb-4">
            <input
              type="text"
              value={appName}
              onChange={(e) => setAppName(e.target.value)}
              placeholder="اسم التطبيق (مثال: ستيم)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <input
              type="text"
              dir="ltr"
              value={procName}
              onChange={(e) => setProcName(e.target.value)}
              placeholder="process name (steam)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <input
              type="text"
              dir="ltr"
              value={exeName}
              onChange={(e) => setExeName(e.target.value)}
              placeholder="steam.exe (اختياري)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <input
              type="text"
              dir="ltr"
              value={appPath}
              onChange={(e) => setAppPath(e.target.value)}
              placeholder="C:\\Program Files\\App\\app.exe (مسار اختياري)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9] md:col-span-2"
            />
          </div>
          <div className="flex flex-wrap items-center gap-3 mb-5 pb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
            <select
              value={appMode}
              onChange={(e) => setAppMode(e.target.value as RuleMode)}
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-xs text-[#0F172A] dark:text-[#F1F5F9]"
            >
              <option value="always">حظر دائم</option>
              <option value="schedule">حسب الجدول</option>
              <option value="budget">حد يومي</option>
            </select>
            {appMode === 'budget' && (
              <input
                type="number"
                min={1}
                max={720}
                value={appLimit}
                onChange={(e) => setAppLimit(Number(e.target.value) || 0)}
                className="w-24 rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-xs tabular-nums text-[#0F172A] dark:text-[#F1F5F9]"
              />
            )}
            <label className="inline-flex items-center gap-2 text-xs text-[#475569] dark:text-[#CBD5E1] cursor-pointer">
              <input
                type="checkbox"
                checked={appMask}
                onChange={(e) => setAppMask(e.target.checked)}
                className="accent-[#2B5091]"
              />
              قفل التشغيل عبر IFEO Registry (للحظر الدائم)
            </label>
            <button
              type="button"
              onClick={handleAddApp}
              className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap ms-auto cursor-pointer"
            >
              إضافة التطبيق
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-sm border-collapse">
              <thead>
                <tr className="border-b border-[#E2E6EC] dark:border-[#223047] text-xs font-medium text-[#64748B] dark:text-[#94A3B8]">
                  <th className="py-2.5 px-2 text-start">التطبيق</th>
                  <th className="py-2.5 px-2 text-start">العملية</th>
                  <th className="py-2.5 px-2 text-start">ملف .exe</th>
                  <th className="py-2.5 px-2 text-start">النمط / الحد</th>
                  <th className="py-2.5 px-2 text-start">قفل IFEO</th>
                  <th className="py-2.5 px-2 text-start">الحالة</th>
                  <th className="py-2.5 px-2 text-end">إجراء</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
                {filteredApps.map((app) => (
                  <tr
                    key={app.id}
                    className="hover:bg-[#F6F7F9] dark:hover:bg-[#1A263A]/50 transition-colors"
                  >
                    <td className="py-2.5 px-2 font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                      {app.name}
                    </td>
                    <td className="py-2.5 px-2 font-mono-ltr text-xs text-[#475569] dark:text-[#CBD5E1]">
                      {app.processName}
                    </td>
                    <td className="py-2.5 px-2 font-mono-ltr text-xs text-[#64748B] dark:text-[#94A3B8]">
                      {app.exeName || `${app.processName}.exe`}
                    </td>
                    <td className="py-2.5 px-2 text-xs">
                      {app.mode === 'budget' ? (
                        <span className="tabular-nums">{app.dailyLimitMinutes} د يوميًا</span>
                      ) : app.mode === 'schedule' ? (
                        'مجدول'
                      ) : (
                        'دائم'
                      )}
                    </td>
                    <td className="py-2.5 px-2">
                      <button
                        type="button"
                        onClick={() =>
                          onUpdatePolicy((prev) => ({
                            ...prev,
                            apps: prev.apps.map((a) =>
                              a.id === app.id ? { ...a, enforceMask: !a.enforceMask } : a
                            ),
                          }))
                        }
                        className={`text-xs font-medium cursor-pointer ${
                          app.enforceMask
                            ? 'text-[#15803D] dark:text-[#4ADE80]'
                            : 'text-[#64748B] dark:text-[#94A3B8]'
                        }`}
                      >
                        {app.enforceMask ? 'مفعّل' : 'غير مفعّل'}
                      </button>
                    </td>
                    <td className="py-2.5 px-2">
                      <button
                        type="button"
                        onClick={() =>
                          onUpdatePolicy((prev) => ({
                            ...prev,
                            apps: prev.apps.map((a) =>
                              a.id === app.id ? { ...a, enabled: !a.enabled } : a
                            ),
                          }))
                        }
                        className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                          app.enabled
                            ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                            : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                        }`}
                      >
                        {app.enabled ? 'مفعّل' : 'متوقف'}
                      </button>
                    </td>
                    <td className="py-2.5 px-2 text-end">
                      <button
                        type="button"
                        onClick={() =>
                          onUpdatePolicy((prev) => ({
                            ...prev,
                            apps: prev.apps.filter((a) => a.id !== app.id),
                          }))
                        }
                        className="rounded-md border border-[#E2E6EC] dark:border-[#223047] px-2.5 py-1 text-xs font-medium text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors cursor-pointer"
                      >
                        حذف
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {subTab === 'allowlist' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
            <div className="flex items-center justify-between gap-4 pb-4 mb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
              <div>
                <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                  وضع القائمة البيضاء (Allowlist)
                </h2>
                <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                  حظر جميع المواقع في المتصفحات باستثناء نطاقات الدراسة والعمل المحددة.
                </p>
              </div>
              <button
                type="button"
                onClick={() =>
                  onUpdatePolicy(
                    (prev) => ({ ...prev, allowlistMode: !prev.allowlistMode }),
                    {
                      type: 'policy_change',
                      target: 'allowlistMode',
                      detail: 'تبديل وضع القائمة البيضاء.',
                      severity: 'warn',
                    }
                  )
                }
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  policy.allowlistMode
                    ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                    : 'border-[#E2E6EC] dark:border-[#223047] text-[#475569] dark:text-[#94A3B8]'
                }`}
              >
                {policy.allowlistMode ? 'مفعّل' : 'معطّل'}
              </button>
            </div>
            <div className="flex gap-2 mb-4">
              <input
                type="text"
                dir="ltr"
                value={allowInput}
                onChange={(e) => setAllowInput(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleAddAllow()}
                placeholder="wikipedia.org"
                className="flex-1 rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
              />
              <button
                type="button"
                onClick={handleAddAllow}
                className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap cursor-pointer"
              >
                إضافة
              </button>
            </div>
            <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
              {policy.allowlistDomains.map((dom) => (
                <div key={dom} className="flex items-center justify-between py-2.5">
                  <span className="font-mono-ltr text-sm text-[#0F172A] dark:text-[#F1F5F9]">
                    {dom}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      onUpdatePolicy((prev) => ({
                        ...prev,
                        allowlistDomains: prev.allowlistDomains.filter((d) => d !== dom),
                      }))
                    }
                    className="text-xs font-medium text-[#B91C1C] dark:text-[#F87171] hover:underline cursor-pointer"
                  >
                    حذف
                  </button>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
            <div className="pb-4 mb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
              <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                استثناء طوارئ مؤقت
              </h2>
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                السماح المؤقت لموقع أو تطبيق ثم إعادته تلقائيًا للحظر الصارم بعد انتهاء المدة.
              </p>
            </div>
            <div className="flex flex-wrap gap-2 mb-4">
              <input
                type="text"
                dir="ltr"
                value={exTarget}
                onChange={(e) => setExTarget(e.target.value)}
                placeholder="youtube.com أو steam"
                className="flex-1 min-w-[160px] rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
              />
              <select
                value={exType}
                onChange={(e) => setExType(e.target.value as 'site' | 'app')}
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-xs text-[#0F172A] dark:text-[#F1F5F9]"
              >
                <option value="site">موقع</option>
                <option value="app">تطبيق</option>
              </select>
              <select
                value={exMinutes}
                onChange={(e) => setExMinutes(Number(e.target.value))}
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-xs text-[#0F172A] dark:text-[#F1F5F9]"
              >
                <option value={5}>5 دقائق</option>
                <option value={10}>10 دقائق</option>
                <option value={15}>15 دقيقة</option>
              </select>
              <button
                type="button"
                onClick={handleAddException}
                className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap cursor-pointer"
              >
                منح استثناء
              </button>
            </div>
            {activeExceptions.length === 0 ? (
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                لا توجد استثناءات مؤقتة نشطة الآن.
              </p>
            ) : (
              <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
                {activeExceptions.map((ex) => {
                  const rem = Math.max(1, Math.ceil((ex.expiresAt - Date.now()) / 60000));
                  return (
                    <div key={ex.id} className="flex items-center justify-between py-2.5 text-sm">
                      <span className="font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]">
                        {ex.target}{' '}
                        <span className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                          ({ex.targetType === 'app' ? 'تطبيق' : 'موقع'})
                        </span>
                      </span>
                      <span className="text-xs font-semibold text-[#B45309] dark:text-[#FBBF24] tabular-nums">
                        متبقي {rem} د
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
