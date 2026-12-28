import { useEffect, useState } from 'react';
import { DAY_LABELS } from '../data/defaultPolicy';
import type { HisnPolicy, ScheduleMode } from '../types/policy';

interface ProductivityViewProps {
  policy: HisnPolicy;
  onUpdatePolicy: (updater: (prev: HisnPolicy) => HisnPolicy, log?: { type: 'policy_change' | 'focus_session' | 'earn_reward' | 'hard_lock'; target: string; detail: string; severity?: 'info' | 'warn' | 'critical' }) => void;
  onNotify: (msg: string) => void;
}

export function ProductivityView({
  policy,
  onUpdatePolicy,
  onNotify,
}: ProductivityViewProps) {
  const [selectedMin, setSelectedMin] = useState(policy.pomodoroFocusMinutes || 50);
  const [leftSec, setLeftSec] = useState((policy.pomodoroFocusMinutes || 50) * 60);
  const [running, setRunning] = useState(false);

  // Schedule form
  const [schName, setSchName] = useState('');
  const [schStart, setSchStart] = useState('09:00');
  const [schEnd, setSchEnd] = useState('17:00');
  const [schMode, setSchMode] = useState<ScheduleMode>('focus');
  const [schDays, setSchDays] = useState<number[]>([0, 1, 2, 3, 4]);

  // Hard lock
  const [lockReason, setLockReason] = useState(policy.hardLockReason || '');

  // Earn-time redeem
  const budgetSites = policy.sites.filter((s) => s.mode === 'budget' && s.enabled);
  const [redeemSiteId, setRedeemSiteId] = useState(budgetSites[0]?.id || '');

  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => {
      setLeftSec((prev) => {
        if (prev <= 1) {
          setRunning(false);
          const reward = policy.earnTimeEnabled && selectedMin >= policy.earnTimeFocusMinutes
            ? policy.earnTimeRewardMinutes
            : 0;
          onUpdatePolicy(
            (p) => ({
              ...p,
              earnedRewardMinutes: p.earnedRewardMinutes + reward,
            }),
            {
              type: 'focus_session',
              target: `جلسة تركيز (${selectedMin} د)`,
              detail:
                reward > 0
                  ? `اكتملت جلسة التركيز وتمت إضافة +${reward} دقائق لرصيد المكافأة.`
                  : 'اكتملت جلسة التركيز بنجاح.',
            }
          );
          onNotify(
            reward > 0
              ? `أحسنت! اكتملت الجلسة وكسبت ${reward} دقائق مكافأة.`
              : 'اكتملت جلسة التركيز بنجاح.'
          );
          return selectedMin * 60;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [running, selectedMin, policy.earnTimeEnabled, policy.earnTimeFocusMinutes, policy.earnTimeRewardMinutes, onUpdatePolicy, onNotify]);

  const mm = String(Math.floor(Math.max(0, leftSec) / 60)).padStart(2, '0');
  const ss = String(Math.max(0, leftSec) % 60).padStart(2, '0');

  const toggleDay = (idx: number) => {
    setSchDays((prev) =>
      prev.includes(idx) ? prev.filter((d) => d !== idx) : [...prev, idx].sort()
    );
  };

  const handleAddSchedule = () => {
    if (!schName.trim()) {
      onNotify('يرجى إدخال اسم للجدول.');
      return;
    }
    if (schDays.length === 0) {
      onNotify('اختر يومًا واحدًا على الأقل.');
      return;
    }
    onUpdatePolicy(
      (prev) => ({
        ...prev,
        schedules: [
          ...prev.schedules,
          {
            id: `sch-${Date.now()}`,
            name: schName.trim(),
            mode: schMode,
            startTime: schStart,
            endTime: schEnd,
            days: schDays,
            enabled: true,
            strictLockDuringSlot: true,
          },
        ],
      }),
      {
        type: 'policy_change',
        target: schName.trim(),
        detail: `إضافة جدول ${schStart}–${schEnd}.`,
      }
    );
    setSchName('');
    onNotify('تمت إضافة الجدول الأسبوعي.');
  };

  const handleSetHardLock = (hours: number) => {
    const now = Date.now();
    const newUntil = now + hours * 3600 * 1000;
    if (policy.hardLockUntil && policy.hardLockUntil > newUntil) {
      onNotify('لا يمكن تقصير قفل زمني نهائي نشط.');
      return;
    }
    const reason = lockReason.trim() || 'قفل امتحانات';
    onUpdatePolicy(
      (prev) => ({ ...prev, hardLockUntil: newUntil, hardLockReason: reason }),
      {
        type: 'hard_lock',
        target: `${hours} ساعة`,
        detail: `تفعيل القفل الزمني النهائي: ${reason}`,
        severity: 'critical',
      }
    );
    onNotify(`تم ضبط القفل الزمني النهائي لمدة ${hours} ساعة داخل السياسة.`);
  };

  const handleRedeem = () => {
    const targetId = redeemSiteId || budgetSites[0]?.id;
    if (!targetId) {
      onNotify('أضف موقعًا بنمط الحد اليومي أولًا.');
      return;
    }
    if (policy.earnedRewardMinutes < 10) {
      onNotify('تحتاج إلى رصيد 10 دقائق على الأقل.');
      return;
    }
    const site = policy.sites.find((s) => s.id === targetId);
    onUpdatePolicy(
      (prev) => ({
        ...prev,
        earnedRewardMinutes: prev.earnedRewardMinutes - 10,
        sites: prev.sites.map((s) =>
          s.id === targetId
            ? { ...s, dailyLimitMinutes: Math.min(720, s.dailyLimitMinutes + 10) }
            : s
        ),
      }),
      {
        type: 'earn_reward',
        target: site?.domain || targetId,
        detail: 'استبدال 10 دقائق مكافأة لرفع الحد اليومي.',
      }
    );
    onNotify(`تمت إضافة 10 دقائق إلى ${site?.domain}.`);
  };

  const hardActive =
    typeof policy.hardLockUntil === 'number' && policy.hardLockUntil > Date.now();

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold text-[#0F172A] dark:text-[#F1F5F9]">
          الإنتاجية الذكية والجداول الأسبوعية
        </h1>
        <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
          ضبط جداول الحظر التلقائي، مؤقت التركيز، القفل الزمني النهائي، ونظام «اكسب وقتك».
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="pb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              مؤقت التركيز الصارم
            </h2>
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
              إكمال جلسة {policy.earnTimeFocusMinutes} دقيقة يمنحك {policy.earnTimeRewardMinutes} دقائق مكافأة.
            </p>
          </div>
          <div className="flex flex-col items-center justify-center py-6 gap-5">
            <div className="text-5xl font-bold font-mono-ltr tabular-nums text-[#0F172A] dark:text-[#F1F5F9]">
              {mm}:{ss}
            </div>
            <div className="flex flex-wrap justify-center gap-2">
              {[25, 50, 90].map((m) => (
                <button
                  key={m}
                  type="button"
                  disabled={running}
                  onClick={() => {
                    setSelectedMin(m);
                    setLeftSec(m * 60);
                  }}
                  className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50 ${
                    selectedMin === m
                      ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                      : 'border-[#E2E6EC] dark:border-[#223047] text-[#475569] dark:text-[#94A3B8]'
                  }`}
                >
                  {m} دقيقة
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  if (running) {
                    setRunning(false);
                    setLeftSec(selectedMin * 60);
                  } else {
                    setRunning(true);
                  }
                }}
                className={`rounded-lg px-5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  running
                    ? 'border border-[#E2E6EC] dark:border-[#223047] text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30'
                    : 'bg-[#2B5091] dark:bg-[#5B8AD6] text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0]'
                }`}
              >
                {running ? 'إيقاف وإعادة الضبط' : 'بدء جلسة التركيز'}
              </button>
            </div>
          </div>
        </section>

        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="pb-4 mb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
            <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              إدارة الجداول الأسبوعية
            </h2>
          </div>
          <div className="flex flex-col gap-2.5 mb-4">
            <input
              type="text"
              value={schName}
              onChange={(e) => setSchName(e.target.value)}
              placeholder="اسم الجدول (مثل مذاكرة مسائية)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <div className="flex flex-wrap gap-2">
              <input
                type="time"
                value={schStart}
                onChange={(e) => setSchStart(e.target.value)}
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-2.5 py-1.5 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
              />
              <input
                type="time"
                value={schEnd}
                onChange={(e) => setSchEnd(e.target.value)}
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-2.5 py-1.5 text-sm font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
              />
              <select
                value={schMode}
                onChange={(e) => setSchMode(e.target.value as ScheduleMode)}
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-2.5 py-1.5 text-xs text-[#0F172A] dark:text-[#F1F5F9]"
              >
                <option value="focus">تركيز</option>
                <option value="study">مذاكرة</option>
                <option value="strict">صارم</option>
                <option value="break">استراحة</option>
              </select>
              <button
                type="button"
                onClick={handleAddSchedule}
                className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-1.5 text-xs font-medium text-white dark:text-[#0B111B] cursor-pointer ms-auto"
              >
                إضافة جدول
              </button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {DAY_LABELS.map((day) => {
                const active = schDays.includes(day.idx);
                return (
                  <button
                    key={day.idx}
                    type="button"
                    onClick={() => toggleDay(day.idx)}
                    className={`rounded-md border px-2 py-1 text-xs transition-colors cursor-pointer ${
                      active
                        ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                        : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                    }`}
                  >
                    {day.short}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
            {policy.schedules.map((slot) => (
              <div key={slot.id} className="flex items-center justify-between gap-3 py-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                    {slot.name}
                  </div>
                  <div className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                    <span className="font-mono-ltr">
                      {slot.startTime} – {slot.endTime}
                    </span>
                    <span className="mx-1.5" aria-hidden="true">·</span>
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
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() =>
                      onUpdatePolicy((prev) => ({
                        ...prev,
                        schedules: prev.schedules.map((s) =>
                          s.id === slot.id ? { ...s, enabled: !s.enabled } : s
                        ),
                      }))
                    }
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer ${
                      slot.enabled
                        ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                        : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                    }`}
                  >
                    {slot.enabled ? 'مفعّل' : 'متوقف'}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      onUpdatePolicy((prev) => ({
                        ...prev,
                        schedules: prev.schedules.filter((s) => s.id !== slot.id),
                      }))
                    }
                    className="rounded-md border border-[#E2E6EC] dark:border-[#223047] px-2 py-1 text-xs text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer"
                  >
                    حذف
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="flex items-center justify-between gap-4 pb-4 mb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
            <div>
              <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                القفل الزمني النهائي وقفل النوم
              </h2>
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                لا يُلغى قبل انتهاء المدة إلا بمفتاح الاسترداد.
              </p>
            </div>
            {hardActive && (
              <span className="text-xs font-semibold text-[#B91C1C] dark:text-[#F87171] tabular-nums shrink-0">
                متبقي {Math.max(1, Math.ceil((policy.hardLockUntil! - Date.now()) / 60000))} د
              </span>
            )}
          </div>
          <div className="flex flex-col gap-3">
            <input
              type="text"
              value={lockReason}
              onChange={(e) => setLockReason(e.target.value)}
              placeholder="السبب (مثال: اختبار نهائي / تسليم مشروع)"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
            />
            <div className="flex flex-wrap gap-2">
              {[2, 6, 12, 24].map((h) => (
                <button
                  key={h}
                  type="button"
                  onClick={() => handleSetHardLock(h)}
                  className={`rounded-lg px-3.5 py-1.5 text-xs font-medium cursor-pointer transition-colors ${
                    h === 12
                      ? 'bg-[#2B5091] dark:bg-[#5B8AD6] text-white dark:text-[#0B111B]'
                      : 'border border-[#E2E6EC] dark:border-[#223047] text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A]'
                  }`}
                >
                  قفل {h} س
                </button>
              ))}
            </div>

            <div className="pt-4 mt-2 border-t border-[#E2E6EC] dark:border-[#223047] flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-sm font-medium text-[#0F172A] dark:text-[#F1F5F9]">
                  قفل النوم اليومي
                </div>
                <div className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                  يحظر التطبيقات المجدولة تلقائيًا ليلًا
                </div>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="time"
                  value={policy.sleepLockStart}
                  onChange={(e) =>
                    onUpdatePolicy((prev) => ({ ...prev, sleepLockStart: e.target.value }))
                  }
                  className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-2 py-1 text-xs font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
                />
                <input
                  type="time"
                  value={policy.sleepLockEnd}
                  onChange={(e) =>
                    onUpdatePolicy((prev) => ({ ...prev, sleepLockEnd: e.target.value }))
                  }
                  className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-2 py-1 text-xs font-mono-ltr text-[#0F172A] dark:text-[#F1F5F9]"
                />
                <button
                  type="button"
                  onClick={() =>
                    onUpdatePolicy((prev) => ({
                      ...prev,
                      sleepLockEnabled: !prev.sleepLockEnabled,
                    }))
                  }
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer whitespace-nowrap ${
                    policy.sleepLockEnabled
                      ? 'border-[#2B5091] dark:border-[#5B8AD6] bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6]'
                      : 'border-[#E2E6EC] dark:border-[#223047] text-[#64748B] dark:text-[#94A3B8]'
                  }`}
                >
                  {policy.sleepLockEnabled ? 'مفعّل' : 'معطّل'}
                </button>
              </div>
            </div>
          </div>
        </section>

        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <div className="flex items-center justify-between gap-4 pb-4 mb-4 border-b border-[#E2E6EC] dark:border-[#223047]">
            <div>
              <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
                نظام «اكسب وقتك»
              </h2>
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-0.5">
                حوّل جلسات التركيز المكتملة إلى دقائق إضافية للمواقع المحدودة.
              </p>
            </div>
            <span className="font-mono-ltr tabular-nums text-base font-bold text-[#15803D] dark:text-[#4ADE80]">
              {policy.earnedRewardMinutes} د
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 mb-4">
            <label className="flex flex-col gap-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
              مدة الجلسة المطلوبة (دقيقة)
              <input
                type="number"
                min={10}
                max={180}
                value={policy.earnTimeFocusMinutes}
                onChange={(e) =>
                  onUpdatePolicy((prev) => ({
                    ...prev,
                    earnTimeFocusMinutes: Math.max(10, Math.min(180, Number(e.target.value) || 50)),
                  }))
                }
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-1.5 text-sm tabular-nums text-[#0F172A] dark:text-[#F1F5F9]"
              />
            </label>
            <label className="flex flex-col gap-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
              دقائق المكافأة
              <input
                type="number"
                min={5}
                max={60}
                value={policy.earnTimeRewardMinutes}
                onChange={(e) =>
                  onUpdatePolicy((prev) => ({
                    ...prev,
                    earnTimeRewardMinutes: Math.max(5, Math.min(60, Number(e.target.value) || 10)),
                  }))
                }
                className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-1.5 text-sm tabular-nums text-[#0F172A] dark:text-[#F1F5F9]"
              />
            </label>
          </div>

          <div className="flex flex-wrap gap-2">
            <select
              value={redeemSiteId || budgetSites[0]?.id || ''}
              onChange={(e) => setRedeemSiteId(e.target.value)}
              className="flex-1 min-w-[180px] rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-xs text-[#0F172A] dark:text-[#F1F5F9]"
            >
              {budgetSites.length === 0 ? (
                <option value="">لا توجد مواقع بنمط الحد اليومي</option>
              ) : (
                budgetSites.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.domain} (حد {s.dailyLimitMinutes} د)
                  </option>
                ))
              )}
            </select>
            <button
              type="button"
              onClick={handleRedeem}
              className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs font-medium text-white dark:text-[#0B111B] cursor-pointer whitespace-nowrap"
            >
              استبدال +10 د
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
