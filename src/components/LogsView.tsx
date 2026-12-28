import { useState } from 'react';
import { LOG_LABELS } from '../data/defaultPolicy';
import type { LogEvent, LogType } from '../types/policy';
import { downloadTextFile } from '../utils/crypto';

interface LogsViewProps {
  logs: LogEvent[];
  onClearLogs: () => void;
  onNotify: (msg: string) => void;
}

export function LogsView({ logs, onClearLogs, onNotify }: LogsViewProps) {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | LogType>('all');

  const q = search.trim().toLowerCase();
  const filtered = logs.filter((ev) => {
    if (typeFilter !== 'all' && ev.type !== typeFilter) return false;
    if (!q) return true;
    return (
      ev.target.toLowerCase().includes(q) ||
      ev.detail.toLowerCase().includes(q) ||
      ev.layer.toLowerCase().includes(q)
    );
  });

  // Breakdown & 24h chart
  const counts: Partial<Record<LogType, number>> = {};
  const hourly = new Array<number>(24).fill(0);
  for (const ev of logs) {
    counts[ev.type] = (counts[ev.type] || 0) + 1;
    const dt = new Date(ev.timestamp);
    if (!Number.isNaN(dt.getTime())) hourly[dt.getHours()] += 1;
  }
  const total = Math.max(1, logs.length);
  const typeEntries = (Object.entries(counts) as Array<[LogType, number]>).sort(
    (a, b) => b[1] - a[1]
  );
  const maxHour = Math.max(1, ...hourly);

  const handleExportCsv = () => {
    const headers: Array<keyof LogEvent> = [
      'timestamp',
      'type',
      'severity',
      'target',
      'layer',
      'detail',
    ];
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const csv =
      '\uFEFF' +
      [
        headers.join(','),
        ...logs.map((r) => headers.map((h) => esc(r[h])).join(',')),
      ].join('\n');
    downloadTextFile('hisn-windows-logs.csv', csv, 'text/csv;charset=utf-8');
    onNotify('تم تصدير السجلات بصيغة CSV.');
  };

  const handleExportWeeklyReport = () => {
    const escHtml = (v: unknown) =>
      String(v ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    const nowMs = Date.now();
    const dayMs = 86400000;
    const curLogs = logs.filter((r) => new Date(r.timestamp).getTime() >= nowMs - 7 * dayMs);
    const prevLogs = logs.filter((r) => {
      const t = new Date(r.timestamp).getTime();
      return t >= nowMs - 14 * dayMs && t < nowMs - 7 * dayMs;
    });
    const cnt = (arr: LogEvent[], types: LogType[]) =>
      arr.filter((r) => types.includes(r.type)).length;
    const topMap: Record<string, number> = {};
    for (const r of curLogs) {
      topMap[r.target] = (topMap[r.target] || 0) + 1;
    }
    const topRows =
      Object.entries(topMap)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([t, c]) => `<tr><td>${escHtml(t)}</td><td>${c}</td></tr>`)
        .join('') || '<tr><td colspan="2">لا توجد بيانات</td></tr>';
    const htmlDoc =
      `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>التقرير الأسبوعي — حصن ويندوز</title>` +
      `<style>body{font-family:IBM Plex Sans Arabic,Segoe UI,Tahoma,sans-serif;max-width:760px;margin:28px auto;padding:0 20px;color:#0F172A}h1{font-size:22px}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}.box{border:1px solid #E2E6EC;border-radius:10px;padding:14px}table{width:100%;border-collapse:collapse;margin-top:12px}th,td{border-bottom:1px solid #E2E6EC;padding:8px;text-align:start}@media print{button{display:none}}</style></head><body>` +
      `<h1>التقرير الأسبوعي — حصن ويندوز</h1><p>مقارنة آخر 7 أيام بالأسبوع السابق (${escHtml(new Date().toLocaleDateString('ar-EG'))})</p>` +
      `<button onclick="window.print()">طباعة / حفظ كـ PDF</button>` +
      `<div class="grid">` +
      `<div class="box"><strong>إجمالي التعديلات</strong><h2>${curLogs.length}</h2><small>الأسبوع السابق: ${prevLogs.length}</small></div>` +
      `<div class="box"><strong>أحداث السياسة</strong><h2>${cnt(curLogs, ['policy_change', 'temp_exception'])}</h2><small>الأسبوع السابق: ${cnt(prevLogs, ['policy_change', 'temp_exception'])}</small></div>` +
      `<div class="box"><strong>جلسات التركيز</strong><h2>${cnt(curLogs, ['focus_session'])}</h2><small>الأسبوع السابق: ${cnt(prevLogs, ['focus_session'])}</small></div>` +
      `</div><h3>أكثر 5 أهداف نشاطًا</h3><table><thead><tr><th>الهدف</th><th>المرات</th></tr></thead><tbody>${topRows}</tbody></table></body></html>`;
    downloadTextFile('hisn-windows-weekly-report.html', htmlDoc, 'text/html;charset=utf-8');
    onNotify('تم تحميل التقرير الأسبوعي.');
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-[#0F172A] dark:text-[#F1F5F9]">
            سجلات النشاط والتقارير
          </h1>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8] mt-1">
            تسجل كل التعديلات وجلسات التركيز التي تتم في هذه اللوحة (وعند التثبيت على Windows 10 تُحفظ السجلات الفعلية في logs.jsonl).
          </p>
        </div>
        {logs.length > 0 && (
          <button
            type="button"
            onClick={onClearLogs}
            className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-1.5 text-xs font-medium text-[#B91C1C] dark:text-[#F87171] hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors whitespace-nowrap self-start cursor-pointer"
          >
            مسح السجل المحلي
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9] mb-4">
            توزيع الأحداث حسب النوع
          </h2>
          {typeEntries.length === 0 ? (
            <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">
              لا توجد بيانات كافية للرسم البياني بعد.
            </p>
          ) : (
            <div className="flex flex-col gap-3">
              {typeEntries.slice(0, 6).map(([type, cnt]) => {
                const pct = Math.round((cnt / total) * 100);
                return (
                  <div key={type}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-[#0F172A] dark:text-[#F1F5F9]">
                        {LOG_LABELS[type] || type}
                      </span>
                      <span className="font-mono-ltr tabular-nums text-[#64748B] dark:text-[#94A3B8]">
                        {cnt} ({pct}%)
                      </span>
                    </div>
                    <div className="h-2 rounded-sm bg-[#F1F5F9] dark:bg-[#1A263A] overflow-hidden">
                      <div
                        className="h-full bg-[#2B5091] dark:bg-[#5B8AD6]"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
          <h2 className="text-base font-semibold text-[#0F172A] dark:text-[#F1F5F9] mb-4">
            النشاط على مدار 24 ساعة
          </h2>
          <svg viewBox="0 0 288 112" className="w-full h-32" role="img" aria-label="نشاط 24 ساعة">
            {hourly.map((val, h) => {
              const bh = Math.max(val > 0 ? 5 : 2, Math.round((val / maxHour) * 82));
              return (
                <g key={h}>
                  <rect
                    x={h * 12 + 2}
                    y={88 - bh}
                    width={8}
                    height={bh}
                    rx={2}
                    className={
                      val > 0
                        ? 'fill-[#2B5091] dark:fill-[#5B8AD6]'
                        : 'fill-[#E2E6EC] dark:fill-[#223047]'
                    }
                  />
                  {(h % 6 === 0 || h === 23) && (
                    <text
                      x={h * 12 + 6}
                      y={104}
                      textAnchor="middle"
                      fontSize="9"
                      className="fill-[#64748B] dark:fill-[#94A3B8]"
                    >
                      {String(h).padStart(2, '0')}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>
        </section>
      </div>

      <section className="rounded-xl border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] p-6">
        <div className="flex flex-wrap items-center gap-2.5 mb-4">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="بحث في الهدف أو التفاصيل..."
            className="flex-1 min-w-[200px] rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-sm text-[#0F172A] dark:text-[#F1F5F9]"
          />
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as 'all' | LogType)}
            className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-[#F6F7F9] dark:bg-[#0B111B] px-3 py-2 text-xs text-[#0F172A] dark:text-[#F1F5F9]"
          >
            <option value="all">كل الأنواع</option>
            {(Object.entries(LOG_LABELS) as Array<[LogType, string]>).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={handleExportCsv}
            className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3.5 py-2 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] whitespace-nowrap cursor-pointer"
          >
            تصدير CSV
          </button>
          <button
            type="button"
            onClick={handleExportWeeklyReport}
            className="rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-3.5 py-2 text-xs font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] whitespace-nowrap cursor-pointer"
          >
            تقرير أسبوعي
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm border-collapse">
            <thead>
              <tr className="border-b border-[#E2E6EC] dark:border-[#223047] text-xs font-medium text-[#64748B] dark:text-[#94A3B8]">
                <th className="py-2.5 px-2 text-start">الوقت</th>
                <th className="py-2.5 px-2 text-start">الحدث</th>
                <th className="py-2.5 px-2 text-start">الهدف</th>
                <th className="py-2.5 px-2 text-start">الطبقة</th>
                <th className="py-2.5 px-2 text-start">التفاصيل</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E6EC] dark:divide-[#223047]">
              {filtered.length === 0 ? (
                <tr>
                  <td
                    colSpan={5}
                    className="py-6 text-center text-xs text-[#64748B] dark:text-[#94A3B8]"
                  >
                    لا توجد سجلات مطابقة حاليًا.
                  </td>
                </tr>
              ) : (
                filtered.map((ev) => (
                  <tr key={ev.id} className="hover:bg-[#F6F7F9] dark:hover:bg-[#1A263A]/50">
                    <td className="py-2.5 px-2 font-mono-ltr text-xs text-[#64748B] dark:text-[#94A3B8] whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleString('en-GB', {
                        month: '2-digit',
                        day: '2-digit',
                        hour: '2-digit',
                        minute: '2-digit',
                        second: '2-digit',
                      })}
                    </td>
                    <td
                      className={`py-2.5 px-2 text-xs font-semibold whitespace-nowrap ${
                        ev.severity === 'critical'
                          ? 'text-[#B91C1C] dark:text-[#F87171]'
                          : ev.severity === 'warn'
                          ? 'text-[#B45309] dark:text-[#FBBF24]'
                          : 'text-[#64748B] dark:text-[#94A3B8]'
                      }`}
                    >
                      {LOG_LABELS[ev.type] || ev.type}
                    </td>
                    <td className="py-2.5 px-2 font-mono-ltr text-xs text-[#0F172A] dark:text-[#F1F5F9]">
                      {ev.target}
                    </td>
                    <td className="py-2.5 px-2 text-xs text-[#64748B] dark:text-[#94A3B8] whitespace-nowrap">
                      {ev.layer}
                    </td>
                    <td className="py-2.5 px-2 text-xs text-[#475569] dark:text-[#CBD5E1]">
                      {ev.detail}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
