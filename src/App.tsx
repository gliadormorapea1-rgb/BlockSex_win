import { useCallback, useEffect, useState } from 'react';
import {
  FileText,
  LayoutDashboard,
  Moon,
  Shield,
  ShieldAlert,
  Sun,
  Timer,
  Wrench,
} from 'lucide-react';
import { AntiVpnView } from './components/AntiVpnView';
import { LogsView } from './components/LogsView';
import { OverviewView } from './components/OverviewView';
import { ProductivityView } from './components/ProductivityView';
import { RulesView } from './components/RulesView';
import { SecurityExportView } from './components/SecurityExportView';
import { DEFAULT_POLICY, INITIAL_LOGS } from './data/defaultPolicy';
import type { HisnPolicy, LogEvent, LogSeverity, LogType, NavTab } from './types/policy';

const POLICY_STORAGE_KEY = 'hisn_windows_policy_v1';
const LOGS_STORAGE_KEY = 'hisn_windows_logs_v1';
const THEME_STORAGE_KEY = 'hisn_ui_theme';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'نظرة عامة', icon: LayoutDashboard },
  { id: 'rules', label: 'المواقع والتطبيقات', icon: Shield },
  { id: 'antivpn', label: 'مضاد الـ VPN والحماية', icon: ShieldAlert },
  { id: 'productivity', label: 'الإنتاجية الذكية', icon: Timer },
  { id: 'logs', label: 'سجلات النشاط', icon: FileText },
  { id: 'security', label: 'أمان المشرف', icon: Wrench },
];

function loadSavedPolicy(): HisnPolicy {
  try {
    const raw = localStorage.getItem(POLICY_STORAGE_KEY);
    if (!raw) return DEFAULT_POLICY;
    const parsed = JSON.parse(raw) as Partial<HisnPolicy>;
    if (!Array.isArray(parsed.sites) || !Array.isArray(parsed.apps)) {
      return DEFAULT_POLICY;
    }
    return {
      ...DEFAULT_POLICY,
      ...parsed,
      adminAuth: { ...DEFAULT_POLICY.adminAuth, ...(parsed.adminAuth || {}) },
      vpn: { ...DEFAULT_POLICY.vpn, ...(parsed.vpn || {}) },
      tamper: { ...DEFAULT_POLICY.tamper, ...(parsed.tamper || {}) },
    };
  } catch {
    return DEFAULT_POLICY;
  }
}

function loadSavedLogs(): LogEvent[] {
  try {
    const raw = localStorage.getItem(LOGS_STORAGE_KEY);
    if (!raw) return INITIAL_LOGS;
    const parsed = JSON.parse(raw) as LogEvent[];
    return Array.isArray(parsed) ? parsed : INITIAL_LOGS;
  } catch {
    return INITIAL_LOGS;
  }
}

export default function App() {
  const [tab, setTab] = useState<NavTab>('overview');
  const [policy, setPolicy] = useState<HisnPolicy>(loadSavedPolicy);
  const [logs, setLogs] = useState<LogEvent[]>(loadSavedLogs);
  const [dark, setDark] = useState<boolean>(() => {
    try {
      return localStorage.getItem(THEME_STORAGE_KEY) === 'dark';
    } catch {
      return false;
    }
  });
  const [toast, setToast] = useState<string>('');
  const [engineStatus, setEngineStatus] = useState<{ ok: boolean; service?: string; engineVersion?: string; administratorPasswordConfigured?: boolean; monitor?: { intervalSeconds: number; lastCheckUtc?: string | null; state: string; details: string; checks?: Record<string, string>; logPath?: string }; error?: string }>({ ok: false, service: 'checking' });
  const [engineEverConnected, setEngineEverConnected] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [adminSessionToken, setAdminSessionToken] = useState<string | null>(null);
  const [authConfigured, setAuthConfigured] = useState<boolean | null>(null);
  const [authPassword, setAuthPassword] = useState('');
  const [authConfirm, setAuthConfirm] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState('');

  useEffect(() => {
    let active = true;
    const refreshEngineStatus = async () => {
      if (!window.hisnEngine) {
        if (active) setEngineStatus({ ok: false, service: 'desktop-only' });
        return;
      }
      try {
        const status = await window.hisnEngine.getStatus();
        if (active) {
          setEngineStatus(status);
          if (status.ok) {
            setEngineEverConnected(true);
            setAuthConfigured(Boolean(status.administratorPasswordConfigured));
          }
        }
      } catch (error) {
        if (active) setEngineStatus({ ok: false, service: 'unavailable', error: error instanceof Error ? error.message : 'تعذر الاتصال بالخدمة.' });
      }
    };
    void refreshEngineStatus();
    const timer = window.setInterval(refreshEngineStatus, 10000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

  useEffect(() => {
    if (!authenticated || !window.hisnEngine) return;
    let timer = window.setTimeout(() => { setAuthenticated(false); setAdminSessionToken(null); }, 10 * 60 * 1000);
    const reset = () => { window.clearTimeout(timer); timer = window.setTimeout(() => { setAuthenticated(false); setAdminSessionToken(null); }, 10 * 60 * 1000); };
    const events: Array<keyof WindowEventMap> = ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll'];
    events.forEach((event) => window.addEventListener(event, reset, { passive: true }));
    return () => { window.clearTimeout(timer); events.forEach((event) => window.removeEventListener(event, reset)); };
  }, [authenticated]);

  const submitAdministratorPassword = async () => {
    if (!window.hisnEngine) return;
    setAuthError('');
    if (!authPassword || authPassword.length < 10) { setAuthError('كلمة المرور يجب ألا تقل عن 10 أحرف.'); return; }
    if (!authConfigured && authPassword !== authConfirm) { setAuthError('تأكيد كلمة المرور غير متطابق.'); return; }
    setAuthBusy(true);
    try {
      if (!authConfigured) {
        const result = await window.hisnEngine.setPassword(authPassword);
        if (!result.ok) throw new Error(result.error || 'تعذر إنشاء كلمة المرور.');
        setAuthConfigured(true);
        setAdminSessionToken(result.sessionToken || null);
      } else {
        const result = await window.hisnEngine.verifyPassword(authPassword);
        if (!result.ok || !result.valid) throw new Error(result.error || 'كلمة المرور غير صحيحة أو المحاولات مؤقتًا مقفولة.');
        setAdminSessionToken(result.sessionToken || null);
      }
      setAuthenticated(true); setAuthPassword(''); setAuthConfirm('');
    } catch (error) { setAuthError(error instanceof Error ? error.message : 'تعذر التحقق من كلمة المرور.'); }
    finally { setAuthBusy(false); }
  };

  useEffect(() => {
    if (!authenticated || !adminSessionToken || !window.hisnEngine) return;
    const timer = window.setInterval(() => {
      void window.hisnEngine?.refreshSession(adminSessionToken).then((result) => {
        if (!result.ok && /session expired|جلسة المشرف/i.test(result.error || '')) {
          setAuthenticated(false);
          setAdminSessionToken(null);
          setAuthError(result.error || 'انتهت جلسة المشرف.');
        }
      });
    }, 60 * 1000);
    return () => window.clearInterval(timer);
  }, [authenticated, adminSessionToken]);

  useEffect(() => {
    if (!authenticated || !adminSessionToken || !window.hisnEngine || !engineStatus.ok) return;
    let active = true;
    void window.hisnEngine.applyPolicy({ ...policy }, adminSessionToken)
      .then((result) => {
        if (active && !result.ok) {
          if (/active administrator session|جلسة المشرف/i.test(result.error || '')) {
            setAuthenticated(false);
            setAdminSessionToken(null);
            setAuthError('انتهت جلسة المشرف. سجّل الدخول مرة أخرى.');
          } else {
            setToast(result.error || 'تعذر تطبيق سياسة المواقع والتطبيقات.');
          }
        }
      })
      .catch((error) => {
        if (active) setToast(error instanceof Error ? error.message : 'تعذر الاتصال بمحرك تطبيق السياسات.');
      });
    return () => { active = false; };
  }, [authenticated, adminSessionToken, engineStatus.ok, policy]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, dark ? 'dark' : 'light');
    } catch {
      // ignore storage errors
    }
  }, [dark]);

  useEffect(() => {
    try {
      localStorage.setItem(POLICY_STORAGE_KEY, JSON.stringify(policy));
    } catch {
      // ignore storage errors
    }
  }, [policy]);

  useEffect(() => {
    try {
      localStorage.setItem(LOGS_STORAGE_KEY, JSON.stringify(logs.slice(0, 200)));
    } catch {
      // ignore storage errors
    }
  }, [logs]);

  const notify = useCallback((msg: string) => {
    setToast(msg);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const id = window.setTimeout(() => setToast(''), 4000);
    return () => window.clearTimeout(id);
  }, [toast]);

  const updatePolicy = useCallback(
    (
      updater: (prev: HisnPolicy) => HisnPolicy,
      log?: { type: LogType; target: string; detail: string; severity?: LogSeverity }
    ) => {
      setPolicy((prev) => ({
        ...updater(prev),
        updatedAt: new Date().toISOString(),
      }));
      if (log) {
        setLogs((prev) => [
          {
            id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            timestamp: new Date().toISOString(),
            type: log.type,
            target: log.target,
            detail: log.detail,
            layer: 'Policy Builder',
            severity: log.severity || 'info',
          },
          ...prev,
        ]);
      }
    },
    []
  );

  const activeNavLabel = NAV_ITEMS.find((i) => i.id === tab)?.label || 'نظرة عامة';

  const showAuthGate = Boolean(window.hisnEngine) && (!engineEverConnected || (engineStatus.ok && authConfigured !== null && !authenticated));

  return (
    <>
    {showAuthGate && (
      <div className="fixed inset-0 z-[100] flex items-center justify-center bg-[#0B111B] p-5" dir="rtl">
        <form onSubmit={(event) => { event.preventDefault(); void submitAdministratorPassword(); }} className="w-full max-w-md rounded-2xl border border-[#223047] bg-[#121B29] p-7 text-[#F1F5F9] shadow-2xl">
          <div className="mb-6"><h1 className="text-xl font-bold">Hisn Windows</h1><p className="mt-1 text-xs text-[#94A3B8]">حماية إعدادات المشرف</p></div>
          {!engineStatus.ok ? <div className="space-y-3"><p className="text-sm leading-7 text-[#CBD5E1]">خدمة الحماية غير متصلة. لن نفتح البرنامج قبل اتصال المحرك.</p><p className="text-xs text-amber-300">{engineStatus.error || 'جارٍ الاتصال بالخدمة...'}</p><button type="button" onClick={() => void window.hisnEngine?.getStatus().then((s) => { setEngineStatus(s); if (s.ok) { setEngineEverConnected(true); setAuthConfigured(Boolean(s.administratorPasswordConfigured)); } })} className="w-full rounded-lg bg-[#2B5091] px-4 py-3 text-sm font-semibold text-white">إعادة المحاولة</button></div> : authConfigured === null ? <p className="text-sm text-[#CBD5E1]">جارٍ تجهيز التحقق...</p> : <>
            <h2 className="mb-2 text-base font-semibold">{authConfigured ? 'أدخل كلمة مرور المشرف' : 'إنشاء كلمة مرور المشرف'}</h2>
            <p className="mb-5 text-xs leading-6 text-[#94A3B8]">{authConfigured ? 'يتم التحقق داخل خدمة Windows. لا تُحفظ كلمة المرور في المتصفح.' : 'اختر كلمة مرور لا تقل عن 10 أحرف. سيتم حفظ مُتحقق مشفر داخل Windows DPAPI.'}</p>
            <label className="mb-2 block text-xs text-[#CBD5E1]">كلمة المرور</label>
            <input autoFocus type="password" autoComplete={authConfigured ? 'current-password' : 'new-password'} value={authPassword} onChange={(event) => setAuthPassword(event.target.value)} className="mb-4 w-full rounded-lg border border-[#334155] bg-[#0B111B] px-3 py-3 text-sm text-white outline-none focus:border-[#5B8AD6]" />
            {!authConfigured && <><label className="mb-2 block text-xs text-[#CBD5E1]">تأكيد كلمة المرور</label><input type="password" autoComplete="new-password" value={authConfirm} onChange={(event) => setAuthConfirm(event.target.value)} className="mb-4 w-full rounded-lg border border-[#334155] bg-[#0B111B] px-3 py-3 text-sm text-white outline-none focus:border-[#5B8AD6]" /></>}
            {authError && <p role="alert" className="mb-3 text-xs leading-6 text-red-300">{authError}</p>}
            <button disabled={authBusy} type="submit" className="w-full rounded-lg bg-[#2B5091] px-4 py-3 text-sm font-semibold text-white disabled:opacity-50">{authBusy ? 'جارٍ التحقق...' : authConfigured ? 'فتح البرنامج' : 'حفظ كلمة المرور وفتح البرنامج'}</button>
          </>}
        </form>
      </div>
    )}
    {window.hisnEngine && engineEverConnected && !engineStatus.ok && (
      <div role="status" className="fixed inset-x-0 top-0 z-[110] border-b border-amber-500/30 bg-amber-950/95 px-4 py-2 text-center text-xs text-amber-100 shadow-lg">
        اتصال محرك الحماية متقطع — ستُعاد المحاولة تلقائيًا عند تنفيذ الطلب التالي. {engineStatus.error || ''}
      </div>
    )}
    <div className="min-h-screen flex flex-col lg:grid lg:grid-cols-[256px_1fr] bg-[#F6F7F9] dark:bg-[#0B111B] text-[#0F172A] dark:text-[#F1F5F9]">
      {/* Sidebar */}
      <aside className="bg-white dark:bg-[#121B29] border-b lg:border-b-0 lg:border-e border-[#E2E6EC] dark:border-[#223047] flex flex-col lg:sticky lg:top-0 lg:h-screen">
        <div className="h-16 px-5 border-b border-[#E2E6EC] dark:border-[#223047] flex items-center justify-between gap-3 shrink-0">
          <span className="text-lg font-bold tracking-tight whitespace-nowrap shrink-0">
            Hisn Windows
          </span>
          <button
            type="button"
            onClick={() => setDark((d) => !d)}
            className="lg:hidden rounded-lg border border-[#E2E6EC] dark:border-[#223047] p-2 text-[#475569] dark:text-[#CBD5E1] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] cursor-pointer"
            aria-label={dark ? 'تفعيل الوضع الفاتح' : 'تفعيل الوضع الداكن'}
          >
            {dark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>

        <nav className="flex lg:flex-col gap-1 p-2.5 lg:p-3 overflow-x-auto lg:overflow-visible flex-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`flex items-center gap-2.5 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 lg:w-full text-start cursor-pointer ${
                  active
                    ? 'bg-[#2B5091]/10 dark:bg-[#5B8AD6]/15 text-[#2B5091] dark:text-[#5B8AD6] font-semibold'
                    : 'text-[#475569] dark:text-[#CBD5E1] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] hover:text-[#0F172A] dark:hover:text-[#F1F5F9]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="hidden lg:flex flex-col gap-2 p-3 border-t border-[#E2E6EC] dark:border-[#223047]">
          <button
            type="button"
            onClick={() => setDark((d) => !d)}
            className="inline-flex items-center justify-center gap-2 rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-2 text-xs font-medium text-[#0F172A] dark:text-[#F1F5F9] hover:bg-[#F1F5F9] dark:hover:bg-[#1A263A] transition-colors whitespace-nowrap cursor-pointer"
          >
            {dark ? <Sun className="w-3.5 h-3.5" aria-hidden="true" /> : <Moon className="w-3.5 h-3.5" aria-hidden="true" />}
            <span>{dark ? 'الوضع الفاتح' : 'الوضع الداكن'}</span>
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-col min-w-0">
        <header className="h-16 bg-white dark:bg-[#121B29] border-b border-[#E2E6EC] dark:border-[#223047] px-5 lg:px-7 flex items-center justify-between gap-4 sticky top-0 z-20 shrink-0">
          <div className="text-sm text-[#64748B] dark:text-[#94A3B8] truncate">
            <span>Hisn Windows</span>
            <span className="mx-2" aria-hidden="true">/</span>
            <strong className="font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              {activeNavLabel}
            </strong>
          </div>
          <div className="flex items-center gap-2 shrink-0">
          <span
            role="status"
            title={engineStatus.ok ? `محرك الحماية يعمل — الإصدار ${engineStatus.engineVersion || 'غير معروف'}\nالمراقبة: ${engineStatus.monitor?.details || 'بانتظار أول فحص'}\n${Object.entries(engineStatus.monitor?.checks || {}).map(([key, value]) => key + ': ' + value).join('\n')}\nالسجل: ${engineStatus.monitor?.logPath || 'غير متاح'}` : (engineStatus.error || 'محرك الحماية غير متصل')}
            className={`hidden md:inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium ${engineStatus.ok ? 'border-emerald-300 text-emerald-700 dark:border-emerald-900 dark:text-emerald-300' : 'border-amber-300 text-amber-700 dark:border-amber-900 dark:text-amber-300'}`}
          >
            <span className={`h-2 w-2 rounded-full ${engineStatus.ok ? 'bg-emerald-500' : 'bg-amber-500'}`} />
            {engineStatus.ok ? (engineStatus.monitor?.state === 'degraded' ? 'الحماية تحتاج مراجعة' : engineStatus.monitor?.state === 'healthy' ? 'المحرك محمي' : 'المحرك متصل') : 'المحرك غير متصل'}
          </span>
            {window.hisnEngine && authenticated && <button type="button" onClick={() => { setAuthenticated(false); setAdminSessionToken(null); }} className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] px-3 py-2 text-xs font-medium">قفل البرنامج</button>}
          </div>
        </header>

        <main className="w-full max-w-[1120px] mx-auto px-5 lg:px-7 py-6 lg:py-7 flex flex-col gap-5">
          {toast && (
            <div
              role="status"
              className="rounded-lg border border-[#E2E6EC] dark:border-[#223047] bg-white dark:bg-[#121B29] px-4 py-2.5 text-sm text-[#0F172A] dark:text-[#F1F5F9] flex items-center justify-between gap-4"
            >
              <span>{toast}</span>
              <button
                type="button"
                onClick={() => setToast('')}
                className="text-xs text-[#64748B] dark:text-[#94A3B8] hover:text-[#0F172A] dark:hover:text-[#F1F5F9] whitespace-nowrap cursor-pointer"
              >
                إغلاق
              </button>
            </div>
          )}

          {tab === 'overview' && (
            <OverviewView
              policy={policy}
              logs={logs}
              onNavigate={setTab}
              onUpdateProfileName={(name) =>
                updatePolicy((prev) => ({ ...prev, profileName: name }))
              }
            />
          )}

          {tab === 'rules' && (
            <RulesView
              policy={policy}
              onUpdatePolicy={updatePolicy}
              onNotify={notify}
            />
          )}

          {tab === 'antivpn' && (
            <AntiVpnView
              policy={policy}
              onUpdatePolicy={updatePolicy}
              onNotify={notify}
            />
          )}

          {tab === 'productivity' && (
            <ProductivityView
              policy={policy}
              onUpdatePolicy={updatePolicy}
              onNotify={notify}
            />
          )}

          {tab === 'logs' && (
            <LogsView
              logs={logs}
              onClearLogs={() => {
                setLogs([]);
                notify('تم مسح السجل المحلي.');
              }}
              onNotify={notify}
            />
          )}

          {tab === 'security' && (
            <SecurityExportView
              policy={policy}
              engineConnected={engineStatus.ok}
              engineVersion={engineStatus.engineVersion}
              administratorPasswordConfigured={engineStatus.administratorPasswordConfigured}
              onPasswordChanged={() => { setAuthenticated(false); setAdminSessionToken(null); }}
            />
          )}
        </main>
      </div>
    </div>
    </>
  );
}
