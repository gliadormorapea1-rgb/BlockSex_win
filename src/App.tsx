import { useCallback, useEffect, useState } from 'react';
import {
  Download,
  MonitorDown,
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
import { downloadTextFile } from './utils/crypto';
import { generateInstallerScript } from './utils/installerGenerator';

const POLICY_STORAGE_KEY = 'hisn_windows_policy_v1';
const LOGS_STORAGE_KEY = 'hisn_windows_logs_v1';
const THEME_STORAGE_KEY = 'hisn_ui_theme';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'نظرة عامة', icon: LayoutDashboard },
  { id: 'rules', label: 'المواقع والتطبيقات', icon: Shield },
  { id: 'antivpn', label: 'مضاد الـ VPN والحماية', icon: ShieldAlert },
  { id: 'productivity', label: 'الإنتاجية الذكية', icon: Timer },
  { id: 'logs', label: 'سجلات النشاط', icon: FileText },
  { id: 'security', label: 'المشرف وتوليد المثبّت', icon: Wrench },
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

type BeforeInstallPromptEvent = Event & {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
};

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
  const [installPrompt, setInstallPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [engineStatus, setEngineStatus] = useState<{ ok: boolean; service?: string; engineVersion?: string; error?: string }>({ ok: false, service: 'checking' });

  useEffect(() => {
    const onBeforeInstall = (event: Event) => {
      event.preventDefault();
      setInstallPrompt(event as BeforeInstallPromptEvent);
    };
    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    const onInstalled = () => {
      setInstallPrompt(null);
      setToast('تم تثبيت حصن ويندوز كتطبيق على الكمبيوتر.');
    };
    window.addEventListener('appinstalled', onInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onInstalled);
    };
  }, []);

  const handleInstallApp = useCallback(async () => {
    if (!installPrompt) {
      setToast('للتثبيت: افتح الموقع من Chrome أو Edge على Windows، ثم اختر أيقونة التثبيت بجوار شريط العنوان أو من القائمة ← تثبيت حصن ويندوز. يلزم فتح التطبيق عبر HTTPS.');
      return;
    }
    await installPrompt.prompt();
    const choice = await installPrompt.userChoice;
    setInstallPrompt(null);
    if (choice.outcome === 'accepted') setToast('تم قبول تثبيت التطبيق.');
  }, [installPrompt]);

  useEffect(() => {
    let active = true;
    const refreshEngineStatus = async () => {
      if (!window.hisnEngine) {
        if (active) setEngineStatus({ ok: false, service: 'desktop-only' });
        return;
      }
      try {
        const status = await window.hisnEngine.getStatus();
        if (active) setEngineStatus(status);
      } catch (error) {
        if (active) setEngineStatus({ ok: false, service: 'unavailable', error: error instanceof Error ? error.message : 'تعذر الاتصال بالخدمة.' });
      }
    };
    void refreshEngineStatus();
    const timer = window.setInterval(refreshEngineStatus, 10000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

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

  const handleDownloadInstaller = useCallback(() => {
    const script = generateInstallerScript(policy);
    downloadTextFile('install-hisn-windows.ps1', script, 'text/plain;charset=utf-8');
    setLogs((prev) => [
      {
        id: `log-${Date.now()}`,
        timestamp: new Date().toISOString(),
        type: 'policy_change',
        target: 'install-hisn-windows.ps1',
        detail: `توليد وتحميل مثبّت Windows 10 (${policy.sites.filter((s) => s.enabled).length} موقع، ${policy.apps.filter((a) => a.enabled).length} تطبيق).`,
        layer: 'Installer Generator',
        severity: 'info',
      },
      ...prev,
    ]);
    notify('تم تحميل install-hisn-windows.ps1 — شغّله كمسؤول (PowerShell Run as Administrator).');
  }, [policy, notify]);

  const handleResetPolicy = useCallback(() => {
    const fresh: HisnPolicy = { ...DEFAULT_POLICY, updatedAt: new Date().toISOString() };
    setPolicy(fresh);
    setLogs((prev) => [
      {
        id: `log-${Date.now()}`,
        timestamp: new Date().toISOString(),
        type: 'policy_change',
        target: 'reset',
        detail: 'استعادة السياسة الافتراضية لنظام Windows 10.',
        layer: 'Policy Builder',
        severity: 'warn',
      },
      ...prev,
    ]);
    notify('تمت استعادة السياسة الافتراضية لنظام Windows 10.');
  }, [notify]);

  const activeNavLabel = NAV_ITEMS.find((i) => i.id === tab)?.label || 'نظرة عامة';

  return (
    <div className="min-h-screen flex flex-col lg:grid lg:grid-cols-[256px_1fr] bg-[#F6F7F9] dark:bg-[#0B111B] text-[#0F172A] dark:text-[#F1F5F9]">
      {/* Sidebar */}
      <aside className="bg-white dark:bg-[#121B29] border-b lg:border-b-0 lg:border-e border-[#E2E6EC] dark:border-[#223047] flex flex-col lg:sticky lg:top-0 lg:h-screen">
        <div className="h-16 px-5 border-b border-[#E2E6EC] dark:border-[#223047] flex items-center justify-between gap-3 shrink-0">
          <span className="text-lg font-bold tracking-tight whitespace-nowrap shrink-0">
            حصن ويندوز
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
            <span>حصن ويندوز</span>
            <span className="mx-2" aria-hidden="true">/</span>
            <strong className="font-semibold text-[#0F172A] dark:text-[#F1F5F9]">
              {activeNavLabel}
            </strong>
          </div>
          <div className="flex items-center gap-2 shrink-0">
          <span
            role="status"
            title={engineStatus.ok ? `محرك الحماية يعمل — الإصدار ${engineStatus.engineVersion || 'غير معروف'}` : (engineStatus.error || 'محرك الحماية غير متصل')}
            className={`hidden md:inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium ${engineStatus.ok ? 'border-emerald-300 text-emerald-700 dark:border-emerald-900 dark:text-emerald-300' : 'border-amber-300 text-amber-700 dark:border-amber-900 dark:text-amber-300'}`}
          >
            <span className={`h-2 w-2 rounded-full ${engineStatus.ok ? 'bg-emerald-500' : 'bg-amber-500'}`} />
            {engineStatus.ok ? 'المحرك متصل' : 'المحرك غير متصل'}
          </span>
          <button
            type="button"
            onClick={handleInstallApp}
            className="inline-flex items-center gap-2 rounded-lg border border-[#2B5091] dark:border-[#5B8AD6] px-3 py-2 text-xs sm:text-sm font-medium text-[#2B5091] dark:text-[#8FB4F0] hover:bg-[#2B5091]/5 dark:hover:bg-[#5B8AD6]/10 transition-colors whitespace-nowrap cursor-pointer"
          >
            <MonitorDown className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>تثبيت التطبيق</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadInstaller}
            className="inline-flex items-center gap-2 rounded-lg bg-[#2B5091] dark:bg-[#5B8AD6] px-4 py-2 text-xs sm:text-sm font-medium text-white dark:text-[#0B111B] hover:bg-[#223F73] dark:hover:bg-[#739EE0] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>مثبّت الحماية</span>
          </button>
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
              onDownloadInstaller={handleDownloadInstaller}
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
              onUpdatePolicy={updatePolicy}
              onReplacePolicy={(next) => {
                setPolicy(next);
                setLogs((prev) => [
                  {
                    id: `log-${Date.now()}`,
                    timestamp: new Date().toISOString(),
                    type: 'policy_change',
                    target: 'import policy.json',
                    detail: 'استيراد ملف سياسة خارجي.',
                    layer: 'Policy Builder',
                    severity: 'info',
                  },
                  ...prev,
                ]);
              }}
              onResetPolicy={handleResetPolicy}
              onNotify={notify}
            />
          )}
        </main>
      </div>
    </div>
  );
}
