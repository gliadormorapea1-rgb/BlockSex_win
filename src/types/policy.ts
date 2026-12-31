export type RuleMode = 'always' | 'schedule' | 'budget';

export type RuleCategory = 'social' | 'video' | 'gaming' | 'news' | 'custom';

export type PackageType = 'win32' | 'uwp' | 'portable';

export type ScheduleMode = 'focus' | 'study' | 'strict' | 'break';

export type LogType =
  | 'site_blocked'
  | 'app_blocked'
  | 'vpn_blocked'
  | 'tamper_attempt'
  | 'auth_failed'
  | 'auth_unlocked'
  | 'focus_session'
  | 'policy_change'
  | 'temp_exception'
  | 'auto_escalation'
  | 'clock_tamper'
  | 'earn_reward'
  | 'hard_lock';

export type LogSeverity = 'info' | 'warn' | 'critical';

export interface AdminAuth {
  algorithm: 'PBKDF2-HMAC-SHA256';
  iterations: number;
  saltHex: string;
  hashHex: string;
  recoveryHashHex: string;
  hasPassword: boolean;
}

export interface SiteRule {
  id: string;
  domain: string;
  category: RuleCategory;
  enabled: boolean;
  mode: RuleMode;
  dailyLimitMinutes: number;
  usedTodayMinutes: number;
  includeSubdomains: boolean;
  note?: string;
}

export interface AppRule {
  id: string;
  name: string;
  processName: string;
  exeName?: string;
  executablePath?: string;
  packageType: PackageType;
  category: RuleCategory;
  enabled: boolean;
  mode: RuleMode;
  dailyLimitMinutes: number;
  usedTodayMinutes: number;
  enforceMask: boolean; // IFEO registry hard block on Windows 10
}

export interface TempException {
  id: string;
  target: string;
  targetType: 'site' | 'app';
  durationMinutes: number;
  createdAt: number;
  expiresAt: number;
}

export interface VpnConfig {
  blockOpenVpn: boolean;
  blockWireGuard: boolean;
  blockIpsec: boolean;
  blockPptpL2tp: boolean;
  blockWarp: boolean;
  blockTor: boolean;
  blockShadowsocks: boolean;
  blockQuic: boolean;
  blockDohDot: boolean;
  blockProxyExtensions: boolean;
  blockBrowserVpnFlags: boolean;
  applyEdgePolicy: boolean;
  killTunnelInterfaces: boolean;
  enforceDnsSinkhole: boolean;
  enforceWindowsFirewall: boolean;
  enforceSafeSearch: boolean;
  familyDnsEnabled: boolean;
  extraBlockedPorts: number[];
  blockedInterfaces: string[];
  blockedIps: string[];
}

export interface TamperConfig {
  immutableConfigs: boolean; // icacls Deny + ReadOnly/System/Hidden
  taskWatchdog: boolean; // Task Scheduler watchdog every 1 min
  uacLock: boolean;
  cooldownMinutes: number;
  preventHostsEdit: boolean;
  lockDuringFocus: boolean;
  desktopNotifications: boolean;
  installSystemTray: boolean;
  autoEscalateEnabled: boolean;
  autoEscalateThreshold: number;
  autoEscalateMinutes: number;
  preventClockTamper: boolean;
  blockAltBrowsers: boolean;
  allowedBrowsers: string[];
  blockPortableApps: boolean;
  blockIfeoBypass: boolean;
  customBlockPageEnabled: boolean;
  blockPageMessage: string;
  preventUninstall: boolean;
  serviceDaclLock: boolean;
  mutualWatchdog: boolean;
  hideFromControlPanel: boolean;
  blockTaskMgrTamper: boolean;
}

export interface ScheduleSlot {
  id: string;
  name: string;
  mode: ScheduleMode;
  startTime: string;
  endTime: string;
  days: number[]; // 0=Sunday .. 6=Saturday
  enabled: boolean;
  strictLockDuringSlot: boolean;
}

export interface HisnPolicy {
  version: string;
  profileName: string;
  updatedAt: string;
  strictModeActive: boolean;
  adminAuth: AdminAuth;
  sites: SiteRule[];
  apps: AppRule[];
  allowlistMode: boolean;
  allowlistDomains: string[];
  tempExceptions: TempException[];
  strictLockUntil?: number;
  hardLockUntil?: number;
  hardLockReason: string;
  sleepLockEnabled: boolean;
  sleepLockStart: string;
  sleepLockEnd: string;
  earnTimeEnabled: boolean;
  earnTimeFocusMinutes: number;
  earnTimeRewardMinutes: number;
  earnedRewardMinutes: number;
  vpn: VpnConfig;
  tamper: TamperConfig;
  schedules: ScheduleSlot[];
  pomodoroFocusMinutes: number;
  pomodoroBreakMinutes: number;
}

export interface LogEvent {
  id: string;
  timestamp: string;
  type: LogType;
  target: string;
  detail: string;
  layer: string;
  severity: LogSeverity;
}

export type NavTab =
  | 'overview'
  | 'rules'
  | 'antivpn'
  | 'productivity'
  | 'logs'
  | 'security';
