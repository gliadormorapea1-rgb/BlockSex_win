export {};

declare global {
  interface Window {
    hisnEngine?: {
      getStatus: () => Promise<{
        ok: boolean;
        service?: string;
        engineVersion?: string;
        administratorPasswordConfigured?: boolean;
        youtubeRestrictedMode?: string;
        managedBrowsers?: string[];
        monitor?: { intervalSeconds: number; lastCheckUtc?: string | null; state: string; details: string; checks?: Record<string, string>; logPath?: string };
        error?: string;
      }>;
      setPassword: (password: string) => Promise<{ ok: boolean; configured?: boolean; sessionToken?: string; error?: string }>;
      verifyPassword: (password: string) => Promise<{ ok: boolean; valid?: boolean; sessionToken?: string; error?: string }>;
      changePassword: (currentPassword: string, newPassword: string) => Promise<{ ok: boolean; message?: string; error?: string }>;
      applyPolicy: (policy: { sites: unknown[]; apps: unknown[]; vpn: unknown }, sessionToken: string) => Promise<{ ok: boolean; blockedDomains?: number; blockedExecutables?: number; error?: string }>;
      refreshSession: (sessionToken: string) => Promise<{ ok: boolean; error?: string }>;
      blockIp: (ip: string, password?: string, sessionToken?: string) => Promise<{
        ok: boolean;
        ip?: string;
        rule?: string;
        message?: string;
        error?: string;
      }>;
      unblockIp: (ip: string, password?: string, sessionToken?: string) => Promise<{
        ok: boolean;
        ip?: string;
        message?: string;
        error?: string;
      }>;
    };
  }
}
