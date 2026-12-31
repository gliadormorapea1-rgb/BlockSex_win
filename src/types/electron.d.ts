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
        error?: string;
      }>;
      setPassword: (password: string) => Promise<{ ok: boolean; configured?: boolean; error?: string }>;
      verifyPassword: (password: string) => Promise<{ ok: boolean; valid?: boolean; error?: string }>;
      blockIp: (ip: string, password: string) => Promise<{
        ok: boolean;
        ip?: string;
        rule?: string;
        message?: string;
        error?: string;
      }>;
      unblockIp: (ip: string, password: string) => Promise<{
        ok: boolean;
        ip?: string;
        message?: string;
        error?: string;
      }>;
    };
  }
}
