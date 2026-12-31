export {};

declare global {
  interface Window {
    hisnEngine?: {
      getStatus: () => Promise<{
        ok: boolean;
        service?: string;
        engineVersion?: string;
        error?: string;
      }>;
      blockIp: (ip: string) => Promise<{
        ok: boolean;
        ip?: string;
        rule?: string;
        message?: string;
        error?: string;
      }>;
      unblockIp: (ip: string) => Promise<{
        ok: boolean;
        ip?: string;
        message?: string;
        error?: string;
      }>;
    };
  }
}
