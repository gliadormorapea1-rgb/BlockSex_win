import type { AdminAuth } from '../types/policy';

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function pbkdf2Sha256Hex(
  secret: string,
  saltHex: string,
  iterations = 120000
): Promise<string> {
  const enc = new TextEncoder();
  const saltBytes = hexToBytes(saltHex);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes.buffer as ArrayBuffer,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return bytesToHex(new Uint8Array(derived));
}

export async function createAdminAuth(
  password: string,
  recoveryKey?: string
): Promise<AdminAuth> {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const saltHex = bytesToHex(salt);
  const iterations = 120000;
  const hashHex = await pbkdf2Sha256Hex(password, saltHex, iterations);
  const recoveryHashHex =
    recoveryKey && recoveryKey.trim().length >= 8
      ? await pbkdf2Sha256Hex(recoveryKey.trim(), saltHex, iterations)
      : '';
  return {
    algorithm: 'PBKDF2-HMAC-SHA256',
    iterations,
    saltHex,
    hashHex,
    recoveryHashHex,
    hasPassword: true,
  };
}

export function normalizeDomain(raw: string): string {
  let s = raw.trim().toLowerCase();
  s = s.replace(/^https?:\/\//, '');
  s = s.replace(/^www\./, '');
  s = s.split(/[/?#]/)[0] || '';
  s = s.replace(/:\d+$/, '');
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(s)) return '';
  if (s === 'localhost' || s === 'localhost.localdomain') return '';
  return s;
}

export function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}


/** Verify an administrator password against the stored PBKDF2 credentials. */
export async function verifyAdminPassword(password: string, auth: AdminAuth): Promise<boolean> {
  if (!auth.hasPassword || !auth.saltHex || !auth.hashHex || !password) return false;
  const candidate = await pbkdf2Sha256Hex(password, auth.saltHex, auth.iterations || 120000);
  return timingSafeEqualHex(candidate, auth.hashHex);
}
