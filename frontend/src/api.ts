// Empty string (set at build time) = same-origin via the nginx API proxy.
export const API_BASE = (import.meta.env.VITE_API_URL as string) ?? 'http://localhost:8081';

type Opts = { method?: string; body?: unknown; auth?: boolean };

/** Cookie-based auth: JWT lives in an httpOnly/Secure cookie, never in JS. */
export async function api<T = any>(path: string, opts: Opts = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined && !(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${API_BASE}${path}`, {
    method: opts.method || 'GET',
    headers,
    credentials: 'include',
    body: opts.body === undefined ? undefined : opts.body instanceof FormData ? opts.body : JSON.stringify(opts.body),
  });
  const text = await res.text();
  let data: any = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { message: text }; }
  if (!res.ok) {
    const e: any = new Error(data.message || data.error || `Request failed (${res.status})`);
    e.status = res.status; e.data = data;
    throw e;
  }
  return data as T;
}

export const apiAuth = {
  token: () => '', // no token in JavaScript — cookie is httpOnly
  set: (_token: string, user?: any) => {
    if (user) localStorage.setItem('cs_user', JSON.stringify(user));
  },
  user: (): any => { try { return JSON.parse(localStorage.getItem('cs_user') || '{}'); } catch { return {}; } },
  clear: () => localStorage.removeItem('cs_user'),
};

export async function logout() {
  try { await api('/api/auth/logout', { method: 'POST' }); } catch { /* best effort */ }
  apiAuth.clear();
}

export function toast(message: string, kind: 'info' | 'success' | 'error' = 'info') {
  window.dispatchEvent(new CustomEvent('cs-toast', { detail: { message, kind } }));
}

export function scoreColor(score: number): string {
  return score >= 70 ? '#F87171' : score >= 40 ? '#FBBF24' : '#34D399';
}
export function scoreLabel(score: number): string {
  return score >= 70 ? 'High risk' : score >= 40 ? 'Medium risk' : 'Low risk';
}
export function riskBadge(score: number) {
  return score >= 70 ? 'badge-high' : score >= 40 ? 'badge-med' : 'badge-low';
}
