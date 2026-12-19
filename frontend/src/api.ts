// Empty string (set at build time) = same-origin via the nginx API proxy.
export const API_BASE = (import.meta.env.VITE_API_URL as string) ?? 'http://localhost:8081';

type Opts = { method?: string; body?: unknown; auth?: boolean };

export async function api<T = any>(path: string, opts: Opts = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined && !(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';
  const token = localStorage.getItem('cs_token');
  if (opts.auth !== false && token) headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(`${API_BASE}${path}`, {
    method: opts.method || 'GET',
    headers,
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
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
  token: () => localStorage.getItem('cs_token') || '',
  set: (token: string, user?: any) => {
    localStorage.setItem('cs_token', token);
    if (user) localStorage.setItem('cs_user', JSON.stringify(user));
  },
  user: (): any => { try { return JSON.parse(localStorage.getItem('cs_user') || '{}'); } catch { return {}; } },
  clear: () => { localStorage.removeItem('cs_token'); localStorage.removeItem('cs_user'); },
};

export function toast(message: string, kind: 'info' | 'success' | 'error' = 'info') {
  window.dispatchEvent(new CustomEvent('cs-toast', { detail: { message, kind } }));
}

export function scoreColor(score: number): string {
  return score >= 70 ? '#DC2626' : score >= 40 ? '#D97706' : '#16A34A';
}
export function scoreLabel(score: number): string {
  return score >= 70 ? 'High risk' : score >= 40 ? 'Medium risk' : 'Low risk';
}
export function riskBadge(score: number) {
  return score >= 70 ? 'badge-high' : score >= 40 ? 'badge-med' : 'badge-low';
}
