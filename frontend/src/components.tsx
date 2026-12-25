import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, Check, ChevronRight, Copy, ShieldCheck, X, Loader2 } from 'lucide-react';
import { scoreColor, scoreLabel, riskBadge } from './api';

/* ---------- Brand ---------- */
export function Logo({ dark = false, compact = false }: { dark?: boolean; compact?: boolean }) {
  return (
    <Link to="/" className="flex items-center gap-2.5 shrink-0">
      <svg width="26" height="26" viewBox="0 0 28 28" fill="none" aria-hidden>
        <path d="M14 2L26 14L14 26L2 14L14 2Z" stroke="#8FA6BD" strokeWidth="2" />
        <path d="M14 7L21 14L14 21L7 14L14 7Z" fill="#8FA6BD" />
      </svg>
      {!compact && <span className={`text-[15px] font-extrabold tracking-tight ${dark ? 'text-white' : 'text-ink'}`}>CYBERSHIELD AI</span>}
    </Link>
  );
}

/* ---------- Toasts ---------- */
export function Toaster() {
  const [items, setItems] = useState<Array<{ id: number; message: string; kind: string }>>([]);
  useEffect(() => {
    const fn = (e: any) => {
      const id = Date.now() + Math.random();
      setItems(v => [...v, { id, ...e.detail }]);
      setTimeout(() => setItems(v => v.filter(i => i.id !== id)), 4500);
    };
    window.addEventListener('cs-toast', fn);
    return () => window.removeEventListener('cs-toast', fn);
  }, []);
  return (
    <div className="fixed top-20 right-6 z-[100] space-y-2 w-[340px]">
      {items.map(i => (
        <div key={i.id} className={`slide-in card p-4 flex items-start gap-3 border-l-4 ${i.kind === 'error' ? 'border-l-risk-high' : i.kind === 'success' ? 'border-l-risk-low' : 'border-l-primary'}`}>
          <ShieldCheck size={18} className={i.kind === 'error' ? 'text-risk-high' : 'text-primary'} />
          <div className="flex-1 text-sm font-medium">{i.message}</div>
          <button onClick={() => setItems(v => v.filter(x => x.id !== i.id))} className="text-gray-400 hover:text-ink"><X size={15} /></button>
        </div>
      ))}
    </div>
  );
}

/* ---------- Layout helpers ---------- */
export function Breadcrumb({ items }: { items: string[] }) {
  return (
    <div className="flex items-center gap-1.5 text-[11px] font-bold tracking-wider text-gray-400 uppercase mb-3">
      {items.map((it, i) => (
        <React.Fragment key={i}>
          {i > 0 && <ChevronRight size={11} className="text-gray-300" />}
          <span className={i === items.length - 1 ? 'text-primary' : ''}>{it}</span>
        </React.Fragment>
      ))}
    </div>
  );
}

export function PageHeader({ icon, title, subtitle, right, crumbs }: {
  icon: React.ReactNode; title: string; subtitle: string; right?: React.ReactNode; crumbs?: string[];
}) {
  return (
    <div>
      {crumbs && <Breadcrumb items={crumbs} />}
      <div className="bg-gradient-to-r from-[#0F2739] to-[#0A1E2C] border border-line rounded-xl px-6 py-5 flex items-center gap-5 mb-6">
        <div className="w-12 h-12 rounded-xl bg-surface border border-line shadow-card flex items-center justify-center text-primary shrink-0">{icon}</div>
        <div className="flex-1 min-w-0">
          <h1 className="text-[26px] font-bold tracking-tight text-ink leading-tight">{title}</h1>
          <p className="text-sm text-muted mt-1">{subtitle}</p>
        </div>
        {right}
      </div>
    </div>
  );
}

export function Card({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return <div className={`card p-5 ${className}`}>{children}</div>;
}

export function CardTitle({ title, subtitle, right }: { title: string; subtitle?: string; right?: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 mb-4">
      <div>
        <h2 className="text-base font-semibold text-ink">{title}</h2>
        {subtitle && <p className="text-sm text-muted mt-0.5">{subtitle}</p>}
      </div>
      {right}
    </div>
  );
}

export function StatCard({ label, value, trend, icon, good = true }: {
  label: string; value: string | number; trend?: string; icon?: React.ReactNode; good?: boolean;
}) {
  return (
    <Card className="!p-5">
      <div className="flex items-start justify-between">
        <span className="text-sm text-muted">{label}</span>
        {icon && <span className="text-primary">{icon}</span>}
      </div>
      <div className="text-[30px] font-bold tracking-tight mt-2">{value}</div>
      {trend && <div className={`inline-flex items-center gap-1 text-xs font-semibold mt-1 px-1.5 py-0.5 rounded ${good ? 'text-risk-low bg-risk-lowbg' : 'text-risk-high bg-risk-highbg'}`}>
        <ArrowUpRight size={12} /> {trend}
      </div>}
    </Card>
  );
}

/* ---------- Risk visuals ---------- */
export function RiskGauge({ score, size = 200, label = 'RISK SCORE' }: { score: number; size?: number; label?: string }) {
  const r = 70, cx = 100, cy = 96;
  const pct = Math.max(0, Math.min(100, score)) / 100;
  const circumference = Math.PI * r;
  const arc = (from: number, to: number, color: string, key: string) => {
    const a1 = Math.PI * (1 - from), a2 = Math.PI * (1 - to);
    const x1 = cx + r * Math.cos(a1), y1 = cy - r * Math.sin(a1);
    const x2 = cx + r * Math.cos(a2), y2 = cy - r * Math.sin(a2);
    return <path key={key} d={`M ${x1} ${y1} A ${r} ${r} 0 0 1 ${x2} ${y2}`} stroke={color} strokeWidth="11" strokeLinecap="round" fill="none" />;
  };
  const segments = [
    arc(0, 0.4, '#34D399', 'g'), arc(0.41, 0.7, '#FBBF24', 'm'), arc(0.71, 1, '#F87171', 'r'),
  ];
  const a = Math.PI * (1 - pct);
  const dotX = cx + r * Math.cos(a), dotY = cy - r * Math.sin(a);
  return (
    <div className="flex flex-col items-center" style={{ width: size }}>
      <svg viewBox="0 0 200 120" style={{ width: size }}>
        <path d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`} stroke="#1D3A50" strokeWidth="11" strokeLinecap="round" fill="none" />
        {segments}
        <circle cx={dotX} cy={dotY} r="7" fill="#0A1E2C" stroke={scoreColor(score)} strokeWidth="4" />
        <text x="100" y="87" textAnchor="middle" fontSize="34" fontWeight="700" fill="#E6EEF5">{score}</text>
        <text x="100" y="105" textAnchor="middle" fontSize="10" fill="#8A9CB0">{label === 'RISK SCORE' ? 'OUT OF 100' : label}</text>
      </svg>
      <div className={`badge mt-1 ${riskBadge(score)}`}>{scoreLabel(score)}</div>
    </div>
  );
}

export function ScoreBar({ score, label }: { score: number; label?: string }) {
  return (
    <div className="flex items-center gap-3">
      <div className="flex-1 h-2.5 bg-gray-100 rounded-full overflow-hidden">
        <div className="h-full rounded-full transition-all" style={{ width: `${Math.min(100, Math.max(0, score))}%`, background: scoreColor(score) }} />
      </div>
      {label && <span className="text-xs font-semibold text-muted w-32 text-right">{label}</span>}
      <span className="mono text-sm font-semibold w-10 text-right" style={{ color: scoreColor(score) }}>{score}</span>
    </div>
  );
}

export function RiskPill({ score }: { score: number }) {
  return <span className={`badge ${riskBadge(score)} mono`}>{score} / 100 · {scoreLabel(score)}</span>;
}

/* ---------- Controls ---------- */
export function Dropzone({ onFile, accept, hint = 'Drop a file or click to browse', label = 'Browse files', max = '25 MB' }: {
  onFile: (f: File) => void; accept?: string; hint?: string; label?: string; max?: string;
}) {
  const [drag, setDrag] = useState(false);
  return (
    <label
      onDragOver={e => { e.preventDefault(); setDrag(true); }}
      onDragLeave={() => setDrag(false)}
      onDrop={e => { e.preventDefault(); setDrag(false); const f = e.dataTransfer.files[0]; if (f) onFile(f); }}
      className={`flex items-center gap-4 border-2 border-dashed rounded-xl px-5 py-6 cursor-pointer transition-colors ${drag ? 'border-primary bg-primary-tint' : 'border-primary bg-surface hover:bg-gray-50'}`}
    >
      <input type="file" className="hidden" accept={accept} onChange={e => { const f = e.target.files?.[0]; if (f) onFile(f); }} />
      <div className="w-10 h-10 rounded-lg bg-surface border border-line flex items-center justify-center text-primary shrink-0">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M12 16V4m0 0L7 9m5-5l5 5"/><path d="M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3"/></svg>
      </div>
      <div className="flex-1">
        <div className="text-sm font-semibold">{hint}</div>
        <div className="text-xs text-muted mt-0.5">Maximum file size: {max}</div>
      </div>
      <span className="btn-primary pointer-events-none">{label}</span>
    </label>
  );
}

export function CopyButton({ value }: { value: string }) {
  const [done, setDone] = useState(false);
  return (
    <button className="btn-outline !h-9 !px-3" onClick={() => { navigator.clipboard?.writeText(value); setDone(true); setTimeout(() => setDone(false), 1500); }}>
      {done ? <Check size={15} className="text-risk-low" /> : <Copy size={15} />} {done ? 'Copied' : 'Copy'}
    </button>
  );
}

export function Spinner({ label = 'Analyzing…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 text-sm text-muted py-8 justify-center">
      <Loader2 size={20} className="animate-spin text-primary" /> {label}
    </div>
  );
}

export function EmptyState({ title, text }: { title: string; text?: string }) {
  return (
    <div className="text-center py-12 text-muted">
      <div className="w-12 h-12 rounded-xl bg-gray-100 flex items-center justify-center mx-auto mb-3 text-gray-400">
        <ShieldCheck size={22} />
      </div>
      <div className="font-semibold text-ink">{title}</div>
      {text && <div className="text-sm mt-1">{text}</div>}
    </div>
  );
}

export function AlertBanner({ kind = 'error', title, children }: { kind?: 'error' | 'success' | 'info'; title: string; children?: React.ReactNode }) {
  const cls = kind === 'error' ? 'bg-risk-highbg border-risk-high/40' : kind === 'success' ? 'bg-risk-lowbg border-risk-low/40' : 'bg-primary-tint border-primary/50';
  const ic = kind === 'error' ? 'text-risk-high' : kind === 'success' ? 'text-risk-low' : 'text-primary';
  return (
    <div className={`rounded-xl border px-5 py-4 flex items-start gap-3 ${cls}`}>
      <ShieldCheck size={18} className={`${ic} mt-0.5 shrink-0`} />
      <div>
        <div className={`font-semibold text-sm ${ic}`}>{title}</div>
        {children && <div className="text-sm text-ink/80 mt-0.5">{children}</div>}
      </div>
    </div>
  );
}

export function ExplanationRow({ icon, title, text, points }: { icon: React.ReactNode; title: string; text: string; points?: number }) {
  return (
    <div className="flex items-start gap-3 py-4 border-b border-line last:border-0">
      <span className={`mt-0.5 ${points && points > 20 ? 'text-risk-high' : 'text-risk-med'}`}>{icon}</span>
      <div className="flex-1 min-w-0">
        <div className="text-sm font-semibold">{title}</div>
        <div className="text-sm text-muted mt-0.5">{text}</div>
      </div>
      {points !== undefined && <span className="badge bg-risk-highbg text-risk-high mono shrink-0">+{points} pts</span>}
    </div>
  );
}

export function Tag({ children, tone = 'info' }: { children: React.ReactNode; tone?: 'info' | 'med' | 'low' | 'high' }) {
  return <span className={`badge-${tone}`}>{children}</span>;
}
