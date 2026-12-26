import React, { useEffect, useState } from 'react';
import { Routes, Route, NavLink, useLocation, useNavigate, Navigate } from 'react-router-dom';
import {
  LayoutDashboard, MessageSquareWarning, Globe2, Smartphone, QrCode, CreditCard,
  ShieldAlert, Radar, Network, FileSearch, Sparkles, BookOpen, FileText, UsersRound,
  Bell, ChevronDown, Menu, X, User, ShieldCheck, LogOut,
} from 'lucide-react';
import { Logo, Toaster } from './components';
import { api, apiAuth, API_BASE, logout, toast } from './api';
import Landing from './pages/Landing';
import Unlicensed from './pages/Unlicensed';
import { Login, Register, TwoFactorSetup } from './pages/Auth';
import Dashboard from './pages/Dashboard';
import { FraudAnalyzer, UrlScanner, ApkScanner, QrScanner, PaymentScanner, DigitalArrest, AiAnalysis } from './pages/Scanners';
import { ThreatIntel, NetworkMonitor, Forensics } from './pages/Security';
import { ReportWizard } from './pages/ReportWizard';
import { Learning } from './pages/Learning';
import { Admin } from './pages/Admin';

const groups = [
  { label: 'WORKSPACE', items: [{ to: '/app/dashboard', label: 'Dashboard', icon: LayoutDashboard }] },
  { label: 'SCANNERS', items: [
    { to: '/app/fraud', label: 'Fraud analyzer', icon: MessageSquareWarning },
    { to: '/app/url', label: 'URL scanner', icon: Globe2 },
    { to: '/app/apk', label: 'APK scanner', icon: Smartphone },
    { to: '/app/qr', label: 'QR scanner', icon: QrCode },
    { to: '/app/payment', label: 'Payment scanner', icon: CreditCard },
  ]},
  { label: 'SECURITY', items: [
    { to: '/app/digital-arrest', label: 'Digital arrest', icon: ShieldAlert },
    { to: '/app/threat-intel', label: 'Threat intel', icon: Radar },
    { to: '/app/network', label: 'Network monitor', icon: Network },
    { to: '/app/forensics', label: 'Forensics', icon: FileSearch },
    { to: '/app/ai-analysis', label: 'AI analysis', icon: Sparkles },
  ]},
  { label: 'RESOURCES', items: [
    { to: '/app/learning', label: 'Learning centre', icon: BookOpen },
    { to: '/app/report', label: 'Report incident', icon: FileText },
  ]},
  { label: 'ADMIN', items: [{ to: '/app/admin', label: 'Admin console', icon: UsersRound }] },
];

function ProfileMenu({ name }: { name: string }) {
  const [open, setOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [profile, setProfile] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const nav = useNavigate();
  const loc = useLocation();
  const ref = React.useRef<HTMLDivElement>(null);
  const user = apiAuth.user();

  useEffect(() => setOpen(false), [loc.pathname]);
  useEffect(() => {
    const onDoc = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('mousedown', onDoc);
    return () => document.removeEventListener('mousedown', onDoc);
  }, []);

  const openProfile = async () => {
    setOpen(false);
    setProfileOpen(true);
    setLoading(true);
    try {
      const r = await api('/api/auth/profile');
      setProfile(r.user || r);
    } catch (e: any) {
      toast(e.message || 'Could not load profile', 'error');
    } finally { setLoading(false); }
  };

  const signOut = async () => {
    setOpen(false);
    await logout();
    nav('/login');
  };

  return (
    <div className="relative" ref={ref}>
      <button className="flex items-center gap-2.5" onClick={() => setOpen(o => !o)} title="Account menu">
        <span className="w-8 h-8 rounded-full bg-gradient-to-br from-[#6A7E93] to-[#536477] text-white flex items-center justify-center text-xs font-bold">
          {name.slice(0, 2).toUpperCase()}
        </span>
        <span className="text-[13px] font-semibold hidden sm:block">{name}</span>
        <ChevronDown size={14} className={`text-muted hidden sm:block transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>

      {open && (
        <div className="absolute right-0 top-[calc(100%+10px)] w-60 bg-surface rounded-xl shadow-lg py-2 z-50">
          <div className="px-4 py-2.5">
            <div className="text-[13px] font-semibold text-ink truncate">{user.username || name}</div>
            <div className="text-[12px] text-muted truncate">{user.email || ''}</div>
            {user.role && <span className="inline-block mt-1 text-[10px] font-bold uppercase tracking-wide text-primary bg-primary-tint px-1.5 py-0.5 rounded">{user.role}</span>}
          </div>
          <button className="w-full flex items-center gap-2.5 px-4 py-2.5 text-[13px] text-ink hover:bg-gray-50" onClick={openProfile}>
            <User size={15} /> Profile
          </button>
          <button className="w-full flex items-center gap-2.5 px-4 py-2.5 text-[13px] text-ink hover:bg-gray-50" onClick={() => { setOpen(false); nav('/setup-2fa'); }}>
            <ShieldCheck size={15} /> Security &amp; 2FA
          </button>
          <div className="my-1.5" />
          <button className="w-full flex items-center gap-2.5 px-4 py-2.5 text-[13px] text-risk-high hover:bg-risk-highbg" onClick={signOut}>
            <LogOut size={15} /> Sign out
          </button>
        </div>
      )}

      {profileOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-[60] px-4" onClick={() => setProfileOpen(false)}>
          <div className="bg-surface rounded-xl shadow-lg w-full max-w-md p-6" onClick={e => e.stopPropagation()}>
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-[17px] font-bold">Your profile</h2>
              <button className="text-muted hover:text-ink" onClick={() => setProfileOpen(false)}><X size={18} /></button>
            </div>
            {loading ? (
              <div className="text-sm text-muted py-8 text-center">Loading…</div>
            ) : profile ? (
              <div className="space-y-3 text-sm">
                <div className="flex justify-between gap-3"><span className="text-muted">Username</span><span className="font-semibold">{profile.username}</span></div>
                <div className="flex justify-between gap-3"><span className="text-muted">Email</span><span className="font-semibold break-all text-right">{profile.email}</span></div>
                <div className="flex justify-between gap-3"><span className="text-muted">Role</span><span className="font-semibold uppercase">{profile.role}</span></div>
                <div className="flex justify-between gap-3"><span className="text-muted">Security score</span><span className="font-semibold">{profile.security_score ?? '—'}</span></div>
                <div className="flex justify-between gap-3"><span className="text-muted">Two-factor auth</span><span className="font-semibold">{profile.two_factor_enabled ? 'Enabled' : 'Disabled'}</span></div>
                <div className="pt-3 flex gap-2">
                  <button className="btn-outline flex-1" onClick={() => { setProfileOpen(false); nav('/setup-2fa'); }}>Manage 2FA</button>
                  <button className="btn-primary flex-1" onClick={() => setProfileOpen(false)}>Close</button>
                </div>
              </div>
            ) : (
              <div className="text-sm text-muted py-8 text-center">No profile data</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function Shell({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  const nav = useNavigate();
  const user = apiAuth.user();
  const name = user.username || user.email?.split('@')[0] || 'Guest user';
  useEffect(() => setOpen(false), [loc.pathname]);

  return (
    <div className="min-h-screen bg-page">
      <header className="glass-nav h-16 flex items-center px-6 sticky top-0 z-40">
        <button className="mr-3 lg:hidden" onClick={() => setOpen(!open)}>{open ? <X size={20} /> : <Menu size={20} />}</button>
        <Logo />
        <nav className="hidden md:flex items-center gap-7 absolute left-1/2 -translate-x-1/2 text-[13px] font-medium">
          <NavLink to="/app/dashboard" className={({ isActive }) => isActive ? 'text-primary font-semibold' : 'text-muted hover:text-ink'}>Overview</NavLink>
          <NavLink to="/app/threat-intel" className={({ isActive }) => isActive ? 'text-primary font-semibold' : 'text-muted hover:text-ink'}>Threat intelligence</NavLink>
          <NavLink to="/app/learning" className={({ isActive }) => isActive ? 'text-primary font-semibold' : 'text-muted hover:text-ink'}>Learning centre</NavLink>
        </nav>
        <div className="ml-auto flex items-center gap-5">
          <button className="relative text-ink/70 hover:text-ink" onClick={() => nav('/app/network')} title="Alerts">
            <Bell size={19} />
            <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-risk-high text-white text-[10px] font-bold flex items-center justify-center">3</span>
          </button>
          <ProfileMenu name={name} />
        </div>
      </header>

      <aside className={`fixed top-16 bottom-0 left-0 w-[240px] bg-surface overflow-y-auto z-30 transition-transform lg:translate-x-0 ${open ? 'translate-x-0' : '-translate-x-full'}`}>
        <div className="py-5">
          {groups.map(g => (
            <div key={g.label}>
              <div className="group-label">{g.label}</div>
              {g.items.map(({ to, label, icon: Icon }) => (
                <NavLink key={to} to={to} className={({ isActive }) => `flex items-center gap-3 px-3 py-2.5 mx-2 rounded-lg text-[13px] font-medium transition-colors ${isActive ? 'bg-primary-tint text-primary' : 'text-ink/75 hover:bg-gray-50'}`}>
                  <Icon size={17} strokeWidth={1.8} /> {label}
                </NavLink>
              ))}
            </div>
          ))}
        </div>
      </aside>

      <main className="lg:ml-[240px] px-5 sm:px-8 py-7">
        <div className="max-w-[1200px] mx-auto fade-up">{children}</div>
      </main>
    </div>
  );
}

const wrap = (el: React.ReactNode) => <Shell>{el}</Shell>;

export default function App() {
  const [license, setLicense] = useState<{ valid: boolean; reason?: string; licensee?: string | null } | null>(null);

  // Licence gate: the backend refuses all API calls without a valid signed key; this check
  // replaces the whole UI with a locked screen so an unlicensed copy is plainly unusable.
  useEffect(() => {
    let alive = true;
    const ctrl = new AbortController();
    const timer = window.setTimeout(() => ctrl.abort(), 6000);
    fetch(`${API_BASE}/api/license`, { signal: ctrl.signal })
      .then(r => (r.ok ? r.json() : null))
      .then(d => { if (alive) setLicense(d && typeof d.valid === 'boolean' ? d : { valid: true }); })
      .catch(() => { if (alive) setLicense({ valid: true }); })
      .finally(() => window.clearTimeout(timer));
    return () => { alive = false; window.clearTimeout(timer); ctrl.abort(); };
  }, []);

  const licensed = license !== null && license.valid !== false;

  useEffect(() => {
    if (!licensed) return;
    const base = (import.meta.env.VITE_API_URL as string) ?? '';
    const ws = new WebSocket(`${base ? new URL(base).origin.replace('http', 'ws') : `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}`}/api/v1/ws/alerts`);
    ws.onmessage = e => { try { const d = JSON.parse(e.data); import('./api').then(m => m.toast(`Live alert: ${d.message || d.title || 'New security event'}`, 'info')); } catch {} };
    return () => ws.close();
  }, [licensed]);

  if (license === null) return <div className="min-h-screen bg-page" />;
  if (!licensed) return <><Toaster /><Unlicensed reason={license.reason} /></>;
  return (
    <>
      <Toaster />
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route path="/setup-2fa" element={<TwoFactorSetup />} />
        <Route path="/app" element={<Navigate to="/app/dashboard" replace />} />
        <Route path="/app/dashboard" element={wrap(<Dashboard />)} />
        <Route path="/app/fraud" element={wrap(<FraudAnalyzer />)} />
        <Route path="/app/url" element={wrap(<UrlScanner />)} />
        <Route path="/app/apk" element={wrap(<ApkScanner />)} />
        <Route path="/app/qr" element={wrap(<QrScanner />)} />
        <Route path="/app/payment" element={wrap(<PaymentScanner />)} />
        <Route path="/app/digital-arrest" element={wrap(<DigitalArrest />)} />
        <Route path="/app/threat-intel" element={wrap(<ThreatIntel />)} />
        <Route path="/app/network" element={wrap(<NetworkMonitor />)} />
        <Route path="/app/forensics" element={wrap(<Forensics />)} />
        <Route path="/app/ai-analysis" element={wrap(<AiAnalysis />)} />
        <Route path="/app/report" element={wrap(<ReportWizard />)} />
        <Route path="/app/learning" element={wrap(<Learning />)} />
        <Route path="/app/admin" element={wrap(<Admin />)} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </>
  );
}
