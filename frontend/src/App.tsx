import React, { useEffect, useState } from 'react';
import { Routes, Route, NavLink, useLocation, useNavigate, Navigate } from 'react-router-dom';
import {
  LayoutDashboard, MessageSquareWarning, Globe2, Smartphone, QrCode, CreditCard,
  ShieldAlert, Radar, Network, FileSearch, Sparkles, BookOpen, FileText, UsersRound,
  Bell, ChevronDown, Menu, X,
} from 'lucide-react';
import { Logo, Toaster } from './components';
import { apiAuth, logout } from './api';
import Landing from './pages/Landing';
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

function Shell({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  const nav = useNavigate();
  const user = apiAuth.user();
  const name = user.username || user.email?.split('@')[0] || 'Guest user';
  useEffect(() => setOpen(false), [loc.pathname]);

  return (
    <div className="min-h-screen bg-page">
      <header className="h-16 bg-white border-b border-line flex items-center px-6 sticky top-0 z-40">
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
          <button className="flex items-center gap-2.5" onClick={async () => { await logout(); nav('/login'); }}>
            <span className="w-8 h-8 rounded-full bg-gradient-to-br from-blue-500 to-indigo-600 text-white flex items-center justify-center text-xs font-bold">
              {name.slice(0, 2).toUpperCase()}
            </span>
            <span className="text-[13px] font-semibold hidden sm:block">{name}</span>
            <ChevronDown size={14} className="text-muted hidden sm:block" />
          </button>
        </div>
      </header>

      <aside className={`fixed top-16 bottom-0 left-0 w-[240px] bg-white border-r border-line overflow-y-auto z-30 transition-transform lg:translate-x-0 ${open ? 'translate-x-0' : '-translate-x-full'}`}>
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
  useEffect(() => {
    const base = (import.meta.env.VITE_API_URL as string) ?? '';
    const ws = new WebSocket(`${base ? new URL(base).origin.replace('http', 'ws') : `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}`}/api/v1/ws/alerts`);
    ws.onmessage = e => { try { const d = JSON.parse(e.data); import('./api').then(m => m.toast(`Live alert: ${d.message || d.title || 'New security event'}`, 'info')); } catch {} };
    return () => ws.close();
  }, []);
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
