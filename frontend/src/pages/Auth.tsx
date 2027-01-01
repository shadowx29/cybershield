import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, EyeOff } from 'lucide-react';
import { api, apiAuth, toast } from '../api';
import { Logo } from '../components';

function PublicFrame({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-page flex flex-col">
      <header className="h-[68px] bg-surface flex items-center px-6 md:px-12 sticky top-0">
        <Logo />
        <nav className="hidden md:flex items-center gap-8 absolute left-1/2 -translate-x-1/2 text-[13px] font-medium text-muted">
          <Link to="/" className="hover:text-ink">Platform</Link><Link to="/#features" className="hover:text-ink">Features</Link><Link to="/" className="hover:text-ink">Learn</Link>
        </nav>
        <div className="ml-auto flex items-center gap-4">
          <Link to="/login" className="text-[13px] font-semibold text-primary">Sign in</Link>
          <Link to="/register" className="btn-primary !h-9 !px-4">Get started</Link>
        </div>
      </header>
      <div className="flex-1 flex items-start justify-center px-4 py-14">{children}</div>
      <footer className="bg-surface px-6 md:px-12 py-6 flex flex-wrap gap-6 text-[13px] text-muted">
        <span>© 2026 CyberShield AI</span>
        <div className="ml-auto flex gap-6"><a href="#">Privacy</a><a href="#">Terms</a><a href="#">Get help</a></div>
      </footer>
    </div>
  );
}

export function Login() {
  const nav = useNavigate();
  const [email, setEmail] = useState('');
  const [pass, setPass] = useState('');
  const [show, setShow] = useState(false);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    setBusy(true); setErr('');
    try {
      const r: any = await api('/api/auth/login', { method: 'POST', auth: false, body: { username_or_email: email, password: pass } });
      apiAuth.set('', { username: r.user?.username || email.split('@')[0], email, role: r.user?.role });
      toast('Signed in successfully', 'success');
      nav('/app/dashboard');
    } catch (e: any) {
      setErr(e.message);
    } finally { setBusy(false); }
  };

  return (
    <PublicFrame>
      <div className="w-full max-w-[420px] card !p-8">
        <div className="flex flex-col items-center text-center">
          <Logo compact />
          <div className="mt-3"><Logo /></div>
          <h1 className="text-[24px] font-bold mt-4">Welcome back</h1>
          <p className="text-sm text-muted mt-1">Sign in to your CyberShield AI workspace.</p>
        </div>
        <form className="mt-7 space-y-5" onSubmit={e => { e.preventDefault(); submit(); }}>
          <div><label className="label">Username or email</label><input className="input" placeholder="admin or you@example.com" autoComplete="username" value={email} onChange={e => setEmail(e.target.value)} required /></div>
          <div>
            <label className="label">Password</label>
            <div className="relative"><input className="input !pr-11" type={show ? 'text' : 'password'} placeholder="Enter your password" autoComplete="current-password" value={pass} onChange={e => setPass(e.target.value)} required />
              <button type="button" className="absolute right-3 top-3 text-muted" onClick={() => setShow(!show)}>{show ? <EyeOff size={18} /> : <Eye size={18} />}</button></div>
          </div>
          <p className="text-xs text-muted">Admin sign-in: username <span className="font-semibold text-ink">admin</span> and the <span className="font-mono">ADMIN_PASSWORD</span> from <span className="font-mono">.env</span>.</p>
          {err && <div className="text-sm text-risk-high bg-risk-highbg px-3 py-2 rounded-lg">{err}</div>}
          <button className="btn-primary w-full" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
          <div className="pt-5 text-center text-sm">
            New here? <Link to="/register" className="font-semibold text-primary">Create an account</Link>
          </div>
        </form>
      </div>
    </PublicFrame>
  );
}

export function Register() {
  const nav = useNavigate();
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [pass, setPass] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr('');
    try {
      await api('/api/auth/register', { method: 'POST', auth: false, body: { username, email, password: pass } });
      const r: any = await api('/api/auth/login', { method: 'POST', auth: false, body: { username_or_email: username, password: pass } });
      apiAuth.set('', { username, email, role: r.user?.role });
      nav('/app/dashboard');
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <PublicFrame>
      <div className="w-full max-w-[440px] card !p-8">
        <div className="text-center">
          <div className="flex justify-center"><Logo /></div>
          <h1 className="text-[24px] font-bold mt-4">Create your workspace</h1>
          <p className="text-sm text-muted mt-1">Start scanning in under a minute.</p>
        </div>
        <form className="mt-7 space-y-5" onSubmit={submit}>
          <div><label className="label">Username</label><input className="input" placeholder="maya" value={username} onChange={e => setUsername(e.target.value)} required /></div>
          <div><label className="label">Email address</label><input className="input" type="email" placeholder="you@example.com" value={email} onChange={e => setEmail(e.target.value)} required /></div>
          <div><label className="label">Password</label><input className="input" type="password" placeholder="At least 8 characters" value={pass} onChange={e => setPass(e.target.value)} minLength={8} required /></div>
          {err && <div className="text-sm text-risk-high bg-risk-highbg px-3 py-2 rounded-lg">{err}</div>}
          <button className="btn-primary w-full" disabled={busy}>{busy ? 'Creating…' : 'Create account'}</button>
          <div className="pt-5 text-center text-sm">Already have an account? <Link to="/login" className="font-semibold text-primary">Sign in</Link></div>
        </form>
      </div>
    </PublicFrame>
  );
}
