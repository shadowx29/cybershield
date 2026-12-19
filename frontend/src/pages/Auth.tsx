import React, { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, ArrowLeft, ShieldCheck, Copy, Check } from 'lucide-react';
import { QRCodeSVG } from 'qrcode.react';
import { api, apiAuth, toast } from '../api';
import { Logo } from '../components';

function PublicFrame({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen bg-page flex flex-col">
      <header className="h-[68px] bg-white border-b border-line flex items-center px-6 md:px-12 sticky top-0">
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
      <footer className="bg-white border-t border-line px-6 md:px-12 py-6 flex flex-wrap gap-6 text-[13px] text-muted">
        <span>© 2026 CyberShield AI</span>
        <div className="ml-auto flex gap-6"><a href="#">Privacy</a><a href="#">Terms</a><a href="#">Get help</a></div>
      </footer>
    </div>
  );
}

function CodeInput({ value, onChange, onSubmit }: { value: string; onChange: (v: string) => void; onSubmit?: () => void }) {
  const refs = useRef<Array<HTMLInputElement | null>>([]);
  const digits = Array.from({ length: 6 }, (_, i) => value[i] || '');
  const set = (i: number, ch: string) => {
    const d = ch.replace(/\D/g, '');
    if (!d) { const v = digits.slice(); v[i] = ''; onChange(v.join('')); return; }
    const v = digits.slice();
    d.split('').forEach((c, k) => { if (i + k < 6) v[i + k] = c; });
    onChange(v.join(''));
    if (i + d.length < 6) refs.current[i + d.length]?.focus();
    else if (onSubmit && v.every(Boolean)) onSubmit();
  };
  return (
    <div className="flex gap-2">
      {digits.map((d, i) => (
        <input key={i} ref={el => { refs.current[i] = el; }} value={d} inputMode="numeric" maxLength={6}
          onChange={e => set(i, e.target.value)}
          onKeyDown={e => {
            if (e.key === 'Backspace' && !d && i > 0) refs.current[i - 1]?.focus();
            if (e.key === 'Enter') onSubmit?.();
          }}
          className="w-full h-12 rounded-lg border border-line text-center text-lg font-semibold outline-none focus:border-primary focus:ring-2 focus:ring-primary/20"
        />
      ))}
    </div>
  );
}

export function Login() {
  const nav = useNavigate();
  const [email, setEmail] = useState('');
  const [pass, setPass] = useState('');
  const [show, setShow] = useState(false);
  const [need2fa, setNeed2fa] = useState(false);
  const [code, setCode] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (totp_code?: string) => {
    setBusy(true); setErr('');
    try {
      const r: any = await api('/api/auth/login', { method: 'POST', auth: false, body: { username_or_email: email, password: pass, totp_code } });
      if (r.requires_2fa) { setNeed2fa(true); return; }
      apiAuth.set(r.token, { username: r.user?.username || email.split('@')[0], email, role: r.user?.role });
      toast('Signed in successfully', 'success');
      nav('/app/dashboard');
    } catch (e: any) {
      if (e.data?.requires_2fa) setNeed2fa(true);
      else setErr(e.message);
    } finally { setBusy(false); }
  };

  return (
    <PublicFrame>
      <div className="w-full max-w-[420px] card !p-8">
        <div className="flex flex-col items-center text-center">
          <Logo compact />
          <div className="mt-3"><Logo /></div>
          <h1 className="text-[24px] font-bold mt-4">{need2fa ? 'Two-factor verification' : 'Welcome back'}</h1>
          <p className="text-sm text-muted mt-1">
            {need2fa ? 'Enter the six-digit code from your authenticator app.' : 'Sign in to your CyberShield AI workspace.'}
          </p>
        </div>
        {need2fa ? (
          <div className="mt-7 space-y-5">
            <label className="label">Verification code</label>
            <CodeInput value={code} onChange={setCode} onSubmit={() => submit(code)} />
            <button className="btn-primary w-full" disabled={busy || code.length < 6} onClick={() => submit(code)}>{busy ? 'Verifying…' : 'Verify and continue'}</button>
            <button className="text-sm text-primary w-full" onClick={() => { setNeed2fa(false); setCode(''); }}>Use a different account</button>
          </div>
        ) : (
          <form className="mt-7 space-y-5" onSubmit={e => { e.preventDefault(); submit(); }}>
            <div><label className="label">Email address</label><input className="input" placeholder="you@example.com" value={email} onChange={e => setEmail(e.target.value)} required /></div>
            <div>
              <label className="label">Password</label>
              <div className="relative"><input className="input !pr-11" type={show ? 'text' : 'password'} placeholder="Enter your password" value={pass} onChange={e => setPass(e.target.value)} required />
                <button type="button" className="absolute right-3 top-3 text-muted" onClick={() => setShow(!show)}>{show ? <EyeOff size={18} /> : <Eye size={18} />}</button></div>
            </div>
            <div className="flex items-center justify-between text-sm">
              <label className="flex items-center gap-2 text-muted"><input type="checkbox" defaultChecked className="accent-primary" /> Remember me</label>
              <a href="#" className="font-semibold text-primary">Forgot password?</a>
            </div>
            {err && <div className="text-sm text-risk-high bg-risk-highbg px-3 py-2 rounded-lg">{err}</div>}
            <button className="btn-primary w-full" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
            <div className="border-t border-line pt-5 text-center text-sm">
              New here? <Link to="/register" className="font-semibold text-primary">Create an account</Link>
            </div>
          </form>
        )}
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
      apiAuth.set(r.token, { username, email, role: r.user?.role });
      nav('/setup-2fa');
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
          <div className="border-t border-line pt-5 text-center text-sm">Already have an account? <Link to="/login" className="font-semibold text-primary">Sign in</Link></div>
        </form>
      </div>
    </PublicFrame>
  );
}

export function TwoFactorSetup() {
  const nav = useNavigate();
  const [data, setData] = useState<any>(null);
  const [code, setCode] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!apiAuth.token()) { nav('/login'); return; }
    api('/api/auth/2fa/setup', { method: 'POST' }).then(setData).catch(e => {
      if (e.status === 409) { toast('Two-factor authentication is already enabled', 'info'); nav('/app/dashboard'); }
      else setErr(e.message);
    });
  }, []);
  const verify = async () => {
    setBusy(true); setErr('');
    try {
      await api('/api/auth/2fa/enable', { method: 'POST', body: { code } });
      toast('Two-factor authentication enabled', 'success');
      nav('/app/dashboard');
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <PublicFrame>
      <div className="w-full max-w-[440px] card !p-8">
        <div className="text-center">
          <div className="flex justify-center"><Logo /></div>
          <h1 className="text-[24px] font-bold mt-4 leading-tight">Set up two-factor authentication</h1>
          <p className="text-sm text-muted mt-2">Scan the QR code with your authenticator app, then enter the six-digit code it generates.</p>
        </div>
        <div className="mt-6 flex flex-col items-center">
          {data?.otpauth_url ? <div className="p-3 border border-line rounded-xl bg-white"><QRCodeSVG value={data.otpauth_url} size={160} level="M" /></div> : <div className="w-[184px] h-[184px] rounded-xl bg-gray-100 animate-pulse" />}
          <p className="text-xs text-muted mt-4">Can't scan it? Enter this setup key.</p>
          <div className="w-full mt-2 flex items-center gap-2 bg-gray-50 border border-line rounded-lg px-3 py-2.5">
            <code className="mono text-sm flex-1 text-ink tracking-wider">{data?.secret || '•••• •••• •••• ••••'}</code>
            <button onClick={() => { navigator.clipboard?.writeText(data?.secret || ''); setCopied(true); }} className="text-primary">{copied ? <Check size={16} /> : <Copy size={16} />}</button>
          </div>
        </div>
        <div className="mt-6">
          <label className="label">Verification code</label>
          <CodeInput value={code} onChange={setCode} onSubmit={verify} />
          {err && <div className="text-sm text-risk-high bg-risk-highbg px-3 py-2 rounded-lg mt-3">{err}</div>}
          <button className="btn-primary w-full mt-4" disabled={busy || code.length < 6} onClick={verify}>{busy ? 'Verifying…' : 'Verify and continue'}</button>
          <button className="text-sm text-muted w-full mt-4 flex items-center justify-center gap-2" onClick={() => nav('/app/dashboard')}><ArrowLeft size={14} /> Skip for now</button>
        </div>
      </div>
    </PublicFrame>
  );
}
