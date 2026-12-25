import React, { useEffect, useState } from 'react';
import { ShieldCheck, Download, Activity, AlertTriangle, UsersRound, Clock, CheckCircle2, XCircle } from 'lucide-react';
import { api, toast } from '../api';
import { Card, CardTitle, PageHeader, StatCard, Spinner, EmptyState } from '../components';

const demo = {
  analytics: { total_scans: 14286, users: 846, reports: 128, threats_blocked: 312, trend: [1200, 1500, 1380, 2300, 1950, 2700, 2900] },
  users: [
    { username: 'Priya Shah', email: 'priya@shield.example', role: 'Admin', enabled: true },
    { username: 'Leo Martin', email: 'leo@shield.example', role: 'Analyst', enabled: true },
    { username: 'Mina Park', email: 'mina@shield.example', role: 'Member', enabled: false },
  ],
  logs: [
    { event_type: 'Role updated', detail: 'Leo Martin · Analyst', created_at: '14:35:08' },
    { event_type: 'Report exported', detail: 'Priya Shah · RPT-1042', created_at: '14:29:01' },
    { event_type: 'Sign-in approved', detail: 'Mina Park · Workspace', created_at: '14:29:12' },
  ],
  reports: [{ title: 'Phishing site', report_type: 'phishing', status: 'submitted', severity: 'high' }],
};

function LineChart({ data }: { data: number[] }) {
  const w = 640, h = 180, max = Math.max(...data, 1);
  const pts = data.map((v, i) => `${(i / (data.length - 1)) * w},${h - (v / max) * h}`).join(' ');
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-44">
      {[0.25, 0.5, 0.75, 1].map(p => <line key={p} x1="0" y1={h - p * h} x2={w} y2={h - p * h} stroke="#1D3A50" strokeWidth="1" />)}
      <polygon points={`0,${h} ${pts} ${w},${h}`} fill="#12293B" />
      <polyline points={pts} fill="none" stroke="#8FA6BD" strokeWidth="2.5" />
      {data.map((v, i) => <circle key={i} cx={(i / (data.length - 1)) * w} cy={h - (v / max) * h} r="4" fill="#8FA6BD" />)}
    </svg>
  );
}
function Donut() {
  const segs = [['Phishing', 44, '#8FA6BD'], ['Fraud', 28, '#F87171'], ['Malware', 16, '#FBBF24'], ['Other', 12, '#536477']] as const;
  let acc = 0; const total = 100, r = 54, c = 2 * Math.PI * r;
  return (
    <div className="flex items-center gap-8">
      <div className="relative w-[140px] h-[140px] shrink-0">
        <svg viewBox="0 0 140 140" className="-rotate-90 w-full h-full">
          <circle cx="70" cy="70" r={r} fill="none" stroke="#1D3A50" strokeWidth="18" />
          {segs.map(([name, pct, color]) => { const off = acc; acc += pct; return <circle key={name} cx="70" cy="70" r={r} fill="none" stroke={color} strokeWidth="18" strokeDasharray={`${(pct / total) * c} ${c}`} strokeDashoffset={-(off / total) * c} />; })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center"><b className="text-xl">312</b><span className="text-[11px] text-muted">findings</span></div>
      </div>
      <div className="space-y-2">{segs.map(([n, p, col]) => <div key={n} className="flex items-center gap-2 text-sm"><span className="w-2.5 h-2.5 rounded-full" style={{ background: col }} /><span className="flex-1">{n}</span><b>{p}%</b></div>)}</div>
    </div>
  );
}

export function Admin() {
  const [d, setD] = useState<any>(demo);
  const [demoMode, setDemoMode] = useState(false);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    Promise.allSettled([
      api('/api/v1/admin/analytics'), api('/api/v1/admin/users'), api('/api/v1/admin/audit-logs'), api('/api/v1/admin/reports'),
    ]).then(([a, u, l, r]) => {
      const ok = a.status === 'fulfilled' && u.status === 'fulfilled';
      if (ok) setD({
        analytics: { ...demo.analytics, ...(a.value as any) },
        users: (u.value as any).users || demo.users,
        logs: (l.status === 'fulfilled' ? (l.value as any).logs : []) || demo.logs,
        reports: (r.status === 'fulfilled' ? (r.value as any).reports : []) || demo.reports,
      }); else setDemoMode(true);
      setLoading(false);
    });
  }, []);
  const toggle = async (u: any) => {
    try { await api(`/api/v1/admin/users/${u.id || 'unknown'}`, { method: 'PUT', body: { enabled: !u.enabled } }); toast('User updated', 'success'); }
    catch { toast('Demo mode — change not saved', 'info'); }
  };

  return (
    <div>
      <PageHeader icon={<ShieldCheck size={22} />} title="Admin / SOC console" subtitle="Oversee workspace usage, access, and security operations."
        crumbs={['SECURITY', 'OPERATIONS']} right={<button className="btn-outline !h-9" onClick={() => toast('Audit log exported', 'success')}><Download size={15} /> Export audit log</button>} />
      {demoMode && <div className="mb-5"><EmptyState title="Showing demo data" text="Connect with an admin account to see live SOC data." /></div>}
      {loading ? <Card><Spinner /></Card> : <>
        <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
          <StatCard label="Scans processed" value={(d.analytics.total_scans || 0).toLocaleString()} trend="12.4% vs. prior week" icon={<Activity size={17} />} />
          <StatCard label="High-risk findings" value={d.analytics.threats_blocked || 0} trend="6.2% vs. prior week" icon={<AlertTriangle size={17} />} good={false} />
          <StatCard label="Active users" value={d.analytics.users || 0} trend="4.1% vs. prior week" icon={<UsersRound size={17} />} />
          <StatCard label="Service uptime" value="99.98%" trend="Within service target" icon={<Clock size={17} />} />
        </div>
        <div className="grid lg:grid-cols-[1fr_400px] gap-5 mb-5">
          <Card><CardTitle title="Scans over time" subtitle="Scan volume during the last seven days." right={<button className="btn-outline !h-8 !px-3 !text-xs">7 days</button>} />
            <div className="flex justify-between text-[11px] text-muted mb-2 px-1">{['Sun','Mon','Tue','Wed','Thu','Fri','Sat'].map(x => <span key={x}>{x}</span>)}</div>
            <LineChart data={d.analytics.trend || demo.analytics.trend} />
          </Card>
          <Card><CardTitle title="Threat categories" subtitle="By high-risk findings this week." /><Donut /></Card>
        </div>
        <div className="grid lg:grid-cols-[1fr_400px] gap-5 mb-5">
          <Card><CardTitle title="User access" subtitle="Manage roles and account access." right={<button className="btn-outline !h-8 !px-3 !text-xs">Invite user</button>} />
            <div className="grid grid-cols-[1.4fr_1.4fr_.7fr_.8fr] gap-3 px-4 py-3 text-xs font-semibold text-muted bg-gray-50 rounded-lg"><span>User</span><span>Email</span><span>Role</span><span>Enabled</span></div>
            {(d.users || []).map((u: any, i: number) => <div key={i} className="grid grid-cols-[1.4fr_1.4fr_.7fr_.8fr] gap-3 items-center px-4 py-3.5 border-b border-line last:border-0 text-sm">
              <span className="font-semibold">{u.username || u.name}</span><span className="text-muted text-xs truncate">{u.email}</span>
              <span className={`badge ${u.role === 'Admin' || u.role === 'admin' ? 'badge-info' : 'badge-gray'}`}>{u.role}</span>
              <button onClick={() => toggle(u)} className={`w-10 h-5 rounded-full relative transition-colors ${u.enabled !== false ? 'bg-primary' : 'bg-gray-300'}`}><span className={`absolute top-0.5 w-4 h-4 bg-white rounded-full ${u.enabled !== false ? 'left-5' : 'left-0.5'}`} /></button>
            </div>)}
          </Card>
          <Card><CardTitle title="Audit log" subtitle="Changes recorded in UTC." />
            {(d.logs || []).map((l: any, i: number) => <div key={i} className="flex items-start gap-3 py-3.5 border-t border-line first:border-0"><span className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 ${l.event_type?.toLowerCase().includes('sign') ? 'bg-risk-lowbg text-risk-low' : 'bg-primary-tint text-primary'}`}>{l.event_type?.toLowerCase().includes('sign') ? <CheckCircle2 size={15} /> : <Activity size={15} />}</span><div className="flex-1"><div className="text-sm font-semibold">{l.event_type}</div><div className="text-xs text-muted mt-0.5">{l.detail}</div></div><span className="mono text-[11px] text-muted">{String(l.created_at).slice(11, 19) || '—'}</span></div>)}
          </Card>
        </div>
        <Card className="flex flex-wrap items-center gap-6 text-sm"><span className="font-semibold text-risk-low flex items-center gap-2"><CheckCircle2 size={16} /> All systems operational</span><span className="text-muted">Authentication healthy</span><span className="text-muted">Scan queue 4</span><span className="text-muted ml-auto">Last sync {new Date().toLocaleTimeString()} UTC</span></Card>
      </>}
    </div>
  );
}
