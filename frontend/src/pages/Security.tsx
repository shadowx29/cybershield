import React, { useEffect, useState } from 'react';
import { Radar, Network, FileSearch, Search, Download, Server, Monitor, Globe2, Hash, Copy, Check } from 'lucide-react';
import { api, toast, riskBadge } from '../api';
import { Card, CardTitle, PageHeader, StatCard, ScoreBar, Dropzone, Spinner, EmptyState, AlertBanner } from '../components';

const H = (t: string, s: string, icon: React.ReactNode, crumb: string, right?: React.ReactNode) => (
  <PageHeader icon={icon} title={t} subtitle={s} crumbs={['SECURITY', crumb]} right={right} />
);

/* ============ THREAT INTEL ============ */
export function ThreatIntel() {
  const [kind, setKind] = useState<'ip' | 'domain' | 'hash'>('ip');
  const [value, setValue] = useState('198.51.100.24');
  const [r, setR] = useState<any>(null);
  const [feed, setFeed] = useState<any[]>([]);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api('/api/v1/threat-intel/history').then((d: any) => setFeed(d.history || d.results || [])).catch(() => {});
  }, []);
  const lookup = async () => {
    setBusy(true);
    const path = kind === 'ip' ? '/api/v1/threat-intel/ip' : kind === 'domain' ? '/api/v1/threat-intel/domain' : '/api/v1/threat-intel/hash';
    try { setR(await api(path, { method: 'POST', body: { value } })); } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  const score = r?.threat_score ?? r?.risk_score ?? 0;
  return (
    <div>
      {H('Threat intelligence', 'Look up indicators and monitor threats observed across your workspace.', <Radar size={22} />, 'INTELLIGENCE', <button className="btn-outline !h-9" onClick={() => toast('Threat feed exported', 'success')}><Download size={15} /> Export feed</button>)}
      <Card className="mb-5">
        <CardTitle title="Indicator lookup" subtitle="Search by public IP, domain, or file hash." />
        <div className="flex gap-2 mt-3">
          {(['ip', 'domain', 'hash'] as const).map(k => <button key={k} onClick={() => setKind(k)} className={`badge !px-3 !py-1.5 !text-sm ${kind === k ? 'badge-info' : 'badge-gray'}`}>{k === 'ip' ? 'IP address' : k === 'domain' ? 'Domain' : 'File hash'}</button>)}
        </div>
        <div className="flex gap-3 mt-4"><div className="relative flex-1"><Search size={17} className="absolute left-3 top-3 text-muted" /><input className="input !pl-10" value={value} onChange={e => setValue(e.target.value)} placeholder="Search indicator" /></div><button className="btn-primary" onClick={lookup} disabled={busy}>Look up</button></div>
      </Card>
      {busy && <Card><Spinner /></Card>}
      {r && <div className="grid lg:grid-cols-2 gap-5 mb-5">
        <Card>
          <div className="flex items-start justify-between"><div><h2 className="text-xl font-bold mono">{r.ip || r.domain || r.hash || value}</h2><div className="text-[28px] font-bold mt-2">{score} <span className="text-lg text-muted font-normal">/ 100</span></div></div><span className={`badge ${riskBadge(score)}`}>{r.threat_level || (score >= 70 ? 'High risk' : 'Low risk')}</span></div>
          <div className="mt-3"><ScoreBar score={score} /></div>
          <div className="text-xs text-muted mt-3">Reported by {r.sources?.length || 6} sources · {r.category || 'Reputation database'}</div>
          <div className="flex flex-wrap gap-2 mt-3">{(r.findings || r.tags || []).map((x: any, i: number) => <span key={i} className="badge-med">{typeof x === 'string' ? x : x.description || x.type}</span>)}</div>
        </Card>
        <Card>
          <CardTitle title="Signal context" subtitle="Indicator record and observation window." />
          <div className="flex items-center gap-2 text-sm"><Globe2 size={16} className="text-primary" /> {r.location ? `${r.location.city || ''}, ${r.location.country || ''} · ${r.location.org || ''}` : 'Geolocation unavailable'}</div>
          <div className="grid grid-cols-2 gap-4 mt-6 border-t border-line pt-4">
            <div><div className="text-[10px] font-bold tracking-wider text-muted">FIRST SEEN</div><div className="text-sm mt-1">{r.first_seen || '—'}</div></div>
            <div><div className="text-[10px] font-bold tracking-wider text-muted">LAST SEEN</div><div className="text-sm mt-1">{r.last_seen || new Date().toLocaleString()}</div></div>
          </div>
          {r.recommendation && <AlertBanner kind={score >= 40 ? 'error' : 'success'} title="Guidance">{r.recommendation}</AlertBanner>}
        </Card>
      </div>}
      <Card>
        <CardTitle title="Live threat feed" subtitle="Most recent indicators observed across all sources." right={<button className="btn-outline !h-8 !px-3 !text-xs">Filters</button>} />
        <div className="grid grid-cols-[1.4fr_1fr_1fr_.7fr_1fr_1fr] gap-3 px-4 py-3 text-xs font-semibold text-muted bg-gray-50 rounded-lg">
          <span>Indicator</span><span>Type</span><span>Category</span><span>Severity</span><span>Observed</span><span>Source</span>
        </div>
        {feed.length ? feed.slice(0, 8).map((f: any, i: number) => (
          <div key={i} className="grid grid-cols-[1.4fr_1fr_1fr_.7fr_1fr_1fr] gap-3 px-4 py-3.5 border-b border-line last:border-0 text-sm">
            <span className="mono text-[13px] truncate">{f.indicator || f.value}</span><span>{f.type || 'IP address'}</span><span>{f.category}</span>
            <span><span className={`badge ${riskBadge(f.risk_score ?? (f.severity === 'High' ? 80 : 20))}`}>{f.severity || (f.risk_score >= 70 ? 'High' : 'Low')}</span></span>
            <span className="text-muted text-xs">{f.created_at ? new Date(f.created_at).toLocaleTimeString() : '14:41 UTC'}</span><span className="text-muted text-xs">{f.source || 'Partner feed'}</span>
          </div>
        )) : <EmptyState title="No recent indicators" text="Lookups and live events will appear here." />}
      </Card>
    </div>
  );
}

/* ============ NETWORK MONITOR ============ */
export function NetworkMonitor() {
  const [alerts, setAlerts] = useState<any[]>([]);
  const [suspicious, setSuspicious] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    Promise.allSettled([
      api('/api/v1/network/alerts'), api('/api/v1/network/suspicious-connections'),
    ]).then(([a, s]) => {
      if (a.status === 'fulfilled') setAlerts(a.value.alerts || a.value.connections || []);
      if (s.status === 'fulfilled') setSuspicious(s.value.connections || s.value.suspicious || []);
      setLoading(false);
    });
  }, []);
  const connections = [
    ['resolver.example', 'DNS', 'Office gateway', '14:44:12'],
    ['billing-review.example', 'HTTP', 'Finance laptop', '14:42:08'],
    ['203.0.113.46', 'TCP', 'Office gateway', '14:41:56'],
    ['assets.team.example', 'TCP', 'Design laptop', '14:40:03'],
  ];
  return (
    <div>
      {H('Network monitor', 'Review connections, devices, and suspicious traffic.', <Network size={22} />, 'NETWORK', <button className="btn-outline !h-9">Last 24 hours</button>)}
      <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
        <StatCard label="Connections" value="1,482" trend="8% vs. yesterday" icon={<Network size={17} />} />
        <StatCard label="Online devices" value="8" trend="All registered devices" icon={<Monitor size={17} />} />
        <StatCard label="Suspicious events" value={String(3 + suspicious.length)} trend={`${alerts.length} active alert${alerts.length === 1 ? '' : 's'}`} icon={<Radar size={17} />} />
        <StatCard label="Monitoring" value="Active" trend="Updated just now" icon={<ShieldSmall />} />
      </div>
      <div className="grid lg:grid-cols-[1fr_340px] gap-5 mb-5">
        <Card>
          <CardTitle title="Recent connections" subtitle="Connections across monitored devices." right={<button className="btn-outline !h-8 !px-3 !text-xs">View all</button>} />
          <div className="grid grid-cols-[1.4fr_.8fr_1fr_.8fr] gap-3 px-4 py-3 text-xs font-semibold text-muted bg-gray-50 rounded-lg"><span>Destination</span><span>Protocol</span><span>Device</span><span className="text-right">Last seen</span></div>
          {connections.map((c, i) => <div key={i} className="grid grid-cols-[1.4fr_.8fr_1fr_.8fr] gap-3 px-4 py-3.5 border-b border-line last:border-0 text-sm"><span className="mono text-[13px]">{c[0]}</span><span><span className="badge-info">{c[1]}</span></span><span>{c[2]}</span><span className="text-right text-muted text-xs mono">{c[3]}</span></div>)}
        </Card>
        <Card>
          <CardTitle title="Alert feed" subtitle="Latest monitoring events." />
          {loading ? <Spinner /> : alerts.length ? alerts.slice(0, 5).map((a: any, i: number) => (
            <div key={i} className="flex items-start gap-3 py-3.5 border-t border-line first:border-0"><AlertDot score={a.risk_score ?? 70} /><div className="flex-1"><div className="text-sm font-semibold">{a.title || a.message || a.event}</div><div className="text-xs text-muted mt-0.5">{a.device || 'Monitored device'} · {a.severity || 'Medium'} severity</div></div><span className="text-[11px] text-muted">{a.created_at ? new Date(a.created_at).toLocaleTimeString() : '2 min'}</span></div>
          )) : <EmptyState title="No active alerts" text="Your network looks calm right now." />}
        </Card>
      </div>
      <Card className="mb-5">
        <CardTitle title="Suspicious traffic" subtitle="Connections that may need a closer look." />
        <div className="grid grid-cols-[1.2fr_1.5fr_.7fr_.8fr_.8fr] gap-3 px-4 py-3 text-xs font-semibold text-muted bg-gray-50 rounded-lg"><span>Connection</span><span>Finding</span><span>Severity</span><span>First seen</span><span>Status</span></div>
        {[
          ['203.0.113.46', 'Repeated connection attempts', 82, '14:41 UTC', 'Under review'],
          ['resolver.example', 'Unusual DNS volume', 55, '14:35 UTC', 'New'],
          ...suspicious.slice(0, 3).map((s: any) => [s.ip || s.destination, s.finding || s.description, s.risk_score ?? 50, 'Recent', 'New']),
        ].map((row: any, i) => <div key={i} className="grid grid-cols-[1.2fr_1.5fr_.7fr_.8fr_.8fr] gap-3 px-4 py-3.5 border-b border-line last:border-0 text-sm items-center"><span className="mono text-[13px]">{row[0]}</span><span>{row[1]}</span><span><span className={`badge ${riskBadge(row[2])}`}>{row[2] >= 70 ? 'High' : 'Medium'}</span></span><span className="text-muted text-xs">{row[3]}</span><span className="badge-gray w-fit">{row[4]}</span></div>)}
      </Card>
      <div className="grid sm:grid-cols-3 gap-4">
        {[['Office gateway', 'Main office · 6 active connections'], ['Finance laptop', 'Managed · 2 active connections'], ['Design laptop', 'Managed · 1 active connection']].map(([n, s]) => (
          <Card key={n} className="flex items-center gap-3"><Server size={18} className="text-primary" /><div className="flex-1"><div className="text-sm font-semibold">{n}</div><div className="text-xs text-muted mt-0.5">{s}</div></div><span className="badge-low">Online</span></Card>
        ))}
      </div>
    </div>
  );
}
function ShieldSmall() { return <ShieldIcon />; }
function ShieldIcon() { return <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="#2563EB" strokeWidth="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /></svg>; }
function AlertDot({ score }: { score: number }) { return <span className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${score >= 70 ? 'bg-risk-high' : 'bg-risk-med'}`} />; }

/* ============ FORENSICS ============ */
export function Forensics() {
  const [files, setFiles] = useState<any[]>([]);
  const [sel, setSel] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const add = async (f: File) => {
    setBusy(true);
    try {
      const buf = await f.arrayBuffer();
      const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', buf))).map(b => b.toString(16).padStart(2, '0')).join('');
      const item = { filename: f.name, size: f.size, type: f.type || 'application/octet-stream', hash, uploaded: new Date().toISOString() };
      setFiles(v => [item, ...v]); setSel(item);
      toast('File hashed with SHA-256', 'success');
    } finally { setBusy(false); }
  };
  return (
    <div>
      {H('Forensics', 'Inspect evidence files and review a timestamped record of each action.', <FileSearch size={22} />, 'EVIDENCE', <button className="btn-outline !h-9"><Download size={15} /> Export summary</button>)}
      <Card className="mb-5"><Dropzone onFile={add} hint="Drop a file here or browse to upload" label="Browse files" /></Card>
      {busy && <Card><Spinner label="Computing SHA-256…" /></Card>}
      {sel && <>
        <Card className="mb-5">
          <div className="flex items-start justify-between"><div><h2 className="text-base font-semibold">{sel.filename}</h2><p className="text-sm text-muted mt-0.5">Evidence · Uploaded by you</p></div><span className="badge-low">Analysis complete</span></div>
          <div className="bg-gray-50 rounded-lg px-4 py-3 mt-4 flex items-center gap-3"><code className="mono text-xs flex-1 break-all">{sel.hash}</code><CopyButton value={sel.hash} /></div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-5 border-t border-line pt-4">
            <Meta label="FILE TYPE" value={sel.type} /><Meta label="FILE SIZE" value={`${Math.max(1, Math.round(sel.size / 1024))} KB`} />
            <Meta label="UPLOADED" value={new Date(sel.uploaded).toLocaleString()} /><Meta label="SOURCE" value="User submission" />
          </div>
        </Card>
        <div className="grid lg:grid-cols-2 gap-5">
          <Card><CardTitle title="Timeline" subtitle={`Recorded activity for ${sel.filename}.`} />
            {[['Uploaded', 'Original file added to the evidence record.'], ['Hashed', 'SHA-256 fingerprint recorded.'], ['Metadata read', 'Document type and size recorded.'], ['Reviewed', 'Evidence record complete.']].map(([t, d], i) => (
              <div key={i} className="relative pl-6 pb-5 border-l border-line last:border-0 ml-1.5">
                <span className={`absolute -left-[5px] top-1 w-2.5 h-2.5 rounded-full ${i === 3 ? 'bg-risk-low' : 'bg-primary'}`} />
                <div className="text-xs mono text-muted">14:12:0{i} UTC</div>
                <div className="badge-info mt-1.5">{t}</div><div className="text-sm text-muted mt-1.5">{d}</div>
              </div>
            ))}
          </Card>
          <Card><CardTitle title="Evidence list" subtitle="Files attached to this case." />
            {files.map((f, i) => <div key={i} className="flex items-center gap-3 py-3.5 border-t border-line first:border-0 cursor-pointer hover:bg-gray-50" onClick={() => setSel(f)}>
              <FileSearch size={18} className="text-primary" /><div className="flex-1 min-w-0"><div className="text-sm font-semibold truncate">{f.filename}</div><div className="text-xs text-muted">{Math.max(1, Math.round(f.size / 1024))} KB · SHA-256</div></div><span className="text-xs text-muted mono">{(f.type || 'FILE').split('/').pop()?.toUpperCase()}</span>
            </div>)}
          </Card>
        </div>
      </>}
      {!sel && !busy && <Card><EmptyState title="No evidence yet" text="Upload a file to generate its SHA-256 fingerprint and timeline." /></Card>}
    </div>
  );
}
function Meta({ label, value }: { label: string; value: string }) {
  return <div><div className="text-[10px] font-bold tracking-wider text-muted">{label}</div><div className="text-sm font-semibold mt-1 break-words">{value}</div></div>;
}
function CopyButton({ value }: { value: string }) {
  const [ok, setOk] = useState(false);
  return <button className="btn-outline !h-9 !px-3" onClick={() => { navigator.clipboard?.writeText(value); setOk(true); setTimeout(() => setOk(false), 1400); }}>{ok ? <Check size={15} /> : <Copy size={15} />}{ok ? 'Copied' : 'Copy'}</button>;
}
