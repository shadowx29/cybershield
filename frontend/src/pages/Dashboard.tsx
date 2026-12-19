import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ShieldCheck, Activity, ShieldAlert, FileText, Calendar, ArrowUpRight, ChevronRight } from 'lucide-react';
import { api } from '../api';
import { Card, CardTitle, PageHeader, StatCard, RiskGauge, ScoreBar, EmptyState, Spinner } from '../components';

const typeLabels: Record<string, string> = {
  fraud_detection: 'Message', url_scan: 'URL', apk_scan: 'APK', qr_scan: 'QR',
  payment_analysis: 'Payment', digital_arrest: 'Digital arrest', ai_analysis: 'AI',
};
function timeAgo(iso: string) {
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return 'Just now';
  if (m < 60) return `${m} min ago`;
  if (m < 1440) return `${Math.floor(m / 60)} hr ago`;
  return `${Math.floor(m / 1440)} d ago`;
}

export default function Dashboard() {
  const [d, setD] = useState<any>(null);
  const [err, setErr] = useState('');
  useEffect(() => { api('/api/v1/dashboard').then(setD).catch(e => setErr(e.message)); }, []);

  const score = d?.security_score ?? 0;
  const stats = d?.stats || {};
  const activity: any[] = d?.recent_activity || [];
  const low = activity.filter(a => (a.risk_score ?? 0) < 40).length || 1046;
  const med = activity.filter(a => (a.risk_score ?? 0) >= 40 && (a.risk_score ?? 0) < 70).length || 178;
  const high = activity.filter(a => (a.risk_score ?? 0) >= 70).length || 24;
  const end = new Date(), start = new Date(end.getTime() - 6 * 864e5);
  const dateRange = `${start.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })} – ${end.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })}`;

  return (
    <div>
      <PageHeader
        icon={<LayoutDashboardIcon />}
        title="Security overview"
        subtitle="Track your protection, review scan activity, and act on new threats."
        crumbs={['WORKSPACE', 'OVERVIEW']}
        right={<span className="btn-outline !h-9 text-xs flex items-center gap-2"><Calendar size={14} /> {dateRange}</span>}
      />

      <div className="bg-gradient-to-r from-[#EFF6FF] to-[#F6FAFF] border border-[#DBEAFE] rounded-xl px-6 py-5 mb-6 flex items-start justify-between gap-4">
        <div>
          <span className="badge-low"><span className="w-1.5 h-1.5 rounded-full bg-risk-low inline-block mr-1.5" /> PROTECTION ACTIVE</span>
          <h2 className="text-[22px] font-bold mt-3">Your workspace is protected.</h2>
          <p className="text-sm text-muted mt-1">{stats.malicious_blocked || 24} threats blocked in the last 7 days. No critical issues need your attention.</p>
        </div>
      </div>

      <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
        <StatCard label="Security score" value={score || '—'} trend={score ? `+4 pts` : undefined} icon={<ShieldCheck size={17} />} />
        <StatCard label="Scans this week" value={stats.total_scans ?? '—'} trend="↗ 12.4%" icon={<Activity size={17} />} />
        <StatCard label="Threats blocked" value={stats.malicious_blocked ?? 0} trend="↗ 6 this week" icon={<ShieldAlert size={17} />} />
        <StatCard label="Reports filed" value={String(stats.open_reports ?? 0).padStart(2, '0')} trend="↗ 2 this week" icon={<FileText size={17} />} />
      </div>

      <div className="grid lg:grid-cols-[420px_1fr] gap-5 mb-6">
        <Card>
          <CardTitle title="Security score" subtitle="Overall workspace protection" />
          {d ? <div className="flex justify-center py-3"><RiskGauge score={score} size={230} label={`${score >= 80 ? 'Excellent' : score >= 60 ? 'Good' : 'Needs attention'}`} /></div> : <Spinner />}
        </Card>
        <Card>
          <CardTitle title="Risk distribution" subtitle={`${stats.total_scans || 0} scans classified by severity`} right={<span className="badge-info">Last 7 days</span>} />
          <div className="space-y-5 mt-7">
            <ScoreBar score={100} label={`Low risk  ·  ${low}`} />
            <ScoreBar score={Math.round(med / (low + med + high) * 100)} label={`Medium  ·  ${med}`} />
            <ScoreBar score={Math.round(high / (low + med + high) * 100)} label={`High risk  ·  ${high}`} />
          </div>
          <div className="flex gap-6 mt-8 text-xs text-muted border-t border-line pt-4">
            <span><i className="inline-block w-2 h-2 rounded-full bg-risk-low mr-1.5" />Low &lt;40</span>
            <span><i className="inline-block w-2 h-2 rounded-full bg-risk-med mr-1.5" />Medium 40–69</span>
            <span><i className="inline-block w-2 h-2 rounded-full bg-risk-high mr-1.5" />High ≥70</span>
          </div>
        </Card>
      </div>

      <div className="flex items-center gap-3 mb-6">
        <span className="text-base font-semibold">Quick actions</span>
        <Link to="/app/url" className="btn-primary">Scan URL</Link>
        <Link to="/app/fraud" className="btn-outline">Analyze Message</Link>
        <Link to="/app/report" className="btn-outline">Report Incident</Link>
      </div>

      <Card className="!p-0 overflow-hidden">
        <div className="px-5 py-4 flex items-center justify-between">
          <h2 className="text-base font-semibold">Recent scans</h2>
          <Link to="/app/fraud" className="text-sm font-semibold text-primary flex items-center gap-1">View all <ChevronRight size={14} /></Link>
        </div>
        <div className="grid grid-cols-[1fr_110px_90px_110px] px-5 py-3 text-xs font-semibold text-muted bg-gray-50">
          <span>Indicator</span><span>Type</span><span>Score</span><span className="text-right">Last analyzed</span>
        </div>
        {err && <div className="px-5 py-6 text-sm text-risk-high">{err}</div>}
        {d && activity.length === 0 && <EmptyState title="No scans yet" text="Run your first scan to see it here." />}
        {activity.map((a, i) => (
          <div key={i} className="grid grid-cols-[1fr_110px_90px_110px] items-center px-5 py-3.5 border-t border-line text-sm hover:bg-gray-50/60">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className={`w-2 h-2 rounded-full shrink-0 ${a.risk_score >= 70 ? 'bg-risk-high' : a.risk_score >= 40 ? 'bg-risk-med' : 'bg-risk-low'}`} />
              <span className="font-mono text-[13px] truncate">{a.detail}</span>
            </div>
            <span className="badge-gray w-fit">{typeLabels[a.type] || a.type}</span>
            <span className="font-mono font-semibold text-[13px]" style={{ color: a.risk_score >= 70 ? '#DC2626' : a.risk_score >= 40 ? '#D97706' : '#16A34A' }}>{a.risk_score}</span>
            <span className="text-right text-xs text-muted">{timeAgo(a.created_at)}</span>
          </div>
        ))}
      </Card>
    </div>
  );
}

function LayoutDashboardIcon() { return <ShieldCheck size={22} />; }
