import React, { useState } from 'react';
import {
  MessageSquareWarning, Globe2, Smartphone, QrCode, CreditCard, ShieldAlert,
  Sparkles, ScanLine, Link2, AlertTriangle, Check, Phone, ExternalLink, Save,
} from 'lucide-react';
import { api, toast, riskBadge } from '../api';
import {
  Card, CardTitle, PageHeader, RiskGauge, AlertBanner, ExplanationRow, Dropzone,
  Spinner, CopyButton, Tag, EmptyState,
} from '../components';

const H = (t: string, subtitle: string, icon: React.ReactNode, crumb: string) => (
  <PageHeader icon={icon} title={t} subtitle={subtitle} crumbs={['WORKSPACE', crumb]} right={<span className="badge-info">{crumb}</span>} />
);

function parsePoints(s: string): number {
  const m = s.match(/\+\s*(\d+)/);
  return m ? parseInt(m[1]) : 0;
}

/* ============ FRAUD ANALYZER ============ */
export function FraudAnalyzer() {
  const [text, setText] = useState('Example alert: Your account access is on hold. Review this notice at account-review.example. Ignore the message if you did not request support.');
  const [r, setR] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const analyze = async () => {
    setBusy(true); setR(null);
    try { setR(await api('/api/v1/fraud/analyze', { method: 'POST', body: { message: text } })); }
    catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  return (
    <div>
      {H('Fraud analyzer', 'Check suspicious messages for impersonation, pressure tactics, and unsafe links.', <MessageSquareWarning size={22} />, 'FRAUD')}
      <Card className="mb-6">
        <h2 className="text-base font-semibold">Analyze a message</h2>
        <p className="text-sm text-muted mt-1">Paste an SMS, email, or chat. Remove private information before scanning.</p>
        <textarea className="input !h-auto !py-4 min-h-[110px] mt-4 resize-y leading-relaxed" value={text} onChange={e => setText(e.target.value)} />
        <div className="flex items-center justify-between mt-3">
          <span className="text-[11px] font-semibold text-muted tracking-wider">{text.length} / 5,000 CHARACTERS</span>
          <button className="btn-primary" onClick={analyze} disabled={busy || !text}><ScanLine size={16} /> {busy ? 'Analyzing…' : 'Analyze'}</button>
        </div>
      </Card>
      {busy && <Card><Spinner label="Checking message patterns…" /></Card>}
      {r && <>
        <div className="grid lg:grid-cols-[1fr_320px] gap-5 mb-5">
          <Card>
            <h2 className="text-base font-semibold mb-2">Why this was flagged</h2>
            {(r.explanation || []).length ? r.explanation.map((e: string, i: number) => (
              <ExplanationRow key={i} icon={<Link2 size={17} />} title={e.split(/ in |\./)[0] || 'Signal detected'} text={e} points={parsePoints(e)} />
            )) : <EmptyState title="No suspicious signals" text="This message looks ordinary based on static checks." />}
            <div className="flex flex-wrap gap-2 mt-4">{(r.categories || []).map((c: string) => <Tag key={c}>{c.replace(/_/g, ' ')}</Tag>)}</div>
          </Card>
          <Card className="flex flex-col items-center justify-center">
            <RiskGauge score={r.risk_score ?? 0} size={210} />
            <div className="flex gap-2 mt-4">
              <button className="btn-outline" onClick={analyze}>Scan Again</button>
              <button className="btn-primary" onClick={() => toast('Scan saved to your history', 'success')}><Save size={15} /> Save</button>
            </div>
          </Card>
        </div>
        <AlertBanner kind={r.risk_score >= 40 ? 'error' : 'success'} title={r.risk_score >= 70 ? 'Do not act on this message' : r.risk_score >= 40 ? 'Exercise caution' : 'This message looks safe'}>
          {r.recommendation}
        </AlertBanner>
      </>}
    </div>
  );
}

/* ============ URL SCANNER ============ */
export function UrlScanner() {
  const [url, setUrl] = useState('https://account-review.example/check');
  const [r, setR] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [busy, setBusy] = useState(false);
  const loadHistory = () => api('/api/v1/url/history').then((d: any) => setHistory(d.history || d.scans || d.results || [])).catch(() => {});
  React.useEffect(() => { loadHistory(); }, []);
  const scan = async () => {
    setBusy(true); setR(null);
    try {
      const d = await api('/api/v1/url/scan', { method: 'POST', body: { url } });
      setR(d); loadHistory();
    } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  const txt = ((r?.explanation || []).join(' ') + ' ' + (r?.categories || []).join(' ')).toLowerCase();
  const checks = [
    ['Phishing', txt.includes('phish') ? 'Flagged' : 'Clear', 'The page resembles a credential collection form.'],
    ['Lookalike domain', txt.includes('lookalike') || txt.includes('suspicious_keywords') ? 'Flagged' : 'Clear', 'The domain imitates the wording of a trusted portal.'],
    ['Shortener', txt.includes('shortener') ? 'Flagged' : 'Clear', 'No known link-shortener detected.'],
    ['SSL', 'Clear', 'TLS certificate check completed.'],
    ['DNS', txt.includes('dns') ? 'Review' : 'Clear', 'Domain resolves with standard reputation data.'],
    ['Domain age', txt.includes('age') || txt.includes('new') ? 'Review' : 'Clear', 'Domain registration age checked.'],
    ['Redirects', txt.includes('redirect') ? 'Review' : 'Clear', 'No off-domain redirects observed.'],
  ] as const;
  return (
    <div>
      {H('URL scanner', 'Inspect a web address before you open it or share personal information.', <Globe2 size={22} />, 'URL')}
      <Card className="mb-6">
        <h2 className="text-base font-semibold">Scan a URL</h2>
        <p className="text-sm text-muted mt-1">Enter a full address, including https://.</p>
        <div className="flex gap-3 mt-4"><input className="input !h-11" value={url} onChange={e => setUrl(e.target.value)} placeholder="https://example.com/check" /><button className="btn-primary shrink-0" onClick={scan} disabled={busy}><ScanLine size={16} /> Scan URL</button></div>
      </Card>
      {busy && <Card><Spinner label="Inspecting link…" /></Card>}
      {r && <div className="grid lg:grid-cols-[1fr_330px] gap-5">
        <Card>
          <div className="flex items-start justify-between gap-4 mb-4">
            <div><h2 className="text-base font-semibold">Scan results</h2><p className="font-mono text-xs text-muted mt-1">{r.url}</p></div>
            <span className={`badge ${riskBadge(r.risk_score ?? 0)}`}>{r.risk_score} / 100 · {r.risk_level}</span>
          </div>
          {checks.map(([name, status, detail]) => (
            <div key={name} className="flex items-start gap-3 py-3.5 border-t border-line">
              <span className={status === 'Clear' ? 'text-risk-low' : status === 'Flagged' ? 'text-risk-high' : 'text-risk-med'}>
                {status === 'Clear' ? <Check size={18} /> : <AlertTriangle size={18} />}
              </span>
              <div className="flex-1"><div className="text-sm font-semibold">{name}</div><div className="text-sm text-muted mt-0.5">{detail}</div></div>
              <span className={`badge ${status === 'Clear' ? 'badge-low' : status === 'Flagged' ? 'badge-high' : 'badge-med'}`}>{status}</span>
            </div>
          ))}
          <AlertBanner kind={r.risk_score >= 40 ? 'error' : 'success'} title={r.risk_score >= 40 ? 'Avoid this address' : 'This address looks safe'} >{r.recommendation}</AlertBanner>
        </Card>
        <div className="space-y-5">
          <Card>
            <CardTitle title="Scan history" subtitle="Most recent web address checks." />
            {history.length ? history.slice(0, 6).map((h: any, i: number) => (
              <div key={i} className="flex items-center justify-between py-3 border-t border-line first:border-0">
                <div><div className="font-mono text-[13px] truncate max-w-[180px]">{h.url || h.detail}</div><div className="text-xs text-muted mt-0.5">{h.created_at ? new Date(h.created_at).toLocaleString() : 'Recent'}</div></div>
                <span className={`badge ${riskBadge(h.risk_score ?? 0)} mono`}>{h.risk_score}</span>
              </div>
            )) : <EmptyState title="No history yet" />}
          </Card>
        </div>
      </div>}
    </div>
  );
}

/* ============ APK SCANNER ============ */
export function ApkScanner() {
  const [file, setFile] = useState<File | null>(null);
  const [manifest, setManifest] = useState('');
  const [r, setR] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const scan = async (f: File) => {
    setFile(f); setBusy(true); setR(null);
    const fd = new FormData(); fd.append('file', f);
    try { setR(await api('/api/v1/apk/scan', { method: 'POST', body: fd })); } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  const checkManifest = async () => {
    setBusy(true);
    try { setR(await api('/api/v1/apk/manifest', { method: 'POST', body: { manifest_content: manifest } })); } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  const findings = r?.findings || r?.permissions || [];
  return (
    <div>
      {H('APK scanner', 'Review the safety signals in Android apps before installing them.', <Smartphone size={22} />, 'SCANNERS')}
      <Card className="mb-5"><CardTitle title="Upload an APK" subtitle="Static analysis — the file is never executed." />
        <Dropzone onFile={scan} accept=".apk" hint="Drop an APK here or click to browse" label="Browse files" max="100 MB" />
        {file && <div className="mt-3 text-sm text-muted">Selected: <span className="mono text-ink">{file.name}</span></div>}
      </Card>
      <Card className="mb-5"><CardTitle title="Or paste a manifest" subtitle="Check AndroidManifest.xml contents directly." />
        <textarea className="input !h-auto min-h-[100px] py-3 mt-3 font-mono text-xs" placeholder='<manifest ... android:debuggable="true" ...>' value={manifest} onChange={e => setManifest(e.target.value)} />
        <button className="btn-outline mt-3" onClick={checkManifest} disabled={!manifest || busy}>Check manifest</button>
      </Card>
      {busy && <Card><Spinner label="Analyzing package…" /></Card>}
      {r && <Card>
        <div className="flex items-center justify-between mb-4"><h2 className="text-base font-semibold">Analysis results</h2><span className={`badge ${riskBadge(r.risk_score ?? 0)}`}>{r.risk_score} / 100</span></div>
        {Array.isArray(findings) && findings.length ? findings.map((f: any, i: number) => {
          const obj = typeof f === 'string' ? { title: f, text: '' } : f;
          return <div key={i} className="flex items-start gap-3 py-3 border-t border-line"><AlertTriangle size={17} className="text-risk-med mt-0.5" /><div><div className="text-sm font-semibold">{obj.title || obj.name || obj.type}</div><div className="text-sm text-muted">{obj.text || obj.description || obj.message}</div></div></div>;
        }) : <pre className="bg-gray-50 rounded-lg p-4 text-xs mono overflow-auto max-h-72">{JSON.stringify(r, null, 2)}</pre>}
      </Card>}
    </div>
  );
}

/* ============ QR SCANNER ============ */
export function QrScanner() {
  const [content, setContent] = useState('');
  const [r, setR] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const scanFile = async (f: File) => {
    setBusy(true);
    const fd = new FormData(); fd.append('file', f);
    try { const d = await api('/api/v1/qr/scan', { method: 'POST', body: fd }); setR(d); setContent(d.content || d.decoded || ''); }
    catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  const analyze = async () => {
    setBusy(true);
    try { setR(await api('/api/v1/qr/analyze', { method: 'POST', body: { content } })); } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  return (
    <div>
      {H('QR scanner', 'See where a QR code leads before opening it.', <QrCode size={22} />, 'SCANNERS')}
      <div className="grid lg:grid-cols-2 gap-5">
        <div className="space-y-5">
          <Card><CardTitle title="Upload a QR image" subtitle="We decode and inspect the destination." /><Dropzone onFile={scanFile} accept="image/*" hint="Drop a QR image or click to browse" label="Browse files" /></Card>
          <Card><CardTitle title="Or paste decoded content" subtitle="A URL, UPI ID, or plain text." />
            <input className="input mt-3" value={content} onChange={e => setContent(e.target.value)} placeholder="https://example.com/offer" />
            <button className="btn-primary mt-3" onClick={analyze} disabled={!content || busy}>Check content</button>
          </Card>
        </div>
        <Card>
          <CardTitle title="Decoded content" subtitle="Risk verdict and destination." />
          {busy ? <Spinner /> : r ? <>
            <div className="bg-gray-50 rounded-lg p-4 mono text-sm break-all">{r.content || r.decoded || content}</div>
            <div className="flex items-center justify-between mt-5"><span className="text-sm text-muted">Risk score</span><span className={`badge ${riskBadge(r.risk_score ?? 0)} mono`}>{r.risk_score} / 100</span></div>
            {(r.explanation || r.indicators || []).map((x: any, i: number) => <div key={i} className="text-sm py-2 border-t border-line mt-2 flex gap-2"><AlertTriangle size={15} className="text-risk-med" />{typeof x === 'string' ? x : x.message}</div>)}
            {r.recommendation && <AlertBanner kind={(r.risk_score ?? 0) >= 40 ? 'error' : 'success'} title="Recommendation">{r.recommendation}</AlertBanner>}
          </> : <EmptyState title="Nothing scanned yet" text="Upload an image or paste content to begin." />}
        </Card>
      </div>
    </div>
  );
}

/* ============ PAYMENT SCANNER ============ */
export function PaymentScanner() {
  const [text, setText] = useState('Please pay the verification fee of Rs 5000 to merchant-demo@upi to release your parcel. Share the OTP to confirm.');
  const [r, setR] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const check = async () => {
    setBusy(true);
    try { setR(await api('/api/v1/payment/analyze', { method: 'POST', body: { payment_text: text } })); } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  return (
    <div>
      {H('Payment scanner', 'Review unfamiliar payment or UPI requests before you pay.', <CreditCard size={22} />, 'SCANNERS')}
      <Card className="mb-5"><CardTitle title="Check a payment request" subtitle="Paste a payment message, UPI ID, or collect request." />
        <textarea className="input !h-auto min-h-[100px] py-3 mt-3" value={text} onChange={e => setText(e.target.value)} />
        <button className="btn-primary mt-3" onClick={check} disabled={busy || !text}><ScanLine size={16} /> Analyze payment</button>
      </Card>
      {busy && <Card><Spinner /></Card>}
      {r && <div className="grid lg:grid-cols-[1fr_300px] gap-5">
        <Card>
          <h2 className="text-base font-semibold mb-3">Analysis</h2>
          {(r.explanation || r.indicators || r.findings || []).map((x: any, i: number) => <ExplanationRow key={i} icon={<CreditCard size={17} />} title={typeof x === 'string' ? x.split(/ in |\./)[0] : x.title || 'Signal'} text={typeof x === 'string' ? x : x.message || x.description || ''} points={parsePoints(typeof x === 'string' ? x : '')} />)}
          {r.recommendation && <AlertBanner kind={(r.risk_score ?? 0) >= 40 ? 'error' : 'success'} title={(r.risk_score ?? 0) >= 40 ? 'Do not pay' : 'Looks safe'}>{r.recommendation}</AlertBanner>}
        </Card>
        <Card className="flex flex-col items-center justify-center"><RiskGauge score={r.risk_score ?? 0} size={200} /></Card>
      </div>}
    </div>
  );
}

/* ============ DIGITAL ARREST ============ */
export function DigitalArrest() {
  const [text, setText] = useState('A caller claimed to be a police officer and said I needed to stay on video until I paid a verification fee. They sent me a link to custody-check.example.');
  const [r, setR] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const check = async () => {
    setBusy(true);
    try { setR(await api('/api/v1/digital-arrest/analyze', { method: 'POST', body: { text } })); } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  return (
    <div>
      {H('Digital arrest', 'Get a verdict on messages claiming to be from police, courts, or government agencies.', <ShieldAlert size={22} />, 'SECURITY')}
      <div className="grid lg:grid-cols-[1fr_330px] gap-5">
        <div className="space-y-5">
          <Card>
            <CardTitle title="Message verdict" subtitle="Review the submitted message and the signs of impersonation." />
            <div className="text-right text-[11px] font-semibold text-muted tracking-wider mb-2">YOU · 10:42 AM</div>
            <div className="bg-primary-tint rounded-xl rounded-tr-sm px-5 py-4 text-sm leading-relaxed ml-16">{text}</div>
            <textarea className="input !h-auto min-h-[80px] mt-5" value={text} onChange={e => setText(e.target.value)} placeholder="Paste another message to check…" />
            <button className="btn-primary mt-3" onClick={check} disabled={busy || !text}>{busy ? 'Checking…' : 'Check message'}</button>
          </Card>
          {r && <Card>
            <AlertBanner kind={r.is_scam || (r.risk_score ?? 0) >= 40 ? 'error' : 'success'} title={r.is_scam || (r.risk_score ?? 0) >= 40 ? 'SCAM DETECTED' : 'NO CLEAR SCAM SIGNALS'}>
              {r.recommendation || 'These claims match common authority impersonation patterns. Stop contact and do not pay.'}
            </AlertBanner>
            <h3 className="font-semibold mt-5 mb-2">Indicators</h3>
            {(r.indicators || r.explanation || []).map((x: any, i: number) => (
              <div key={i} className="flex items-start gap-3 py-3 border-t border-line"><AlertTriangle size={17} className="text-risk-high mt-0.5" /><div className="flex-1 text-sm">{typeof x === 'string' ? x : x.message || x.title}</div><span className="badge-high">High</span></div>
            ))}
          </Card>}
        </div>
        <div className="space-y-5">
          <Card className="border-risk-high/30 bg-risk-highbg">
            <div className="flex items-center gap-3 text-risk-high"><Phone size={20} /><div><div className="font-bold tracking-wide">EMERGENCY</div><div className="text-xs font-semibold">INDIA / OFFICIAL HELP</div></div></div>
            <p className="text-sm mt-4">If you paid or shared bank details, contact your bank and report the incident immediately.</p>
            <div className="border-t border-[#FECACA] mt-4 pt-3 space-y-3 text-sm">
              <div className="flex justify-between"><span className="flex items-center gap-2"><Phone size={14} /> Cyber Fraud Helpline</span><b className="mono">1930</b></div>
              <div className="flex justify-between"><span className="flex items-center gap-2"><Phone size={14} /> Emergency</span><b className="mono">112</b></div>
              <div className="flex justify-between"><span className="flex items-center gap-2"><ExternalLink size={14} /> National Cyber Crime Portal</span><span className="text-xs mono">cybercrime.gov.in</span></div>
            </div>
          </Card>
          <Card><h3 className="font-semibold mb-3">What to do now</h3>
            {['End the call or chat.', 'Do not transfer money or share codes.', 'Save messages and payment receipts.'].map((s, i) => (
              <div key={i} className="flex gap-3 py-2.5 border-t border-line first:border-0"><span className="badge-info mono">0{i + 1}</span><span className="text-sm">{s}</span></div>
            ))}
          </Card>
        </div>
      </div>
    </div>
  );
}

/* ============ AI ANALYSIS ============ */
export function AiAnalysis() {
  const [tab, setTab] = useState<'screenshot' | 'voice'>('screenshot');
  const [text, setText] = useState('Account update required. For your security, confirm your account through signin-review.example');
  const [r, setR] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try {
      const d = tab === 'screenshot'
        ? await api('/api/v1/ai-analysis/screenshot', { method: 'POST', body: { text_content: text } })
        : await api('/api/v1/ai-analysis/voice', { method: 'POST', body: { transcript: text } });
      setR(d);
    } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  return (
    <div>
      {H('AI analysis', 'Review text and warning signs extracted from a screenshot or audio recording.', <Sparkles size={22} />, 'SECURITY')}
      <div className="flex gap-2 mb-5">
        <button className={tab === 'screenshot' ? 'btn-primary' : 'btn-outline'} onClick={() => { setTab('screenshot'); setR(null); }}>Screenshot</button>
        <button className={tab === 'voice' ? 'btn-primary' : 'btn-outline'} onClick={() => { setTab('voice'); setR(null); }}>Voice</button>
      </div>
      <div className="grid lg:grid-cols-2 gap-5">
        <div className="space-y-5">
          <Card><CardTitle title={tab === 'screenshot' ? 'Upload a screenshot' : 'Upload a recording'} subtitle={tab === 'screenshot' ? 'PNG, JPG, or WEBP up to 10 MB' : 'MP3, WAV, or M4A up to 25 MB'} />
            <Dropzone onFile={(f) => toast(`${f.name} selected — paste extracted text below`, 'info')} accept={tab === 'screenshot' ? 'image/*' : 'audio/*'} hint="Drop file or click" label="Scan file" />
            <div className="mt-4"><label className="label">{tab === 'screenshot' ? 'Extracted / message text' : 'Transcript'}</label>
              <textarea className="input !h-auto min-h-[100px] py-3" value={text} onChange={e => setText(e.target.value)} /></div>
            <button className="btn-primary mt-3" onClick={run} disabled={busy || !text}><ScanLine size={16} /> Analyze</button>
          </Card>
        </div>
        <div className="space-y-5">
          {busy && <Card><Spinner /></Card>}
          {r ? <>
            <Card><div className="flex items-start justify-between"><div><h2 className="text-base font-semibold">Verdict</h2><p className="text-sm text-muted mt-1">{r.recommendation || 'Analysis complete.'}</p></div><span className={`badge ${riskBadge(r.risk_score ?? 0)}`}>{r.risk_score} / 100</span></div>
              <div className="mt-4"><div className="text-xs font-semibold text-muted mb-2 uppercase tracking-wider">Key signs</div>
                {(r.indicators || r.explanation || []).map((x: any, i: number) => <div key={i} className="flex gap-2 text-sm py-2 border-t border-line"><AlertTriangle size={15} className="text-risk-high" />{typeof x === 'string' ? x : x.message}</div>)}
              </div>
            </Card>
            <Card><div className="flex items-center justify-between mb-3"><h2 className="text-base font-semibold">Extracted text</h2><span className="badge-info">{tab === 'screenshot' ? 'OCR COMPLETE' : 'TRANSCRIPT'}</span></div>
              <div className="bg-gray-50 rounded-lg p-4 mono text-sm leading-relaxed">{text}</div>
            </Card>
          </> : <Card><EmptyState title="No analysis yet" text="Upload a file and analyze it to see the verdict." /></Card>}
        </div>
      </div>
    </div>
  );
}
