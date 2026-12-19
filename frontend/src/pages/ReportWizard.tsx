import React, { useState } from 'react';
import { FileText, ShieldAlert, Link2, CreditCard, MoreHorizontal, Check, Download, ArrowLeft, ArrowRight } from 'lucide-react';
import { api, API_BASE, apiAuth, toast } from '../api';
import { Card, PageHeader, AlertBanner, Dropzone } from '../components';

const types = [
  { id: 'fraud', title: 'Fraud', text: 'Deceptive messages, calls, or impersonation.', icon: ShieldAlert },
  { id: 'phishing', title: 'Phishing', text: 'A suspicious link or a request for credentials.', icon: Link2 },
  { id: 'financial', title: 'Financial', text: 'An unauthorized payment or transfer.', icon: CreditCard },
  { id: 'other', title: 'Other', text: 'An incident that does not fit these categories.', icon: MoreHorizontal },
];

export function ReportWizard() {
  const [step, setStep] = useState(1);
  const [type, setType] = useState('phishing');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState('medium');
  const [files, setFiles] = useState<File[]>([]);
  const [reportId, setReportId] = useState('');
  const [busy, setBusy] = useState(false);

  const addFile = (f: File) => setFiles(v => [...v, f]);
  const submit = async () => {
    setBusy(true);
    try {
      const r: any = await api('/api/v1/report/incident', { method: 'POST', body: { title: title || `${type} incident`, description, report_type: type, severity } });
      const id = r.report_id;
      for (const f of files) {
        const data = await new Promise<string>(res => { const rd = new FileReader(); rd.onload = () => res(String(rd.result).split(',')[1] || ''); rd.readAsDataURL(f); });
        await api('/api/v1/report/evidence', { method: 'POST', body: { report_id: id, filename: f.name, file_data_base64: data, file_size: f.size, mime_type: f.type } }).catch(() => {});
      }
      setReportId(id); setStep(5); toast('Report submitted', 'success');
    } catch (e: any) { toast(e.message, 'error'); } finally { setBusy(false); }
  };
  const download = async () => {
    const res = await fetch(`${API_BASE}/api/v1/report/${reportId}/pdf`, { headers: { Authorization: `Bearer ${apiAuth.token()}` } });
    const blob = await res.blob(); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `cybershield-report-${reportId}.pdf`; a.click();
  };

  return (
    <div>
      <PageHeader icon={<FileText size={22} />} title="Report an incident" subtitle="Create a record of a suspicious message, site, or transaction."
        crumbs={['WORKSPACE', 'INCIDENT REPORTING']} />
      {step < 5 && <Card className="!p-4 mb-6">
        <div className="flex items-center">
          {['Type', 'Details', 'Evidence', 'Review'].map((s, i) => (
            <React.Fragment key={s}>
              <div className="flex items-center gap-2.5 shrink-0">
                <span className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-bold ${step === i + 1 ? 'bg-primary text-white' : step > i + 1 ? 'bg-risk-lowbg text-risk-low' : 'bg-gray-100 text-muted'}`}>{step > i + 1 ? <Check size={16} /> : i + 1}</span>
                <span className={`text-sm font-semibold ${step === i + 1 ? 'text-primary' : 'text-muted'}`}>{s}</span>
              </div>
              {i < 3 && <div className={`flex-1 h-px mx-5 ${step > i + 1 ? 'bg-primary' : 'bg-line'}`} />}
            </React.Fragment>
          ))}
        </div>
      </Card>}

      {step === 1 && <Card>
        <div className="text-[11px] font-bold tracking-wider text-primary mb-2">STEP 1 OF 4</div>
        <h2 className="text-lg font-semibold">What are you reporting?</h2>
        <p className="text-sm text-muted mt-1">Choose the category that best describes the incident.</p>
        <div className="grid md:grid-cols-2 gap-4 mt-6">
          {types.map(({ id, title: t, text, icon: Icon }) => (
            <button key={id} onClick={() => setType(id)} className={`flex items-center gap-4 border rounded-xl px-5 py-4 text-left transition-colors ${type === id ? 'border-primary bg-primary-tint' : 'border-line hover:border-primary/40'}`}>
              <span className="w-9 h-9 rounded-lg bg-primary-tint text-primary flex items-center justify-center shrink-0"><Icon size={18} /></span>
              <span className="flex-1"><span className="block font-semibold text-sm">{t}</span><span className="block text-xs text-muted mt-0.5">{text}</span></span>
              <span className={`w-4 h-4 rounded-full border-2 ${type === id ? 'border-primary bg-primary' : 'border-gray-300'}`}>{type === id && <span className="block w-1.5 h-1.5 bg-white rounded-full mx-auto mt-[3px]" />}</span>
            </button>
          ))}
        </div>
        <div className="flex items-center justify-between mt-6 border-t border-line pt-5">
          <span className="text-xs text-muted">Your report is only shared when you submit it.</span>
          <button className="btn-primary" onClick={() => setStep(2)}>Continue to details <ArrowRight size={15} /></button>
        </div>
      </Card>}

      {step === 2 && <Card>
        <div className="text-[11px] font-bold tracking-wider text-primary mb-2">STEP 2 OF 4</div>
        <h2 className="text-lg font-semibold">Tell us what happened</h2>
        <div className="grid md:grid-cols-2 gap-5 mt-6">
          <div className="md:col-span-2"><label className="label">Title</label><input className="input" value={title} onChange={e => setTitle(e.target.value)} placeholder="Suspicious payment request" /></div>
          <div className="md:col-span-2"><label className="label">Description</label><textarea className="input !h-auto min-h-[130px] py-3" value={description} onChange={e => setDescription(e.target.value)} placeholder="What happened? Include dates, senders, and amounts — but never passwords or OTPs." /></div>
          <div><label className="label">Severity</label><select className="input" value={severity} onChange={e => setSeverity(e.target.value)}><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option></select></div>
        </div>
        <div className="flex justify-end gap-3 mt-6 border-t border-line pt-5"><button className="btn-outline" onClick={() => setStep(1)}><ArrowLeft size={15} /> Back</button><button className="btn-primary" onClick={() => setStep(3)}>Continue to evidence <ArrowRight size={15} /></button></div>
      </Card>}

      {step === 3 && <Card>
        <div className="text-[11px] font-bold tracking-wider text-primary mb-2">STEP 3 OF 4</div>
        <h2 className="text-lg font-semibold">Attach evidence</h2>
        <p className="text-sm text-muted mt-1">Screenshots, messages, or receipts. Do not include passwords, OTPs, or full bank details.</p>
        <div className="mt-5"><Dropzone onFile={addFile} hint="Drop evidence files or click to browse" label="Add files" /></div>
        {files.length > 0 && <div className="mt-5 space-y-2">{files.map((f, i) => <div key={i} className="flex items-center justify-between border border-line rounded-lg px-4 py-3 text-sm"><span>{f.name}</span><span className="text-muted text-xs">{Math.round(f.size / 1024)} KB</span></div>)}</div>}
        <div className="flex justify-end gap-3 mt-6 border-t border-line pt-5"><button className="btn-outline" onClick={() => setStep(2)}><ArrowLeft size={15} /> Back</button><button className="btn-primary" onClick={() => setStep(4)}>Review report <ArrowRight size={15} /></button></div>
      </Card>}

      {step === 4 && <Card>
        <div className="text-[11px] font-bold tracking-wider text-primary mb-2">STEP 4 OF 4</div>
        <h2 className="text-lg font-semibold">Review your report</h2>
        <dl className="mt-5 divide-y divide-line">
          {[['Category', type], ['Title', title || `${type} incident`], ['Severity', severity], ['Description', description || '—'], ['Evidence files', String(files.length)]].map(([k, v]) => <div key={k} className="grid grid-cols-[160px_1fr] py-3.5 text-sm"><dt className="font-semibold text-muted">{k}</dt><dd>{v}</dd></div>)}
        </dl>
        <div className="flex justify-end gap-3 mt-6 border-t border-line pt-5"><button className="btn-outline" onClick={() => setStep(3)}><ArrowLeft size={15} /> Back</button><button className="btn-primary" disabled={busy} onClick={submit}>{busy ? 'Submitting…' : 'Submit report'}</button></div>
      </Card>}

      {step === 5 && <Card className="text-center !py-12">
        <div className="w-14 h-14 rounded-full bg-risk-lowbg text-risk-low flex items-center justify-center mx-auto"><Check size={28} /></div>
        <h2 className="text-xl font-bold mt-5">Report submitted</h2>
        <p className="text-sm text-muted mt-2">Your report has been recorded. Keep this ID for reference.</p>
        <div className="mono text-sm bg-gray-50 border border-line rounded-lg px-4 py-3 inline-block mt-5">{reportId}</div>
        <div className="flex justify-center gap-3 mt-7"><button className="btn-primary" onClick={download}><Download size={16} /> Download PDF</button><button className="btn-outline" onClick={() => { setStep(1); setTitle(''); setDescription(''); setFiles([]); }}>New report</button></div>
        <div className="mt-8"><AlertBanner kind="info" title="Need immediate help?">Cyber Fraud Helpline <b>1930</b> · Emergency <b>112</b> · cybercrime.gov.in</AlertBanner></div>
      </Card>}
    </div>
  );
}
