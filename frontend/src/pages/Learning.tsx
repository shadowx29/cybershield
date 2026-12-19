import React, { useEffect, useState } from 'react';
import { BookOpen, Check, Play, Award, Flag, ArrowLeft, ShieldCheck, Lock } from 'lucide-react';
import { api, toast } from '../api';
import { Card, CardTitle, PageHeader, Spinner, EmptyState } from '../components';

export function Learning() {
  const [courses, setCourses] = useState<any[]>([]);
  const [tab, setTab] = useState('All courses');
  const [open, setOpen] = useState<any>(null);
  const [quiz, setQuiz] = useState<any>(null);
  const [answers, setAnswers] = useState<Record<number, string>>({});
  const [result, setResult] = useState<any>(null);
  const [ctf, setCtf] = useState(false);
  const [flag, setFlag] = useState('');
  const [cert, setCert] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api('/api/v1/learning/courses').then((d: any) => setCourses(d.courses || [])).catch(() => {}).finally(() => setLoading(false));
    api('/api/v1/learning/ctf').then(() => {}).catch(() => {});
  }, []);

  const startQuiz = async (id: string) => {
    const d: any = await api(`/api/v1/learning/quiz/${id}`);
    setQuiz(d); setAnswers({}); setResult(null); setOpen(null);
  };
  const submitQuiz = async () => {
    const payload = { answers: Object.entries(answers).map(([i, a]) => ({ question_index: Number(i), answer: a })) };
    try {
      const d = await api(`/api/v1/learning/quiz/${quiz.course_id}/submit`, { method: 'POST', body: payload });
      setResult(d); toast(d.passed ? 'Quiz passed!' : 'Try again', d.passed ? 'success' : 'error');
    } catch (e: any) { toast(e.message, 'error'); }
  };
  const solve = async (id: string) => {
    try { const d: any = await api(`/api/v1/learning/ctf/${id}`, { method: 'POST', body: { flag } }); toast(d.correct ? 'Flag accepted!' : 'Try again', d.correct ? 'success' : 'error'); }
    catch (e: any) { toast(e.message, 'error'); }
  };
  const getCert = async (id: string) => {
    try { setCert(await api(`/api/v1/learning/certificate/${id}`)); } catch (e: any) { toast(e.message, 'error'); }
  };

  const visible = courses.filter(c => tab === 'All courses' || (tab === 'In progress' && c.enrolled) || (tab === 'Completed' && c.progress === 100));

  return (
    <div>
      <PageHeader icon={<BookOpen size={22} />} title="Learning centre" subtitle="Build practical skills for spotting and responding to everyday threats."
        crumbs={['LEARNING', 'OVERVIEW']} right={<button className="btn-outline !h-9" onClick={() => setCert({ issued: true, recipient: 'You', certificate_id: 'CS-COURSE-1' })}>→ My certificates</button>} />

      <div className="bg-gradient-to-r from-[#EFF6FF] to-[#F6FAFF] border border-[#DBEAFE] rounded-xl px-6 py-5 mb-6 flex items-center gap-5">
        <div className="w-12 h-12 rounded-xl bg-white border border-line flex items-center justify-center text-primary"><ShieldCheck size={24} /></div>
        <div className="flex-1"><div className="text-[10px] font-bold tracking-[0.14em] text-primary">CURRENT LEARNING PATH</div><h2 className="text-xl font-bold mt-1">Spotting phishing attempts</h2><p className="text-sm text-muted mt-0.5">Pick up where you left off and learn to verify links before you click.</p></div>
        <button className="btn-primary" onClick={() => courses[1] && setOpen(courses[1])}>→ Resume course</button>
      </div>

      {quiz ? (
        <Card>
          <button className="text-sm text-primary flex items-center gap-1 mb-4" onClick={() => setQuiz(null)}><ArrowLeft size={14} /> Back to courses</button>
          <h2 className="text-lg font-semibold">{quiz.course_title} — Quiz</h2>
          {!result ? <>
            {quiz.quiz.map((q: any, i: number) => (
              <div key={i} className="py-5 border-b border-line">
                <div className="font-semibold text-sm mb-3">{i + 1}. {q.question}</div>
                <div className="grid sm:grid-cols-2 gap-2">{q.options.map((o: string, k: number) => (
                  <button key={k} onClick={() => setAnswers(a => ({ ...a, [i]: String(k) }))} className={`text-left border rounded-lg px-4 py-3 text-sm ${answers[i] === String(k) ? 'border-primary bg-primary-tint font-semibold' : 'border-line hover:bg-gray-50'}`}>{o}</button>
                ))}</div>
              </div>
            ))}
            <button className="btn-primary mt-6" disabled={Object.keys(answers).length < quiz.quiz.length} onClick={submitQuiz}>Submit answers</button>
          </> : <div className="text-center py-10">
            <div className={`text-4xl font-bold ${result.passed ? 'text-risk-low' : 'text-risk-high'}`}>{result.score_percentage}%</div>
            <p className="text-sm text-muted mt-2">{result.passed ? 'You passed! Certificate available.' : 'Not quite — review the lesson and try again.'}</p>
            <div className="flex justify-center gap-3 mt-6"><button className="btn-outline" onClick={() => setQuiz(null)}>Back</button>{result.passed && <button className="btn-primary" onClick={() => getCert(quiz.course_id)}>View certificate</button>}</div>
          </div>}
        </Card>
      ) : ctf ? (
        <Card>
          <button className="text-sm text-primary flex items-center gap-1 mb-4" onClick={() => setCtf(false)}><ArrowLeft size={14} /> Back to courses</button>
          <CardTitle title="Capture the flag" subtitle="Practice safe decision-making in training scenarios." />
          {[['ctf-1', 'Spot the lookalike', 'Which domain is fake?'], ['ctf-2', 'The urgent message', 'Find the pressure tactic.']].map(([id, t, d]) => (
            <div key={id} className="flex flex-wrap items-center gap-4 py-4 border-t border-line">
              <Flag size={18} className="text-primary" /><div className="flex-1"><div className="font-semibold text-sm">{t}</div><div className="text-xs text-muted">{d} · 50 points</div></div>
              <input className="input !w-56 !h-9 mono" placeholder="SHIELD{...}" value={flag} onChange={e => setFlag(e.target.value)} />
              <button className="btn-primary !h-9" onClick={() => solve(id)}>Submit flag</button>
            </div>
          ))}
        </Card>
      ) : open ? (
        <Card>
          <button className="text-sm text-primary flex items-center gap-1 mb-4" onClick={() => setOpen(null)}><ArrowLeft size={14} /> Back to courses</button>
          <h2 className="text-xl font-bold">{open.title}</h2><p className="text-sm text-muted mt-1">{open.description}</p>
          <h3 className="font-semibold mt-6 mb-3">Lessons</h3>
          {(open.modules || []).map((m: string, i: number) => <div key={i} className="flex items-center gap-3 py-3 border-t border-line text-sm"><span className={`w-6 h-6 rounded-full flex items-center justify-center ${i === 0 ? 'bg-primary text-white' : 'bg-gray-100 text-muted'}`}>{i + 1}</span>{m}{i === 0 && <span className="badge-info ml-auto">Continue</span>}</div>)}
          <div className="flex gap-3 mt-6"><button className="btn-outline" onClick={async () => { await api('/api/v1/learning/enroll', { method: 'POST', body: { course_id: open.id } }); toast('Enrolled', 'success'); }}>Enroll</button><button className="btn-primary" onClick={() => startQuiz(open.id)}><Play size={15} /> Take quiz</button></div>
        </Card>
      ) : (
        <>
          <div className="flex flex-wrap gap-2 mb-5">{['All courses', 'In progress', 'Completed'].map(t => <button key={t} onClick={() => setTab(t)} className={`badge !px-4 !py-2 !text-sm ${tab === t ? 'badge-info' : 'badge-gray'}`}>{t}</button>)}</div>
          {loading ? <Card><Spinner /></Card> : visible.length === 0 ? <Card><EmptyState title="No courses here yet" /></Card> : (
            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-5">
              {visible.map((c: any) => (
                <Card key={c.id} className="flex flex-col">
                  <div className="flex items-start justify-between"><span className="w-9 h-9 rounded-lg bg-primary-tint text-primary flex items-center justify-center"><BookOpen size={18} /></span><span className={`badge ${c.enrolled ? 'badge-info' : 'badge-gray'}`}>{c.enrolled ? 'In progress' : 'Not started'}</span></div>
                  <h3 className="font-semibold mt-4">{c.title}</h3><p className="text-sm text-muted mt-1 flex-1">{c.description}</p>
                  <div className="text-xs text-muted mt-4">{(c.modules || []).length} lessons · {c.points} points</div>
                  <div className="mt-3"><div className="flex justify-between text-[11px] font-semibold text-muted"><span>Course progress</span><span>{c.progress || 0}%</span></div><div className="h-1.5 bg-gray-100 rounded-full mt-1.5"><div className="h-full bg-primary rounded-full" style={{ width: `${c.progress || 0}%` }} /></div></div>
                  <button className="btn-outline mt-4 w-full" onClick={() => setOpen(c)}>View course</button>
                </Card>
              ))}
            </div>
          )}
          <Card className="mt-6 flex flex-wrap items-center gap-4"><Flag size={18} className="text-primary" /><div className="flex-1"><div className="font-semibold text-sm">Put your skills into practice</div><div className="text-xs text-muted mt-0.5">Try a capture-the-flag scenario about real-world safety habits.</div></div><button className="btn-outline" onClick={() => setCtf(true)}>Browse challenges</button></Card>
          {cert && <Card className="mt-6 border-primary/30"><div className="flex items-center gap-4"><Award size={28} className="text-primary" /><div><div className="font-semibold">Certificate of completion</div><div className="text-sm text-muted">Issued to {cert.recipient} · {cert.certificate_id}</div></div><Check size={20} className="text-risk-low ml-auto" /></div></Card>}
        </>
      )}
    </div>
  );
}
