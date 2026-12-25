import React, { Suspense, lazy } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight, ShieldCheck, LockKeyhole, BookOpen, MessageSquareWarning, Globe2,
  Smartphone, QrCode, CreditCard, ShieldAlert, Radar, Network, FileSearch,
  Sparkles, AudioLines, FileText, BookMarked, Flag, LayoutGrid, ChevronRight,
} from 'lucide-react';
import { Logo } from '../components';

// three.js is heavy — load the 3D scene as its own chunk so first paint stays fast.
const ThreeCameras = lazy(() => import('../components/ThreeCameras'));

const features = [
  { icon: MessageSquareWarning, title: 'Fraud analyzer', text: 'Check messages for deception and pressure tactics.' },
  { icon: Globe2, title: 'URL scanner', text: 'Inspect a link before trusting its destination.' },
  { icon: Smartphone, title: 'APK scanner', text: 'Review the safety signals in Android apps.' },
  { icon: QrCode, title: 'QR scanner', text: 'See where a QR code leads before opening it.' },
  { icon: CreditCard, title: 'Payment protection', text: 'Review unfamiliar payment or UPI requests.' },
  { icon: ShieldAlert, title: 'Digital arrest', text: 'Recognize impersonation and get emergency help.' },
  { icon: Radar, title: 'Threat intelligence', text: 'Look up reputation for domains, IPs, or hashes.' },
  { icon: Network, title: 'Network monitor', text: 'Review connections and suspicious activity.' },
  { icon: FileSearch, title: 'Digital forensics', text: 'Organize file metadata and evidence timelines.' },
  { icon: Sparkles, title: 'AI screenshot analysis', text: 'Turn a suspicious screenshot into a readable verdict.' },
  { icon: AudioLines, title: 'AI voice analysis', text: 'Identify suspicious patterns in uploaded audio.' },
  { icon: FileText, title: 'Incident reporting', text: 'Capture evidence and export an incident report.' },
  { icon: BookMarked, title: 'Learning centre', text: 'Learn to recognize scams at your own pace.' },
  { icon: Flag, title: 'Capture the flag', text: 'Practice safe decision-making in training scenarios.' },
  { icon: LayoutGrid, title: 'SOC console', text: 'Review alerts and manage workspace access.' },
];

export default function Landing() {
  return (
    <div className="min-h-screen bg-page">
      <header className="h-[68px] flex items-center px-6 md:px-12 sticky top-0 bg-surface/95 z-30 backdrop-blur">
        <Logo />
        <nav className="hidden md:flex items-center gap-8 absolute left-1/2 -translate-x-1/2 text-[13px] font-medium text-muted">
          <a href="#platform" className="hover:text-ink">Platform</a>
          <a href="#features" className="hover:text-ink">Features</a>
          <a href="#cameras" className="hover:text-ink">3D Demo</a>
          <a href="#learn" className="hover:text-ink">Learn</a>
        </nav>
        <div className="ml-auto flex items-center gap-4">
          <Link to="/login" className="text-[13px] font-semibold text-primary">Sign in</Link>
          <Link to="/register" className="btn-primary !h-9 !px-4">Get started <ArrowRight size={15} /></Link>
        </div>
      </header>

      <section className="bg-gradient-to-b from-[#0F2739] to-[#04131D] px-6 md:px-12 pt-16 pb-14">
        <div className="max-w-[1240px] mx-auto grid lg:grid-cols-2 gap-12 items-center">
          <div>
            <div className="text-[11px] font-bold tracking-[0.14em] text-primary flex items-center gap-2 mb-5">
              <span className="w-2 h-2 bg-primary rotate-45" /> THE PERSONAL CYBER DEFENSE PLATFORM
            </div>
            <h1 className="text-[46px] md:text-[56px] leading-[1.06] font-extrabold tracking-tight text-ink">
              AI-powered cyber threat protection
            </h1>
            <p className="text-[16px] leading-relaxed text-muted mt-6 max-w-[520px]">
              Check suspicious messages, links, and files before you act. Get a clear verdict,
              the evidence behind it, and practical next steps.
            </p>
            <div className="flex flex-wrap gap-3 mt-8">
              <Link to="/register" className="btn-primary !h-11 !px-5">Start scanning <ArrowRight size={16} /></Link>
              <a href="#features" className="btn-outline !h-11 !px-5">Explore features</a>
            </div>
            <div className="text-[10px] font-bold tracking-[0.14em] text-muted mt-8 flex gap-3">
              <span>PRIVATE BY DESIGN</span><span className="text-gray-300">/</span><span>BUILT FOR EVERYDAY SAFETY</span>
            </div>
          </div>
          <div className="card !p-0 overflow-hidden shadow-lg">
            <div className="px-5 py-4 flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold"><ShieldCheck size={18} className="text-primary" /> Live protection preview</div>
              <span className="badge-low">● Example scan</span>
            </div>
            <div className="p-5 space-y-4">
              <div className="flex items-center gap-3 bg-gray-50 rounded-lg px-4 py-3">
                <Globe2 size={18} className="text-primary" />
                <span className="mono text-sm flex-1">secure-refund.example</span>
                <span className="badge-info">URL</span>
              </div>
              <div className="flex gap-5 items-center">
                <div className="w-24 h-24 rounded-xl bg-risk-highbg flex flex-col items-center justify-center shrink-0">
                  <span className="text-3xl font-bold text-risk-high">86</span>
                  <span className="text-[10px] font-semibold text-risk-high mt-1">RISK / 100</span>
                </div>
                <div>
                  <div className="font-semibold text-ink">High risk detected</div>
                  <div className="text-sm text-muted mt-2 flex items-start gap-2">⚠ Lookalike domain</div>
                  <div className="text-sm text-muted mt-1 flex items-start gap-2">⚠ Urgent request for payment</div>
                </div>
              </div>
              <div className="bg-primary-tint text-primary rounded-lg px-4 py-3 text-sm font-medium flex items-center gap-2">
                <ShieldCheck size={16} /> Do not enter payment or account details.
              </div>
            </div>
          </div>
        </div>
      </section>

      <section id="cameras" className="px-6 md:px-12 py-12">
        <div className="max-w-[1240px] mx-auto">
          <div className="flex flex-wrap items-end justify-between gap-4 mb-5">
            <div>
              <div className="text-[11px] font-bold tracking-[0.14em] text-primary mb-2">LIVE 3D PREVIEW</div>
              <h2 className="text-[26px] md:text-[30px] font-bold tracking-tight">See your defenses from every angle</h2>
              <p className="text-sm text-muted mt-2 max-w-[600px]">
                A live three.js field rendered by two cameras at once — orthographic on the left,
                perspective overview on the right. Press <span className="mono text-ink">O</span> or{' '}
                <span className="mono text-ink">P</span>, or use the toggle, to switch the active camera.
              </p>
            </div>
            <span className="badge-info">Interactive · WebGL</span>
          </div>
          <Suspense fallback={<div className="w-full h-[320px] sm:h-[420px] lg:h-[500px] rounded-xl bg-[#04131D] shadow-card" />}>
            <ThreeCameras />
          </Suspense>
        </div>
      </section>

      <section className="px-6 md:px-12 py-6">
        <div className="max-w-[1240px] mx-auto grid md:grid-cols-3 gap-8 text-sm font-semibold">
          <div className="flex items-center gap-3"><ShieldCheck size={19} className="text-primary" /> Understand every verdict</div>
          <div className="flex items-center gap-3"><LockKeyhole size={19} className="text-primary" /> Check without clicking</div>
          <div className="flex items-center gap-3"><BookOpen size={19} className="text-primary" /> Build safer habits</div>
        </div>
      </section>

      <section id="features" className="px-6 md:px-12 py-14 max-w-[1300px] mx-auto">
        <div className="flex items-end justify-between mb-8">
          <div>
            <div className="text-[11px] font-bold tracking-[0.14em] text-primary mb-2">01 / THE PLATFORM</div>
            <h2 className="text-[30px] font-bold tracking-tight">Tools for spotting and responding to online threats</h2>
          </div>
          <p className="text-sm text-muted max-w-[280px] hidden lg:block">One workspace to scan, investigate, report, and learn.</p>
        </div>
        <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
          {features.map(({ icon: Icon, title, text }) => (
            <div key={title} className="card !p-5 flex gap-4 transition-colors">
              <div className="w-9 h-9 rounded-lg bg-primary-tint text-primary flex items-center justify-center shrink-0"><Icon size={18} /></div>
              <div><div className="font-semibold text-sm">{title}</div><p className="text-[13px] text-muted mt-1 leading-snug">{text}</p></div>
            </div>
          ))}
        </div>
      </section>

      <section id="learn" className="bg-[#0F2739] px-6 md:px-12 py-8">
        <div className="max-w-[1240px] mx-auto flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-lg font-bold">Not sure whether a link or message is safe?</h3>
            <p className="text-sm text-muted mt-1">Scan it for free before you click, reply, or pay.</p>
          </div>
          <Link to="/register" className="btn-primary !h-11 !px-5">Open CyberShield AI <ArrowRight size={16} /></Link>
        </div>
      </section>
      <footer className="px-6 md:px-12 py-7 flex flex-wrap items-center gap-6 text-[13px] text-muted">
        <Logo />
        <div className="ml-auto flex gap-6"><a href="#">Privacy</a><a href="#">Terms</a><a href="#">Contact</a><span>© 2026 CyberShield AI</span></div>
      </footer>
    </div>
  );
}
