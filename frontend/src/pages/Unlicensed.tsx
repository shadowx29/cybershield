import React from 'react';
import { LockKeyhole } from 'lucide-react';
import { Logo } from '../components';

/**
 * Shown in place of the whole app when the backend reports that this copy is not licensed.
 * Real enforcement lives in the backend (LicenseFilter) — this screen just explains it.
 */
export default function Unlicensed({ reason }: { reason?: string }) {
  return (
    <div className="min-h-screen bg-page flex flex-col">
      <header className="glass-nav h-[68px] flex items-center px-6 md:px-12">
        <Logo />
      </header>
      <main className="flex-1 flex items-center justify-center px-6 py-16">
        <div className="max-w-[560px] text-center fade-up">
          <div className="w-16 h-16 mx-auto rounded-2xl bg-surface flex items-center justify-center mb-6">
            <LockKeyhole size={28} className="text-risk-high" strokeWidth={1.7} />
          </div>
          <div className="mono text-[11px] font-bold tracking-[0.14em] text-risk-high mb-4">LICENCE CHECK FAILED</div>
          <h1 className="text-[36px] sm:text-[46px] leading-[1.05] font-extrabold tracking-[-0.03em] text-ink">Unlicensed copy</h1>
          <p className="text-[15px] leading-relaxed text-muted mt-5">
            This copy of CyberShield AI is not licensed to run here, so the application has been locked.
            Use requires a valid licence key issued by the copyright owner for this machine.
          </p>
          {reason && (
            <div className="mt-6 inline-flex items-center gap-2 rounded-full bg-surface px-4 py-2 text-[12px] text-ink/80">
              <span className="w-1.5 h-1.5 rounded-full bg-risk-high" /> {reason}
            </div>
          )}
          <div className="mt-8 text-[12px] text-muted">© 2026 CyberShield AI · All rights reserved</div>
        </div>
      </main>
    </div>
  );
}
