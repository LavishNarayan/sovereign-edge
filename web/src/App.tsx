import { ShieldCheck, GlobeLock, Activity } from 'lucide-react';

const REGIONS = [
  { id: 'eu-central', regime: 'GDPR Sovereign Boundary', status: 'ISOLATED' },
  { id: 'in-west', regime: 'India DPDP Sovereign Boundary', status: 'ISOLATED' },
  { id: 'us-east', regime: 'US FedRAMP-Style Boundary', status: 'ISOLATED' },
] as const;

export default function App() {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-8">
      <header className="max-w-6xl mx-auto border-b border-slate-800 pb-6 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <ShieldCheck className="w-8 h-8 text-emerald-400" />
          <div>
            <h1 className="text-2xl font-bold tracking-tight">Sovereign Edge</h1>
            <p className="text-sm text-slate-400">
              Geo-Fenced Zero-Trust Control Plane &amp; Tamper-Evident Telemetry Spine
            </p>
          </div>
        </div>
        <span className="inline-flex items-center gap-2 rounded-full bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-400 ring-1 ring-emerald-500/30">
          <Activity className="w-3.5 h-3.5" />
          Phase 0 Baseline Ready (Full Live SSE War-Room in Phase 6)
        </span>
      </header>

      <main className="max-w-6xl mx-auto mt-8 grid grid-cols-1 md:grid-cols-3 gap-4">
        {REGIONS.map((r) => (
          <section
            key={r.id}
            className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 flex flex-col gap-2"
          >
            <div className="flex items-center justify-between">
              <span className="font-mono text-sm font-semibold text-sky-400">{r.id}</span>
              <GlobeLock className="w-4 h-4 text-emerald-400" />
            </div>
            <p className="text-xs text-slate-400">{r.regime}</p>
            <div className="mt-2 text-xs font-mono text-emerald-300">Status: {r.status}</div>
          </section>
        ))}
      </main>
    </div>
  );
}
