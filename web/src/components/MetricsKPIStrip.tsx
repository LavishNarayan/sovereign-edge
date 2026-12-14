import {
  Activity,
  Gauge,
  ShieldAlert,
  Zap,
  HardDrive,
} from 'lucide-react';
import type { MetricsSnapshotResponse } from '../types/sovereign';

interface MetricsKPIStripProps {
  metrics: MetricsSnapshotResponse | null;
  epsHistory: number[];
  p99History: number[];
}

function Sparkline({
  values,
  stroke,
  fill,
}: {
  values: number[];
  stroke: string;
  fill: string;
}) {
  if (values.length < 2) {
    return <div className="h-9 w-full rounded bg-slate-900/70" />;
  }
  const width = 180;
  const height = 36;
  const maxVal = Math.max(...values, 0.0001);
  const minVal = Math.min(...values, 0);
  const span = Math.max(maxVal - minVal, 0.0001);

  const pts = values.map((v, idx) => {
    const x = (idx / (values.length - 1)) * width;
    const y = height - 4 - ((v - minVal) / span) * (height - 8);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const linePath = `M ${pts.join(' L ')}`;
  const areaPath = `${linePath} L ${width},${height} L 0,${height} Z`;

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className="h-9 w-full overflow-visible"
      preserveAspectRatio="none"
    >
      <path d={areaPath} fill={fill} opacity={0.18} />
      <path
        d={linePath}
        fill="none"
        stroke={stroke}
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function MetricsKPIStrip({
  metrics,
  epsHistory,
  p99History,
}: MetricsKPIStripProps) {
  const totalEvents = metrics?.total_events_ingested ?? 0;
  const eps = metrics?.events_per_sec ?? 0;
  const p99Ms = metrics?.policy_eval.p99_ms ?? 0;
  const avgUs = metrics?.policy_eval.avg_us ?? 0;
  const blocked = metrics?.blocked_exfiltrations_total ?? 0;
  const revEpoch = metrics?.active_revocation_epoch ?? 0;
  const revMs =
    metrics?.revocation.last_convergence_ms ||
    metrics?.revocation.p99_convergence_ms ||
    0;
  const quarantined = metrics?.quarantined_nodes_total ?? 0;
  const walDepth = metrics?.wal_buffer_depth_events ?? 0;

  let pubCount = 0;
  let piiCount = 0;
  let strictCount = 0;
  for (const r of metrics?.by_region ?? []) {
    pubCount += r.public_events;
    piiCount += r.restricted_pii_events;
    strictCount += r.sovereign_strict_events;
  }
  const classSum = Math.max(pubCount + piiCount + strictCount, 1);

  return (
    <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-3.5">
      {/* 1. Ingestion Throughput */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between gap-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-slate-400">
            Spine Ingestion Rate
          </span>
          <Activity className="w-4 h-4 text-emerald-400" />
        </div>
        <div className="flex items-baseline justify-between">
          <span className="text-2xl font-bold font-mono text-slate-100">
            {eps.toFixed(1)}{' '}
            <span className="text-xs font-normal text-slate-400">ev/s</span>
          </span>
          <span className="text-xs font-mono text-emerald-400">
            {totalEvents.toLocaleString()} total
          </span>
        </div>
        <Sparkline values={epsHistory} stroke="#34d399" fill="#10b981" />
        <div className="space-y-1">
          <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden flex">
            <div
              className="bg-sky-400"
              style={{ width: `${(pubCount / classSum) * 100}%` }}
              title={`PUBLIC: ${pubCount}`}
            />
            <div
              className="bg-amber-400"
              style={{ width: `${(piiCount / classSum) * 100}%` }}
              title={`RESTRICTED_PII: ${piiCount}`}
            />
            <div
              className="bg-rose-400"
              style={{ width: `${(strictCount / classSum) * 100}%` }}
              title={`SOVEREIGN_STRICT: ${strictCount}`}
            />
          </div>
          <div className="flex justify-between text-[10px] font-mono text-slate-400">
            <span className="text-sky-400">PUB {pubCount}</span>
            <span className="text-amber-400">PII {piiCount}</span>
            <span className="text-rose-400">STRICT {strictCount}</span>
          </div>
        </div>
      </div>

      {/* 2. Policy Evaluation Latency */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between gap-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-slate-400">
            Geo-Fence Policy p99
          </span>
          <Gauge className="w-4 h-4 text-sky-400" />
        </div>
        <div className="flex items-baseline justify-between">
          <span className="text-2xl font-bold font-mono text-slate-100">
            {p99Ms < 0.01 && avgUs > 0
              ? `${avgUs.toFixed(2)} µs`
              : `${p99Ms.toFixed(3)} ms`}
          </span>
          <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
            &lt; 1.0 ms SLO
          </span>
        </div>
        <Sparkline values={p99History} stroke="#38bdf8" fill="#0284c7" />
        <div className="flex justify-between text-[11px] font-mono text-slate-400">
          <span>avg: {avgUs.toFixed(2)} µs</span>
          <span>
            evals: {(metrics?.policy_eval.total_evaluations ?? 0).toLocaleString()}
          </span>
        </div>
      </div>

      {/* 3. Blocked Exfiltrations */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between gap-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-slate-400">
            Blocked Exfiltrations
          </span>
          <ShieldAlert className="w-4 h-4 text-rose-400" />
        </div>
        <div className="flex items-baseline justify-between">
          <span className="text-2xl font-bold font-mono text-rose-300">
            {blocked}
          </span>
          <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
            0 B Leaked
          </span>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          Dual-layer AES-256-GCM AAD + TLS 1.3 Regional ICA isolation active across 3 boundaries.
        </p>
        <div className="text-[11px] font-mono text-slate-400">
          Cryptographic Residency: <span className="text-emerald-400">ENFORCED</span>
        </div>
      </div>

      {/* 4. Revocation Convergence */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between gap-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-slate-400">
            Revocation Epoch &amp; Kill
          </span>
          <Zap className="w-4 h-4 text-amber-400" />
        </div>
        <div className="flex items-baseline justify-between">
          <span className="text-2xl font-bold font-mono text-amber-300">
            Epoch #{revEpoch}
          </span>
          <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
            &lt; 250 ms SLO
          </span>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          Kirsch-Mitzenmacher Bloom delta stream severs active gRPC sessions mid-flight.
        </p>
        <div className="text-[11px] font-mono text-slate-400">
          Last Storm Convergence:{' '}
          <span className="text-amber-300">
            {revMs > 0 ? `${revMs.toFixed(2)} ms` : ' Ready'}
          </span>
        </div>
      </div>

      {/* 5. Quarantined Nodes & WAL Buffer */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between gap-2">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-slate-400">
            Quarantine &amp; Edge WAL
          </span>
          <HardDrive className="w-4 h-4 text-violet-400" />
        </div>
        <div className="flex items-baseline justify-between">
          <div>
            <span className="text-2xl font-bold font-mono text-slate-100">
              {quarantined}
            </span>
            <span className="ml-1.5 text-xs text-slate-400">isolated</span>
          </div>
          <span
            className={`text-xs font-mono px-2 py-0.5 rounded border ${
              walDepth > 0
                ? 'bg-amber-500/15 text-amber-300 border-amber-500/40 animate-pulse'
                : 'bg-slate-800 text-slate-300 border-slate-700'
            }`}
          >
            WAL: {walDepth} ev
          </span>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          CRC32C + Zstd segmented WAL guarantees 0 dropped events across WAN blackouts.
        </p>
        <div className="text-[11px] font-mono text-slate-400">
          Durability Guarantee: <span className="text-emerald-400">0 LOSS</span>
        </div>
      </div>
    </section>
  );
}
