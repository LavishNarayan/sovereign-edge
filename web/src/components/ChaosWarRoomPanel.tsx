import { useState } from 'react';
import {
  Flame,
  ShieldBan,
  Zap,
  WifiOff,
  FileWarning,
  CheckCircle2,
  Loader2,
  Terminal,
} from 'lucide-react';
import {
  triggerExfiltrationChaos,
  triggerPartitionChaos,
  triggerRevokeStormChaos,
  triggerTamperAuditChaos,
} from '../api/client';
import type {
  ChaosActionResponse,
  SecurityAlertPayload,
} from '../types/sovereign';

interface ChaosWarRoomPanelProps {
  alerts: SecurityAlertPayload[];
  lastVerdict: ChaosActionResponse | null;
  onChaosCompleted: (res: ChaosActionResponse) => void;
}

type ChaosKey = 'exfiltrate' | 'revoke-storm' | 'partition' | 'tamper-audit';

export function ChaosWarRoomPanel({
  alerts,
  lastVerdict,
  onChaosCompleted,
}: ChaosWarRoomPanelProps) {
  const [runningKey, setRunningKey] = useState<ChaosKey | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function executeChaos(
    key: ChaosKey,
    fn: () => Promise<ChaosActionResponse>,
  ) {
    if (runningKey) return;
    setRunningKey(key);
    setErrorMsg(null);
    try {
      const res = await fn();
      onChaosCompleted(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningKey(null);
    }
  }

  return (
    <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      {/* Left: Interactive Red-Team Chaos Triggers */}
      <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-lg bg-rose-500/15 ring-1 ring-rose-500/30">
              <Flame className="w-4 h-4 text-rose-400" />
            </div>
            <div>
              <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-100">
                Interactive Red-Team Chaos &amp; Adversarial Triggers
              </h2>
              <p className="text-xs text-slate-400">
                Executes live TLS 1.3 mTLS attacks, Raft revocation waves, WAN blackouts, and bbolt bit-flips
              </p>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {/* Scenario 1: EU -> US Exfiltration */}
          <button
            type="button"
            disabled={runningKey !== null}
            onClick={() => executeChaos('exfiltrate', triggerExfiltrationChaos)}
            className="text-left rounded-xl border border-rose-500/30 bg-rose-950/20 hover:bg-rose-950/40 disabled:opacity-50 p-3.5 transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 font-mono text-xs font-bold text-rose-300">
                <ShieldBan className="w-4 h-4 text-rose-400" />
                EU → US Exfiltration
              </span>
              {runningKey === 'exfiltrate' && (
                <Loader2 className="w-4 h-4 text-rose-400 animate-spin" />
              )}
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              Attests a rogue EU node &amp; streams <code className="text-rose-300">SOVEREIGN_STRICT</code> IBAN payload toward <code className="text-sky-300">us-east</code>.
            </p>
          </button>

          {/* Scenario 2: Revocation Storm */}
          <button
            type="button"
            disabled={runningKey !== null}
            onClick={() =>
              executeChaos('revoke-storm', () => triggerRevokeStormChaos(12))
            }
            className="text-left rounded-xl border border-amber-500/30 bg-amber-950/20 hover:bg-amber-950/40 disabled:opacity-50 p-3.5 transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 font-mono text-xs font-bold text-amber-300">
                <Zap className="w-4 h-4 text-amber-400" />
                Revocation Storm
              </span>
              {runningKey === 'revoke-storm' && (
                <Loader2 className="w-4 h-4 text-amber-400 animate-spin" />
              )}
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              Commits atomic multi-region Raft <code className="text-amber-300">BatchRevoke</code> &amp; severs live TLS 1.3 streams (&lt; 250 ms).
            </p>
          </button>

          {/* Scenario 3: Regional WAN Partition */}
          <button
            type="button"
            disabled={runningKey !== null}
            onClick={() =>
              executeChaos('partition', () => triggerPartitionChaos('in-west'))
            }
            className="text-left rounded-xl border border-sky-500/30 bg-sky-950/20 hover:bg-sky-950/40 disabled:opacity-50 p-3.5 transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 font-mono text-xs font-bold text-sky-300">
                <WifiOff className="w-4 h-4 text-sky-400" />
                Regional Partition
              </span>
              {runningKey === 'partition' && (
                <Loader2 className="w-4 h-4 text-sky-400 animate-spin" />
              )}
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              Drops <code className="text-sky-300">in-west</code> gateway, buffers 48 events to WAL, heals TLS 1.3 &amp; proves 0 drops.
            </p>
          </button>

          {/* Scenario 4: Single-Bit Merkle Audit Tamper */}
          <button
            type="button"
            disabled={runningKey !== null}
            onClick={() =>
              executeChaos('tamper-audit', triggerTamperAuditChaos)
            }
            className="text-left rounded-xl border border-violet-500/30 bg-violet-950/20 hover:bg-violet-950/40 disabled:opacity-50 p-3.5 transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 font-mono text-xs font-bold text-violet-300">
                <FileWarning className="w-4 h-4 text-violet-400" />
                Single-Bit Audit Tamper
              </span>
              {runningKey === 'tamper-audit' && (
                <Loader2 className="w-4 h-4 text-violet-400 animate-spin" />
              )}
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              Snapshots bbolt ledger, flips 1 bit on disk &amp; runs RFC 6962 verifier to isolate exact leaf index.
            </p>
          </button>
        </div>

        {errorMsg && (
          <div className="rounded-lg border border-rose-500/50 bg-rose-950/40 px-3.5 py-2.5 text-xs font-mono text-rose-200">
            Chaos execution error: {errorMsg}
          </div>
        )}

        {/* Live Cryptographic Defense Verdict Card */}
        {lastVerdict ? (
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-3.5 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-mono font-bold text-emerald-300">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                DEFENSE VERIFIED: {lastVerdict.verdict}
              </span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-950 text-emerald-300 border border-emerald-500/30">
                {lastVerdict.latency_ms.toFixed(2)} ms
              </span>
            </div>
            <p className="text-xs text-slate-200 leading-relaxed">
              {lastVerdict.summary}
            </p>
            <div className="flex flex-wrap gap-3 text-[11px] font-mono text-slate-400 pt-1 border-t border-emerald-500/20">
              <span>scenario: {lastVerdict.scenario_id}</span>
              {lastVerdict.tampered_leaf_index >= 0 && (
                <span className="text-violet-300 font-semibold">
                  pinpointed_leaf: #{lastVerdict.tampered_leaf_index}
                </span>
              )}
              {lastVerdict.matched_rule_id && (
                <span className="text-rose-300">
                  rule: {lastVerdict.matched_rule_id}
                </span>
              )}
              <span>
                STH #{lastVerdict.latest_sth.tree_size} (
                {lastVerdict.latest_sth.root_hash_hex.slice(0, 12)}…)
              </span>
            </div>
          </div>
        ) : (
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 text-xs font-mono text-slate-400">
            Select any Red-Team chaos scenario above to execute a live cryptographic enforcement test against the running Go cluster.
          </div>
        )}
      </div>

      {/* Right: Real-Time SSE Security Event Feed */}
      <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-100">
              Live Security &amp; SSE Defense Feed
            </h2>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            {alerts.length} events
          </span>
        </div>

        <div className="flex-1 min-h-[240px] max-h-[340px] overflow-y-auto space-y-2 pr-1">
          {alerts.length === 0 ? (
            <div className="h-full flex items-center justify-center text-xs font-mono text-slate-500 border border-dashed border-slate-800 rounded-lg p-6 text-center">
              Monitoring SSE stream (/api/v1/events/stream). Zero active violations; fire a Red-Team trigger to observe real-time defense telemetry.
            </div>
          ) : (
            alerts.map((a) => {
              const badgeStyle =
                a.severity === 'CRITICAL'
                  ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                  : a.severity === 'HIGH'
                    ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                    : 'bg-sky-500/20 text-sky-300 border-sky-500/40';

              return (
                <div
                  key={a.alert_id}
                  className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-bold border ${badgeStyle}`}
                    >
                      {a.severity} · {a.category}
                    </span>
                    <span className="text-[10px] font-mono text-slate-500">
                      {new Date(a.timestamp_unix_ms).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {a.summary}
                  </p>
                </div>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
}
