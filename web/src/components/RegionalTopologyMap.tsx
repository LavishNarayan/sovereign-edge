import {
  GlobeLock,
  Lock,
  AlertOctagon,
  WifiOff,
  CheckCircle2,
  KeyRound,
  Database,
} from 'lucide-react';
import type { EdgeNode, RegionTopology } from '../types/sovereign';

interface RegionalTopologyMapProps {
  regions: RegionTopology[];
  nowMs: number;
}

function NodeRow({ node, nowMs }: { node: EdgeNode; nowMs: number }) {
  const isQuarantined = node.trust_state === 'QUARANTINED';
  const isRevoked = node.trust_state === 'REVOKED';
  const isActive = node.trust_state === 'ACTIVE';

  const totalMs = Math.max(
    node.cert_ttl_total_ms ||
      node.cert_expires_at_unix_ms - node.cert_issued_at_unix_ms,
    1000,
  );
  const remainingMs = Math.max(0, node.cert_expires_at_unix_ms - nowMs);
  const pctRemaining = isActive
    ? Math.max(0, Math.min(100, (remainingMs / totalMs) * 100))
    : 0;
  const remainingSec = Math.ceil(remainingMs / 1000);
  const nearRotation = isActive && pctRemaining <= 32; // rotates at 70% elapsed (30% remaining)

  return (
    <div
      className={`rounded-lg border p-2.5 transition-colors ${
        isQuarantined
          ? 'border-rose-500/50 bg-rose-950/30'
          : isRevoked
            ? 'border-amber-500/40 bg-amber-950/20 opacity-85'
            : 'border-slate-800 bg-slate-950/70'
      }`}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          {isQuarantined ? (
            <AlertOctagon className="w-3.5 h-3.5 text-rose-400 shrink-0" />
          ) : isRevoked ? (
            <AlertOctagon className="w-3.5 h-3.5 text-amber-400 shrink-0" />
          ) : (
            <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          )}
          <span className="font-mono text-xs font-semibold text-slate-100 truncate">
            {node.node_id}
          </span>
        </div>

        {isQuarantined ? (
          <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase bg-rose-500/20 text-rose-300 border border-rose-500/40">
            QUARANTINED
          </span>
        ) : isRevoked ? (
          <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase bg-amber-500/20 text-amber-300 border border-amber-500/40">
            REVOKED
          </span>
        ) : (
          <span className="text-[11px] font-mono text-slate-300">
            TTL{' '}
            <span
              className={
                nearRotation ? 'text-amber-300 font-semibold' : 'text-emerald-300'
              }
            >
              {remainingSec}s
            </span>
          </span>
        )}
      </div>

      <div className="mt-1 text-[10px] font-mono text-slate-500 truncate" title={node.spiffe_id}>
        {node.spiffe_id}
      </div>

      {isActive ? (
        <div className="mt-2 space-y-1">
          <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                nearRotation ? 'bg-amber-400' : 'bg-emerald-400'
              }`}
              style={{ width: `${pctRemaining.toFixed(1)}%` }}
            />
          </div>
          <div className="flex items-center justify-between text-[10px] font-mono text-slate-500">
            <span>serial: {node.cert_serial_hex.slice(0, 12)}…</span>
            <span>{nearRotation ? 'Rotating @ 70% TTL' : 'ECDSA P-256 mTLS'}</span>
          </div>
        </div>
      ) : (
        <div className="mt-1.5 text-[10px] font-mono text-rose-300/90 truncate">
          {node.quarantine_reason ||
            `Severed serial ${node.cert_serial_hex.slice(0, 12)}…`}
        </div>
      )}
    </div>
  );
}

export function RegionalTopologyMap({ regions, nowMs }: RegionalTopologyMapProps) {
  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Sovereign Jurisdiction Topology &amp; Workload mTLS Trust Map
          </h2>
          <p className="text-xs text-slate-400">
            Region-scoped ECDSA P-256 Intermediate CAs · Zero cross-account NATS exports · Isolated Regional KMS KEKs
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {regions.map((reg) => {
          const isPartitioned = reg.partition_active || !reg.gateway_healthy;
          // Prioritize active + quarantined nodes first, cap display list cleanly while showing total counts
          const sortedNodes = [...reg.nodes].sort((a, b) => {
            const rank = (s: string) =>
              s === 'QUARANTINED' ? 0 : s === 'ACTIVE' ? 1 : 2;
            return rank(a.trust_state) - rank(b.trust_state);
          });
          const visibleNodes = sortedNodes.slice(0, 6);

          return (
            <article
              key={reg.region}
              className={`rounded-xl border p-4 flex flex-col gap-3.5 transition-all ${
                isPartitioned
                  ? 'border-amber-500/60 bg-amber-950/15 shadow-lg shadow-amber-950/20'
                  : 'border-slate-800 bg-slate-900/60'
              }`}
            >
              {/* Region Header */}
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <GlobeLock className="w-4 h-4 text-sky-400" />
                    <h3 className="font-mono text-base font-bold text-sky-300">
                      {reg.region}
                    </h3>
                  </div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    {reg.compliance_regime}
                  </p>
                </div>

                {isPartitioned ? (
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-amber-500/20 text-amber-300 border border-amber-500/40 animate-pulse">
                    <WifiOff className="w-3.5 h-3.5" />
                    WAN BLACKOUT
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    TLS 1.3 READY
                  </span>
                )}
              </div>

              {/* Cryptographic Isolation Badges */}
              <div className="flex flex-wrap gap-1.5 text-[11px] font-mono">
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                  <Database className="w-3 h-3 text-emerald-400" />
                  NATS: {reg.nats_account}
                </span>
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                  <KeyRound className="w-3 h-3 text-violet-400" />
                  {reg.active_kek_id}
                </span>
              </div>

              {/* Regional Counters */}
              <div className="grid grid-cols-3 gap-2 rounded-lg bg-slate-950/80 border border-slate-800/80 p-2.5 text-center font-mono">
                <div>
                  <div className="text-[10px] uppercase text-slate-500">Ingested</div>
                  <div className="text-sm font-bold text-slate-100">
                    {reg.ingested_events.toLocaleString()}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-slate-500">Blocked</div>
                  <div className="text-sm font-bold text-rose-300">
                    {reg.blocked_exfiltrations}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-slate-500">WAL Spool</div>
                  <div
                    className={`text-sm font-bold ${
                      reg.wal_buffered_events > 0
                        ? 'text-amber-300'
                        : 'text-emerald-300'
                    }`}
                  >
                    {reg.wal_buffered_events}
                  </div>
                </div>
              </div>

              {/* Fleet Node Summary Bar */}
              <div className="flex items-center justify-between text-xs font-mono text-slate-400">
                <span>
                  Workloads:{' '}
                  <strong className="text-emerald-300">{reg.active_nodes}</strong>{' '}
                  active
                </span>
                <div className="flex items-center gap-2">
                  {reg.quarantined_nodes > 0 && (
                    <span className="text-rose-400 font-semibold">
                      {reg.quarantined_nodes} quarantined
                    </span>
                  )}
                  {reg.revoked_nodes > 0 && (
                    <span className="text-amber-400">
                      {reg.revoked_nodes} revoked
                    </span>
                  )}
                </div>
              </div>

              {/* Live Edge Nodes with Ticking Certificate TTL Bars */}
              <div className="space-y-2 max-h-[300px] overflow-y-auto pr-0.5">
                {visibleNodes.map((node) => (
                  <NodeRow key={node.node_id} node={node} nowMs={nowMs} />
                ))}
                {sortedNodes.length > visibleNodes.length && (
                  <div className="text-center text-[11px] font-mono text-slate-500 py-1">
                    + {sortedNodes.length - visibleNodes.length} historical storm/revoked identities
                  </div>
                )}
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
}
