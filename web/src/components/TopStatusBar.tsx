import {
  ShieldCheck,
  Radio,
  Server,
  FileKey2,
  GitCommitHorizontal,
} from 'lucide-react';
import type { SSEConnectionState, TopologyResponse } from '../types/sovereign';

interface TopStatusBarProps {
  sseState: SSEConnectionState;
  topology: TopologyResponse | null;
}

export function TopStatusBar({ sseState, topology }: TopStatusBarProps) {
  const isLive = sseState === 'LIVE';
  const leader = topology?.raft.leader_id || 'electing...';
  const term = topology?.raft.term ?? 0;
  const peerCount = topology?.raft.peers.length ?? 0;
  const healthyPeers = topology?.raft.peers.filter((p) => p.healthy).length ?? 0;
  const policyVer = topology?.policy.active_version ?? 0;
  const treeSize = topology?.merkle_sth.tree_size ?? 0;
  const rootShort = topology?.merkle_sth.root_hash_hex
    ? `${topology.merkle_sth.root_hash_hex.slice(0, 10)}…${topology.merkle_sth.root_hash_hex.slice(-6)}`
    : 'e3b0c44298…';

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-md">
      <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-emerald-500/10 ring-1 ring-emerald-500/30">
            <ShieldCheck className="w-6 h-6 text-emerald-400" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-lg font-bold tracking-tight text-slate-100">
                SOVEREIGN EDGE
              </h1>
              <span className="text-[11px] font-mono uppercase tracking-wider px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                NOC / Red-Team War-Room
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Geo-Fenced Zero-Trust Control Plane · TLS 1.3 mTLS · RFC 6962 Transparency Spine
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-xs font-mono">
          {/* Live SSE Connection Pill */}
          <span
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-full border ${
              isLive
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
            }`}
          >
            <span className="relative flex h-2 w-2">
              <span
                className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                  isLive ? 'bg-emerald-400' : 'bg-amber-400'
                }`}
              />
              <span
                className={`relative inline-flex rounded-full h-2 w-2 ${
                  isLive ? 'bg-emerald-400' : 'bg-amber-400'
                }`}
              />
            </span>
            <Radio className="w-3.5 h-3.5" />
            SSE: {sseState}
          </span>

          {/* Raft Consensus Leader & Term */}
          <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-200">
            <Server className="w-3.5 h-3.5 text-sky-400" />
            <span className="text-slate-400">Raft:</span>
            <span className="text-sky-300 font-semibold">{leader}</span>
            <span className="text-slate-500">·</span>
            <span>T{term}</span>
            <span className="text-emerald-400">
              ({healthyPeers}/{peerCount})
            </span>
          </span>

          {/* Signed Policy Version */}
          <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-200">
            <FileKey2 className="w-3.5 h-3.5 text-violet-400" />
            <span className="text-slate-400">Policy:</span>
            <span className="text-violet-300 font-semibold">v{policyVer}</span>
            <span className="text-[10px] text-emerald-400">Ed25519</span>
          </span>

          {/* Merkle Tree Size & STH Preview */}
          <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-200">
            <GitCommitHorizontal className="w-3.5 h-3.5 text-amber-400" />
            <span className="text-slate-400">Merkle:</span>
            <span className="text-amber-300 font-semibold">{treeSize} leaves</span>
            <span className="text-slate-500 hidden md:inline">({rootShort})</span>
          </span>
        </div>
      </div>
    </header>
  );
}
