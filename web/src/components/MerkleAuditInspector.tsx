import { useState } from 'react';
import {
  GitCommitHorizontal,
  ShieldCheck,
  SearchCode,
  X,
  CheckCircle2,
  Loader2,
  Hash,
} from 'lucide-react';
import { fetchInclusionProof } from '../api/client';
import type {
  AuditInclusionProofResponse,
  AuditLeaf,
  STHSummaryInfo,
} from '../types/sovereign';

interface MerkleAuditInspectorProps {
  sth: STHSummaryInfo | null;
  entries: AuditLeaf[];
}

export function MerkleAuditInspector({
  sth,
  entries,
}: MerkleAuditInspectorProps) {
  const [selectedProof, setSelectedProof] =
    useState<AuditInclusionProofResponse | null>(null);
  const [loadingLeaf, setLoadingLeaf] = useState<number | null>(null);
  const [proofError, setProofError] = useState<string | null>(null);

  async function inspectLeaf(leafIndex: number) {
    setLoadingLeaf(leafIndex);
    setProofError(null);
    try {
      const proof = await fetchInclusionProof(leafIndex);
      setSelectedProof(proof);
    } catch (err) {
      setProofError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingLeaf(null);
    }
  }

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
      {/* Header & Signed Tree Head Summary */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <GitCommitHorizontal className="w-5 h-5 text-amber-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-100">
              RFC 6962 SHA-256 Merkle Transparency Audit Ledger
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Domain-separated hashing (<code className="text-amber-300">0x00</code> leaf /{' '}
            <code className="text-amber-300">0x01</code> interior) · Ed25519 Signed Tree Heads · Click any leaf to verify its O(log N) inclusion proof
          </p>
        </div>

        {sth && (
          <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2.5 font-mono text-xs space-y-1 max-w-full">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-400">STH Tree Size:</span>
              <span className="text-amber-300 font-bold">{sth.tree_size}</span>
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 text-[10px]">
                <ShieldCheck className="w-3 h-3" />
                {sth.signature_valid ? 'ED25519 STH VALID' : 'INVALID STH'}
              </span>
            </div>
            <div className="text-[11px] text-slate-400 break-all">
              root: <span className="text-slate-200">{sth.root_hash_hex}</span>
            </div>
          </div>
        )}
      </div>

      {proofError && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs font-mono text-rose-300">
          Inclusion proof error: {proofError}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Audit Leaves Table */}
        <div
          className={
            selectedProof ? 'xl:col-span-7 overflow-x-auto' : 'xl:col-span-12 overflow-x-auto'
          }
        >
          <div className="max-h-[340px] overflow-y-auto rounded-lg border border-slate-800">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead className="sticky top-0 bg-slate-950 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-3">Leaf #</th>
                  <th className="py-2.5 px-3">Event Type</th>
                  <th className="py-2.5 px-3">Region</th>
                  <th className="py-2.5 px-3">Subject / Decision</th>
                  <th className="py-2.5 px-3 text-right">RFC 6962 Proof</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 bg-slate-950/40">
                {entries.map((e) => {
                  const isBlocked =
                    e.event_type.includes('BLOCKED') ||
                    e.event_type.includes('QUARANTINED') ||
                    e.event_type.includes('REVOKED');
                  const isSelected = selectedProof?.leaf_index === e.leaf_index;

                  return (
                    <tr
                      key={e.leaf_index}
                      className={`hover:bg-slate-800/40 transition-colors ${
                        isSelected ? 'bg-amber-500/10' : ''
                      }`}
                    >
                      <td className="py-2 px-3 text-amber-300 font-semibold">
                        #{e.leaf_index}
                      </td>
                      <td className="py-2 px-3">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] border ${
                            isBlocked
                              ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                              : 'bg-sky-500/10 text-sky-300 border-sky-500/25'
                          }`}
                        >
                          {e.event_type}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-slate-300">
                        {e.source_region || 'global'}
                        {e.target_region && e.target_region !== e.source_region
                          ? ` → ${e.target_region}`
                          : ''}
                      </td>
                      <td className="py-2 px-3 text-slate-300 max-w-[260px] truncate">
                        {e.subject_node_id ? `${e.subject_node_id} · ` : ''}
                        <span className="text-slate-400">{e.decision}</span>
                      </td>
                      <td className="py-2 px-3 text-right">
                        <button
                          type="button"
                          onClick={() => inspectLeaf(e.leaf_index)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 text-[11px] cursor-pointer"
                        >
                          {loadingLeaf === e.leaf_index ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <SearchCode className="w-3 h-3" />
                          )}
                          Inspect Proof
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Interactive Inclusion Proof Drawer */}
        {selectedProof && (
          <aside className="xl:col-span-5 rounded-xl border border-amber-500/40 bg-slate-950 p-4 space-y-3 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
              <div className="flex items-center gap-2">
                <Hash className="w-4 h-4 text-amber-400" />
                <span className="font-bold text-slate-100">
                  Inclusion Proof · Leaf #{selectedProof.leaf_index} /{' '}
                  {selectedProof.tree_size}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setSelectedProof(null)}
                className="p-1 rounded hover:bg-slate-800 text-slate-400 cursor-pointer"
                aria-label="Close proof drawer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex items-center justify-between rounded-lg bg-emerald-500/10 border border-emerald-500/30 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-bold text-emerald-300">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                {selectedProof.verified
                  ? 'RFC 6962 MERKLE PATH & STH VERIFIED'
                  : 'PROOF VERIFICATION FAILED'}
              </span>
              <span className="text-[10px] text-emerald-400">
                {selectedProof.audit_path_hex.length} sibling hashes
              </span>
            </div>

            <div className="space-y-1">
              <div className="text-[10px] uppercase text-slate-500">
                Leaf Hash — SHA-256(0x00 || canonical_entry)
              </div>
              <div className="p-2 rounded bg-slate-900 border border-slate-800 text-[11px] text-amber-200 break-all">
                {selectedProof.leaf_hash_hex}
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-[10px] uppercase text-slate-500">
                Sibling Audit Path — PATH({selectedProof.leaf_index}, D_
                {selectedProof.tree_size})
              </div>
              {selectedProof.audit_path_hex.length === 0 ? (
                <div className="p-2 rounded bg-slate-900 border border-slate-800 text-[11px] text-slate-400">
                  Single-leaf tree (leaf hash == root hash)
                </div>
              ) : (
                <div className="space-y-1 max-h-[140px] overflow-y-auto pr-1">
                  {selectedProof.audit_path_hex.map((h, i) => (
                    <div
                      key={`${i}-${h}`}
                      className="p-1.5 rounded bg-slate-900/90 border border-slate-800 text-[11px] flex items-start gap-2"
                    >
                      <span className="text-sky-400 shrink-0">L{i}:</span>
                      <span className="text-slate-300 break-all">{h}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-1">
              <div className="text-[10px] uppercase text-slate-500">
                Expected STH Root Hash (Ed25519 Signed)
              </div>
              <div className="p-2 rounded bg-slate-900 border border-slate-800 text-[11px] text-emerald-300 break-all">
                {selectedProof.root_hash_hex}
              </div>
            </div>

            <div className="text-[11px] text-slate-400 pt-1 border-t border-slate-800">
              details: <span className="text-slate-200">{selectedProof.entry.details}</span>
            </div>
          </aside>
        )}
      </div>
    </section>
  );
}
