import { useCallback, useEffect, useState } from 'react';
import {
  connectWarRoomSSE,
  fetchAuditSTH,
  fetchMetricsSnapshot,
  fetchTopology,
} from './api/client';
import { ChaosWarRoomPanel } from './components/ChaosWarRoomPanel';
import { MerkleAuditInspector } from './components/MerkleAuditInspector';
import { MetricsKPIStrip } from './components/MetricsKPIStrip';
import { RegionalTopologyMap } from './components/RegionalTopologyMap';
import { TopStatusBar } from './components/TopStatusBar';
import type {
  AuditLeaf,
  ChaosActionResponse,
  MetricsSnapshotResponse,
  SSEConnectionState,
  STHSummaryInfo,
  SecurityAlertPayload,
  TopologyResponse,
} from './types/sovereign';

const MAX_SPARKLINE_POINTS = 28;
const MAX_ALERT_FEED = 30;

export default function App() {
  const [sseState, setSseState] = useState<SSEConnectionState>('CONNECTING');
  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [metrics, setMetrics] = useState<MetricsSnapshotResponse | null>(null);
  const [auditSTH, setAuditSTH] = useState<STHSummaryInfo | null>(null);
  const [auditEntries, setAuditEntries] = useState<AuditLeaf[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlertPayload[]>([]);
  const [lastVerdict, setLastVerdict] = useState<ChaosActionResponse | null>(
    null,
  );
  const [epsHistory, setEpsHistory] = useState<number[]>([]);
  const [p99History, setP99History] = useState<number[]>([]);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const refreshSnapshots = useCallback(async () => {
    try {
      const [topo, met, audit] = await Promise.all([
        fetchTopology(),
        fetchMetricsSnapshot(),
        fetchAuditSTH(35),
      ]);
      setTopology(topo);
      setMetrics(met);
      setAuditSTH(audit.sth);
      setAuditEntries(audit.recent_entries);
      setEpsHistory((prev) =>
        [...prev, met.events_per_sec].slice(-MAX_SPARKLINE_POINTS),
      );
      setP99History((prev) =>
        [
          ...prev,
          met.policy_eval.p99_ms > 0
            ? met.policy_eval.p99_ms
            : met.policy_eval.avg_us / 1000,
        ].slice(-MAX_SPARKLINE_POINTS),
      );
    } catch {
      // Initial boot or transient reconnect; SSE + retry loop handles recovery
    }
  }, []);

  // Initial fetch + periodic metrics & audit STH refresh
  useEffect(() => {
    void refreshSnapshots();
    const pollId = window.setInterval(() => {
      void fetchMetricsSnapshot()
        .then((met) => {
          setMetrics(met);
          setEpsHistory((prev) =>
            [...prev, met.events_per_sec].slice(-MAX_SPARKLINE_POINTS),
          );
          setP99History((prev) =>
            [
              ...prev,
              met.policy_eval.p99_ms > 0
                ? met.policy_eval.p99_ms
                : met.policy_eval.avg_us / 1000,
            ].slice(-MAX_SPARKLINE_POINTS),
          );
        })
        .catch(() => undefined);

      void fetchAuditSTH(35)
        .then((audit) => {
          setAuditSTH(audit.sth);
          setAuditEntries(audit.recent_entries);
        })
        .catch(() => undefined);
    }, 1500);

    return () => window.clearInterval(pollId);
  }, [refreshSnapshots]);

  // Real-time Server-Sent Events subscription
  useEffect(() => {
    const disconnect = connectWarRoomSSE({
      onStateChange: setSseState,
      onTopologyUpdate: (topo) => {
        setTopology(topo);
        setAuditSTH(topo.merkle_sth);
      },
      onSecurityAlert: (alert) => {
        setAlerts((prev) => {
          if (prev.some((x) => x.alert_id === alert.alert_id)) {
            return prev;
          }
          return [alert, ...prev].slice(0, MAX_ALERT_FEED);
        });
      },
      onAuditAppend: (leaf) => {
        setAuditEntries((prev) => {
          if (prev.some((x) => x.leaf_index === leaf.leaf_index)) {
            return prev;
          }
          return [leaf, ...prev].slice(0, 35);
        });
      },
      onChaosResult: (res) => {
        setLastVerdict(res);
        setAuditSTH(res.latest_sth);
      },
    });
    return disconnect;
  }, []);

  // Smooth 250ms clock tick for live mTLS Certificate TTL progress bars
  useEffect(() => {
    const tickId = window.setInterval(() => {
      setNowMs(Date.now());
    }, 250);
    return () => window.clearInterval(tickId);
  }, []);

  const handleChaosCompleted = useCallback(
    (res: ChaosActionResponse) => {
      setLastVerdict(res);
      void refreshSnapshots();
    },
    [refreshSnapshots],
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <TopStatusBar sseState={sseState} topology={topology} />

      <main className="flex-1 max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        <MetricsKPIStrip
          metrics={metrics}
          epsHistory={epsHistory}
          p99History={p99History}
        />

        <RegionalTopologyMap
          regions={topology?.regions ?? []}
          nowMs={nowMs}
        />

        <ChaosWarRoomPanel
          alerts={alerts}
          lastVerdict={lastVerdict}
          onChaosCompleted={handleChaosCompleted}
        />

        <MerkleAuditInspector
          sth={auditSTH ?? topology?.merkle_sth ?? null}
          entries={auditEntries}
        />
      </main>
    </div>
  );
}
