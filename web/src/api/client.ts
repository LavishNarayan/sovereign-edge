import type {
  AuditInclusionProofResponse,
  AuditLeaf,
  AuditSTHResponse,
  ChaosActionResponse,
  MetricsSnapshotResponse,
  SSEConnectionState,
  SecurityAlertPayload,
  TopologyResponse,
} from '../types/sovereign';

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? '';

async function requestJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  if (!resp.ok) {
    let errText = `${resp.status} ${resp.statusText}`;
    try {
      const body = (await resp.json()) as { error?: string };
      if (body.error) {
        errText = body.error;
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(errText);
  }
  return (await resp.json()) as T;
}

export function fetchTopology(): Promise<TopologyResponse> {
  return requestJSON<TopologyResponse>('/api/v1/topology');
}

export function fetchMetricsSnapshot(): Promise<MetricsSnapshotResponse> {
  return requestJSON<MetricsSnapshotResponse>('/api/v1/metrics/snapshot');
}

export function fetchAuditSTH(limit = 35): Promise<AuditSTHResponse> {
  return requestJSON<AuditSTHResponse>(`/api/v1/audit/sth?limit=${limit}`);
}

export function fetchInclusionProof(leafIndex: number): Promise<AuditInclusionProofResponse> {
  return requestJSON<AuditInclusionProofResponse>(`/api/v1/audit/proof?index=${leafIndex}`);
}

export function triggerExfiltrationChaos(): Promise<ChaosActionResponse> {
  return requestJSON<ChaosActionResponse>('/api/v1/chaos/exfiltrate', { method: 'POST' });
}

export function triggerRevokeStormChaos(nodeCount = 12): Promise<ChaosActionResponse> {
  return requestJSON<ChaosActionResponse>('/api/v1/chaos/revoke-storm', {
    method: 'POST',
    body: JSON.stringify({ node_count: nodeCount }),
  });
}

export function triggerPartitionChaos(region = 'in-west'): Promise<ChaosActionResponse> {
  return requestJSON<ChaosActionResponse>('/api/v1/chaos/partition', {
    method: 'POST',
    body: JSON.stringify({ region }),
  });
}

export function triggerTamperAuditChaos(): Promise<ChaosActionResponse> {
  return requestJSON<ChaosActionResponse>('/api/v1/chaos/tamper-audit', {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

export interface SSEHandlers {
  onStateChange: (state: SSEConnectionState) => void;
  onTopologyUpdate: (topo: TopologyResponse) => void;
  onSecurityAlert: (alert: SecurityAlertPayload) => void;
  onAuditAppend: (leaf: AuditLeaf) => void;
  onChaosResult: (res: ChaosActionResponse) => void;
}

export function connectWarRoomSSE(handlers: SSEHandlers): () => void {
  handlers.onStateChange('CONNECTING');
  const es = new EventSource(`${API_BASE}/api/v1/events/stream`);

  es.onopen = () => {
    handlers.onStateChange('LIVE');
  };

  es.onerror = () => {
    handlers.onStateChange('RECONNECTING');
  };

  es.addEventListener('topology_update', (ev) => {
    try {
      handlers.onStateChange('LIVE');
      const parsed = JSON.parse((ev as MessageEvent<string>).data) as TopologyResponse;
      handlers.onTopologyUpdate(parsed);
    } catch {
      // ignore malformed frame
    }
  });

  es.addEventListener('security_alert', (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent<string>).data) as SecurityAlertPayload;
      handlers.onSecurityAlert(parsed);
    } catch {
      // ignore malformed frame
    }
  });

  es.addEventListener('audit_append', (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent<string>).data) as AuditLeaf;
      handlers.onAuditAppend(parsed);
    } catch {
      // ignore malformed frame
    }
  });

  es.addEventListener('chaos_result', (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent<string>).data) as ChaosActionResponse;
      handlers.onChaosResult(parsed);
    } catch {
      // ignore malformed frame
    }
  });

  return () => {
    es.close();
  };
}
