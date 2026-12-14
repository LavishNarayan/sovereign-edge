export type SSEConnectionState = 'CONNECTING' | 'LIVE' | 'RECONNECTING';

export interface RaftPeerNode {
  node_id: string;
  raft_addr: string;
  grpc_addr: string;
  role: string;
  is_leader: boolean;
  healthy: boolean;
}

export interface RaftTopologyInfo {
  leader_id: string;
  term: number;
  commit_index: number;
  peers: RaftPeerNode[];
}

export interface PolicySummaryInfo {
  active_version: number;
  bundle_id: string;
  signer_pubkey_hex: string;
}

export interface STHSummaryInfo {
  tree_size: number;
  timestamp_unix_ms: number;
  root_hash_hex: string;
  signer_pubkey_hex: string;
  signature_hex: string;
  signature_valid: boolean;
}

export interface EdgeNode {
  node_id: string;
  spiffe_id: string;
  region: string;
  cluster_id: string;
  trust_state: 'ACTIVE' | 'QUARANTINED' | 'REVOKED' | 'PENDING' | string;
  cert_serial_hex: string;
  cert_issued_at_unix_ms: number;
  cert_expires_at_unix_ms: number;
  cert_ttl_total_ms: number;
  last_seen_unix_ms: number;
  quarantine_reason?: string;
}

export interface RegionTopology {
  region: string;
  compliance_regime: string;
  gateway_id: string;
  gateway_addr: string;
  gateway_healthy: boolean;
  partition_active: boolean;
  nats_account: string;
  nats_stream: string;
  active_kek_id: string;
  active_nodes: number;
  quarantined_nodes: number;
  revoked_nodes: number;
  ingested_events: number;
  blocked_exfiltrations: number;
  wal_buffered_events: number;
  nodes: EdgeNode[];
}

export interface TopologyResponse {
  generated_at_unix_ms: number;
  leaf_ttl_ms: number;
  raft: RaftTopologyInfo;
  policy: PolicySummaryInfo;
  revocation_epoch: number;
  merkle_sth: STHSummaryInfo;
  regions: RegionTopology[];
}

export interface PolicyLatencyMetrics {
  total_evaluations: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  avg_us: number;
}

export interface RevocationLatencyStats {
  active_epoch: number;
  last_convergence_ms: number;
  p99_convergence_ms: number;
}

export interface RegionalMetrics {
  region: string;
  gateway_healthy: boolean;
  envelope_count: number;
  total_events: number;
  public_events: number;
  restricted_pii_events: number;
  sovereign_strict_events: number;
  blocked_exfiltrations: number;
  quarantined_nodes: number;
  wal_buffered_events: number;
}

export interface MetricsSnapshotResponse {
  timestamp_unix_ms: number;
  total_events_ingested: number;
  events_per_sec: number;
  blocked_exfiltrations_total: number;
  quarantined_nodes_total: number;
  active_revocation_epoch: number;
  merkle_tree_size: number;
  wal_buffer_depth_events: number;
  policy_eval: PolicyLatencyMetrics;
  revocation: RevocationLatencyStats;
  by_region: RegionalMetrics[];
}

export interface AuditLeaf {
  leaf_index: number;
  leaf_hash_hex: string;
  event_id: string;
  timestamp_unix_ms: number;
  event_type: string;
  actor_spiffe_id: string;
  subject_node_id: string;
  source_region: string;
  target_region: string;
  decision: string;
  policy_version: number;
  revocation_epoch: number;
  details: string;
  metadata?: Record<string, string>;
}

export interface AuditSTHResponse {
  sth: STHSummaryInfo;
  recent_entries: AuditLeaf[];
}

export interface AuditInclusionProofResponse {
  leaf_index: number;
  tree_size: number;
  leaf_hash_hex: string;
  root_hash_hex: string;
  audit_path_hex: string[];
  verified: boolean;
  verified_at_unix_ms: number;
  sth: STHSummaryInfo;
  entry: AuditLeaf;
}

export interface SecurityAlertPayload {
  alert_id: string;
  timestamp_unix_ms: number;
  severity: 'CRITICAL' | 'HIGH' | 'INFO' | string;
  category: string;
  source_region: string;
  target_region?: string;
  node_id?: string;
  summary: string;
  audit_leaf_index?: number;
}

export interface ChaosActionResponse {
  scenario_id: string;
  triggered_at_unix_ms: number;
  defended: boolean;
  verdict: string;
  summary: string;
  latency_ms: number;
  source_region?: string;
  target_region?: string;
  subject_node_id?: string;
  matched_rule_id?: string;
  revoked_count?: number;
  revocation_epoch?: number;
  buffered_events?: number;
  drained_events?: number;
  dropped_events: number;
  audit_leaf_index?: number;
  tampered_leaf_index: number;
  expected_root_hex?: string;
  recomputed_root_hex?: string;
  live_ledger_intact: boolean;
  latest_sth: STHSummaryInfo;
}
