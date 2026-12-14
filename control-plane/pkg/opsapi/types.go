// Package opsapi implements the Control Plane Live Operations REST + Server-Sent Events (SSE)
// API and real multi-region Red-Team chaos execution engine backing the War-Room Console (web/).
package opsapi

// SSEEventType enumerates strongly typed Server-Sent Event frame names pushed to operators.
type SSEEventType string

const (
	SSETopologyUpdate  SSEEventType = "topology_update"
	SSESecurityAlert   SSEEventType = "security_alert"
	SSERevocationEvent SSEEventType = "revocation_event"
	SSEAuditAppend     SSEEventType = "audit_append"
	SSEChaosResult     SSEEventType = "chaos_result"
)

// TopologyResponse is returned by GET /api/v1/topology.
type TopologyResponse struct {
	GeneratedAtUnixMs int64               `json:"generated_at_unix_ms"`
	LeafTTLMs         int64               `json:"leaf_ttl_ms"`
	Raft              RaftTopologyInfo    `json:"raft"`
	Policy            PolicySummaryInfo   `json:"policy"`
	RevocationEpoch   uint64              `json:"revocation_epoch"`
	MerkleSTH         STHSummaryInfo      `json:"merkle_sth"`
	Regions           []RegionTopologyDTO `json:"regions"`
}

// RaftTopologyInfo summarizes the live 3-node Raft consensus state.
type RaftTopologyInfo struct {
	LeaderID    string            `json:"leader_id"`
	Term        uint64            `json:"term"`
	CommitIndex uint64            `json:"commit_index"`
	Peers       []RaftPeerNodeDTO `json:"peers"`
}

// RaftPeerNodeDTO represents a single Raft control-plane replica.
type RaftPeerNodeDTO struct {
	NodeID   string `json:"node_id"`
	RaftAddr string `json:"raft_addr"`
	GRPCAddr string `json:"grpc_addr"`
	Role     string `json:"role"`
	IsLeader bool   `json:"is_leader"`
	Healthy  bool   `json:"healthy"`
}

// PolicySummaryInfo summarizes the active Ed25519-signed policy bundle replicated across gateways.
type PolicySummaryInfo struct {
	ActiveVersion   uint64 `json:"active_version"`
	BundleID        string `json:"bundle_id"`
	SignerPubKeyHex string `json:"signer_pubkey_hex"`
}

// STHSummaryInfo summarizes the latest RFC 6962 Ed25519 Signed Tree Head.
type STHSummaryInfo struct {
	TreeSize        uint64 `json:"tree_size"`
	TimestampUnixMs int64  `json:"timestamp_unix_ms"`
	RootHashHex     string `json:"root_hash_hex"`
	SignerPubKeyHex string `json:"signer_pubkey_hex"`
	SignatureHex    string `json:"signature_hex"`
	SignatureValid  bool   `json:"signature_valid"`
}

// RegionTopologyDTO describes a single sovereign boundary region (eu-central, in-west, us-east).
type RegionTopologyDTO struct {
	Region               string        `json:"region"`
	ComplianceRegime     string        `json:"compliance_regime"`
	GatewayID            string        `json:"gateway_id"`
	GatewayAddr          string        `json:"gateway_addr"`
	GatewayHealthy       bool          `json:"gateway_healthy"`
	PartitionActive      bool          `json:"partition_active"`
	NATSAccount          string        `json:"nats_account"`
	NATSStream           string        `json:"nats_stream"`
	ActiveKEKID          string        `json:"active_kek_id"`
	ActiveNodes          uint32        `json:"active_nodes"`
	QuarantinedNodes     uint32        `json:"quarantined_nodes"`
	RevokedNodes         uint32        `json:"revoked_nodes"`
	IngestedEvents       uint64        `json:"ingested_events"`
	BlockedExfiltrations uint64        `json:"blocked_exfiltrations"`
	WALBufferedEvents    uint64        `json:"wal_buffered_events"`
	Nodes                []EdgeNodeDTO `json:"nodes"`
}

// EdgeNodeDTO describes an attested edge workload and its live mTLS certificate TTL & quarantine status.
type EdgeNodeDTO struct {
	NodeID              string `json:"node_id"`
	SPIFFEID            string `json:"spiffe_id"`
	Region              string `json:"region"`
	ClusterID           string `json:"cluster_id"`
	TrustState          string `json:"trust_state"`
	CertSerialHex       string `json:"cert_serial_hex"`
	CertIssuedAtUnixMs  int64  `json:"cert_issued_at_unix_ms"`
	CertExpiresAtUnixMs int64  `json:"cert_expires_at_unix_ms"`
	CertTTLTotalMs      int64  `json:"cert_ttl_total_ms"`
	LastSeenUnixMs      int64  `json:"last_seen_unix_ms"`
	QuarantineReason    string `json:"quarantine_reason,omitempty"`
}

// MetricsSnapshotResponse is returned by GET /api/v1/metrics/snapshot.
type MetricsSnapshotResponse struct {
	TimestampUnixMs           int64                  `json:"timestamp_unix_ms"`
	TotalEventsIngested       uint64                 `json:"total_events_ingested"`
	EventsPerSec              float64                `json:"events_per_sec"`
	BlockedExfiltrationsTotal uint64                 `json:"blocked_exfiltrations_total"`
	QuarantinedNodesTotal     uint64                 `json:"quarantined_nodes_total"`
	ActiveRevocationEpoch     uint64                 `json:"active_revocation_epoch"`
	MerkleTreeSize            uint64                 `json:"merkle_tree_size"`
	WALBufferDepthEvents      uint64                 `json:"wal_buffer_depth_events"`
	PolicyEval                PolicyLatencyMetrics   `json:"policy_eval"`
	Revocation                RevocationLatencyStats `json:"revocation"`
	ByRegion                  []RegionalMetricsDTO   `json:"by_region"`
}

// PolicyLatencyMetrics reports real measured policy evaluation percentiles in milliseconds.
type PolicyLatencyMetrics struct {
	TotalEvaluations uint64  `json:"total_evaluations"`
	P50Ms            float64 `json:"p50_ms"`
	P95Ms            float64 `json:"p95_ms"`
	P99Ms            float64 `json:"p99_ms"`
	AvgUs            float64 `json:"avg_us"`
}

// RevocationLatencyStats reports measured revocation broadcast convergence.
type RevocationLatencyStats struct {
	ActiveEpoch       uint64  `json:"active_epoch"`
	LastConvergenceMs float64 `json:"last_convergence_ms"`
	P99ConvergenceMs  float64 `json:"p99_convergence_ms"`
}

// RegionalMetricsDTO summarizes live counters for one sovereign region.
type RegionalMetricsDTO struct {
	Region                string `json:"region"`
	GatewayHealthy        bool   `json:"gateway_healthy"`
	EnvelopeCount         uint64 `json:"envelope_count"`
	TotalEvents           uint64 `json:"total_events"`
	PublicEvents          uint64 `json:"public_events"`
	RestrictedPIIEvents   uint64 `json:"restricted_pii_events"`
	SovereignStrictEvents uint64 `json:"sovereign_strict_events"`
	BlockedExfiltrations  uint64 `json:"blocked_exfiltrations"`
	QuarantinedNodes      uint64 `json:"quarantined_nodes"`
	WALBufferedEvents     uint64 `json:"wal_buffered_events"`
}

// AuditLeafDTO represents a single committed security event in the RFC 6962 Merkle Audit Ledger.
type AuditLeafDTO struct {
	LeafIndex       uint64            `json:"leaf_index"`
	LeafHashHex     string            `json:"leaf_hash_hex"`
	EventID         string            `json:"event_id"`
	TimestampUnixMs int64             `json:"timestamp_unix_ms"`
	EventType       string            `json:"event_type"`
	ActorSPIFFEID   string            `json:"actor_spiffe_id"`
	SubjectNodeID   string            `json:"subject_node_id"`
	SourceRegion    string            `json:"source_region"`
	TargetRegion    string            `json:"target_region"`
	Decision        string            `json:"decision"`
	PolicyVersion   uint64            `json:"policy_version"`
	RevocationEpoch uint64            `json:"revocation_epoch"`
	Details         string            `json:"details"`
	Metadata        map[string]string `json:"metadata,omitempty"`
}

// AuditSTHResponse is returned by GET /api/v1/audit/sth.
type AuditSTHResponse struct {
	STH           STHSummaryInfo `json:"sth"`
	RecentEntries []AuditLeafDTO `json:"recent_entries"`
}

// AuditInclusionProofResponse is returned by GET /api/v1/audit/proof?index=N.
type AuditInclusionProofResponse struct {
	LeafIndex        uint64         `json:"leaf_index"`
	TreeSize         uint64         `json:"tree_size"`
	LeafHashHex      string         `json:"leaf_hash_hex"`
	RootHashHex      string         `json:"root_hash_hex"`
	AuditPathHex     []string       `json:"audit_path_hex"`
	Verified         bool           `json:"verified"`
	VerifiedAtUnixMs int64          `json:"verified_at_unix_ms"`
	STH              STHSummaryInfo `json:"sth"`
	Entry            AuditLeafDTO   `json:"entry"`
}

// SecurityAlertPayload is pushed over SSE whenever an active threat or anomaly is neutralized.
type SecurityAlertPayload struct {
	AlertID         string `json:"alert_id"`
	TimestampUnixMs int64  `json:"timestamp_unix_ms"`
	Severity        string `json:"severity"` // "CRITICAL", "HIGH", "INFO"
	Category        string `json:"category"`
	SourceRegion    string `json:"source_region"`
	TargetRegion    string `json:"target_region,omitempty"`
	NodeID          string `json:"node_id,omitempty"`
	Summary         string `json:"summary"`
	AuditLeafIndex  uint64 `json:"audit_leaf_index,omitempty"`
}

// ChaosActionResponse is returned by POST /api/v1/chaos/* endpoints and broadcast as chaos_result SSE frames.
type ChaosActionResponse struct {
	ScenarioID        string         `json:"scenario_id"`
	TriggeredAtUnixMs int64          `json:"triggered_at_unix_ms"`
	Defended          bool           `json:"defended"`
	Verdict           string         `json:"verdict"`
	Summary           string         `json:"summary"`
	LatencyMs         float64        `json:"latency_ms"`
	SourceRegion      string         `json:"source_region,omitempty"`
	TargetRegion      string         `json:"target_region,omitempty"`
	SubjectNodeID     string         `json:"subject_node_id,omitempty"`
	MatchedRuleID     string         `json:"matched_rule_id,omitempty"`
	RevokedCount      uint32         `json:"revoked_count,omitempty"`
	RevocationEpoch   uint64         `json:"revocation_epoch,omitempty"`
	BufferedEvents    uint64         `json:"buffered_events,omitempty"`
	DrainedEvents     uint64         `json:"drained_events,omitempty"`
	DroppedEvents     uint64         `json:"dropped_events"`
	AuditLeafIndex    uint64         `json:"audit_leaf_index,omitempty"`
	TamperedLeafIndex int64          `json:"tampered_leaf_index"`
	ExpectedRootHex   string         `json:"expected_root_hex,omitempty"`
	RecomputedRootHex string         `json:"recomputed_root_hex,omitempty"`
	LiveLedgerIntact  bool           `json:"live_ledger_intact"`
	LatestSTH         STHSummaryInfo `json:"latest_sth"`
}
