// Package raftcluster implements the 3-node embedded Raft consensus core (hashicorp/raft + BoltDB)
// replicating workload trust registries, single-use attestation nonces, monotonic revocation epochs,
// node quarantine states, and sovereign policy bundle metadata.
package raftcluster

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/revocation"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/hashicorp/raft"
	"google.golang.org/protobuf/proto"
)

// CommandType enumerates deterministic state transitions replicated through the Raft log.
type CommandType string

const (
	CmdRegisterChallenge   CommandType = "REGISTER_CHALLENGE"
	CmdCompleteAttestation CommandType = "COMPLETE_ATTESTATION"
	CmdRenewIdentity       CommandType = "RENEW_IDENTITY"
	CmdRevokeBatch         CommandType = "REVOKE_BATCH"
	CmdQuarantineNode      CommandType = "QUARANTINE_NODE"
	CmdSetPolicyVersion    CommandType = "SET_POLICY_VERSION"
	CmdShredTenantKeys     CommandType = "SHRED_TENANT_KEYS"
)

var (
	ErrNonceReplayed       = errors.New("attestation nonce already consumed (replay rejected)")
	ErrChallengeNotFound   = errors.New("attestation challenge not found")
	ErrChallengeExpired    = errors.New("attestation challenge expired")
	ErrChallengeMismatch   = errors.New("attestation parameters do not match issued challenge")
	ErrHardwareKeyMismatch = errors.New("node hardware Ed25519 key does not match pinned identity")
	ErrRegionPinMismatch   = errors.New("node region does not match pinned sovereign jurisdiction")
	ErrNodeQuarantined     = errors.New("node is quarantined due to security/geo violation")
	ErrNodeRevoked         = errors.New("node identity is revoked")
	ErrNodeNotFound        = errors.New("node identity not registered")
	ErrPolicyRegression    = errors.New("policy version must increase monotonically")
)

// Command is the serialized envelope written to the Raft replicated log.
type Command struct {
	Type            CommandType              `json:"type"`
	AppliedAtUnixMs int64                    `json:"applied_at_unix_ms"`
	Challenge       *ChallengeRecord         `json:"challenge,omitempty"`
	Attestation     *CompleteAttestationData `json:"attestation,omitempty"`
	Renewal         *RenewIdentityData       `json:"renewal,omitempty"`
	RevokeTargets   []RevokeTargetData       `json:"revoke_targets,omitempty"`
	Quarantine      *QuarantineNodeData      `json:"quarantine,omitempty"`
	PolicyMeta      *PolicyMetaData          `json:"policy_meta,omitempty"`
	ShredTombstone  *kms.ShredTombstone      `json:"shred_tombstone,omitempty"`
}

// ChallengeRecord stores a pending or consumed single-use Ed25519 attestation challenge.
type ChallengeRecord struct {
	ChallengeID       string `json:"challenge_id"`
	NodeID            string `json:"node_id"`
	Region            string `json:"region"`
	ClusterID         string `json:"cluster_id"`
	HardwarePubKeyHex string `json:"hardware_pubkey_hex"`
	NonceHex          string `json:"nonce_hex"`
	ExpiresAtUnixMs   int64  `json:"expires_at_unix_ms"`
	Consumed          bool   `json:"consumed"`
}

// CompleteAttestationData captures atomic nonce consumption and certificate registration parameters.
type CompleteAttestationData struct {
	ChallengeID         string `json:"challenge_id"`
	NodeID              string `json:"node_id"`
	SPIFFEID            string `json:"spiffe_id"`
	Region              string `json:"region"`
	ClusterID           string `json:"cluster_id"`
	HardwarePubKeyHex   string `json:"hardware_pubkey_hex"`
	NonceHex            string `json:"nonce_hex"`
	CertSerialHex       string `json:"cert_serial_hex"`
	CertExpiresAtUnixMs int64  `json:"cert_expires_at_unix_ms"`
}

// RenewIdentityData updates an active node's short-lived certificate serial and expiry.
type RenewIdentityData struct {
	NodeID              string `json:"node_id"`
	SPIFFEID            string `json:"spiffe_id"`
	CurrentSerialHex    string `json:"current_serial_hex"`
	NewSerialHex        string `json:"new_serial_hex"`
	NewExpiresAtUnixMs  int64  `json:"new_expires_at_unix_ms"`
}

// RevokeTargetData represents a single identity or serial revocation within an atomic batch.
type RevokeTargetData struct {
	SPIFFEID      string                       `json:"spiffe_id"`
	NodeID        string                       `json:"node_id"`
	CertSerialHex string                       `json:"cert_serial_hex"`
	Region        string                       `json:"region"`
	Reason        sovereignv1.RevocationReason `json:"reason"`
	OperatorNote  string                       `json:"operator_note"`
}

// QuarantineNodeData transitions a workload into QUARANTINED state and revokes its active credentials.
type QuarantineNodeData struct {
	SPIFFEID            string `json:"spiffe_id"`
	NodeID              string `json:"node_id"`
	Region              string `json:"region"`
	ViolationReason     string `json:"violation_reason"`
	DetectedByGatewayID string `json:"detected_by_gateway_id"`
}

// PolicyMetaData records monotonic policy version transitions and signed bundle bytes in Raft consensus state.
type PolicyMetaData struct {
	Version          uint64 `json:"version"`
	BundleID         string `json:"bundle_id"`
	DigestHex        string `json:"digest_hex"`
	BundleProtoBytes []byte `json:"bundle_proto_bytes,omitempty"`
}

// NodeRecord stores replicated workload trust state.
type NodeRecord struct {
	NodeID              string                     `json:"node_id"`
	SPIFFEID            string                     `json:"spiffe_id"`
	Region              string                     `json:"region"`
	ClusterID           string                     `json:"cluster_id"`
	HardwarePubKeyHex   string                     `json:"hardware_pubkey_hex"`
	TrustState          sovereignv1.NodeTrustState `json:"trust_state"`
	CertSerialHex       string                     `json:"cert_serial_hex"`
	CertExpiresAtUnixMs int64                      `json:"cert_expires_at_unix_ms"`
	LastSeenUnixMs      int64                      `json:"last_seen_unix_ms"`
	QuarantineReason    string                     `json:"quarantine_reason,omitempty"`
}

// RevocationRecord is the JSON-snapshot-friendly persisted representation of a revocation epoch entry.
type RevocationRecord struct {
	Epoch           uint64                       `json:"epoch"`
	CertSerialHex   string                       `json:"cert_serial_hex"`
	SPIFFEID        string                       `json:"spiffe_id"`
	NodeID          string                       `json:"node_id"`
	Region          string                       `json:"region"`
	Reason          sovereignv1.RevocationReason `json:"reason"`
	RevokedAtUnixMs int64                        `json:"revoked_at_unix_ms"`
}

func (r RevocationRecord) toProto() *sovereignv1.RevocationEntry {
	return &sovereignv1.RevocationEntry{
		Epoch:           r.Epoch,
		CertSerialHex:   r.CertSerialHex,
		SpiffeId:        r.SPIFFEID,
		NodeId:          r.NodeID,
		Region:          r.Region,
		Reason:          r.Reason,
		RevokedAtUnixMs: r.RevokedAtUnixMs,
	}
}

// ApplyResult is returned synchronously to the Raft leader caller from raft.Apply().Response().
type ApplyResult struct {
	Err             error
	RevocationEpoch uint64
	RevokedCount    uint32
	PolicyVersion   uint64
}

type fsmSnapshotState struct {
	Nodes                   map[string]*NodeRecord       `json:"nodes"`
	Challenges              map[string]*ChallengeRecord  `json:"challenges"`
	ConsumedNonces          map[string]int64             `json:"consumed_nonces"`
	RevokedSerials          map[string]uint64            `json:"revoked_serials"`
	RevocationEpoch         uint64                       `json:"revocation_epoch"`
	Revocations             []RevocationRecord           `json:"revocations"`
	PolicyVersion           uint64                       `json:"policy_version"`
	PolicyBundleID          string                       `json:"policy_bundle_id"`
	PolicyDigestHex         string                       `json:"policy_digest_hex"`
	ActivePolicyBundleBytes []byte                       `json:"active_policy_bundle_bytes,omitempty"`
	ShreddedTenants         map[string]kms.ShredTombstone `json:"shredded_tenants,omitempty"`
}

// FSM implements raft.FSM over sovereign control-plane state.
type FSM struct {
	mu                      sync.RWMutex
	nodes                   map[string]*NodeRecord
	challenges              map[string]*ChallengeRecord
	consumedNonces          map[string]int64
	revokedSerials          map[string]uint64
	revocationEpoch         uint64
	revocations             []RevocationRecord
	policyVersion           uint64
	policyBundleID          string
	policyDigestHex         string
	activePolicyBundleBytes []byte
	shreddedTenants         map[string]kms.ShredTombstone
	revocationHub           *revocation.Hub
	policyHub               *policy.Hub
	onPolicyBundle          func(*sovereignv1.PolicyBundle)
	onTenantShred           func(kms.ShredTombstone)
}

// NewFSM constructs a clean Control Plane Raft FSM wired to a live Revocation Hub.
func NewFSM(hub *revocation.Hub) *FSM {
	if hub == nil {
		hub = revocation.NewHub()
	}
	return &FSM{
		nodes:           make(map[string]*NodeRecord),
		challenges:      make(map[string]*ChallengeRecord),
		consumedNonces:  make(map[string]int64),
		revokedSerials:  make(map[string]uint64),
		shreddedTenants: make(map[string]kms.ShredTombstone),
		revocationHub:   hub,
		policyHub:       policy.NewHub(),
	}
}

// SetPolicyHub attaches a shared PolicyHub to receive committed policy bundle broadcasts.
func (f *FSM) SetPolicyHub(pHub *policy.Hub) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if pHub != nil {
		f.policyHub = pHub
	}
}

// SetReplicationHooks registers deterministic callbacks invoked whenever a policy bundle
// or tenant crypto-shredding tombstone commits on this replica (leader or follower).
func (f *FSM) SetReplicationHooks(onPolicy func(*sovereignv1.PolicyBundle), onShred func(kms.ShredTombstone)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onPolicyBundle = onPolicy
	f.onTenantShred = onShred
}

// Apply deterministically applies a committed Raft log entry across every cluster replica.
func (f *FSM) Apply(logEntry *raft.Log) any {
	var cmd Command
	if err := json.Unmarshal(logEntry.Data, &cmd); err != nil {
		return &ApplyResult{Err: fmt.Errorf("unmarshal raft command: %w", err)}
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	switch cmd.Type {
	case CmdRegisterChallenge:
		return f.applyRegisterChallenge(&cmd)
	case CmdCompleteAttestation:
		return f.applyCompleteAttestation(&cmd)
	case CmdRenewIdentity:
		return f.applyRenewIdentity(&cmd)
	case CmdRevokeBatch:
		return f.applyRevokeBatch(&cmd)
	case CmdQuarantineNode:
		return f.applyQuarantineNode(&cmd)
	case CmdSetPolicyVersion:
		return f.applySetPolicyVersion(&cmd)
	case CmdShredTenantKeys:
		return f.applyShredTenantKeys(&cmd)
	default:
		return &ApplyResult{Err: fmt.Errorf("unknown raft command type %q", cmd.Type)}
	}
}

func (f *FSM) applyRegisterChallenge(cmd *Command) *ApplyResult {
	ch := cmd.Challenge
	if ch == nil || ch.ChallengeID == "" || ch.NonceHex == "" {
		return &ApplyResult{Err: errors.New("malformed challenge command")}
	}
	if _, used := f.consumedNonces[ch.NonceHex]; used {
		return &ApplyResult{Err: ErrNonceReplayed}
	}
	if existing, ok := f.nodes[ch.NodeID]; ok {
		if existing.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED {
			return &ApplyResult{Err: ErrNodeQuarantined}
		}
		if existing.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_REVOKED {
			return &ApplyResult{Err: ErrNodeRevoked}
		}
		if existing.Region != ch.Region {
			return &ApplyResult{Err: ErrRegionPinMismatch}
		}
		if existing.HardwarePubKeyHex != ch.HardwarePubKeyHex {
			return &ApplyResult{Err: ErrHardwareKeyMismatch}
		}
	}
	copied := *ch
	copied.Consumed = false
	f.challenges[ch.ChallengeID] = &copied
	return &ApplyResult{RevocationEpoch: f.revocationEpoch}
}

func (f *FSM) applyCompleteAttestation(cmd *Command) *ApplyResult {
	att := cmd.Attestation
	if att == nil {
		return &ApplyResult{Err: errors.New("nil attestation data")}
	}
	// Check global consumed nonce table FIRST so replayed nonces always report ErrNonceReplayed.
	// Note (Raft Section 6.3 indeterminate-commit safety): if the exact same server-minted
	// 128-bit CSPRNG CertSerialHex was already committed under this nonce during a mid-commit
	// leadership transition, treat the duplicate apply of that identical log entry idempotently;
	// any external client replay generates a distinct 128-bit CertSerialHex and is rejected.
	if _, used := f.consumedNonces[att.NonceHex]; used {
		if existing, ok := f.nodes[att.NodeID]; ok && att.CertSerialHex != "" && existing.CertSerialHex == att.CertSerialHex {
			return &ApplyResult{RevocationEpoch: f.revocationEpoch}
		}
		return &ApplyResult{Err: ErrNonceReplayed}
	}
	ch, ok := f.challenges[att.ChallengeID]
	if !ok {
		return &ApplyResult{Err: ErrChallengeNotFound}
	}
	if ch.Consumed {
		return &ApplyResult{Err: ErrNonceReplayed}
	}
	if ch.NonceHex != att.NonceHex ||
		ch.NodeID != att.NodeID ||
		ch.Region != att.Region ||
		ch.ClusterID != att.ClusterID ||
		ch.HardwarePubKeyHex != att.HardwarePubKeyHex {
		return &ApplyResult{Err: ErrChallengeMismatch}
	}
	if cmd.AppliedAtUnixMs > ch.ExpiresAtUnixMs {
		return &ApplyResult{Err: ErrChallengeExpired}
	}
	if existing, exists := f.nodes[att.NodeID]; exists {
		if existing.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED {
			return &ApplyResult{Err: ErrNodeQuarantined}
		}
		if existing.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_REVOKED {
			return &ApplyResult{Err: ErrNodeRevoked}
		}
		if existing.Region != att.Region {
			return &ApplyResult{Err: ErrRegionPinMismatch}
		}
		if existing.HardwarePubKeyHex != att.HardwarePubKeyHex {
			return &ApplyResult{Err: ErrHardwareKeyMismatch}
		}
	}

	ch.Consumed = true
	f.consumedNonces[att.NonceHex] = cmd.AppliedAtUnixMs
	delete(f.challenges, att.ChallengeID)

	// Opportunistically prune unconsumed expired challenges older than AppliedAtUnixMs
	for id, pending := range f.challenges {
		if cmd.AppliedAtUnixMs > pending.ExpiresAtUnixMs+60_000 {
			delete(f.challenges, id)
		}
	}

	f.nodes[att.NodeID] = &NodeRecord{
		NodeID:              att.NodeID,
		SPIFFEID:            att.SPIFFEID,
		Region:              att.Region,
		ClusterID:           att.ClusterID,
		HardwarePubKeyHex:   att.HardwarePubKeyHex,
		TrustState:          sovereignv1.NodeTrustState_NODE_TRUST_STATE_ACTIVE,
		CertSerialHex:       att.CertSerialHex,
		CertExpiresAtUnixMs: att.CertExpiresAtUnixMs,
		LastSeenUnixMs:      cmd.AppliedAtUnixMs,
	}

	return &ApplyResult{RevocationEpoch: f.revocationEpoch}
}

func (f *FSM) applyRenewIdentity(cmd *Command) *ApplyResult {
	ren := cmd.Renewal
	if ren == nil {
		return &ApplyResult{Err: errors.New("nil renewal data")}
	}
	node, ok := f.nodes[ren.NodeID]
	if !ok || node.SPIFFEID != ren.SPIFFEID {
		return &ApplyResult{Err: ErrNodeNotFound}
	}
	if node.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED {
		return &ApplyResult{Err: ErrNodeQuarantined}
	}
	if node.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_REVOKED {
		return &ApplyResult{Err: ErrNodeRevoked}
	}
	if _, revoked := f.revokedSerials[ren.CurrentSerialHex]; revoked {
		return &ApplyResult{Err: ErrNodeRevoked}
	}

	node.CertSerialHex = ren.NewSerialHex
	node.CertExpiresAtUnixMs = ren.NewExpiresAtUnixMs
	node.LastSeenUnixMs = cmd.AppliedAtUnixMs
	return &ApplyResult{RevocationEpoch: f.revocationEpoch}
}

func (f *FSM) applyRevokeBatch(cmd *Command) *ApplyResult {
	if len(cmd.RevokeTargets) == 0 {
		return &ApplyResult{RevocationEpoch: f.revocationEpoch}
	}

	protoEntries := make([]*sovereignv1.RevocationEntry, 0, len(cmd.RevokeTargets))
	for _, t := range cmd.RevokeTargets {
		f.revocationEpoch++
		epoch := f.revocationEpoch

		serialHex := t.CertSerialHex
		spiffeID := t.SPIFFEID
		nodeID := t.NodeID
		reg := t.Region

		// Resolve node record by NodeID or SPIFFEID if present
		var matchedNode *NodeRecord
		if nodeID != "" {
			matchedNode = f.nodes[nodeID]
		}
		if matchedNode == nil && spiffeID != "" {
			for _, candidate := range f.nodes {
				if candidate.SPIFFEID == spiffeID {
					matchedNode = candidate
					break
				}
			}
		}
		if matchedNode != nil {
			matchedNode.TrustState = sovereignv1.NodeTrustState_NODE_TRUST_STATE_REVOKED
			matchedNode.LastSeenUnixMs = cmd.AppliedAtUnixMs
			if serialHex == "" {
				serialHex = matchedNode.CertSerialHex
			}
			if spiffeID == "" {
				spiffeID = matchedNode.SPIFFEID
			}
			if nodeID == "" {
				nodeID = matchedNode.NodeID
			}
			if reg == "" {
				reg = matchedNode.Region
			}
		}

		if serialHex != "" {
			f.revokedSerials[serialHex] = epoch
		}
		reason := t.Reason
		if reason == sovereignv1.RevocationReason_REVOCATION_REASON_UNSPECIFIED {
			reason = sovereignv1.RevocationReason_REVOCATION_REASON_KEY_COMPROMISE
		}

		rec := RevocationRecord{
			Epoch:           epoch,
			CertSerialHex:   serialHex,
			SPIFFEID:        spiffeID,
			NodeID:          nodeID,
			Region:          reg,
			Reason:          reason,
			RevokedAtUnixMs: cmd.AppliedAtUnixMs,
		}
		f.revocations = append(f.revocations, rec)
		protoEntries = append(protoEntries, rec.toProto())
	}

	f.revocationHub.ApplyEntries(protoEntries)
	return &ApplyResult{
		RevocationEpoch: f.revocationEpoch,
		RevokedCount:    uint32(len(protoEntries)),
	}
}

func (f *FSM) applyQuarantineNode(cmd *Command) *ApplyResult {
	q := cmd.Quarantine
	if q == nil {
		return &ApplyResult{Err: errors.New("nil quarantine data")}
	}

	f.revocationEpoch++
	epoch := f.revocationEpoch

	node, ok := f.nodes[q.NodeID]
	serialHex := ""
	spiffeID := q.SPIFFEID
	reg := q.Region
	if ok {
		node.TrustState = sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED
		node.QuarantineReason = q.ViolationReason
		node.LastSeenUnixMs = cmd.AppliedAtUnixMs
		serialHex = node.CertSerialHex
		if spiffeID == "" {
			spiffeID = node.SPIFFEID
		}
		if reg == "" {
			reg = node.Region
		}
	} else if q.NodeID != "" {
		f.nodes[q.NodeID] = &NodeRecord{
			NodeID:           q.NodeID,
			SPIFFEID:         spiffeID,
			Region:           reg,
			TrustState:       sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED,
			LastSeenUnixMs:   cmd.AppliedAtUnixMs,
			QuarantineReason: q.ViolationReason,
		}
	}

	if serialHex != "" {
		f.revokedSerials[serialHex] = epoch
	}
	rec := RevocationRecord{
		Epoch:           epoch,
		CertSerialHex:   serialHex,
		SPIFFEID:        spiffeID,
		NodeID:          q.NodeID,
		Region:          reg,
		Reason:          sovereignv1.RevocationReason_REVOCATION_REASON_GEO_VIOLATION,
		RevokedAtUnixMs: cmd.AppliedAtUnixMs,
	}
	f.revocations = append(f.revocations, rec)
	f.revocationHub.ApplyEntries([]*sovereignv1.RevocationEntry{rec.toProto()})

	return &ApplyResult{RevocationEpoch: f.revocationEpoch, RevokedCount: 1}
}

func (f *FSM) applySetPolicyVersion(cmd *Command) *ApplyResult {
	pm := cmd.PolicyMeta
	if pm == nil {
		return &ApplyResult{Err: errors.New("nil policy metadata")}
	}
	if pm.Version <= f.policyVersion {
		return &ApplyResult{Err: fmt.Errorf("%w: %d <= %d", ErrPolicyRegression, pm.Version, f.policyVersion)}
	}
	var parsedBundle *sovereignv1.PolicyBundle
	if len(pm.BundleProtoBytes) > 0 {
		var b sovereignv1.PolicyBundle
		if err := proto.Unmarshal(pm.BundleProtoBytes, &b); err != nil {
			return &ApplyResult{Err: fmt.Errorf("unmarshal replicated policy bundle: %w", err)}
		}
		parsedBundle = &b
		if pm.DigestHex == "" && len(b.Sha256Digest) > 0 {
			pm.DigestHex = hex.EncodeToString(b.Sha256Digest)
		}
		if pm.BundleID == "" {
			pm.BundleID = b.BundleId
		}
	}
	f.policyVersion = pm.Version
	f.policyBundleID = pm.BundleID
	f.policyDigestHex = pm.DigestHex
	f.activePolicyBundleBytes = bytes.Clone(pm.BundleProtoBytes)

	if parsedBundle != nil {
		if f.policyHub != nil {
			f.policyHub.Publish(parsedBundle)
		}
		if f.onPolicyBundle != nil {
			f.onPolicyBundle(parsedBundle)
		}
	}
	return &ApplyResult{PolicyVersion: f.policyVersion}
}

func (f *FSM) applyShredTenantKeys(cmd *Command) *ApplyResult {
	tomb := cmd.ShredTombstone
	if tomb == nil || tomb.Region == "" || tomb.TenantID == "" {
		return &ApplyResult{Err: errors.New("invalid shred tombstone command")}
	}
	key := tomb.Region + ":" + tomb.TenantID
	if existing, already := f.shreddedTenants[key]; already {
		if f.onTenantShred != nil {
			f.onTenantShred(existing)
		}
		return &ApplyResult{RevocationEpoch: f.revocationEpoch}
	}
	f.shreddedTenants[key] = *tomb
	if f.onTenantShred != nil {
		f.onTenantShred(*tomb)
	}
	return &ApplyResult{RevocationEpoch: f.revocationEpoch}
}

// Snapshot creates a point-in-time deep copy of FSM state for Raft log compaction.
func (f *FSM) Snapshot() (raft.FSMSnapshot, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	snap := fsmSnapshotState{
		Nodes:           make(map[string]*NodeRecord, len(f.nodes)),
		Challenges:      make(map[string]*ChallengeRecord, len(f.challenges)),
		ConsumedNonces:  make(map[string]int64, len(f.consumedNonces)),
		RevokedSerials:  make(map[string]uint64, len(f.revokedSerials)),
		RevocationEpoch: f.revocationEpoch,
		Revocations:     make([]RevocationRecord, len(f.revocations)),
		PolicyVersion:           f.policyVersion,
		PolicyBundleID:          f.policyBundleID,
		PolicyDigestHex:         f.policyDigestHex,
		ActivePolicyBundleBytes: bytes.Clone(f.activePolicyBundleBytes),
		ShreddedTenants:         make(map[string]kms.ShredTombstone, len(f.shreddedTenants)),
	}
	for k, v := range f.shreddedTenants {
		snap.ShreddedTenants[k] = v
	}
	for k, v := range f.nodes {
		copied := *v
		snap.Nodes[k] = &copied
	}
	for k, v := range f.challenges {
		copied := *v
		snap.Challenges[k] = &copied
	}
	for k, v := range f.consumedNonces {
		snap.ConsumedNonces[k] = v
	}
	for k, v := range f.revokedSerials {
		snap.RevokedSerials[k] = v
	}
	copy(snap.Revocations, f.revocations)

	raw, err := json.Marshal(&snap)
	if err != nil {
		return nil, fmt.Errorf("marshal fsm snapshot: %w", err)
	}
	return &byteSnapshot{data: raw}, nil
}

// Restore replaces all in-memory FSM state and synchronizes the live Revocation Hub from a Raft snapshot.
func (f *FSM) Restore(rc io.ReadCloser) error {
	defer rc.Close()

	var snap fsmSnapshotState
	if err := json.NewDecoder(rc).Decode(&snap); err != nil {
		return fmt.Errorf("decode fsm snapshot: %w", err)
	}

	f.mu.Lock()
	if snap.Nodes == nil {
		snap.Nodes = make(map[string]*NodeRecord)
	}
	if snap.Challenges == nil {
		snap.Challenges = make(map[string]*ChallengeRecord)
	}
	if snap.ConsumedNonces == nil {
		snap.ConsumedNonces = make(map[string]int64)
	}
	if snap.RevokedSerials == nil {
		snap.RevokedSerials = make(map[string]uint64)
	}
	if snap.ShreddedTenants == nil {
		snap.ShreddedTenants = make(map[string]kms.ShredTombstone)
	}
	f.nodes = snap.Nodes
	f.challenges = snap.Challenges
	f.consumedNonces = snap.ConsumedNonces
	f.revokedSerials = snap.RevokedSerials
	f.revocationEpoch = snap.RevocationEpoch
	f.revocations = snap.Revocations
	f.policyVersion = snap.PolicyVersion
	f.policyBundleID = snap.PolicyBundleID
	f.policyDigestHex = snap.PolicyDigestHex
	f.activePolicyBundleBytes = bytes.Clone(snap.ActivePolicyBundleBytes)
	f.shreddedTenants = snap.ShreddedTenants

	var restoredBundle *sovereignv1.PolicyBundle
	if len(f.activePolicyBundleBytes) > 0 {
		var b sovereignv1.PolicyBundle
		if err := proto.Unmarshal(f.activePolicyBundleBytes, &b); err == nil {
			restoredBundle = &b
		}
	}
	shredList := make([]kms.ShredTombstone, 0, len(f.shreddedTenants))
	for _, st := range f.shreddedTenants {
		shredList = append(shredList, st)
	}
	pHub := f.policyHub
	onPol := f.onPolicyBundle
	onShred := f.onTenantShred

	protoEntries := make([]*sovereignv1.RevocationEntry, 0, len(f.revocations))
	for _, r := range f.revocations {
		protoEntries = append(protoEntries, r.toProto())
	}
	latestEpoch := f.revocationEpoch
	f.mu.Unlock()

	f.revocationHub.RestoreFromSnapshot(latestEpoch, protoEntries)
	if restoredBundle != nil {
		if pHub != nil {
			pHub.Publish(restoredBundle)
		}
		if onPol != nil {
			onPol(restoredBundle)
		}
	}
	if onShred != nil {
		for _, st := range shredList {
			onShred(st)
		}
	}
	return nil
}

// ReadStateSummary returns a thread-safe snapshot of cluster node states, policy version, and revocation epoch.
func (f *FSM) ReadStateSummary() (policyVersion, revocationEpoch uint64, nodes []*NodeRecord) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	nodes = make([]*NodeRecord, 0, len(f.nodes))
	for _, n := range f.nodes {
		copied := *n
		nodes = append(nodes, &copied)
	}
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].NodeID < nodes[j].NodeID
	})
	return f.policyVersion, f.revocationEpoch, nodes
}

// GetNode returns a cloned copy of a single registered NodeRecord if present.
func (f *FSM) GetNode(nodeID string) (*NodeRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	n, ok := f.nodes[nodeID]
	if !ok {
		return nil, false
	}
	copied := *n
	return &copied, true
}

// IsNonceConsumed reports whether nonceHex has been consumed in replicated state.
func (f *FSM) IsNonceConsumed(nonceHex string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, ok := f.consumedNonces[nonceHex]
	return ok
}

// PolicyVersion returns the highest committed policy version in Raft state.
func (f *FSM) PolicyVersion() uint64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.policyVersion
}

// IsTenantShredded reports whether (reg, tenantID) has a committed crypto-shredding tombstone in Raft state.
func (f *FSM) IsTenantShredded(reg, tenantID string) (bool, kms.ShredTombstone) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	t, ok := f.shreddedTenants[reg+":"+tenantID]
	return ok, t
}

type byteSnapshot struct {
	data []byte
}

func (b *byteSnapshot) Persist(sink raft.SnapshotSink) error {
	if _, err := sink.Write(b.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (b *byteSnapshot) Release() {}
