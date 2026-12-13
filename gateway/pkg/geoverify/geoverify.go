// Package geoverify validates Ed25519-signed GeoClaimTokens (SPIFFE binding, regional boundary,
// peer source IP CIDR subnet envelope, attested RTT bound, and expiring anti-replay nonces)
// and drives the automatic Node Quarantine State Machine.
package geoverify

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/controlsync"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/tlsguard"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

const (
	MetadataKeyGeoToken     = "x-sovereign-geo-token"
	MetadataKeyMeasuredRTT  = "x-sovereign-measured-rtt-us"
	MaxEncodedGeoTokenBytes = 4096
	DefaultMaxNonceCache    = 65536
	DefaultMaxClockSkew     = 30 * time.Second
)

var (
	ErrMissingGeoClaim     = errors.New("missing x-sovereign-geo-token metadata")
	ErrMalformedGeoClaim   = errors.New("malformed geo-claim token encoding")
	ErrGeoSignatureInvalid = errors.New("geo-claim Ed25519 signature verification failed")
	ErrGeoSPIFFEMismatch   = errors.New("geo-claim SPIFFE ID does not match mTLS leaf identity")
	ErrGeoRegionMismatch   = errors.New("geo-claim region mismatches mTLS SPIFFE or gateway boundary")
	ErrGeoSubnetViolation  = errors.New("peer source IP outside permitted regional CIDR envelope")
	ErrGeoRTTViolation     = errors.New("measured RTT exceeds regional physical latency envelope")
	ErrGeoTokenExpired     = errors.New("geo-claim token expired or outside clock skew window")
	ErrGeoNonceReplayed    = errors.New("geo-claim token anti-replay nonce already consumed")
	ErrNodeIsQuarantined   = errors.New("node is quarantined due to security/geo violation")
)

// QuarantineRecord captures an immutable node transition into QUARANTINED state.
type QuarantineRecord struct {
	NodeID        string
	SPIFFEID      string
	Region        string
	Reason        string
	QuarantinedAt time.Time
}

// QuarantineReporter pushes gateway-initiated node quarantine events to the Raft Control Plane.
type QuarantineReporter interface {
	ReportQuarantine(ctx context.Context, spiffeID, nodeID, violationReason string) error
}

// QuarantineManager implements a lock-free-readable Node Quarantine State Machine.
type QuarantineManager struct {
	region               string
	gatewayID            string
	sessions             *controlsync.SessionRegistry
	reporter             QuarantineReporter
	onAudit              func(*sovereignv1.AuditEntry)
	abuseThreshold       int

	mu          sync.Mutex
	abuseCounts map[string]int
	snapshot    atomic.Pointer[map[string]QuarantineRecord]
}

// QuarantineConfig configures automatic quarantine thresholds and reporting hooks.
type QuarantineConfig struct {
	Region         string
	GatewayID      string
	Sessions       *controlsync.SessionRegistry
	Reporter       QuarantineReporter
	OnAudit        func(*sovereignv1.AuditEntry)
	AbuseThreshold int // Protocol abuse threshold before auto-quarantine (default 3)
}

// NewQuarantineManager constructs an initialized QuarantineManager.
func NewQuarantineManager(cfg QuarantineConfig) *QuarantineManager {
	thresh := cfg.AbuseThreshold
	if thresh <= 0 {
		thresh = 3
	}
	qm := &QuarantineManager{
		region:         cfg.Region,
		gatewayID:      cfg.GatewayID,
		sessions:       cfg.Sessions,
		reporter:       cfg.Reporter,
		onAudit:        cfg.OnAudit,
		abuseThreshold: thresh,
		abuseCounts:    make(map[string]int),
	}
	empty := make(map[string]QuarantineRecord)
	qm.snapshot.Store(&empty)
	return qm
}

// IsQuarantined performs a zero-lock lookup by nodeID or spiffeID.
func (qm *QuarantineManager) IsQuarantined(nodeID, spiffeID string) (bool, string) {
	m := *qm.snapshot.Load()
	if nodeID != "" {
		if rec, ok := m["node:"+nodeID]; ok {
			return true, rec.Reason
		}
	}
	if spiffeID != "" {
		if rec, ok := m["spiffe:"+spiffeID]; ok {
			return true, rec.Reason
		}
	}
	return false, ""
}

// Quarantine immediately transitions (nodeID, spiffeID) into QUARANTINED state, severs all
// active streams, emits an audit record, and reports the quarantine to the Control Plane.
func (qm *QuarantineManager) Quarantine(nodeID, spiffeID, srcRegion, reason string) QuarantineRecord {
	now := time.Now().UTC()
	rec := QuarantineRecord{
		NodeID:        nodeID,
		SPIFFEID:      spiffeID,
		Region:        srcRegion,
		Reason:        reason,
		QuarantinedAt: now,
	}

	qm.mu.Lock()
	cur := *qm.snapshot.Load()
	if nodeID != "" {
		if existing, already := cur["node:"+nodeID]; already {
			qm.mu.Unlock()
			return existing
		}
	}
	next := make(map[string]QuarantineRecord, len(cur)+2)
	for k, v := range cur {
		next[k] = v
	}
	if nodeID != "" {
		next["node:"+nodeID] = rec
	}
	if spiffeID != "" {
		next["spiffe:"+spiffeID] = rec
	}
	qm.snapshot.Store(&next)
	qm.mu.Unlock()

	if qm.sessions != nil {
		qm.sessions.SeverByIdentity(nodeID, spiffeID, "", "QUARANTINED: "+reason)
	}
	if qm.onAudit != nil {
		qm.onAudit(&sovereignv1.AuditEntry{
			TimestampUnixMs: now.UnixMilli(),
			EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_NODE_QUARANTINED,
			ActorSpiffeId:   spiffeID,
			SubjectNodeId:   nodeID,
			SourceRegion:    srcRegion,
			TargetRegion:    qm.region,
			Decision:        "QUARANTINE_NODE",
			Details:         reason,
		})
	}
	if qm.reporter != nil {
		go func() {
			rCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = qm.reporter.ReportQuarantine(rCtx, spiffeID, nodeID, reason)
		}()
	}
	return rec
}

// RecordProtocolAbuse increments a node's abuse counter and quarantines it once threshold is reached.
func (qm *QuarantineManager) RecordProtocolAbuse(nodeID, spiffeID, srcRegion, reason string) (quarantined bool) {
	qm.mu.Lock()
	key := nodeID
	if key == "" {
		key = spiffeID
	}
	qm.abuseCounts[key]++
	count := qm.abuseCounts[key]
	qm.mu.Unlock()

	if count >= qm.abuseThreshold {
		qm.Quarantine(nodeID, spiffeID, srcRegion, fmt.Sprintf("repeated protocol abuse (%d/%d): %s", count, qm.abuseThreshold, reason))
		return true
	}
	return false
}

// VerifierConfig configures cryptographic GeoClaimToken verification.
type VerifierConfig struct {
	GatewayRegion string
	GeoVerifyKey  ed25519.PublicKey
	Quarantine    *QuarantineManager
	MaxNonceCache int
	OnAudit       func(*sovereignv1.AuditEntry)
	Clock         func() time.Time
}

// Verifier validates signed GeoClaimTokens and enforces subnet, RTT, and anti-replay bounds.
type Verifier struct {
	region        string
	verifyKey     ed25519.PublicKey
	quarantine    *QuarantineManager
	maxNonceCache int
	onAudit       func(*sovereignv1.AuditEntry)
	clock         func() time.Time

	nonceMu       sync.Mutex
	consumedNonce map[string]int64 // nonceHex -> expiresAtUnixMs
	nonceOrder    []string
}

// NewVerifier initializes a regional cryptographic Geo-Claim Verifier.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if !region.IsValid(cfg.GatewayRegion) {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, cfg.GatewayRegion)
	}
	if len(cfg.GeoVerifyKey) != ed25519.PublicKeySize {
		return nil, errors.New("GeoVerifyKey must be a 32-byte Ed25519 public key")
	}
	maxCache := cfg.MaxNonceCache
	if maxCache <= 0 {
		maxCache = DefaultMaxNonceCache
	}
	clockFn := cfg.Clock
	if clockFn == nil {
		clockFn = func() time.Time { return time.Now().UTC() }
	}

	return &Verifier{
		region:        cfg.GatewayRegion,
		verifyKey:     append(ed25519.PublicKey(nil), cfg.GeoVerifyKey...),
		quarantine:    cfg.Quarantine,
		maxNonceCache: maxCache,
		onAudit:       cfg.OnAudit,
		clock:         clockFn,
		consumedNonce: make(map[string]int64),
	}, nil
}

// EncodeGeoClaimHeader serializes and base64url-encodes a GeoClaimToken for gRPC metadata transport.
func EncodeGeoClaimHeader(tok *sovereignv1.GeoClaimToken) (string, error) {
	raw, err := proto.Marshal(tok)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeGeoClaimHeader decodes a base64url (or standard base64) GeoClaimToken header with strict size caps.
func DecodeGeoClaimHeader(encoded string) (*sovereignv1.GeoClaimToken, error) {
	if len(encoded) == 0 || len(encoded) > MaxEncodedGeoTokenBytes {
		return nil, fmt.Errorf("%w: invalid header length %d", ErrMalformedGeoClaim, len(encoded))
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("%w: base64 decode: %v", ErrMalformedGeoClaim, err)
		}
	}
	var tok sovereignv1.GeoClaimToken
	if err := proto.Unmarshal(raw, &tok); err != nil {
		return nil, fmt.Errorf("%w: protobuf unmarshal: %v", ErrMalformedGeoClaim, err)
	}
	return &tok, nil
}

// VerifyStreamContext extracts and validates the incoming stream's GeoClaimToken against peer mTLS identity.
func (v *Verifier) VerifyStreamContext(ctx context.Context, peerID *tlsguard.PeerIdentity) (*sovereignv1.GeoClaimToken, error) {
	if peerID == nil || peerID.SPIFFE == nil {
		return nil, tlsguard.ErrMissingPeerCertificate
	}
	if v.quarantine != nil {
		if q, reason := v.quarantine.IsQuarantined(peerID.SPIFFE.NodeID, peerID.SPIFFE.Raw); q {
			return nil, fmt.Errorf("%w: %s", ErrNodeIsQuarantined, reason)
		}
	}

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, v.rejectAndQuarantine(peerID, ErrMissingGeoClaim, "missing gRPC metadata")
	}
	vals := md.Get(MetadataKeyGeoToken)
	if len(vals) == 0 || strings.TrimSpace(vals[0]) == "" {
		return nil, v.rejectAndQuarantine(peerID, ErrMissingGeoClaim, "missing x-sovereign-geo-token")
	}

	var measuredRTTUs uint64
	if rttVals := md.Get(MetadataKeyMeasuredRTT); len(rttVals) > 0 {
		if parsedRTT, err := strconv.ParseUint(rttVals[0], 10, 64); err == nil {
			measuredRTTUs = parsedRTT
		}
	}

	tok, err := DecodeGeoClaimHeader(vals[0])
	if err != nil {
		return nil, v.rejectAndQuarantine(peerID, err, err.Error())
	}

	if err := v.VerifyToken(tok, peerID, measuredRTTUs); err != nil {
		return nil, err
	}
	return tok, nil
}

// VerifyToken cryptographically validates tok against peerID, source CIDR, RTT envelope, and anti-replay state.
func (v *Verifier) VerifyToken(tok *sovereignv1.GeoClaimToken, peerID *tlsguard.PeerIdentity, observedRTTUs uint64) error {
	if tok == nil {
		return v.rejectAndQuarantine(peerID, ErrMalformedGeoClaim, "nil GeoClaimToken")
	}
	if len(tok.GetSignatureEd25519()) != ed25519.SignatureSize || len(tok.GetTokenNonce()) != 16 {
		return v.rejectAndQuarantine(peerID, ErrGeoSignatureInvalid, "invalid signature or nonce length")
	}

	transcript, err := pki.BuildGeoClaimTranscript(tok)
	if err != nil {
		return v.rejectAndQuarantine(peerID, ErrMalformedGeoClaim, err.Error())
	}
	if !ed25519.Verify(v.verifyKey, transcript, tok.GetSignatureEd25519()) {
		return v.rejectAndQuarantine(peerID, ErrGeoSignatureInvalid, "Ed25519 signature mismatch")
	}

	// 1. Match SPIFFE ID and Region against mTLS Leaf Certificate & Gateway Jurisdiction
	if tok.GetSpiffeId() != peerID.SPIFFE.Raw {
		return v.rejectAndQuarantine(peerID, ErrGeoSPIFFEMismatch,
			fmt.Sprintf("token spiffe %q != mTLS spiffe %q", tok.GetSpiffeId(), peerID.SPIFFE.Raw))
	}
	if tok.GetRegion() != peerID.Region || tok.GetRegion() != v.region {
		return v.rejectAndQuarantine(peerID, ErrGeoRegionMismatch,
			fmt.Sprintf("token region %q != mTLS/gateway region %q", tok.GetRegion(), v.region))
	}

	// 2. Validate Token Time Bounds
	now := v.clock()
	nowMs := now.UnixMilli()
	if nowMs > tok.GetExpiresAtUnixMs() || tok.GetIssuedAtUnixMs() > now.Add(DefaultMaxClockSkew).UnixMilli() {
		return v.rejectAndQuarantine(peerID, ErrGeoTokenExpired, "geo-claim token outside validity window")
	}

	// 3. Validate Peer Source IP against Permitted Regional CIDR Envelope
	if cidr := tok.GetAllowedCidr(); cidr != "" && cidr != "0.0.0.0/0" && cidr != "::/0" {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return v.rejectAndQuarantine(peerID, ErrGeoSubnetViolation, "invalid allowed_cidr in token: "+cidr)
		}
		peerIP, ok := extractPeerAddr(peerID.RemoteAddr)
		if !ok || !prefix.Contains(peerIP) {
			return v.rejectAndQuarantine(peerID, ErrGeoSubnetViolation,
				fmt.Sprintf("peer IP %v outside allowed CIDR %s", peerID.RemoteAddr, cidr))
		}
	}

	// 4. Enforce Regional Physical RTT Upper Bound
	if tok.GetMaxRttUs() > 0 && observedRTTUs > tok.GetMaxRttUs() {
		return v.rejectAndQuarantine(peerID, ErrGeoRTTViolation,
			fmt.Sprintf("observed RTT %d us exceeds max_rtt_us %d us", observedRTTUs, tok.GetMaxRttUs()))
	}

	// 5. Consume Single-Use Token Nonce in Bounded Expiring Anti-Replay Cache
	nonceHex := hex.EncodeToString(tok.GetTokenNonce())
	if !v.consumeNonce(nonceHex, tok.GetExpiresAtUnixMs(), nowMs) {
		return v.rejectAndQuarantine(peerID, ErrGeoNonceReplayed, "replayed geo-claim nonce "+nonceHex)
	}

	return nil
}

func (v *Verifier) consumeNonce(nonceHex string, expiresAtMs, nowMs int64) bool {
	v.nonceMu.Lock()
	defer v.nonceMu.Unlock()

	if exp, exists := v.consumedNonce[nonceHex]; exists {
		if exp >= nowMs {
			return false
		}
	}

	// Bounded cache maintenance: evict expired entries or oldest FIFO entry when full
	if len(v.consumedNonce) >= v.maxNonceCache {
		compacted := v.nonceOrder[:0]
		for _, k := range v.nonceOrder {
			if exp, ok := v.consumedNonce[k]; ok {
				if exp < nowMs {
					delete(v.consumedNonce, k)
				} else {
					compacted = append(compacted, k)
				}
			}
		}
		v.nonceOrder = compacted
		if len(v.consumedNonce) >= v.maxNonceCache && len(v.nonceOrder) > 0 {
			oldest := v.nonceOrder[0]
			v.nonceOrder = v.nonceOrder[1:]
			delete(v.consumedNonce, oldest)
		}
	}

	v.consumedNonce[nonceHex] = expiresAtMs
	v.nonceOrder = append(v.nonceOrder, nonceHex)
	return true
}

func (v *Verifier) rejectAndQuarantine(peerID *tlsguard.PeerIdentity, cause error, details string) error {
	var spiffeRaw, nodeID, srcReg string
	if peerID != nil && peerID.SPIFFE != nil {
		spiffeRaw = peerID.SPIFFE.Raw
		nodeID = peerID.SPIFFE.NodeID
		srcReg = peerID.Region
	}
	if v.onAudit != nil {
		v.onAudit(&sovereignv1.AuditEntry{
			TimestampUnixMs: v.clock().UnixMilli(),
			EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_GEO_CLAIM_REJECTED,
			ActorSpiffeId:   spiffeRaw,
			SubjectNodeId:   nodeID,
			SourceRegion:    srcReg,
			TargetRegion:    v.region,
			Decision:        "REJECT_GEO_CLAIM",
			Details:         details,
		})
	}
	if v.quarantine != nil && (nodeID != "" || spiffeRaw != "") {
		v.quarantine.Quarantine(nodeID, spiffeRaw, srcReg, details)
	}
	return fmt.Errorf("%w: %s", cause, details)
}

func extractPeerAddr(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(tcpAddr.IP); ok {
			return ip.Unmap(), true
		}
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return ap.Addr().Unmap(), true
	}
	if ip, err := netip.ParseAddr(addr.String()); err == nil {
		return ip.Unmap(), true
	}
	return netip.Addr{}, false
}
