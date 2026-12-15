// Package controlsync synchronizes live certificate revocation deltas and Ed25519-signed
// policy bundles from the Raft Control Plane, maintaining a lock-free revocation mirror
// and forcibly severing active bidirectional gRPC sessions in real time upon revocation.
package controlsync

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/revocation"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type revocationSnapshot struct {
	epoch   uint64
	bloom   *revocation.BloomFilter
	serials map[string]string // serialHex -> reason
	spiffes map[string]string // spiffeID -> reason
}

// RevocationMirror maintains an atomic copy-on-write snapshot of revoked certificates and SPIFFE IDs.
type RevocationMirror struct {
	mu    sync.Mutex
	state atomic.Pointer[revocationSnapshot]
}

// NewRevocationMirror constructs an empty lock-free RevocationMirror.
func NewRevocationMirror() *RevocationMirror {
	m := &RevocationMirror{}
	m.state.Store(&revocationSnapshot{
		bloom:   revocation.NewBloomFilter(revocation.DefaultBloomBits, revocation.DefaultBloomHashes),
		serials: make(map[string]string),
		spiffes: make(map[string]string),
	})
	return m
}

// LatestEpoch returns the highest synchronized revocation epoch.
func (m *RevocationMirror) LatestEpoch() uint64 {
	return m.state.Load().epoch
}

// IsRevoked performs a zero-lock Bloom pre-check followed by exact serial/SPIFFE lookup.
func (m *RevocationMirror) IsRevoked(serialHex, spiffeID string) (bool, string) {
	snap := m.state.Load()
	if serialHex != "" && snap.bloom.MightContainSerial(serialHex) {
		if reason, ok := snap.serials[serialHex]; ok {
			return true, reason
		}
	}
	if spiffeID != "" && snap.bloom.MightContainSPIFFE(spiffeID) {
		if reason, ok := snap.spiffes[spiffeID]; ok {
			return true, reason
		}
	}
	return false, ""
}

// ApplyDelta atomically merges a Control Plane RevocationDelta into a new immutable snapshot.
func (m *RevocationMirror) ApplyDelta(delta *sovereignv1.RevocationDelta) {
	if delta == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	cur := m.state.Load()
	nextSerials := make(map[string]string, len(cur.serials)+len(delta.GetEntries()))
	for k, v := range cur.serials {
		nextSerials[k] = v
	}
	nextSPIFFEs := make(map[string]string, len(cur.spiffes)+len(delta.GetEntries()))
	for k, v := range cur.spiffes {
		nextSPIFFEs[k] = v
	}

	var nextBloom *revocation.BloomFilter
	if delta.GetBloomFilter() != nil {
		if bf, err := revocation.BloomFilterFromProto(delta.GetBloomFilter()); err == nil {
			nextBloom = bf
		}
	}
	if nextBloom == nil {
		nextBloom = revocation.NewBloomFilter(revocation.DefaultBloomBits, revocation.DefaultBloomHashes)
		for k := range nextSerials {
			nextBloom.AddSerial(k)
		}
		for k := range nextSPIFFEs {
			nextBloom.AddSPIFFE(k)
		}
	}

	for _, e := range delta.GetEntries() {
		reasonStr := e.GetReason().String()
		if e.GetCertSerialHex() != "" {
			nextSerials[e.GetCertSerialHex()] = reasonStr
			nextBloom.AddSerial(e.GetCertSerialHex())
		}
		if e.GetSpiffeId() != "" {
			nextSPIFFEs[e.GetSpiffeId()] = reasonStr
			nextBloom.AddSPIFFE(e.GetSpiffeId())
		}
	}

	nextEpoch := cur.epoch
	if delta.GetLatestEpoch() > nextEpoch {
		nextEpoch = delta.GetLatestEpoch()
	}

	m.state.Store(&revocationSnapshot{
		epoch:   nextEpoch,
		bloom:   nextBloom,
		serials: nextSerials,
		spiffes: nextSPIFFEs,
	})
}

// ActiveSession represents a live bidirectional gRPC telemetry stream registered on the gateway.
type ActiveSession struct {
	ID          uint64
	NodeID      string
	SPIFFEID    string
	SerialHex   string
	PeerAddr    string
	ConnectedAt time.Time
	Cancel      context.CancelFunc
	Transport   io.Closer
	severReason atomic.Pointer[string]
}

// SeverReason returns the causal reason string if this session was forcibly terminated.
func (a *ActiveSession) SeverReason() string {
	if r := a.severReason.Load(); r != nil {
		return *r
	}
	return ""
}

// SessionRegistry tracks live streaming connections for sub-millisecond mid-stream termination.
type SessionRegistry struct {
	mu           sync.Mutex
	nextID       uint64
	sessions     map[uint64]*ActiveSession
	rawConns     map[string]net.Conn // remoteAddr -> raw net.Conn
	severedCount atomic.Uint64
}

// NewSessionRegistry creates a concurrency-safe active session tracker.
func NewSessionRegistry() *SessionRegistry {
	return &SessionRegistry{
		sessions: make(map[uint64]*ActiveSession),
		rawConns: make(map[string]net.Conn),
	}
}

// TrackRawConn registers an accepted TCP/TLS connection by remote address for transport-level severance.
func (r *SessionRegistry) TrackRawConn(conn net.Conn) net.Conn {
	addr := conn.RemoteAddr().String()
	r.mu.Lock()
	r.rawConns[addr] = conn
	r.mu.Unlock()
	return &trackedConn{Conn: conn, reg: r, addr: addr}
}

// Register adds an active bidirectional stream session and returns the session handle plus an unregister callback.
func (r *SessionRegistry) Register(nodeID, spiffeID, serialHex, peerAddr string, cancel context.CancelFunc) (*ActiveSession, func()) {
	r.mu.Lock()
	r.nextID++
	id := r.nextID
	sess := &ActiveSession{
		ID:          id,
		NodeID:      nodeID,
		SPIFFEID:    spiffeID,
		SerialHex:   serialHex,
		PeerAddr:    peerAddr,
		ConnectedAt: time.Now().UTC(),
		Cancel:      cancel,
		Transport:   r.rawConns[peerAddr],
	}
	r.sessions[id] = sess
	r.mu.Unlock()

	unregister := func() {
		r.mu.Lock()
		delete(r.sessions, id)
		r.mu.Unlock()
	}
	return sess, unregister
}

// ActiveCount returns the current number of active bidirectional telemetry streams.
func (r *SessionRegistry) ActiveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

// SeveredCount returns the cumulative number of streams forcibly severed due to revocation or quarantine.
func (r *SessionRegistry) SeveredCount() uint64 {
	return r.severedCount.Load()
}

// SeverByIdentity cancels all active stream contexts matching nodeID, spiffeID, or serialHex
// and schedules hard transport socket closure after flushing gRPC status trailers.
func (r *SessionRegistry) SeverByIdentity(nodeID, spiffeID, serialHex, reason string) int {
	r.mu.Lock()
	var targets []*ActiveSession
	for id, sess := range r.sessions {
		matchNode := nodeID != "" && sess.NodeID == nodeID
		matchSPIFFE := spiffeID != "" && sess.SPIFFEID == spiffeID
		matchSerial := serialHex != "" && sess.SerialHex == serialHex
		if matchNode || matchSPIFFE || matchSerial {
			targets = append(targets, sess)
			delete(r.sessions, id)
		}
	}
	r.mu.Unlock()

	reasonCopy := reason
	for _, sess := range targets {
		sess.severReason.Store(&reasonCopy)
		sess.Cancel()
		r.severedCount.Add(1)
		if sess.Transport != nil {
			// Allow 20ms for grpc-go to flush HTTP/2 PERMISSION_DENIED trailers before hard socket close
			t := sess.Transport
			time.AfterFunc(20*time.Millisecond, func() {
				_ = t.Close()
			})
		}
	}
	return len(targets)
}

// SeverAll terminates every active session during gateway shutdown.
func (r *SessionRegistry) SeverAll(reason string) {
	r.mu.Lock()
	targets := make([]*ActiveSession, 0, len(r.sessions))
	for id, sess := range r.sessions {
		targets = append(targets, sess)
		delete(r.sessions, id)
	}
	r.mu.Unlock()

	reasonCopy := reason
	for _, sess := range targets {
		sess.severReason.Store(&reasonCopy)
		sess.Cancel()
	}
}

type trackedConn struct {
	net.Conn
	reg  *SessionRegistry
	addr string
	once sync.Once
}

func (tc *trackedConn) Close() error {
	tc.once.Do(func() {
		tc.reg.mu.Lock()
		if cur, ok := tc.reg.rawConns[tc.addr]; ok && cur == tc.Conn {
			delete(tc.reg.rawConns, tc.addr)
		}
		tc.reg.mu.Unlock()
	})
	return tc.Conn.Close()
}

// TrackedListener wraps a net.Listener so accepted connections register with SessionRegistry.
type TrackedListener struct {
	net.Listener
	Registry *SessionRegistry
}

func (tl *TrackedListener) Accept() (net.Conn, error) {
	c, err := tl.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tl.Registry != nil {
		return tl.Registry.TrackRawConn(c), nil
	}
	return c, nil
}

// SyncerConfig configures live Control Plane streaming synchronization.
type SyncerConfig struct {
	GatewayID               string
	Region                  string
	ControlPlaneAddr        string
	DialOpts                []grpc.DialOption
	PolicyEngine            *policy.Engine
	Revocations             *RevocationMirror
	Sessions                *SessionRegistry
	OnSevered               func(entry *sovereignv1.AuditEntry)
	OnRevocationConvergence func(latencyMs float64)
}

// Syncer maintains resilient gRPC streams to the Control Plane for revocations and signed policy bundles.
type Syncer struct {
	cfg             SyncerConfig
	conn            *grpc.ClientConn
	identityClient  sovereignv1.IdentityServiceClient
	policyClient    sovereignv1.PolicyServiceClient
	revocationSynced atomic.Bool
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	closeOnce       sync.Once
}

// NewSyncer dials the Control Plane and prepares background sync workers.
func NewSyncer(cfg SyncerConfig) (*Syncer, error) {
	if cfg.ControlPlaneAddr == "" {
		return nil, fmt.Errorf("ControlPlaneAddr is required")
	}
	opts := cfg.DialOpts
	if len(opts) == 0 {
		opts = []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	}
	conn, err := grpc.NewClient(cfg.ControlPlaneAddr, opts...)
	if err != nil {
		return nil, fmt.Errorf("dial control plane %s: %w", cfg.ControlPlaneAddr, err)
	}
	return &Syncer{
		cfg:            cfg,
		conn:           conn,
		identityClient: sovereignv1.NewIdentityServiceClient(conn),
		policyClient:   sovereignv1.NewPolicyServiceClient(conn),
	}, nil
}

// Start launches background revocation and policy synchronization loops.
func (s *Syncer) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel

	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		s.runRevocationLoop(ctx)
	}()
	go func() {
		defer s.wg.Done()
		s.runPolicyLoop(ctx)
	}()
}

// IsRevocationSynced reports whether the initial revocation baseline has synchronized from the Control Plane.
func (s *Syncer) IsRevocationSynced() bool {
	return s.revocationSynced.Load()
}

// WaitInitialSync blocks until the initial revocation snapshot is received and (if requirePolicy is true)
// at least one signed policy bundle is loaded.
func (s *Syncer) WaitInitialSync(ctx context.Context, requirePolicy bool) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		revOK := s.revocationSynced.Load()
		polOK := !requirePolicy || (s.cfg.PolicyEngine != nil && s.cfg.PolicyEngine.ActiveVersion() > 0)
		if revOK && polOK {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// ReportQuarantine propagates a gateway-detected node quarantine back to the Raft Control Plane.
func (s *Syncer) ReportQuarantine(ctx context.Context, spiffeID, nodeID, violationReason string) error {
	if s.identityClient == nil {
		return nil
	}
	_, err := s.identityClient.QuarantineNode(ctx, &sovereignv1.QuarantineNodeRequest{
		SpiffeId:            spiffeID,
		NodeId:              nodeID,
		Region:              s.cfg.Region,
		ViolationReason:     violationReason,
		DetectedByGatewayId: s.cfg.GatewayID,
	})
	return err
}

// Close cancels background sync streams and closes the Control Plane gRPC client channel.
func (s *Syncer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		s.wg.Wait()
		if s.conn != nil {
			err = s.conn.Close()
		}
	})
	return err
}

func (s *Syncer) runRevocationLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		fromEpoch := uint64(0)
		if s.cfg.Revocations != nil {
			fromEpoch = s.cfg.Revocations.LatestEpoch()
		}
		stream, err := s.identityClient.StreamRevocations(ctx, &sovereignv1.StreamRevocationsRequest{
			GatewayId: s.cfg.GatewayID,
			Region:    s.cfg.Region,
			FromEpoch: fromEpoch,
		})
		if err != nil {
			if !sleepContext(ctx, 50*time.Millisecond) {
				return
			}
			continue
		}

		for {
			delta, err := stream.Recv()
			if err != nil {
				break
			}
			if s.cfg.Revocations != nil {
				s.cfg.Revocations.ApplyDelta(delta)
			}
			s.revocationSynced.Store(true)

			nowMs := time.Now().UTC().UnixMilli()
			var severedAudits []*sovereignv1.AuditEntry
			for _, entry := range delta.GetEntries() {
				if s.cfg.OnRevocationConvergence != nil && entry.GetRevokedAtUnixMs() > 0 {
					latMs := float64(nowMs - entry.GetRevokedAtUnixMs())
					if latMs < 0.05 {
						latMs = 0.05
					}
					s.cfg.OnRevocationConvergence(latMs)
				}
				if s.cfg.Sessions != nil {
					reason := fmt.Sprintf("certificate revoked at epoch %d (%s)", entry.GetEpoch(), entry.GetReason().String())
					severed := s.cfg.Sessions.SeverByIdentity(entry.GetNodeId(), entry.GetSpiffeId(), entry.GetCertSerialHex(), reason)
					if severed > 0 && s.cfg.OnSevered != nil {
						severedAudits = append(severedAudits, &sovereignv1.AuditEntry{
							TimestampUnixMs: nowMs,
							EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_CERT_REVOKED,
							ActorSpiffeId:   entry.GetSpiffeId(),
							SubjectNodeId:   entry.GetNodeId(),
							SourceRegion:    entry.GetRegion(),
							TargetRegion:    s.cfg.Region,
							RevocationEpoch: entry.GetEpoch(),
							Decision:        "SEVER_ACTIVE_STREAM",
							Details:         reason,
						})
					}
				}
			}
			// Emit audit records AFTER all compromised streams in the delta batch have been severed
			for _, ae := range severedAudits {
				s.cfg.OnSevered(ae)
			}
		}

		if !sleepContext(ctx, 50*time.Millisecond) {
			return
		}
	}
}

func (s *Syncer) runPolicyLoop(ctx context.Context) {
	if s.cfg.PolicyEngine == nil {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		stream, err := s.policyClient.StreamPolicyBundles(ctx, &sovereignv1.StreamPolicyBundlesRequest{
			GatewayId:    s.cfg.GatewayID,
			Region:       s.cfg.Region,
			KnownVersion: s.cfg.PolicyEngine.ActiveVersion(),
		})
		if err != nil {
			if !sleepContext(ctx, 50*time.Millisecond) {
				return
			}
			continue
		}

		for {
			bundle, err := stream.Recv()
			if err != nil {
				break
			}
			_ = s.cfg.PolicyEngine.VerifyAndReload(bundle)
		}

		if !sleepContext(ctx, 50*time.Millisecond) {
			return
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
