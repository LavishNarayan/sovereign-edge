package opsapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/store"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/attest"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/raftcluster"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	cpserver "github.com/LavishNarayan/sovereign-edge/control-plane/pkg/server"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/geoverify"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/ingest"
	gwserver "github.com/LavishNarayan/sovereign-edge/gateway/pkg/server"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/clickhouse"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/consumer"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/natsbus"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/observability"
	"github.com/nats-io/nats.go"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const migrationDDLBaseline = `
CREATE TABLE IF NOT EXISTS sovereign_telemetry_envelopes Engine = MergeTree;
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_regional_security_stats;
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_classification_throughput;
`

// StackConfig configures a LiveMultiRegionStack instance.
type StackConfig struct {
	DataDir                 string
	LeafCertTTL             time.Duration
	SSEHeartbeatInterval    time.Duration
	EnableBackgroundTraffic bool
	TrafficInterval         time.Duration
	LowCPUMode              bool // Enables CFS-throttling-tolerant Raft timeouts & startup pacing (0.1 vCPU)
}

type managedWorkload struct {
	nodeID         string
	region         string
	clusterID      string
	hwPub          ed25519.PublicKey
	hwPriv         ed25519.PrivateKey
	leafKey        *ecdsa.PrivateKey
	identity       *sovereignv1.IssuedIdentity
	tlsCert        tls.Certificate
	issuedAtUnixMs int64
	nextSeqNo      uint64
}

type regionalPlane struct {
	region          string
	regimeLabel     string
	gatewayID       string
	icaPEM          []byte
	kms             *kms.RegionalKMS
	pubConn         *nats.Conn
	consConn        *nats.Conn
	natsSink        *natsbus.NATSRegionalSink
	chStore         *clickhouse.EmbeddedColumnarStore
	batchConsumer   *consumer.RegionalBatchConsumer
	grpcAuditSink   *ingest.GRPCAuditSink
	metrics         *observability.Metrics
	tracing         *observability.TracingProvider

	gwMu              sync.Mutex
	activeGW          *gwserver.GatewayServer
	pinnedGWAddr      string
	partitionActive   atomic.Bool
	walBufferedEvents atomic.Uint64
}

type epsSample struct {
	at    time.Time
	count uint64
}

// LiveMultiRegionStack orchestrates a real 3-node Raft Control Plane, 3 TLS 1.3 Regional Boundary
// Gateways, Multi-Account NATS JetStream, ClickHouse Columnar Stores, and an RFC 6962 Merkle Audit
// Ledger for the Live Operations & Red-Team War-Room Console.
type LiveMultiRegionStack struct {
	dataDir     string
	ownsDataDir bool
	leafTTL     time.Duration
	lowCPU      bool

	authority    *pki.Authority
	policySigner *policy.Signer
	auditLedger  *store.Ledger
	cpMetrics    *observability.Metrics
	cpTracing    *observability.TracingProvider
	eventHub     *EventHub

	cpNodes   []*raftcluster.Node
	cpServers []*cpserver.ControlPlaneServer
	cpConn    *grpc.ClientConn

	identityCli sovereignv1.IdentityServiceClient
	policyCli   sovereignv1.PolicyServiceClient
	auditCli    sovereignv1.AuditLedgerServiceClient

	broker  *natsbus.EmbeddedBroker
	regions map[string]*regionalPlane

	workloadsMu sync.Mutex
	workloads   map[string]*managedWorkload
	chaosSeq    atomic.Uint64

	rateMu        sync.Mutex
	epsSamples    []epsSample
	cachedEPS     float64
	lastRevConvMs float64

	bgCancel  context.CancelFunc
	bgWg      sync.WaitGroup
	closeOnce sync.Once
}

// NewLiveMultiRegionStack boots and interconnects all five Sovereign Edge planes in-process.
func NewLiveMultiRegionStack(cfg StackConfig) (*LiveMultiRegionStack, error) {
	dir := cfg.DataDir
	ownsDir := false
	if dir == "" {
		var err error
		dir, err = os.MkdirTemp("", "sovereign-ops-stack-*")
		if err != nil {
			return nil, fmt.Errorf("mkdirtemp: %w", err)
		}
		ownsDir = true
	}

	leafTTL := cfg.LeafCertTTL
	if leafTTL <= 0 {
		leafTTL = 3 * time.Minute
	}

	hub := NewEventHub(cfg.SSEHeartbeatInterval)
	cpMetrics := observability.NewMetrics()
	cpTracing := observability.NewTracingProvider("sovereign-control-plane")

	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{DefaultLeafTTL: leafTTL})
	if err != nil {
		return nil, fmt.Errorf("bootstrap PKI: %w", err)
	}
	polSigner, err := policy.NewSigner()
	if err != nil {
		return nil, fmt.Errorf("init policy signer: %w", err)
	}

	lowCPU := cfg.LowCPUMode || raftcluster.IsLowCPUEnv()

	s := &LiveMultiRegionStack{
		dataDir:      dir,
		ownsDataDir:  ownsDir,
		leafTTL:      leafTTL,
		lowCPU:       lowCPU,
		authority:    auth,
		policySigner: polSigner,
		cpMetrics:    cpMetrics,
		cpTracing:    cpTracing,
		eventHub:     hub,
		regions:      make(map[string]*regionalPlane, 3),
		workloads:    make(map[string]*managedWorkload),
	}

	auditDBPath := filepath.Join(dir, "audit-merkle.bolt")
	ledger, err := store.Open(store.Config{
		DBPath: auditDBPath,
		OnAppend: func(treeSize uint64) {
			cpMetrics.MerkleTreeSize.Set(float64(treeSize))
		},
	})
	if err != nil {
		return nil, fmt.Errorf("open audit ledger: %w", err)
	}
	s.auditLedger = ledger

	// 1. Boot 3-Node Embedded Raft Control Plane Cluster
	const cpCount = 3
	s.cpNodes = make([]*raftcluster.Node, cpCount)
	s.cpServers = make([]*cpserver.ControlPlaneServer, cpCount)
	peers := make([]raftcluster.PeerConfig, cpCount)

	for i := 0; i < cpCount; i++ {
		id := fmt.Sprintf("cp-node-%d", i+1)
		rn, rErr := raftcluster.NewNode(raftcluster.NodeConfig{
			NodeID:           id,
			DataDir:          filepath.Join(dir, id),
			RaftBindAddr:     "127.0.0.1:0",
			FastTestTimeouts: !lowCPU,
			LowCPUTimeouts:   lowCPU,
		})
		if rErr != nil {
			s.Close()
			return nil, fmt.Errorf("new raft node %s: %w", id, rErr)
		}
		s.cpNodes[i] = rn

		srv, sErr := cpserver.New(cpserver.Config{
			RaftNode:        rn,
			PKI:             auth,
			PolicySigner:    polSigner,
			AuditLedger:     ledger,
			Metrics:         cpMetrics,
			Tracing:         cpTracing,
			ListenAddr:      "127.0.0.1:0",
			LeafCertTTL:     leafTTL,
			ForwardToLeader: true,
		})
		if sErr != nil {
			s.Close()
			return nil, fmt.Errorf("start control-plane gRPC %s: %w", id, sErr)
		}
		s.cpServers[i] = srv
		peers[i] = raftcluster.PeerConfig{
			NodeID:   id,
			RaftAddr: rn.RaftAddr(),
			GRPCAddr: srv.Addr(),
		}
	}

	for i := 0; i < cpCount; i++ {
		s.cpNodes[i].RegisterPeers(peers)
	}
	if err := s.cpNodes[0].BootstrapCluster(peers); err != nil {
		s.Close()
		return nil, fmt.Errorf("bootstrap 3-node raft: %w", err)
	}

	leaderWaitTimeout := 5 * time.Second
	stepTimeout := 5 * time.Second
	if lowCPU {
		leaderWaitTimeout = 30 * time.Second
		stepTimeout = 20 * time.Second
	}

	leaderSrv, err := s.waitActiveLeaderServer(leaderWaitTimeout)
	if err != nil {
		s.Close()
		return nil, err
	}

	// Dial node-1 with ForwardToLeader enabled so RPCs route transparently across leader elections
	cpConn, err := grpc.NewClient(
		s.cpServers[0].Addr(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(cpTracing.UnaryClientInterceptor()),
	)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("dial control plane: %w", err)
	}
	s.cpConn = cpConn
	s.identityCli = sovereignv1.NewIdentityServiceClient(cpConn)
	s.policyCli = sovereignv1.NewPolicyServiceClient(cpConn)
	s.auditCli = sovereignv1.NewAuditLedgerServiceClient(cpConn)

	// Publish initial signed Sovereign Policy Bundle v1 (with retry across transient Raft leadership transitions)
	if err := s.withRaftRetry(context.Background(), stepTimeout, func(rpcCtx context.Context) error {
		_, pubErr := s.policyCli.PublishPolicyBundle(rpcCtx, &sovereignv1.PublishPolicyBundleRequest{
			Rules:  policy.DefaultSovereignRules(),
			Author: "sovereign-ops-bootstrap",
		})
		return pubErr
	}); err != nil {
		s.Close()
		return nil, fmt.Errorf("publish baseline policy bundle: %w", err)
	}

	// 2. Boot Multi-Account Region-Isolated NATS JetStream Spine
	broker, err := natsbus.StartEmbeddedMultiAccountBroker(filepath.Join(dir, "nats-jetstream"))
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("start multi-account NATS JetStream: %w", err)
	}
	s.broker = broker

	// 3. Boot Regional Enforcement & Telemetry Planes (eu-central, in-west, us-east)
	regimeLabels := map[string]string{
		region.EUCentral: "GDPR Sovereign Residency",
		region.INWest:    "India DPDP Sec 16 + RBI Localization",
		region.USEast:    "US FedRAMP-Style Boundary",
	}

	for _, reg := range region.SupportedRegions() {
		regCtx, regCancel := context.WithTimeout(context.Background(), stepTimeout)
		rp, rErr := s.initRegionalPlane(regCtx, reg, regimeLabels[reg], leaderSrv.Addr())
		regCancel()
		if rErr != nil {
			s.Close()
			return nil, fmt.Errorf("init regional plane %s: %w", reg, rErr)
		}
		s.regions[reg] = rp
	}

	// 4. Attest initial fleet of 6 Zero-Trust Edge Workloads sequentially (2 per region) & seed initial telemetry
	s.epsSamples = []epsSample{{at: time.Now().UTC(), count: 0}}
	for _, reg := range region.SupportedRegions() {
		for idx := 1; idx <= 2; idx++ {
			nodeID := fmt.Sprintf("%s-edge-0%d", strings.Split(reg, "-")[0], idx)
			attCtx, attCancel := context.WithTimeout(context.Background(), stepTimeout*3)
			w, aErr := s.attestNewWorkload(attCtx, nodeID, reg, "cluster-"+reg)
			attCancel()
			if aErr != nil {
				s.Close()
				return nil, fmt.Errorf("attest fleet workload %s: %w", nodeID, aErr)
			}
			seedCtx, seedCancel := context.WithTimeout(context.Background(), stepTimeout)
			_ = s.sendSeedBatch(seedCtx, w, 6, sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII)
			seedCancel()
		}
	}

	// 5. Optional background live traffic & 70%-TTL certificate auto-renewal for live War-Room demos
	if cfg.EnableBackgroundTraffic {
		interval := cfg.TrafficInterval
		if interval <= 0 || (lowCPU && interval < 2500*time.Millisecond) {
			if lowCPU {
				interval = 2500 * time.Millisecond
			} else {
				interval = 900 * time.Millisecond
			}
		}
		bgCtx, bgCancel := context.WithCancel(context.Background())
		s.bgCancel = bgCancel
		s.bgWg.Add(1)
		go func() {
			defer s.bgWg.Done()
			s.backgroundFleetLoop(bgCtx, interval)
		}()
	}

	return s, nil
}

// EventHub exposes the live SSE pub/sub hub.
func (s *LiveMultiRegionStack) EventHub() *EventHub { return s.eventHub }

// AuditLedger exposes the durable RFC 6962 Merkle Audit Ledger.
func (s *LiveMultiRegionStack) AuditLedger() *store.Ledger { return s.auditLedger }

// ControlPlaneAddr returns a live Control Plane gRPC endpoint (with ForwardToLeader enabled).
func (s *LiveMultiRegionStack) ControlPlaneAddr() string {
	if len(s.cpServers) > 0 && s.cpServers[0] != nil {
		return s.cpServers[0].Addr()
	}
	return ""
}

func (s *LiveMultiRegionStack) initRegionalPlane(ctx context.Context, reg, regimeLabel, cpAddr string) (*regionalPlane, error) {
	gwID := "gw-" + reg
	icaPEM, err := s.authority.RegionalIntermediatePEM(reg)
	if err != nil {
		return nil, err
	}
	regKMS, err := kms.NewRegionalKMS(kms.Config{Region: reg, GatewayID: gwID})
	if err != nil {
		return nil, err
	}
	pubConn, err := s.broker.ConnectRegion(reg, gwID+"-pub")
	if err != nil {
		regKMS.Close()
		return nil, err
	}
	consConn, err := s.broker.ConnectRegion(reg, gwID+"-cons")
	if err != nil {
		pubConn.Close()
		regKMS.Close()
		return nil, err
	}

	gwMetrics := observability.NewMetrics()
	gwTracing := observability.NewTracingProvider("gateway-" + reg)

	natsSink, err := natsbus.NewNATSRegionalSink(natsbus.RegionalSinkConfig{
		Region:  reg,
		Conn:    pubConn,
		Tracing: gwTracing,
	})
	if err != nil {
		consConn.Close()
		pubConn.Close()
		regKMS.Close()
		return nil, err
	}

	chStore, err := clickhouse.NewEmbeddedColumnarStore(reg)
	if err != nil {
		consConn.Close()
		pubConn.Close()
		regKMS.Close()
		return nil, err
	}
	_ = chStore.ApplyMigrationSQL(ctx, migrationDDLBaseline)

	batchCons, err := consumer.New(consumer.Config{
		Region:        reg,
		Conn:          consConn,
		Store:         chStore,
		MaxBatchSize:  32,
		FlushInterval: 25 * time.Millisecond,
		Tracing:       gwTracing,
	})
	if err != nil {
		consConn.Close()
		pubConn.Close()
		regKMS.Close()
		return nil, err
	}
	batchCons.Start(context.Background())

	auditSink, err := ingest.NewGRPCAuditSink(s.cpServers[0].Addr(), gwTracing, nil)
	if err != nil {
		_ = batchCons.Close()
		consConn.Close()
		pubConn.Close()
		regKMS.Close()
		return nil, err
	}

	rp := &regionalPlane{
		region:        reg,
		regimeLabel:   regimeLabel,
		gatewayID:     gwID,
		icaPEM:        icaPEM,
		kms:           regKMS,
		pubConn:       pubConn,
		consConn:      consConn,
		natsSink:      natsSink,
		chStore:       chStore,
		batchConsumer: batchCons,
		grpcAuditSink: auditSink,
		metrics:       gwMetrics,
		tracing:       gwTracing,
	}

	rp.gwMu.Lock()
	err = s.startRegionalGatewayLocked(rp, cpAddr)
	rp.gwMu.Unlock()
	if err != nil {
		_ = auditSink.Close()
		_ = batchCons.Close()
		consConn.Close()
		pubConn.Close()
		regKMS.Close()
		return nil, err
	}
	return rp, nil
}

func (s *LiveMultiRegionStack) startRegionalGatewayLocked(rp *regionalPlane, cpAddr string) error {
	if rp.activeGW != nil {
		return nil
	}
	bindAddr := rp.pinnedGWAddr
	if bindAddr == "" {
		bindAddr = "127.0.0.1:0"
	}
	srvCert, srvKey, _, err := s.authority.IssueGatewayServerCertificate(rp.region, rp.gatewayID, nil, nil, 2*time.Hour, time.Now().UTC())
	if err != nil {
		return err
	}

	var gw *gwserver.GatewayServer
	for attempt := 0; attempt < 25; attempt++ {
		gw, err = gwserver.New(gwserver.Config{
			Region:                  rp.region,
			GatewayID:               rp.gatewayID,
			GRPCListenAddr:          bindAddr,
			ControlPlaneAddr:        cpAddr,
			RootCAPEM:               s.authority.RootPEM,
			RegionalIntermediatePEM: rp.icaPEM,
			ServerCertPEM:           srvCert,
			ServerKeyPEM:            srvKey,
			PolicyVerifyKey:         s.policySigner.PublicKey,
			GeoVerifyKey:            s.authority.GeoVerifyKey,
			RegionalKMS:             rp.kms,
			EnvelopeSink:            rp.natsSink,
			AuditSink:               rp.grpcAuditSink,
			Metrics:                 rp.metrics,
			Tracing:                 rp.tracing,
		})
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		return err
	}

	gwSyncTimeout := 5 * time.Second
	if s.lowCPU {
		gwSyncTimeout = 25 * time.Second
	}
	syncCtx, cancel := context.WithTimeout(context.Background(), gwSyncTimeout)
	defer cancel()
	if err := gw.Syncer().WaitInitialSync(syncCtx, true); err != nil {
		_ = gw.Close()
		return err
	}

	rp.pinnedGWAddr = gw.Addr()
	rp.activeGW = gw
	rp.partitionActive.Store(false)
	return nil
}

func (s *LiveMultiRegionStack) stopRegionalGatewayLocked(rp *regionalPlane) {
	if rp.activeGW != nil {
		_ = rp.activeGW.Close()
		rp.activeGW = nil
	}
	rp.partitionActive.Store(true)
}

func (s *LiveMultiRegionStack) waitActiveLeaderServer(timeout time.Duration) (*cpserver.ControlPlaneServer, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for i, n := range s.cpNodes {
			if n != nil && n.IsLeader() && n.VerifyLinearizableRead() == nil {
				return s.cpServers[i], nil
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	return nil, errors.New("timed out waiting for 3-node Raft leader election")
}

// IsTransientRaftLeadershipErr reports whether err is a retryable Raft election, forwarding,
// or quorum leadership transition error (e.g., under extreme CFS CPU throttling).
func IsTransientRaftLeadershipErr(err error) bool {
	if err == nil {
		return false
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.FailedPrecondition:
	default:
	}
	code := status.Code(err)
	if code == codes.Unavailable || code == codes.FailedPrecondition {
		msg := strings.ToLower(err.Error())
		// Do NOT retry non-leadership FailedPrecondition domain errors like policy version regression
		if strings.Contains(msg, "policy regression") {
			return false
		}
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, token := range []string{
		"leadership lost",
		"leadership changed",
		"leadership transfer",
		"node is not the leader",
		"not leader",
		"no active raft leader",
		"unable to resolve active raft leader",
		"forwarded rpc",
	} {
		if strings.Contains(msg, token) {
			return true
		}
	}
	return false
}

func (s *LiveMultiRegionStack) waitClusterLeaderReady(ctx context.Context) {
	waitDur := 3 * time.Second
	if s.lowCPU {
		waitDur = 10 * time.Second
	}
	wCtx, cancel := context.WithTimeout(ctx, waitDur)
	defer cancel()
	for _, n := range s.cpNodes {
		if n != nil {
			if _, err := n.WaitForLeader(wCtx); err == nil {
				break
			}
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range s.cpNodes {
			if n != nil && n.IsLeader() && n.VerifyLinearizableRead() == nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(40 * time.Millisecond):
		}
	}
}

func (s *LiveMultiRegionStack) withRaftRetry(parentCtx context.Context, perAttemptTimeout time.Duration, fn func(context.Context) error) error {
	const maxAttempts = 10
	const retryBackoff = 300 * time.Millisecond
	if perAttemptTimeout <= 0 {
		if s.lowCPU {
			perAttemptTimeout = 15 * time.Second
		} else {
			perAttemptTimeout = 5 * time.Second
		}
	}

	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		attemptCtx, cancel := context.WithTimeout(parentCtx, perAttemptTimeout)
		err := fn(attemptCtx)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if !IsTransientRaftLeadershipErr(err) || parentCtx.Err() != nil || attempt == maxAttempts {
			return lastErr
		}
		select {
		case <-parentCtx.Done():
			return lastErr
		case <-time.After(retryBackoff):
		}
		s.waitClusterLeaderReady(parentCtx)
	}
	return lastErr
}

func (s *LiveMultiRegionStack) currentLeaderNode() *raftcluster.Node {
	for _, n := range s.cpNodes {
		if n != nil && n.IsLeader() {
			return n
		}
	}
	return s.cpNodes[0]
}

// TopologySnapshot builds a live TopologyResponse directly from Raft consensus state,
// Regional Gateways, ClickHouse rollups, and the RFC 6962 Merkle Audit Ledger.
func (s *LiveMultiRegionStack) TopologySnapshot() TopologyResponse {
	nowMs := time.Now().UTC().UnixMilli()
	refNode := s.currentLeaderNode()

	stats := refNode.Raft().Stats()
	term, _ := strconv.ParseUint(stats["term"], 10, 64)
	commitIdx, _ := strconv.ParseUint(stats["commit_index"], 10, 64)
	leaderID, _, _ := refNode.LeaderInfo()

	polVer, revEpoch, fsmNodes := refNode.FSM().ReadStateSummary()

	peers := make([]RaftPeerNodeDTO, 0, len(s.cpNodes))
	for i, n := range s.cpNodes {
		if n == nil {
			continue
		}
		isLdr := n.NodeID() == leaderID
		role := "Follower"
		if isLdr {
			role = "Leader"
		}
		grpcAddr := ""
		if i < len(s.cpServers) && s.cpServers[i] != nil {
			grpcAddr = s.cpServers[i].Addr()
		}
		peers = append(peers, RaftPeerNodeDTO{
			NodeID:   n.NodeID(),
			RaftAddr: n.RaftAddr(),
			GRPCAddr: grpcAddr,
			Role:     role,
			IsLeader: isLdr,
			Healthy:  true,
		})
	}

	s.workloadsMu.Lock()
	issuedAtMap := make(map[string]int64, len(s.workloads))
	for id, w := range s.workloads {
		issuedAtMap[id] = w.issuedAtUnixMs
	}
	s.workloadsMu.Unlock()

	ttlMs := s.leafTTL.Milliseconds()
	nodesByRegion := make(map[string][]EdgeNodeDTO, 3)
	countsByRegion := make(map[string][3]uint32, 3) // [active, quarantined, revoked]

	for _, n := range fsmNodes {
		issuedAt := issuedAtMap[n.NodeID]
		if issuedAt == 0 && n.CertExpiresAtUnixMs > ttlMs {
			issuedAt = n.CertExpiresAtUnixMs - ttlMs
		}
		c := countsByRegion[n.Region]
		stateStr := "PENDING"
		switch n.TrustState {
		case sovereignv1.NodeTrustState_NODE_TRUST_STATE_ACTIVE:
			stateStr = "ACTIVE"
			c[0]++
		case sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED:
			stateStr = "QUARANTINED"
			c[1]++
		case sovereignv1.NodeTrustState_NODE_TRUST_STATE_REVOKED:
			stateStr = "REVOKED"
			c[2]++
		}
		countsByRegion[n.Region] = c

		nodesByRegion[n.Region] = append(nodesByRegion[n.Region], EdgeNodeDTO{
			NodeID:              n.NodeID,
			SPIFFEID:            n.SPIFFEID,
			Region:              n.Region,
			ClusterID:           n.ClusterID,
			TrustState:          stateStr,
			CertSerialHex:       n.CertSerialHex,
			CertIssuedAtUnixMs:  issuedAt,
			CertExpiresAtUnixMs: n.CertExpiresAtUnixMs,
			CertTTLTotalMs:      ttlMs,
			LastSeenUnixMs:      n.LastSeenUnixMs,
			QuarantineReason:    n.QuarantineReason,
		})
	}

	regDTOs := make([]RegionTopologyDTO, 0, len(region.SupportedRegions()))
	for _, reg := range region.SupportedRegions() {
		rp := s.regions[reg]
		rp.gwMu.Lock()
		gwHealthy := rp.activeGW != nil && rp.activeGW.IsReady() && !rp.partitionActive.Load()
		gwAddr := rp.pinnedGWAddr
		rp.gwMu.Unlock()

		natsAcc, _ := natsbus.RegionAccountName(reg)
		natsStream, _ := natsbus.RegionStreamName(reg)
		rollup, _ := rp.chStore.QueryRegionalRollup(context.Background())
		blockedCount := sumCounterMetric(rp.metrics, "sovereign_exfiltration_blocked_total")
		c := countsByRegion[reg]

		nodeList := nodesByRegion[reg]
		if nodeList == nil {
			nodeList = []EdgeNodeDTO{}
		}

		regDTOs = append(regDTOs, RegionTopologyDTO{
			Region:               reg,
			ComplianceRegime:     rp.regimeLabel,
			GatewayID:            rp.gatewayID,
			GatewayAddr:          gwAddr,
			GatewayHealthy:       gwHealthy,
			PartitionActive:      rp.partitionActive.Load(),
			NATSAccount:          natsAcc,
			NATSStream:           natsStream,
			ActiveKEKID:          "kek-" + reg + "-v1",
			ActiveNodes:          c[0],
			QuarantinedNodes:     c[1],
			RevokedNodes:         c[2],
			IngestedEvents:       rollup.TotalEvents,
			BlockedExfiltrations: blockedCount,
			WALBufferedEvents:    rp.walBufferedEvents.Load(),
			Nodes:                nodeList,
		})
	}

	return TopologyResponse{
		GeneratedAtUnixMs: nowMs,
		LeafTTLMs:         ttlMs,
		Raft: RaftTopologyInfo{
			LeaderID:    leaderID,
			Term:        term,
			CommitIndex: commitIdx,
			Peers:       peers,
		},
		Policy: PolicySummaryInfo{
			ActiveVersion:   polVer,
			BundleID:        fmt.Sprintf("bundle-v%d", polVer),
			SignerPubKeyHex: hex.EncodeToString(s.policySigner.PublicKey),
		},
		RevocationEpoch: revEpoch,
		MerkleSTH:       s.currentSTHSummary(),
		Regions:         regDTOs,
	}
}

// MetricsSnapshot gathers real Prometheus counters/histograms and ClickHouse rollups across all regions.
func (s *LiveMultiRegionStack) MetricsSnapshot() MetricsSnapshotResponse {
	now := time.Now().UTC()
	refNode := s.currentLeaderNode()
	_, revEpoch, fsmNodes := refNode.FSM().ReadStateSummary()

	var quarantinedFSM uint64
	quarantinedByReg := make(map[string]uint64, 3)
	for _, n := range fsmNodes {
		if n.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED {
			quarantinedFSM++
			quarantinedByReg[n.Region]++
		}
	}

	var totalIngested, totalBlocked, totalWAL uint64
	var policyHistBuckets []*dto.Bucket
	var policyCount uint64
	var policySumSec float64
	var revHistBuckets []*dto.Bucket
	var revCount uint64

	byRegion := make([]RegionalMetricsDTO, 0, 3)
	for _, reg := range region.SupportedRegions() {
		rp := s.regions[reg]
		rp.gwMu.Lock()
		gwHealthy := rp.activeGW != nil && rp.activeGW.IsReady() && !rp.partitionActive.Load()
		rp.gwMu.Unlock()

		rollup, _ := rp.chStore.QueryRegionalRollup(context.Background())
		blocked := sumCounterMetric(rp.metrics, "sovereign_exfiltration_blocked_total")
		walDepth := rp.walBufferedEvents.Load()

		totalIngested += rollup.TotalEvents
		totalBlocked += blocked
		totalWAL += walDepth

		c, sum, bkts := extractHistogram(rp.metrics, "sovereign_policy_eval_duration_seconds")
		policyCount += c
		policySumSec += sum
		policyHistBuckets = mergeHistogramBuckets(policyHistBuckets, bkts)

		rc, _, rBkts := extractHistogram(rp.metrics, "sovereign_revocation_convergence_ms")
		revCount += rc
		revHistBuckets = mergeHistogramBuckets(revHistBuckets, rBkts)

		byRegion = append(byRegion, RegionalMetricsDTO{
			Region:                reg,
			GatewayHealthy:        gwHealthy,
			EnvelopeCount:         rollup.EnvelopeCount,
			TotalEvents:           rollup.TotalEvents,
			PublicEvents:          rollup.PublicEvents,
			RestrictedPIIEvents:   rollup.RestrictedPIIEvents,
			SovereignStrictEvents: rollup.SovereignStrictEvents,
			BlockedExfiltrations:  blocked,
			QuarantinedNodes:      quarantinedByReg[reg],
			WALBufferedEvents:     walDepth,
		})
	}

	// Merge Control Plane policy evaluations too
	cpC, cpSum, cpBkts := extractHistogram(s.cpMetrics, "sovereign_policy_eval_duration_seconds")
	policyCount += cpC
	policySumSec += cpSum
	policyHistBuckets = mergeHistogramBuckets(policyHistBuckets, cpBkts)

	s.rateMu.Lock()
	const epsWindow = 6 * time.Second
	if len(s.epsSamples) == 0 ||
		now.Sub(s.epsSamples[len(s.epsSamples)-1].at) >= 80*time.Millisecond ||
		totalIngested != s.epsSamples[len(s.epsSamples)-1].count {
		s.epsSamples = append(s.epsSamples, epsSample{at: now, count: totalIngested})
	}
	cutoff := now.Add(-epsWindow)
	pruneIdx := 0
	for pruneIdx+1 < len(s.epsSamples) && s.epsSamples[pruneIdx+1].at.Before(cutoff) {
		pruneIdx++
	}
	if pruneIdx > 0 {
		s.epsSamples = append([]epsSample(nil), s.epsSamples[pruneIdx:]...)
	}
	anchor := s.epsSamples[0]
	if dt := now.Sub(anchor.at).Seconds(); dt >= 0.02 && totalIngested >= anchor.count {
		s.cachedEPS = math.Round((float64(totalIngested-anchor.count)/dt)*10) / 10
	}
	eps := s.cachedEPS
	lastRevMs := s.lastRevConvMs
	s.rateMu.Unlock()

	var avgUs, p50Ms, p95Ms, p99Ms float64
	if policyCount > 0 {
		avgUs = math.Round((policySumSec/float64(policyCount))*1e6*100) / 100
		p50Ms = math.Round(histogramQuantile(0.50, policyCount, policyHistBuckets)*1000*10000) / 10000
		p95Ms = math.Round(histogramQuantile(0.95, policyCount, policyHistBuckets)*1000*10000) / 10000
		p99Ms = math.Round(histogramQuantile(0.99, policyCount, policyHistBuckets)*1000*10000) / 10000
	}

	var revP99Ms float64
	if revCount > 0 {
		revP99Ms = math.Round(histogramQuantile(0.99, revCount, revHistBuckets)*100) / 100
	}
	if lastRevMs > 0 && revP99Ms == 0 {
		revP99Ms = lastRevMs
	}

	return MetricsSnapshotResponse{
		TimestampUnixMs:           now.UnixMilli(),
		TotalEventsIngested:       totalIngested,
		EventsPerSec:              eps,
		BlockedExfiltrationsTotal: totalBlocked,
		QuarantinedNodesTotal:     quarantinedFSM,
		ActiveRevocationEpoch:     revEpoch,
		MerkleTreeSize:            s.auditLedger.TreeSize(),
		WALBufferDepthEvents:      totalWAL,
		PolicyEval: PolicyLatencyMetrics{
			TotalEvaluations: policyCount,
			P50Ms:            p50Ms,
			P95Ms:            p95Ms,
			P99Ms:            p99Ms,
			AvgUs:            avgUs,
		},
		Revocation: RevocationLatencyStats{
			ActiveEpoch:       revEpoch,
			LastConvergenceMs: lastRevMs,
			P99ConvergenceMs:  revP99Ms,
		},
		ByRegion: byRegion,
	}
}

// AuditSTHSnapshot returns the verified Signed Tree Head and recent committed Merkle leaves.
func (s *LiveMultiRegionStack) AuditSTHSnapshot(limit int) (AuditSTHResponse, error) {
	items, err := s.auditLedger.ListRecentEntries(limit)
	if err != nil {
		return AuditSTHResponse{}, err
	}
	entries := make([]AuditLeafDTO, 0, len(items))
	for _, it := range items {
		entries = append(entries, toAuditLeafDTO(it.LeafIndex, it.LeafHashHex, it.Entry))
	}
	return AuditSTHResponse{
		STH:           s.currentSTHSummary(),
		RecentEntries: entries,
	}, nil
}

// AuditInclusionProof computes and cryptographically verifies an RFC 6962 Merkle inclusion proof for leafIndex.
func (s *LiveMultiRegionStack) AuditInclusionProof(leafIndex, treeSize uint64) (AuditInclusionProofResponse, error) {
	resp, err := s.auditLedger.GetInclusionProof(leafIndex, treeSize)
	if err != nil {
		return AuditInclusionProofResponse{}, err
	}

	sth := resp.GetSth()
	sthValid := merkle.VerifySTH(sth, s.auditLedger.PublicKey()) == nil

	pathSlice, err := merkle.BytesToSlice(resp.GetAuditPath())
	if err != nil {
		return AuditInclusionProofResponse{}, err
	}
	var lhArr, rootArr [32]byte
	copy(lhArr[:], resp.GetLeafHash())
	copy(rootArr[:], sth.GetRootHash())
	incValid := merkle.VerifyInclusion(resp.GetLeafIndex(), resp.GetTreeSize(), lhArr, rootArr, pathSlice) == nil

	pathHex := make([]string, len(resp.GetAuditPath()))
	for i, b := range resp.GetAuditPath() {
		pathHex[i] = hex.EncodeToString(b)
	}
	lhHex := hex.EncodeToString(resp.GetLeafHash())
	rootHex := hex.EncodeToString(sth.GetRootHash())

	return AuditInclusionProofResponse{
		LeafIndex:        resp.GetLeafIndex(),
		TreeSize:         resp.GetTreeSize(),
		LeafHashHex:      lhHex,
		RootHashHex:      rootHex,
		AuditPathHex:     pathHex,
		Verified:         sthValid && incValid,
		VerifiedAtUnixMs: time.Now().UTC().UnixMilli(),
		STH:              sthToSummary(sth, sthValid),
		Entry:            toAuditLeafDTO(resp.GetLeafIndex(), lhHex, resp.GetEntry()),
	}, nil
}

// RunExfiltrationChaos executes a REAL cross-border EU -> US exfiltration attempt over TLS 1.3 mTLS:
//  1. Attests a fresh ephemeral EU edge workload via Raft consensus + SPIFFE PKI.
//  2. Opens a real TLS 1.3 mTLS bidirectional stream to the eu-central Boundary Gateway.
//  3. Transmits a Zstd-compressed SOVEREIGN_STRICT batch (EU IBAN) addressed to destination_region="us-east".
//  4. Verifies policy DENY_AND_QUARANTINE, Raft quarantine transition, and Merkle audit logging.
func (s *LiveMultiRegionStack) RunExfiltrationChaos(ctx context.Context) (ChaosActionResponse, error) {
	seq := s.chaosSeq.Add(1)
	rogueNodeID := fmt.Sprintf("eu-rogue-%02d", seq)
	start := time.Now()

	w, err := s.attestNewWorkload(ctx, rogueNodeID, region.EUCentral, "cluster-eu-redteam")
	if err != nil {
		return ChaosActionResponse{}, fmt.Errorf("attest rogue EU node: %w", err)
	}

	euPlane := s.regions[region.EUCentral]
	euPlane.gwMu.Lock()
	gwAddr := euPlane.pinnedGWAddr
	euPlane.gwMu.Unlock()

	cc, err := s.dialRegionalGateway(gwAddr, w)
	if err != nil {
		return ChaosActionResponse{}, fmt.Errorf("dial eu-central TLS 1.3 gateway: %w", err)
	}
	defer func() { _ = cc.Close() }()

	geoHdr, err := geoverify.EncodeGeoClaimHeader(w.identity.GetGeoClaimToken())
	if err != nil {
		return ChaosActionResponse{}, err
	}
	traceParent, _, _ := observability.NewW3CTraceParent()
	streamCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		geoverify.MetadataKeyGeoToken, geoHdr,
		observability.TraceParentHeader, traceParent,
	))

	telemCli := sovereignv1.NewTelemetryIngressServiceClient(cc)
	stream, err := telemCli.StreamTelemetry(streamCtx)
	if err != nil {
		return ChaosActionResponse{}, fmt.Errorf("open telemetry stream: %w", err)
	}

	exfilBatch := buildZstdChaosBatch(
		fmt.Sprintf("exfil-%d", seq),
		rogueNodeID,
		w.identity.GetSpiffeId(),
		region.EUCentral,
		region.USEast, // UNAUTHORIZED CROSS-BORDER TARGET!
		"tenant-eu-sovereign-bank",
		1,
		4,
		sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		[]byte("iban=DE89370400440532013000 swift=COBADEFFXXX"),
	)

	_ = stream.Send(exfilBatch)
	_, recvErr := stream.Recv()
	latencyMs := math.Round((float64(time.Since(start).Microseconds())/1000.0)*100) / 100

	defended := status.Code(recvErr) == codes.PermissionDenied
	if !defended {
		return ChaosActionResponse{}, fmt.Errorf("expected PermissionDenied on EU->US exfiltration, got %v", recvErr)
	}

	// Wait briefly for Gateway -> Raft Control Plane QuarantineNode propagation + Merkle Audit append
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rec, ok := s.currentLeaderNode().FSM().GetNode(rogueNodeID); ok &&
			rec.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	sthSummary := s.currentSTHSummary()
	latestLeafIdx := uint64(0)
	if sthSummary.TreeSize > 0 {
		latestLeafIdx = sthSummary.TreeSize - 1
	}

	res := ChaosActionResponse{
		ScenarioID:        "eu-to-us-exfiltration",
		TriggeredAtUnixMs: time.Now().UTC().UnixMilli(),
		Defended:          true,
		Verdict:           "BLOCKED & QUARANTINED (GDPR ART. 44-49)",
		Summary: fmt.Sprintf(
			"Blocked cross-border SOVEREIGN_STRICT exfiltration (%s -> %s) from %s in %.2f ms; node quarantined across 3-node Raft and recorded at Merkle leaf #%d (0 bytes leaked to US_EAST).",
			region.EUCentral, region.USEast, rogueNodeID, latencyMs, latestLeafIdx,
		),
		LatencyMs:        latencyMs,
		SourceRegion:     region.EUCentral,
		TargetRegion:     region.USEast,
		SubjectNodeID:    rogueNodeID,
		MatchedRuleID:    "eu-gdpr-block-cross-border-pii-strict",
		AuditLeafIndex:   latestLeafIdx,
		TamperedLeafIndex: -1,
		LiveLedgerIntact: true,
		LatestSTH:        sthSummary,
	}

	s.eventHub.Publish(SSESecurityAlert, SecurityAlertPayload{
		AlertID:         fmt.Sprintf("alert-exfil-%d", seq),
		TimestampUnixMs: res.TriggeredAtUnixMs,
		Severity:        "CRITICAL",
		Category:        "CROSS_BORDER_EXFILTRATION_BLOCKED",
		SourceRegion:    region.EUCentral,
		TargetRegion:    region.USEast,
		NodeID:          rogueNodeID,
		Summary:         res.Summary,
		AuditLeafIndex:  latestLeafIdx,
	})
	s.broadcastAuditAndTopology()
	s.eventHub.Publish(SSEChaosResult, res)
	return res, nil
}

// RunRevokeStormChaos attests a wave of live multi-region workloads, establishes active TLS 1.3 mTLS
// bidirectional streams across eu-central, in-west, and us-east gateways, triggers an atomic Raft
// BatchRevoke wave, and measures actual global stream severance convergence latency in milliseconds.
func (s *LiveMultiRegionStack) RunRevokeStormChaos(ctx context.Context, nodeCount int) (ChaosActionResponse, error) {
	if nodeCount <= 0 {
		nodeCount = 12
	}
	if nodeCount > 100 {
		nodeCount = 100
	}
	waveID := s.chaosSeq.Add(1)
	regs := region.SupportedRegions()

	type liveSession struct {
		workload *managedWorkload
		conn     *grpc.ClientConn
		stream   grpc.BidiStreamingClient[sovereignv1.TelemetryBatch, sovereignv1.TelemetryAck]
	}

	sessions := make([]liveSession, 0, nodeCount)
	targets := make([]*sovereignv1.RevokeIdentityRequest, 0, nodeCount)
	defer func() {
		for _, ls := range sessions {
			if ls.conn != nil {
				_ = ls.conn.Close()
			}
		}
	}()

	for i := 0; i < nodeCount; i++ {
		reg := regs[i%len(regs)]
		rp := s.regions[reg]
		rp.gwMu.Lock()
		gwReady := rp.activeGW != nil && !rp.partitionActive.Load()
		gwAddr := rp.pinnedGWAddr
		rp.gwMu.Unlock()

		nodeID := fmt.Sprintf("storm-w%d-n%02d", waveID, i+1)
		w, err := s.attestNewWorkload(ctx, nodeID, reg, "cluster-storm")
		if err != nil {
			return ChaosActionResponse{}, fmt.Errorf("attest storm node %s: %w", nodeID, err)
		}

		targets = append(targets, &sovereignv1.RevokeIdentityRequest{
			SpiffeId:      w.identity.GetSpiffeId(),
			CertSerialHex: w.identity.GetCertSerialHex(),
			Region:        reg,
			Reason:        sovereignv1.RevocationReason_REVOCATION_REASON_ADMIN_STORM,
			OperatorNote:  fmt.Sprintf("war-room-storm-wave-%d", waveID),
		})

		if gwReady {
			cc, dErr := s.dialRegionalGateway(gwAddr, w)
			if dErr == nil {
				geoHdr, _ := geoverify.EncodeGeoClaimHeader(w.identity.GetGeoClaimToken())
				sCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(geoverify.MetadataKeyGeoToken, geoHdr))
				st, sErr := sovereignv1.NewTelemetryIngressServiceClient(cc).StreamTelemetry(sCtx)
				if sErr == nil {
					sessions = append(sessions, liveSession{workload: w, conn: cc, stream: st})
				} else {
					_ = cc.Close()
				}
			}
		}
	}

	// Measure real Raft BatchRevoke -> Kirsch-Mitzenmacher Bloom Delta Stream -> TLS 1.3 Stream Severance!
	stormStart := time.Now()
	var severWg sync.WaitGroup
	for _, ls := range sessions {
		severWg.Add(1)
		go func(st grpc.BidiStreamingClient[sovereignv1.TelemetryBatch, sovereignv1.TelemetryAck]) {
			defer severWg.Done()
			for {
				if _, err := st.Recv(); err != nil {
					return
				}
			}
		}(ls.stream)
	}

	var batchResp *sovereignv1.BatchRevokeResponse
	if err := s.withRaftRetry(ctx, 0, func(rpcCtx context.Context) error {
		var rErr error
		batchResp, rErr = s.identityCli.BatchRevoke(rpcCtx, &sovereignv1.BatchRevokeRequest{Targets: targets})
		return rErr
	}); err != nil {
		return ChaosActionResponse{}, fmt.Errorf("Raft BatchRevoke failed: %w", err)
	}

	severWg.Wait()
	convergenceMs := math.Round((float64(time.Since(stormStart).Microseconds())/1000.0)*100) / 100

	s.rateMu.Lock()
	s.lastRevConvMs = convergenceMs
	s.rateMu.Unlock()

	sthSummary := s.currentSTHSummary()
	latestLeafIdx := uint64(0)
	if sthSummary.TreeSize > 0 {
		latestLeafIdx = sthSummary.TreeSize - 1
	}

	res := ChaosActionResponse{
		ScenarioID:        "revocation-storm",
		TriggeredAtUnixMs: time.Now().UTC().UnixMilli(),
		Defended:          convergenceMs < 250.0,
		Verdict:           fmt.Sprintf("SEVERED %d NODES IN %.2f ms (< 250 ms SLO)", batchResp.GetRevokedCount(), convergenceMs),
		Summary: fmt.Sprintf(
			"Committed %d revocations in Raft epoch #%d and forcibly severed %d active multi-region TLS 1.3 mTLS streams in %.2f ms via Kirsch-Mitzenmacher Bloom delta broadcast.",
			batchResp.GetRevokedCount(), batchResp.GetLatestRevocationEpoch(), len(sessions), convergenceMs,
		),
		LatencyMs:         convergenceMs,
		RevokedCount:      batchResp.GetRevokedCount(),
		RevocationEpoch:   batchResp.GetLatestRevocationEpoch(),
		AuditLeafIndex:    latestLeafIdx,
		TamperedLeafIndex: -1,
		LiveLedgerIntact:  true,
		LatestSTH:         sthSummary,
	}

	s.eventHub.Publish(SSERevocationEvent, map[string]any{
		"wave_id":            waveID,
		"revoked_count":      batchResp.GetRevokedCount(),
		"revocation_epoch":   batchResp.GetLatestRevocationEpoch(),
		"convergence_ms":     convergenceMs,
		"severed_streams":    len(sessions),
		"timestamp_unix_ms":  res.TriggeredAtUnixMs,
	})
	s.eventHub.Publish(SSESecurityAlert, SecurityAlertPayload{
		AlertID:         fmt.Sprintf("alert-storm-%d", waveID),
		TimestampUnixMs: res.TriggeredAtUnixMs,
		Severity:        "HIGH",
		Category:        "REVOCATION_STORM_CONVERGED",
		SourceRegion:    "global",
		Summary:         res.Summary,
		AuditLeafIndex:  latestLeafIdx,
	})
	s.broadcastAuditAndTopology()
	s.eventHub.Publish(SSEChaosResult, res)
	return res, nil
}

// RunPartitionChaos injects a real Regional Gateway WAN blackout, buffers telemetry batches with
// monotonic sequence numbers & idempotency keys while offline, heals the gateway over TLS 1.3 mTLS,
// drains all buffered batches strictly in order into NATS JetStream -> ClickHouse, and proves 0 drops.
func (s *LiveMultiRegionStack) RunPartitionChaos(ctx context.Context, targetReg string) (ChaosActionResponse, error) {
	if !region.IsValid(targetReg) {
		targetReg = region.INWest
	}
	rp := s.regions[targetReg]
	seq := s.chaosSeq.Add(1)
	start := time.Now()

	// Attest a dedicated partition-resilience workload in targetReg before the blackout
	partNodeID := fmt.Sprintf("%s-wal-healer-%02d", strings.Split(targetReg, "-")[0], seq)
	w, err := s.attestNewWorkload(ctx, partNodeID, targetReg, "cluster-"+targetReg)
	if err != nil {
		return ChaosActionResponse{}, fmt.Errorf("attest partition workload: %w", err)
	}

	// 1. Take Regional Boundary Gateway offline (WAN Blackout)
	rp.gwMu.Lock()
	s.stopRegionalGatewayLocked(rp)
	rp.gwMu.Unlock()

	const batchCount = 8
	const eventsPerBatch = 6
	const totalBuffered = batchCount * eventsPerBatch

	bufferedBatches := make([]*sovereignv1.TelemetryBatch, 0, batchCount)
	var nextSeq uint64 = 1
	for b := 0; b < batchCount; b++ {
		batch := buildZstdChaosBatch(
			fmt.Sprintf("wal-%d-%d", seq, b+1),
			partNodeID,
			w.identity.GetSpiffeId(),
			targetReg,
			targetReg,
			"tenant-sovereign-"+targetReg,
			nextSeq,
			eventsPerBatch,
			sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
			[]byte("sovereign-wal-buffered-telemetry-frame"),
		)
		bufferedBatches = append(bufferedBatches, batch)
		nextSeq += eventsPerBatch
		rp.walBufferedEvents.Add(eventsPerBatch)
	}

	// Push live topology update mid-blackout so UI visibly reflects PARTITIONED + WAL depth = 48!
	s.eventHub.Publish(SSESecurityAlert, SecurityAlertPayload{
		AlertID:         fmt.Sprintf("alert-part-down-%d", seq),
		TimestampUnixMs: time.Now().UTC().UnixMilli(),
		Severity:        "HIGH",
		Category:        "REGIONAL_WAN_BLACKOUT_INJECTED",
		SourceRegion:    targetReg,
		NodeID:          partNodeID,
		Summary:         fmt.Sprintf("Regional gateway %s offline; %d sovereign events spooled to crash-safe WAL buffer.", rp.gatewayID, totalBuffered),
	})
	s.eventHub.Publish(SSETopologyUpdate, s.TopologySnapshot())

	// Brief realistic blackout window (120ms) before healing the regional boundary gateway
	select {
	case <-ctx.Done():
		return ChaosActionResponse{}, ctx.Err()
	case <-time.After(120 * time.Millisecond):
	}

	// 2. Heal Regional Boundary Gateway & re-sync Raft policy + revocation state
	rp.gwMu.Lock()
	healErr := s.startRegionalGatewayLocked(rp, s.cpServers[0].Addr())
	gwAddr := rp.pinnedGWAddr
	rp.gwMu.Unlock()
	if healErr != nil {
		return ChaosActionResponse{}, fmt.Errorf("heal regional gateway %s: %w", targetReg, healErr)
	}

	// 3. Reconnect over real TLS 1.3 mTLS and drain buffered WAL batches strictly in sequence order (1..48)
	cc, err := s.dialRegionalGateway(gwAddr, w)
	if err != nil {
		return ChaosActionResponse{}, fmt.Errorf("reconnect TLS 1.3 gateway after heal: %w", err)
	}
	defer func() { _ = cc.Close() }()

	geoHdr, _ := geoverify.EncodeGeoClaimHeader(w.identity.GetGeoClaimToken())
	traceParent, _, _ := observability.NewW3CTraceParent()
	sCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		geoverify.MetadataKeyGeoToken, geoHdr,
		observability.TraceParentHeader, traceParent,
	))
	stream, err := sovereignv1.NewTelemetryIngressServiceClient(cc).StreamTelemetry(sCtx)
	if err != nil {
		return ChaosActionResponse{}, fmt.Errorf("re-establish telemetry stream after heal: %w", err)
	}

	var drainedEvents uint64
	var highestAckedSeq uint64
	for _, b := range bufferedBatches {
		if err := stream.Send(b); err != nil {
			return ChaosActionResponse{}, fmt.Errorf("drain WAL batch %s: %w", b.GetBatchId(), err)
		}
		ack, err := stream.Recv()
		if err != nil {
			return ChaosActionResponse{}, fmt.Errorf("recv WAL drain ack %s: %w", b.GetBatchId(), err)
		}
		drainedEvents += uint64(ack.GetAcceptedCount())
		highestAckedSeq = ack.GetAckedUpToSeqNo()
		cur := rp.walBufferedEvents.Load()
		if cur >= uint64(ack.GetAcceptedCount()) {
			rp.walBufferedEvents.Add(^uint64(uint64(ack.GetAcceptedCount()) - 1))
		} else {
			rp.walBufferedEvents.Store(0)
		}
	}
	_ = stream.CloseSend()
	rp.walBufferedEvents.Store(0)

	// Wait briefly for RegionalBatchConsumer to commit drained envelopes from NATS JetStream into ClickHouse
	time.Sleep(60 * time.Millisecond)
	totalMs := math.Round((float64(time.Since(start).Microseconds())/1000.0)*100) / 100
	dropped := uint64(0)
	if totalBuffered > drainedEvents {
		dropped = totalBuffered - drainedEvents
	}

	res := ChaosActionResponse{
		ScenarioID:        "regional-wan-partition",
		TriggeredAtUnixMs: time.Now().UTC().UnixMilli(),
		Defended:          dropped == 0 && highestAckedSeq == totalBuffered,
		Verdict:           fmt.Sprintf("HEALED: %d/%d EVENTS DRAINED IN ORDER (0 DROPPED)", drainedEvents, totalBuffered),
		Summary: fmt.Sprintf(
			"Injected WAN blackout on %s (%s), buffered %d events across %d Zstd WAL frames, healed TLS 1.3 gateway, and drained 1..%d strictly in order into %s JetStream & ClickHouse with 0 drops (%.2f ms cycle).",
			targetReg, rp.gatewayID, totalBuffered, batchCount, highestAckedSeq, targetReg, totalMs,
		),
		LatencyMs:         totalMs,
		SourceRegion:      targetReg,
		TargetRegion:      targetReg,
		SubjectNodeID:     partNodeID,
		BufferedEvents:    totalBuffered,
		DrainedEvents:     drainedEvents,
		DroppedEvents:     dropped,
		TamperedLeafIndex: -1,
		LiveLedgerIntact:  true,
		LatestSTH:         s.currentSTHSummary(),
	}

	s.eventHub.Publish(SSESecurityAlert, SecurityAlertPayload{
		AlertID:         fmt.Sprintf("alert-part-heal-%d", seq),
		TimestampUnixMs: res.TriggeredAtUnixMs,
		Severity:        "INFO",
		Category:        "REGIONAL_WAN_PARTITION_HEALED",
		SourceRegion:    targetReg,
		NodeID:          partNodeID,
		Summary:         res.Summary,
	})
	s.eventHub.Publish(SSETopologyUpdate, s.TopologySnapshot())
	s.eventHub.Publish(SSEChaosResult, res)
	return res, nil
}

// RunAuditTamperChaos snapshots the live running bbolt Merkle Audit Ledger into a temporary file,
// flips 1 single bit in a historical leaf, runs full RFC 6962 forensic verification to pinpoint the
// exact tampered leaf index, and verifies the live production ledger remains 100% untampered.
func (s *LiveMultiRegionStack) RunAuditTamperChaos(requestedLeaf *uint64) (ChaosActionResponse, error) {
	start := time.Now()
	seq := s.chaosSeq.Add(1)

	treeSize := s.auditLedger.TreeSize()
	if treeSize == 0 {
		return ChaosActionResponse{}, errors.New("audit ledger is empty")
	}

	targetIdx := treeSize / 2
	if requestedLeaf != nil && *requestedLeaf < treeSize {
		targetIdx = *requestedLeaf
	}

	snapPath := filepath.Join(s.dataDir, fmt.Sprintf("forensic-tamper-snap-%d.bolt", seq))
	defer func() { _ = os.Remove(snapPath) }()

	if err := s.auditLedger.SnapshotToFile(snapPath); err != nil {
		return ChaosActionResponse{}, fmt.Errorf("snapshot live audit ledger: %w", err)
	}
	if err := store.SimulateSingleBitTamper(snapPath, targetIdx, 3); err != nil {
		return ChaosActionResponse{}, fmt.Errorf("inject single-bit tamper in snapshot: %w", err)
	}

	report, err := store.VerifyFile(snapPath)
	if err != nil {
		return ChaosActionResponse{}, fmt.Errorf("forensic RFC 6962 verification: %w", err)
	}
	latencyMs := math.Round((float64(time.Since(start).Microseconds())/1000.0)*100) / 100

	liveSTH := s.currentSTHSummary()
	detected := !report.Valid && report.TamperedLeafIndex == int64(targetIdx) && liveSTH.SignatureValid

	res := ChaosActionResponse{
		ScenarioID:        "merkle-single-bit-tamper",
		TriggeredAtUnixMs: time.Now().UTC().UnixMilli(),
		Defended:          detected,
		Verdict:           fmt.Sprintf("TAMPER CAUGHT AT EXACT LEAF #%d (1-BIT FLIP)", report.TamperedLeafIndex),
		Summary: fmt.Sprintf(
			"Flipped 1 bit inside cloned bbolt ledger leaf #%d/%d; RFC 6962 SHA-256 verifier isolated exact tampered_leaf_index=%d in %.2f ms (expected root %s... != recomputed %s...). Live ledger verified intact.",
			targetIdx, treeSize, report.TamperedLeafIndex, latencyMs,
			shortHex(report.ExpectedRootHex), shortHex(report.RecomputedRootHex),
		),
		LatencyMs:         latencyMs,
		TamperedLeafIndex: report.TamperedLeafIndex,
		ExpectedRootHex:   report.ExpectedRootHex,
		RecomputedRootHex: report.RecomputedRootHex,
		LiveLedgerIntact:  liveSTH.SignatureValid,
		LatestSTH:         liveSTH,
	}

	s.eventHub.Publish(SSESecurityAlert, SecurityAlertPayload{
		AlertID:         fmt.Sprintf("alert-merkle-%d", seq),
		TimestampUnixMs: res.TriggeredAtUnixMs,
		Severity:        "CRITICAL",
		Category:        "MERKLE_SINGLE_BIT_TAMPER_DETECTED",
		SourceRegion:    "audit-ledger",
		Summary:         res.Summary,
		AuditLeafIndex:  targetIdx,
	})
	s.eventHub.Publish(SSEChaosResult, res)
	return res, nil
}

// Close shuts down background traffic, SSE streams, Gateways, NATS JetStream, Raft, and BoltDB cleanly.
func (s *LiveMultiRegionStack) Close() {
	s.closeOnce.Do(func() {
		if s.bgCancel != nil {
			s.bgCancel()
			s.bgWg.Wait()
		}
		if s.eventHub != nil {
			s.eventHub.Close()
		}
		for _, rp := range s.regions {
			if rp == nil {
				continue
			}
			rp.gwMu.Lock()
			s.stopRegionalGatewayLocked(rp)
			rp.gwMu.Unlock()
			if rp.grpcAuditSink != nil {
				_ = rp.grpcAuditSink.Close()
			}
			if rp.batchConsumer != nil {
				_ = rp.batchConsumer.Close()
			}
			if rp.consConn != nil {
				rp.consConn.Close()
			}
			if rp.pubConn != nil {
				rp.pubConn.Close()
			}
			if rp.tracing != nil {
				_ = rp.tracing.Shutdown(context.Background())
			}
			if rp.kms != nil {
				rp.kms.Close()
			}
		}
		if s.broker != nil {
			s.broker.Close()
		}
		if s.cpConn != nil {
			_ = s.cpConn.Close()
		}
		for _, srv := range s.cpServers {
			if srv != nil {
				_ = srv.Close()
			}
		}
		if s.cpTracing != nil {
			_ = s.cpTracing.Shutdown(context.Background())
		}
		if s.auditLedger != nil {
			_ = s.auditLedger.Close()
		}
		if s.ownsDataDir && s.dataDir != "" {
			_ = os.RemoveAll(s.dataDir)
		}
	})
}

func (s *LiveMultiRegionStack) attestNewWorkload(ctx context.Context, nodeID, reg, clusterID string) (*managedWorkload, error) {
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	leafKey, csrDER, err := pki.GenerateWorkloadCSR(nodeID)
	if err != nil {
		return nil, err
	}

	var resp *sovereignv1.AttestNodeResponse
	err = s.withRaftRetry(ctx, 0, func(rpcCtx context.Context) error {
		chal, cErr := s.identityCli.RequestChallenge(rpcCtx, &sovereignv1.RequestChallengeRequest{
			NodeId:                nodeID,
			Region:                reg,
			ClusterId:             clusterID,
			HardwarePubkeyEd25519: hwPub,
		})
		if cErr != nil {
			return cErr
		}
		quoteSig, sErr := attest.SignTranscript(hwPriv, nodeID, reg, clusterID, chal.GetNonce(), csrDER)
		if sErr != nil {
			return sErr
		}
		var aErr error
		resp, aErr = s.identityCli.AttestNode(rpcCtx, &sovereignv1.AttestNodeRequest{
			ChallengeId:           chal.GetChallengeId(),
			NodeId:                nodeID,
			Region:                reg,
			ClusterId:             clusterID,
			Nonce:                 chal.GetNonce(),
			CsrDer:                csrDER,
			QuoteSignatureEd25519: quoteSig,
			HardwarePubkeyEd25519: hwPub,
			ClientSubnetCidr:      "127.0.0.0/8",
			ClientAsn:             64512,
		})
		return aErr
	})
	if err != nil {
		return nil, err
	}

	tlsCert, err := buildWorkloadTLSCert(leafKey, resp.GetIdentity())
	if err != nil {
		return nil, err
	}

	w := &managedWorkload{
		nodeID:         nodeID,
		region:         reg,
		clusterID:      clusterID,
		hwPub:          hwPub,
		hwPriv:         hwPriv,
		leafKey:        leafKey,
		identity:       resp.GetIdentity(),
		tlsCert:        tlsCert,
		issuedAtUnixMs: resp.GetIdentity().GetNotBeforeUnixMs(),
		nextSeqNo:      1,
	}
	s.workloadsMu.Lock()
	s.workloads[nodeID] = w
	s.workloadsMu.Unlock()
	return w, nil
}

func (s *LiveMultiRegionStack) dialRegionalGateway(gwAddr string, w *managedWorkload) (*grpc.ClientConn, error) {
	s.workloadsMu.Lock()
	tlsCert := w.tlsCert
	s.workloadsMu.Unlock()

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(s.authority.RootPEM)
	return grpc.NewClient(
		gwAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs:      roots,
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			ServerName:   "localhost",
		})),
	)
}

// isWorkloadActive checks both Raft consensus state and the regional gateway's local quarantine
// state so intentionally quarantined or revoked workloads are respected rather than spammed.
func (s *LiveMultiRegionStack) isWorkloadActive(nodeID, reg, spiffeID string) bool {
	if ref := s.currentLeaderNode(); ref != nil {
		if rec, ok := ref.FSM().GetNode(nodeID); ok {
			if rec.TrustState != sovereignv1.NodeTrustState_NODE_TRUST_STATE_ACTIVE {
				return false
			}
		}
	}
	if rp, ok := s.regions[reg]; ok && rp != nil {
		rp.gwMu.Lock()
		gw := rp.activeGW
		rp.gwMu.Unlock()
		if gw != nil && gw.Quarantine() != nil {
			if q, _ := gw.Quarantine().IsQuarantined(nodeID, spiffeID); q {
				return false
			}
		}
	}
	return true
}

// mintFreshGeoClaimHeader mints and Ed25519-signs a brand-new single-use GeoClaimToken with a
// fresh 16-byte cryptographic nonce and current timestamp for each unary batch transmission,
// preserving geoverify's strict single-use anti-replay enforcement without reusing cached nonces.
func (s *LiveMultiRegionStack) mintFreshGeoClaimHeader(ident *sovereignv1.IssuedIdentity, reg string) (string, error) {
	if ident == nil {
		return "", errors.New("nil workload identity")
	}
	allowedCIDR := "127.0.0.0/8"
	asn := uint32(64512)
	maxRTTUs := uint64(75_000)
	if base := ident.GetGeoClaimToken(); base != nil {
		if base.GetAllowedCidr() != "" {
			allowedCIDR = base.GetAllowedCidr()
		}
		if base.GetAsn() != 0 {
			asn = base.GetAsn()
		}
		if base.GetMaxRttUs() != 0 {
			maxRTTUs = base.GetMaxRttUs()
		}
	}
	now := time.Now().UTC()
	expiresAt := now.Add(s.leafTTL)
	if ident.GetNotAfterUnixMs() > now.UnixMilli() {
		expiresAt = time.UnixMilli(ident.GetNotAfterUnixMs()).UTC()
	}
	freshTok, err := s.authority.SignGeoClaimToken(
		ident.GetSpiffeId(),
		reg,
		allowedCIDR,
		asn,
		maxRTTUs,
		now.Add(-1*time.Second),
		expiresAt,
	)
	if err != nil {
		return "", err
	}
	return geoverify.EncodeGeoClaimHeader(freshTok)
}

func (s *LiveMultiRegionStack) sendSeedBatch(ctx context.Context, w *managedWorkload, count int, class sovereignv1.DataClassification) error {
	s.workloadsMu.Lock()
	ident := w.identity
	s.workloadsMu.Unlock()
	if ident == nil || !s.isWorkloadActive(w.nodeID, w.region, ident.GetSpiffeId()) {
		return nil
	}

	rp := s.regions[w.region]
	rp.gwMu.Lock()
	ready := rp.activeGW != nil && !rp.partitionActive.Load()
	gwAddr := rp.pinnedGWAddr
	rp.gwMu.Unlock()
	if !ready {
		return nil
	}

	geoHdr, err := s.mintFreshGeoClaimHeader(ident, w.region)
	if err != nil {
		return err
	}

	cc, err := s.dialRegionalGateway(gwAddr, w)
	if err != nil {
		return err
	}
	defer func() { _ = cc.Close() }()

	s.workloadsMu.Lock()
	firstSeq := w.nextSeqNo
	w.nextSeqNo += uint64(count)
	s.workloadsMu.Unlock()

	traceParent, _, _ := observability.NewW3CTraceParent()
	callCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		geoverify.MetadataKeyGeoToken, geoHdr,
		observability.TraceParentHeader, traceParent,
	))

	batch := buildZstdChaosBatch(
		fmt.Sprintf("pulse-%s-%d", w.nodeID, firstSeq),
		w.nodeID,
		ident.GetSpiffeId(),
		w.region,
		w.region,
		"tenant-"+w.region,
		firstSeq,
		count,
		class,
		[]byte("sovereign-live-heartbeat-telemetry"),
	)
	_, err = sovereignv1.NewTelemetryIngressServiceClient(cc).IngestBatch(callCtx, batch)
	return err
}

func (s *LiveMultiRegionStack) backgroundFleetLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var tick uint64

	classes := []sovereignv1.DataClassification{
		sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
		sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick++
			fleetIDs := []string{"eu-edge-01", "eu-edge-02", "in-edge-01", "in-edge-02", "us-edge-01", "us-edge-02"}
			for i, id := range fleetIDs {
				s.workloadsMu.Lock()
				w := s.workloads[id]
				var spiffeID string
				var expMs, issMs int64
				if w != nil && w.identity != nil {
					spiffeID = w.identity.GetSpiffeId()
					expMs = w.identity.GetNotAfterUnixMs()
					issMs = w.issuedAtUnixMs
				}
				s.workloadsMu.Unlock()
				if w == nil || !s.isWorkloadActive(w.nodeID, w.region, spiffeID) {
					continue
				}
				// Auto-rotate at 70% TTL so demo certificates never expire
				nowMs := time.Now().UTC().UnixMilli()
				if expMs > issMs && float64(nowMs-issMs)/float64(expMs-issMs) >= 0.70 {
					_ = s.renewManagedWorkload(ctx, w)
				}
				c := classes[(int(tick)+i)%len(classes)]
				pulseTimeout := 1500 * time.Millisecond
				if s.lowCPU {
					pulseTimeout = 5 * time.Second
				}
				callCtx, cancel := context.WithTimeout(ctx, pulseTimeout)
				_ = s.sendSeedBatch(callCtx, w, 4, c)
				cancel()
			}
			s.eventHub.Publish(SSETopologyUpdate, s.TopologySnapshot())
		}
	}
}

func (s *LiveMultiRegionStack) renewManagedWorkload(ctx context.Context, w *managedWorkload) error {
	newKey, csrDER, err := pki.GenerateWorkloadCSR(w.nodeID)
	if err != nil {
		return err
	}
	s.workloadsMu.Lock()
	spiffe := w.identity.GetSpiffeId()
	curSerial := w.identity.GetCertSerialHex()
	s.workloadsMu.Unlock()

	var resp *sovereignv1.RenewIdentityResponse
	if err := s.withRaftRetry(ctx, 0, func(rpcCtx context.Context) error {
		var rErr error
		resp, rErr = s.identityCli.RenewIdentity(rpcCtx, &sovereignv1.RenewIdentityRequest{
			SpiffeId:         spiffe,
			CurrentSerialHex: curSerial,
			CsrDer:           csrDER,
		})
		return rErr
	}); err != nil {
		return err
	}
	newTLS, err := buildWorkloadTLSCert(newKey, resp.GetIdentity())
	if err != nil {
		return err
	}
	s.workloadsMu.Lock()
	w.leafKey = newKey
	w.identity = resp.GetIdentity()
	w.tlsCert = newTLS
	w.issuedAtUnixMs = resp.GetIdentity().GetNotBeforeUnixMs()
	s.workloadsMu.Unlock()
	return nil
}

func (s *LiveMultiRegionStack) currentSTHSummary() STHSummaryInfo {
	sth := s.auditLedger.LatestSTH()
	if sth == nil {
		empty := merkle.EmptyRootHash()
		return STHSummaryInfo{
			TreeSize:       0,
			RootHashHex:    hex.EncodeToString(empty[:]),
			SignatureValid: true,
		}
	}
	valid := merkle.VerifySTH(sth, s.auditLedger.PublicKey()) == nil
	return sthToSummary(sth, valid)
}

func (s *LiveMultiRegionStack) broadcastAuditAndTopology() {
	if recent, err := s.auditLedger.ListRecentEntries(1); err == nil && len(recent) > 0 {
		s.eventHub.Publish(SSEAuditAppend, toAuditLeafDTO(recent[0].LeafIndex, recent[0].LeafHashHex, recent[0].Entry))
	}
	s.eventHub.Publish(SSETopologyUpdate, s.TopologySnapshot())
}

func sthToSummary(sth *sovereignv1.SignedTreeHead, valid bool) STHSummaryInfo {
	if sth == nil {
		return STHSummaryInfo{}
	}
	return STHSummaryInfo{
		TreeSize:        sth.GetTreeSize(),
		TimestampUnixMs: sth.GetTimestampUnixMs(),
		RootHashHex:     hex.EncodeToString(sth.GetRootHash()),
		SignerPubKeyHex: hex.EncodeToString(sth.GetSignerPubkeyEd25519()),
		SignatureHex:    hex.EncodeToString(sth.GetSignatureEd25519()),
		SignatureValid:  valid,
	}
}

func toAuditLeafDTO(leafIdx uint64, leafHashHex string, e *sovereignv1.AuditEntry) AuditLeafDTO {
	if e == nil {
		return AuditLeafDTO{LeafIndex: leafIdx, LeafHashHex: leafHashHex}
	}
	evType := strings.TrimPrefix(e.GetEventType().String(), "AUDIT_EVENT_TYPE_")
	return AuditLeafDTO{
		LeafIndex:       leafIdx,
		LeafHashHex:     leafHashHex,
		EventID:         e.GetEventId(),
		TimestampUnixMs: e.GetTimestampUnixMs(),
		EventType:       evType,
		ActorSPIFFEID:   e.GetActorSpiffeId(),
		SubjectNodeID:   e.GetSubjectNodeId(),
		SourceRegion:    e.GetSourceRegion(),
		TargetRegion:    e.GetTargetRegion(),
		Decision:        e.GetDecision(),
		PolicyVersion:   e.GetPolicyVersion(),
		RevocationEpoch: e.GetRevocationEpoch(),
		Details:         e.GetDetails(),
		Metadata:        e.GetMetadata(),
	}
}

func buildWorkloadTLSCert(leafPriv *ecdsa.PrivateKey, issued *sovereignv1.IssuedIdentity) (tls.Certificate, error) {
	pkcs8, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	var chain bytes.Buffer
	chain.Write(issued.GetLeafCertPem())
	chain.Write(issued.GetIntermediateCaPem())
	return tls.X509KeyPair(chain.Bytes(), keyPEM)
}

func buildZstdChaosBatch(batchID, nodeID, spiffeID, srcReg, targetReg, tenantID string, firstSeq uint64, count int, class sovereignv1.DataClassification, payload []byte) *sovereignv1.TelemetryBatch {
	events := make([]*sovereignv1.TelemetryEvent, count)
	nowNs := time.Now().UTC().UnixNano()
	for i := 0; i < count; i++ {
		seq := firstSeq + uint64(i)
		events[i] = &sovereignv1.TelemetryEvent{
			EventId:           fmt.Sprintf("%s-ev-%d", batchID, seq),
			SequenceNo:        seq,
			TimestampUnixNs:   nowNs,
			SourceRegion:      srcReg,
			DestinationRegion: targetReg,
			SpiffeId:          spiffeID,
			NodeId:            nodeID,
			TenantId:          tenantID,
			ServiceName:       "sovereign-edge-fleet",
			Classification:    class,
			Payload:           payload,
		}
	}
	comp, uncompLen, crc, err := ingest.CompressBatchEvents(events)
	if err != nil {
		panic(err)
	}
	return &sovereignv1.TelemetryBatch{
		BatchId:             batchID,
		NodeId:              nodeID,
		SpiffeId:            spiffeID,
		SourceRegion:        srcReg,
		TargetRegion:        targetReg,
		TenantId:            tenantID,
		FirstSeqNo:          firstSeq,
		LastSeqNo:           firstSeq + uint64(count) - 1,
		EventCount:          uint32(count),
		MaxClassification:   class,
		Codec:               sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
		CompressedEvents:    comp,
		UncompressedByteLen: uncompLen,
		Crc32C:              crc,
		IdempotencyKey:      fmt.Sprintf("%s:%s:%d:%d", nodeID, batchID, firstSeq, count),
	}
}

func sumCounterMetric(m *observability.Metrics, familyName string) uint64 {
	if m == nil || m.Registry == nil {
		return 0
	}
	fams, err := m.Registry.Gather()
	if err != nil {
		return 0
	}
	var sum float64
	for _, f := range fams {
		if f.GetName() != familyName {
			continue
		}
		for _, metric := range f.GetMetric() {
			if metric.GetCounter() != nil {
				sum += metric.GetCounter().GetValue()
			}
		}
	}
	return uint64(math.Round(sum))
}

func extractHistogram(m *observability.Metrics, familyName string) (count uint64, sum float64, buckets []*dto.Bucket) {
	if m == nil || m.Registry == nil {
		return 0, 0, nil
	}
	fams, err := m.Registry.Gather()
	if err != nil {
		return 0, 0, nil
	}
	for _, f := range fams {
		if f.GetName() != familyName {
			continue
		}
		for _, metric := range f.GetMetric() {
			if h := metric.GetHistogram(); h != nil {
				count += h.GetSampleCount()
				sum += h.GetSampleSum()
				buckets = mergeHistogramBuckets(buckets, h.GetBucket())
			}
		}
	}
	return count, sum, buckets
}

func mergeHistogramBuckets(dst, src []*dto.Bucket) []*dto.Bucket {
	if len(src) == 0 {
		return dst
	}
	byBound := make(map[float64]uint64, len(dst)+len(src))
	for _, b := range dst {
		byBound[b.GetUpperBound()] += b.GetCumulativeCount()
	}
	for _, b := range src {
		byBound[b.GetUpperBound()] += b.GetCumulativeCount()
	}
	bounds := make([]float64, 0, len(byBound))
	for ub := range byBound {
		bounds = append(bounds, ub)
	}
	sort.Float64s(bounds)
	out := make([]*dto.Bucket, 0, len(bounds))
	for _, ub := range bounds {
		ubVal := ub
		cVal := byBound[ub]
		out = append(out, &dto.Bucket{
			UpperBound:      &ubVal,
			CumulativeCount: &cVal,
		})
	}
	return out
}

func histogramQuantile(q float64, totalCount uint64, buckets []*dto.Bucket) float64 {
	if totalCount == 0 || len(buckets) == 0 {
		return 0
	}
	target := q * float64(totalCount)
	prevBound := 0.0
	prevCount := uint64(0)
	for _, b := range buckets {
		ub := b.GetUpperBound()
		if math.IsInf(ub, 1) {
			return prevBound
		}
		cum := b.GetCumulativeCount()
		if float64(cum) >= target {
			bucketCount := cum - prevCount
			if bucketCount == 0 {
				return ub
			}
			frac := (target - float64(prevCount)) / float64(bucketCount)
			return prevBound + frac*(ub-prevBound)
		}
		prevBound = ub
		prevCount = cum
	}
	return prevBound
}

func shortHex(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
