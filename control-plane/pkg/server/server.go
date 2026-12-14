// Package server implements the Sovereign Control Plane gRPC services (IdentityService and
// ControlPlaneAdminService) backed by the embedded Raft cluster, Hierarchical SPIFFE PKI,
// Ed25519 challenge-response attestation verifier, and Real-Time Revocation Hub.
package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	auditservice "github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/service"
	auditstore "github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/store"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/attest"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/raftcluster"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/observability"
	"github.com/hashicorp/raft"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	HeaderForwardedFrom = "x-sovereign-forwarded-from"
	HeaderLeaderID      = "x-sovereign-raft-leader-id"
	HeaderLeaderAddr    = "x-sovereign-raft-leader-addr"
)

// Config configures a Control Plane gRPC server instance.
type Config struct {
	RaftNode          *raftcluster.Node
	PKI               *pki.Authority
	PolicySigner      *policy.Signer              // Shared across cluster replicas; auto-generated if nil
	RegionalKMS       map[string]*kms.RegionalKMS // Isolated per-region KMS instances keyed by region
	AuditLedger       *auditstore.Ledger          // Optional pre-opened RFC 6962 Merkle Audit Ledger
	AuditDBPath       string                      // Optional bbolt path to open an RFC 6962 Merkle Audit Ledger
	Metrics           *observability.Metrics      // Auto-initialized if nil
	MetricsListenAddr string                      // Optional HTTP bind address serving "/metrics" and "/healthz"
	Tracing           *observability.TracingProvider
	ListenAddr        string // e.g., "127.0.0.1:0"
	ChallengeTTL      time.Duration
	LeafCertTTL       time.Duration
	ForwardToLeader   bool // When true, followers transparently forward mutating RPCs to the Raft leader
	Clock             func() time.Time
}

// ControlPlaneServer serves IdentityService, PolicyService, AuditLedgerService, and ControlPlaneAdminService over gRPC.
type ControlPlaneServer struct {
	sovereignv1.UnimplementedIdentityServiceServer
	sovereignv1.UnimplementedPolicyServiceServer
	sovereignv1.UnimplementedControlPlaneAdminServiceServer

	raftNode        *raftcluster.Node
	pki             *pki.Authority
	policySigner    *policy.Signer
	policyEngine    *policy.Engine
	regionalKMS     map[string]*kms.RegionalKMS
	auditLedger     *auditstore.Ledger
	ownsAuditLedger bool
	auditService    *auditservice.AuditServer
	metrics         *observability.Metrics
	tracing         *observability.TracingProvider
	ownsTracing     bool
	challengeTTL    time.Duration
	leafCertTTL     time.Duration
	forwardToLeader atomic.Bool
	clock           func() time.Time

	grpcServer *grpc.Server
	listener   net.Listener
	httpServer *http.Server
	httpLn     net.Listener

	connsMu   sync.Mutex
	peerConns map[string]*grpc.ClientConn

	closeOnce sync.Once
}

// New constructs and starts a gRPC listener for a Control Plane node.
func New(cfg Config) (*ControlPlaneServer, error) {
	if cfg.RaftNode == nil {
		return nil, errors.New("ControlPlaneServer requires a non-nil RaftNode")
	}
	if cfg.PKI == nil {
		return nil, errors.New("ControlPlaneServer requires a non-nil PKI Authority")
	}
	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	chalTTL := cfg.ChallengeTTL
	if chalTTL <= 0 {
		chalTTL = attest.DefaultChallengeTTL
	}
	leafTTL := cfg.LeafCertTTL
	if leafTTL <= 0 {
		leafTTL = cfg.PKI.DefaultLeafTTL()
	}
	clockFn := cfg.Clock
	if clockFn == nil {
		clockFn = func() time.Time { return time.Now().UTC() }
	}
	polSigner := cfg.PolicySigner
	if polSigner == nil {
		var err error
		polSigner, err = policy.NewSigner()
		if err != nil {
			return nil, fmt.Errorf("init policy signer: %w", err)
		}
	}
	polEngine, err := policy.NewEngine(polSigner.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("init policy engine: %w", err)
	}

	kmsMap := make(map[string]*kms.RegionalKMS, len(cfg.RegionalKMS))
	for reg, inst := range cfg.RegionalKMS {
		if inst == nil {
			continue
		}
		if inst.Region() != reg {
			return nil, fmt.Errorf("regional KMS boundary mismatch: key %q != instance region %q", reg, inst.Region())
		}
		kmsMap[reg] = inst
	}

	metrics := cfg.Metrics
	if metrics == nil {
		metrics = observability.NewMetrics()
	}
	tracing := cfg.Tracing
	ownsTracing := false
	if tracing == nil {
		tracing = observability.NewTracingProvider("sovereign-control-plane")
		ownsTracing = true
	}

	ledger := cfg.AuditLedger
	ownsLedger := false
	if ledger == nil && cfg.AuditDBPath != "" {
		ledger, err = auditstore.Open(auditstore.Config{
			DBPath: cfg.AuditDBPath,
			OnAppend: func(treeSize uint64) {
				metrics.MerkleTreeSize.Set(float64(treeSize))
			},
		})
		if err != nil {
			return nil, fmt.Errorf("open audit ledger %s: %w", cfg.AuditDBPath, err)
		}
		ownsLedger = true
	}
	var auditSrv *auditservice.AuditServer
	if ledger != nil {
		metrics.MerkleTreeSize.Set(float64(ledger.TreeSize()))
		auditSrv = auditservice.NewAuditServer(ledger)
		auditSrv.SetOnAppend(func(treeSize uint64) {
			metrics.MerkleTreeSize.Set(float64(treeSize))
		})
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		if ownsLedger && ledger != nil {
			_ = ledger.Close()
		}
		return nil, fmt.Errorf("listen control-plane gRPC %s: %w", listenAddr, err)
	}
	cfg.RaftNode.SetGRPCAddr(ln.Addr().String())

	grpcSrv := grpc.NewServer(
		grpc.UnaryInterceptor(tracing.UnaryServerInterceptor()),
		grpc.StreamInterceptor(tracing.StreamServerInterceptor()),
	)
	s := &ControlPlaneServer{
		raftNode:        cfg.RaftNode,
		pki:             cfg.PKI,
		policySigner:    polSigner,
		policyEngine:    polEngine,
		regionalKMS:     kmsMap,
		auditLedger:     ledger,
		ownsAuditLedger: ownsLedger,
		auditService:    auditSrv,
		metrics:         metrics,
		tracing:         tracing,
		ownsTracing:     ownsTracing,
		challengeTTL:    chalTTL,
		leafCertTTL:     leafTTL,
		clock:           clockFn,
		grpcServer:      grpcSrv,
		listener:        ln,
		peerConns:       make(map[string]*grpc.ClientConn),
	}
	s.forwardToLeader.Store(cfg.ForwardToLeader)

	// Synchronize local PolicyEngine and RegionalKMS whenever Raft replicates bundles or shred tombstones
	cfg.RaftNode.FSM().SetReplicationHooks(
		func(b *sovereignv1.PolicyBundle) {
			_ = s.policyEngine.VerifyAndReload(b)
		},
		func(tomb kms.ShredTombstone) {
			if inst, ok := s.regionalKMS[tomb.Region]; ok {
				inst.ApplyReplicatedTombstone(tomb)
			}
		},
	)

	sovereignv1.RegisterIdentityServiceServer(grpcSrv, s)
	sovereignv1.RegisterPolicyServiceServer(grpcSrv, s)
	sovereignv1.RegisterControlPlaneAdminServiceServer(grpcSrv, s)
	if auditSrv != nil {
		sovereignv1.RegisterAuditLedgerServiceServer(grpcSrv, auditSrv)
	}

	if cfg.MetricsListenAddr != "" {
		hLn, hErr := net.Listen("tcp", cfg.MetricsListenAddr)
		if hErr != nil {
			_ = ln.Close()
			if ownsLedger && ledger != nil {
				_ = ledger.Close()
			}
			return nil, fmt.Errorf("listen control-plane metrics HTTP %s: %w", cfg.MetricsListenAddr, hErr)
		}
		mux := http.NewServeMux()
		mux.Handle("/metrics", metrics.Handler())
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "alive",
				"node_id": cfg.RaftNode.NodeID(),
				"leader":  cfg.RaftNode.IsLeader(),
			})
		})
		s.httpLn = hLn
		s.httpServer = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 3 * time.Second,
		}
		go func() {
			_ = s.httpServer.Serve(hLn)
		}()
	}

	go func() {
		_ = grpcSrv.Serve(ln)
	}()

	return s, nil
}

// Addr returns the bound TCP address of the gRPC server.
func (s *ControlPlaneServer) Addr() string {
	return s.listener.Addr().String()
}

// MetricsAddr returns the bound HTTP /metrics address, or empty string if disabled.
func (s *ControlPlaneServer) MetricsAddr() string {
	if s.httpLn == nil {
		return ""
	}
	return s.httpLn.Addr().String()
}

// AuditLedger returns the bound RFC 6962 Merkle Audit Ledger, or nil if unconfigured.
func (s *ControlPlaneServer) AuditLedger() *auditstore.Ledger { return s.auditLedger }

// Metrics exposes the server's Prometheus metrics registry.
func (s *ControlPlaneServer) Metrics() *observability.Metrics { return s.metrics }

// Tracing exposes the server's OpenTelemetry TracingProvider.
func (s *ControlPlaneServer) Tracing() *observability.TracingProvider { return s.tracing }

// Close gracefully stops the HTTP/gRPC servers, closes peer forwarding channels, closes owned BoltDB audit ledger, and shuts down Raft.
func (s *ControlPlaneServer) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		if s.httpServer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = s.httpServer.Shutdown(ctx)
			cancel()
		}
		s.grpcServer.Stop()
		_ = s.listener.Close()

		s.connsMu.Lock()
		for id, cc := range s.peerConns {
			_ = cc.Close()
			delete(s.peerConns, id)
		}
		s.connsMu.Unlock()

		if s.ownsTracing && s.tracing != nil {
			_ = s.tracing.Shutdown(context.Background())
		}
		if s.ownsAuditLedger && s.auditLedger != nil {
			if lErr := s.auditLedger.Close(); lErr != nil {
				closeErr = lErr
			}
		}
		if rErr := s.raftNode.Close(); rErr != nil && closeErr == nil {
			closeErr = rErr
		}
	})
	return closeErr
}

// SetForwardToLeader atomically toggles follower-to-leader RPC forwarding at runtime.
func (s *ControlPlaneServer) SetForwardToLeader(enabled bool) {
	s.forwardToLeader.Store(enabled)
}

// RequestChallenge issues a Raft-replicated single-use 256-bit Ed25519 attestation challenge nonce.
func (s *ControlPlaneServer) RequestChallenge(ctx context.Context, req *sovereignv1.RequestChallengeRequest) (*sovereignv1.RequestChallengeResponse, error) {
	if err := attest.ValidateChallengeRequest(req); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	if !s.raftNode.IsLeader() {
		leaderClient, err := s.resolveLeaderIdentityClient(ctx)
		if err != nil {
			return nil, err
		}
		return leaderClient.RequestChallenge(s.withForwardHeader(ctx), req)
	}

	challengeID, nonce, err := attest.NewChallengeNonce()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "generate challenge: %v", err)
	}
	now := s.clock()
	expiresAt := now.Add(s.challengeTTL).UnixMilli()

	cmd := raftcluster.Command{
		Type:            raftcluster.CmdRegisterChallenge,
		AppliedAtUnixMs: now.UnixMilli(),
		Challenge: &raftcluster.ChallengeRecord{
			ChallengeID:       challengeID,
			NodeID:            req.GetNodeId(),
			Region:            req.GetRegion(),
			ClusterID:         req.GetClusterId(),
			HardwarePubKeyHex: hex.EncodeToString(req.GetHardwarePubkeyEd25519()),
			NonceHex:          hex.EncodeToString(nonce),
			ExpiresAtUnixMs:   expiresAt,
		},
	}

	if _, err := s.raftNode.ApplyCommand(cmd); err != nil {
		if isRaftLeadershipErr(err) {
			if leaderClient, fErr := s.resolveLeaderIdentityClient(ctx); fErr == nil {
				return leaderClient.RequestChallenge(s.withForwardHeader(ctx), req)
			}
		}
		return nil, mapDomainError(err)
	}

	return &sovereignv1.RequestChallengeResponse{
		ChallengeId:     challengeID,
		Nonce:           nonce,
		ExpiresAtUnixMs: expiresAt,
		LeaderId:        s.raftNode.NodeID(),
	}, nil
}

// AttestNode verifies the Ed25519 hardware quote & P-256 CSR, atomically consumes the challenge nonce
// in Raft consensus, and issues a short-lived region-constrained SPIFFE X.509 leaf certificate.
func (s *ControlPlaneServer) AttestNode(ctx context.Context, req *sovereignv1.AttestNodeRequest) (*sovereignv1.AttestNodeResponse, error) {
	if _, err := attest.VerifyAttestationProof(req); err != nil {
		code := codes.InvalidArgument
		if errors.Is(err, attest.ErrQuoteSignatureMismatch) {
			code = codes.Unauthenticated
		}
		return nil, status.Error(code, err.Error())
	}

	if !s.raftNode.IsLeader() {
		leaderClient, err := s.resolveLeaderIdentityClient(ctx)
		if err != nil {
			return nil, err
		}
		return leaderClient.AttestNode(s.withForwardHeader(ctx), req)
	}

	now := s.clock()
	bundle, err := s.pki.IssueWorkloadCertificate(
		req.GetRegion(),
		req.GetClusterId(),
		req.GetNodeId(),
		req.GetCsrDer(),
		s.leafCertTTL,
		req.GetClientSubnetCidr(),
		req.GetClientAsn(),
		now,
	)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "issue certificate: %v", err)
	}

	cmd := raftcluster.Command{
		Type:            raftcluster.CmdCompleteAttestation,
		AppliedAtUnixMs: now.UnixMilli(),
		Attestation: &raftcluster.CompleteAttestationData{
			ChallengeID:         req.GetChallengeId(),
			NodeID:              req.GetNodeId(),
			SPIFFEID:            bundle.SPIFFEID,
			Region:              req.GetRegion(),
			ClusterID:           req.GetClusterId(),
			HardwarePubKeyHex:   hex.EncodeToString(req.GetHardwarePubkeyEd25519()),
			NonceHex:            hex.EncodeToString(req.GetNonce()),
			CertSerialHex:       bundle.SerialHex,
			CertExpiresAtUnixMs: bundle.NotAfter.UnixMilli(),
		},
	}

	res, err := s.raftNode.ApplyCommand(cmd)
	if err != nil {
		if isRaftLeadershipErr(err) {
			if existing, ok := s.raftNode.FSM().GetNode(req.GetNodeId()); ok && existing.CertSerialHex == bundle.SerialHex {
				return &sovereignv1.AttestNodeResponse{
					Identity: toProtoIssuedIdentity(bundle, s.raftNode.RevocationHub().LatestEpoch()),
				}, nil
			}
			if leaderClient, fErr := s.resolveLeaderIdentityClient(ctx); fErr == nil {
				return leaderClient.AttestNode(s.withForwardHeader(ctx), req)
			}
		}
		return nil, mapDomainError(err)
	}

	s.appendAudit(ctx, &sovereignv1.AuditEntry{
		TimestampUnixMs: now.UnixMilli(),
		EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_NODE_ATTESTED,
		ActorSpiffeId:   bundle.SPIFFEID,
		SubjectNodeId:   req.GetNodeId(),
		SourceRegion:    req.GetRegion(),
		TargetRegion:    req.GetRegion(),
		Decision:        "ALLOW_ATTESTATION",
		RevocationEpoch: res.RevocationEpoch,
		Details:         "serial=" + bundle.SerialHex,
	})

	return &sovereignv1.AttestNodeResponse{
		Identity: toProtoIssuedIdentity(bundle, res.RevocationEpoch),
	}, nil
}

// RenewIdentity rotates an active workload's short-lived ECDSA P-256 certificate prior to TTL expiry.
func (s *ControlPlaneServer) RenewIdentity(ctx context.Context, req *sovereignv1.RenewIdentityRequest) (*sovereignv1.RenewIdentityResponse, error) {
	parsed, err := region.ParseSPIFFEID(req.GetSpiffeId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := pki.ValidateP256CSR(req.GetCsrDer()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	if !s.raftNode.IsLeader() {
		leaderClient, err := s.resolveLeaderIdentityClient(ctx)
		if err != nil {
			return nil, err
		}
		return leaderClient.RenewIdentity(s.withForwardHeader(ctx), req)
	}

	now := s.clock()
	bundle, err := s.pki.IssueWorkloadCertificate(
		parsed.Region,
		parsed.ClusterID,
		parsed.NodeID,
		req.GetCsrDer(),
		s.leafCertTTL,
		"0.0.0.0/0",
		0,
		now,
	)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "renew certificate: %v", err)
	}

	cmd := raftcluster.Command{
		Type:            raftcluster.CmdRenewIdentity,
		AppliedAtUnixMs: now.UnixMilli(),
		Renewal: &raftcluster.RenewIdentityData{
			NodeID:             parsed.NodeID,
			SPIFFEID:           parsed.Raw,
			CurrentSerialHex:   req.GetCurrentSerialHex(),
			NewSerialHex:       bundle.SerialHex,
			NewExpiresAtUnixMs: bundle.NotAfter.UnixMilli(),
		},
	}

	res, err := s.raftNode.ApplyCommand(cmd)
	if err != nil {
		if isRaftLeadershipErr(err) {
			if leaderClient, fErr := s.resolveLeaderIdentityClient(ctx); fErr == nil {
				return leaderClient.RenewIdentity(s.withForwardHeader(ctx), req)
			}
		}
		return nil, mapDomainError(err)
	}

	s.appendAudit(ctx, &sovereignv1.AuditEntry{
		TimestampUnixMs: now.UnixMilli(),
		EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_CERT_RENEWED,
		ActorSpiffeId:   parsed.Raw,
		SubjectNodeId:   parsed.NodeID,
		SourceRegion:    parsed.Region,
		TargetRegion:    parsed.Region,
		Decision:        "ALLOW_CERT_ROTATION",
		RevocationEpoch: res.RevocationEpoch,
		Details:         fmt.Sprintf("prev_serial=%s new_serial=%s", req.GetCurrentSerialHex(), bundle.SerialHex),
	})

	return &sovereignv1.RenewIdentityResponse{
		Identity: toProtoIssuedIdentity(bundle, res.RevocationEpoch),
	}, nil
}

// RevokeIdentity commits a monotonic revocation epoch entry through Raft and broadcasts it immediately.
func (s *ControlPlaneServer) RevokeIdentity(ctx context.Context, req *sovereignv1.RevokeIdentityRequest) (*sovereignv1.RevokeIdentityResponse, error) {
	if req.GetSpiffeId() == "" && req.GetCertSerialHex() == "" {
		return nil, status.Error(codes.InvalidArgument, "spiffe_id or cert_serial_hex is required")
	}
	var nodeID string
	reg := req.GetRegion()
	if req.GetSpiffeId() != "" {
		parsed, err := region.ParseSPIFFEID(req.GetSpiffeId())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		nodeID = parsed.NodeID
		if reg == "" {
			reg = parsed.Region
		}
	}

	if !s.raftNode.IsLeader() {
		leaderClient, err := s.resolveLeaderIdentityClient(ctx)
		if err != nil {
			return nil, err
		}
		return leaderClient.RevokeIdentity(s.withForwardHeader(ctx), req)
	}

	nowMs := s.clock().UnixMilli()
	cmd := raftcluster.Command{
		Type:            raftcluster.CmdRevokeBatch,
		AppliedAtUnixMs: nowMs,
		RevokeTargets: []raftcluster.RevokeTargetData{
			{
				SPIFFEID:      req.GetSpiffeId(),
				NodeID:        nodeID,
				CertSerialHex: req.GetCertSerialHex(),
				Region:        reg,
				Reason:        req.GetReason(),
				OperatorNote:  req.GetOperatorNote(),
			},
		},
	}

	res, err := s.raftNode.ApplyCommand(cmd)
	if err != nil {
		if isRaftLeadershipErr(err) {
			if leaderClient, fErr := s.resolveLeaderIdentityClient(ctx); fErr == nil {
				return leaderClient.RevokeIdentity(s.withForwardHeader(ctx), req)
			}
		}
		return nil, mapDomainError(err)
	}

	s.appendAudit(ctx, &sovereignv1.AuditEntry{
		TimestampUnixMs: nowMs,
		EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_CERT_REVOKED,
		ActorSpiffeId:   req.GetSpiffeId(),
		SubjectNodeId:   nodeID,
		SourceRegion:    reg,
		TargetRegion:    reg,
		Decision:        "REVOKE_IDENTITY",
		RevocationEpoch: res.RevocationEpoch,
		Details:         fmt.Sprintf("reason=%s serial=%s note=%s", req.GetReason().String(), req.GetCertSerialHex(), req.GetOperatorNote()),
	})

	return &sovereignv1.RevokeIdentityResponse{
		RevocationEpoch: res.RevocationEpoch,
		RevokedAtUnixMs: nowMs,
	}, nil
}

// BatchRevoke commits an atomic revocation storm batch in a single Raft log entry for sub-second global convergence.
func (s *ControlPlaneServer) BatchRevoke(ctx context.Context, req *sovereignv1.BatchRevokeRequest) (*sovereignv1.BatchRevokeResponse, error) {
	if len(req.GetTargets()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "targets must not be empty")
	}

	targets := make([]raftcluster.RevokeTargetData, 0, len(req.GetTargets()))
	for _, t := range req.GetTargets() {
		if t.GetSpiffeId() == "" && t.GetCertSerialHex() == "" {
			return nil, status.Error(codes.InvalidArgument, "each target requires spiffe_id or cert_serial_hex")
		}
		var nodeID string
		reg := t.GetRegion()
		if t.GetSpiffeId() != "" {
			parsed, err := region.ParseSPIFFEID(t.GetSpiffeId())
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			nodeID = parsed.NodeID
			if reg == "" {
				reg = parsed.Region
			}
		}
		targets = append(targets, raftcluster.RevokeTargetData{
			SPIFFEID:      t.GetSpiffeId(),
			NodeID:        nodeID,
			CertSerialHex: t.GetCertSerialHex(),
			Region:        reg,
			Reason:        t.GetReason(),
			OperatorNote:  t.GetOperatorNote(),
		})
	}

	if !s.raftNode.IsLeader() {
		leaderClient, err := s.resolveLeaderIdentityClient(ctx)
		if err != nil {
			return nil, err
		}
		return leaderClient.BatchRevoke(s.withForwardHeader(ctx), req)
	}

	nowMs := s.clock().UnixMilli()
	cmd := raftcluster.Command{
		Type:            raftcluster.CmdRevokeBatch,
		AppliedAtUnixMs: nowMs,
		RevokeTargets:   targets,
	}

	res, err := s.raftNode.ApplyCommand(cmd)
	if err != nil {
		if isRaftLeadershipErr(err) {
			if leaderClient, fErr := s.resolveLeaderIdentityClient(ctx); fErr == nil {
				return leaderClient.BatchRevoke(s.withForwardHeader(ctx), req)
			}
		}
		return nil, mapDomainError(err)
	}

	s.appendAudit(ctx, &sovereignv1.AuditEntry{
		TimestampUnixMs: nowMs,
		EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_CERT_REVOKED,
		SubjectNodeId:   fmt.Sprintf("batch(%d)", res.RevokedCount),
		Decision:        "BATCH_REVOKE_STORM",
		RevocationEpoch: res.RevocationEpoch,
		Details:         fmt.Sprintf("revoked_count=%d", res.RevokedCount),
	})

	return &sovereignv1.BatchRevokeResponse{
		LatestRevocationEpoch: res.RevocationEpoch,
		RevokedCount:          res.RevokedCount,
		RevokedAtUnixMs:       nowMs,
	}, nil
}

// QuarantineNode transitions a compromised or geo-spoofing node into QUARANTINED state across Raft.
func (s *ControlPlaneServer) QuarantineNode(ctx context.Context, req *sovereignv1.QuarantineNodeRequest) (*sovereignv1.QuarantineNodeResponse, error) {
	nodeID := req.GetNodeId()
	reg := req.GetRegion()
	if req.GetSpiffeId() != "" {
		parsed, err := region.ParseSPIFFEID(req.GetSpiffeId())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if nodeID == "" {
			nodeID = parsed.NodeID
		}
		if reg == "" {
			reg = parsed.Region
		}
	}
	if nodeID == "" {
		return nil, status.Error(codes.InvalidArgument, "node_id or spiffe_id is required")
	}

	if !s.raftNode.IsLeader() {
		leaderClient, err := s.resolveLeaderIdentityClient(ctx)
		if err != nil {
			return nil, err
		}
		return leaderClient.QuarantineNode(s.withForwardHeader(ctx), req)
	}

	nowMs := s.clock().UnixMilli()
	cmd := raftcluster.Command{
		Type:            raftcluster.CmdQuarantineNode,
		AppliedAtUnixMs: nowMs,
		Quarantine: &raftcluster.QuarantineNodeData{
			SPIFFEID:            req.GetSpiffeId(),
			NodeID:              nodeID,
			Region:              reg,
			ViolationReason:     req.GetViolationReason(),
			DetectedByGatewayID: req.GetDetectedByGatewayId(),
		},
	}

	res, err := s.raftNode.ApplyCommand(cmd)
	if err != nil {
		if isRaftLeadershipErr(err) {
			if leaderClient, fErr := s.resolveLeaderIdentityClient(ctx); fErr == nil {
				return leaderClient.QuarantineNode(s.withForwardHeader(ctx), req)
			}
		}
		return nil, mapDomainError(err)
	}

	if s.metrics != nil && reg != "" {
		s.metrics.QuarantinedNodesTotal.WithLabelValues(reg).Inc()
	}
	auditIdx := s.appendAudit(ctx, &sovereignv1.AuditEntry{
		TimestampUnixMs: nowMs,
		EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_NODE_QUARANTINED,
		ActorSpiffeId:   req.GetSpiffeId(),
		SubjectNodeId:   nodeID,
		SourceRegion:    reg,
		TargetRegion:    reg,
		Decision:        "QUARANTINE_NODE",
		RevocationEpoch: res.RevocationEpoch,
		Details:         fmt.Sprintf("gateway=%s reason=%s", req.GetDetectedByGatewayId(), req.GetViolationReason()),
	})

	return &sovereignv1.QuarantineNodeResponse{
		Quarantined:     true,
		RevocationEpoch: res.RevocationEpoch,
		AuditLeafIndex:  auditIdx,
	}, nil
}

// StreamRevocations pushes real-time revocation epoch deltas and Kirsch-Mitzenmacher Bloom filter
// snapshots to regional gateways from ANY Raft node (leader or follower).
func (s *ControlPlaneServer) StreamRevocations(req *sovereignv1.StreamRevocationsRequest, stream grpc.ServerStreamingServer[sovereignv1.RevocationDelta]) error {
	sub, cancel := s.raftNode.RevocationHub().Subscribe(req.GetFromEpoch())
	defer cancel()

	ctx := stream.Context()
	for {
		delta, err := sub.Next(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				return nil
			}
			return status.Errorf(codes.Canceled, "revocation stream ended: %v", err)
		}
		if err := stream.Send(delta); err != nil {
			return err
		}
	}
}

// GetClusterOverview returns live Raft consensus telemetry, regional trust tallies, and node states.
func (s *ControlPlaneServer) GetClusterOverview(ctx context.Context, _ *sovereignv1.GetClusterOverviewRequest) (*sovereignv1.GetClusterOverviewResponse, error) {
	stats := s.raftNode.Raft().Stats()
	term, _ := strconv.ParseUint(stats["term"], 10, 64)
	commitIdx, _ := strconv.ParseUint(stats["commit_index"], 10, 64)
	leaderID, _, _ := s.raftNode.LeaderInfo()

	policyVer, revEpoch, fsmNodes := s.raftNode.FSM().ReadStateSummary()

	peersCfg := s.raftNode.Peers()
	peerInfos := make([]*sovereignv1.RaftPeerInfo, 0, len(peersCfg))
	for _, p := range peersCfg {
		isLeader := p.NodeID == leaderID
		role := "Follower"
		if isLeader {
			role = "Leader"
		}
		peerInfos = append(peerInfos, &sovereignv1.RaftPeerInfo{
			NodeId:   p.NodeID,
			RaftAddr: p.RaftAddr,
			GrpcAddr: p.GRPCAddr,
			Role:     role,
			IsLeader: isLeader,
		})
	}

	regionMap := make(map[string]*sovereignv1.RegionStatus, len(region.SupportedRegions()))
	for _, r := range region.SupportedRegions() {
		regionMap[r] = &sovereignv1.RegionStatus{
			Region:         r,
			GatewayHealthy: true,
			ActiveKekId:    "kek-" + r + "-v1",
		}
	}

	nodeSummaries := make([]*sovereignv1.NodeStatusSummary, 0, len(fsmNodes))
	for _, n := range fsmNodes {
		if rs, ok := regionMap[n.Region]; ok {
			switch n.TrustState {
			case sovereignv1.NodeTrustState_NODE_TRUST_STATE_ACTIVE:
				rs.ActiveNodes++
			case sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED:
				rs.QuarantinedNodes++
			case sovereignv1.NodeTrustState_NODE_TRUST_STATE_REVOKED:
				rs.RevokedNodes++
			}
		}
		nodeSummaries = append(nodeSummaries, &sovereignv1.NodeStatusSummary{
			NodeId:              n.NodeID,
			SpiffeId:            n.SPIFFEID,
			Region:              n.Region,
			ClusterId:           n.ClusterID,
			TrustState:          n.TrustState,
			CertSerialHex:       n.CertSerialHex,
			CertExpiresAtUnixMs: n.CertExpiresAtUnixMs,
			LastSeenUnixMs:      n.LastSeenUnixMs,
		})
	}

	regStatuses := make([]*sovereignv1.RegionStatus, 0, len(region.SupportedRegions()))
	for _, r := range region.SupportedRegions() {
		regStatuses = append(regStatuses, regionMap[r])
	}

	var latestSTH *sovereignv1.SignedTreeHead
	if s.auditLedger != nil {
		latestSTH = s.auditLedger.LatestSTH()
	}

	return &sovereignv1.GetClusterOverviewResponse{
		RaftTerm:        term,
		RaftCommitIndex: commitIdx,
		LeaderId:        leaderID,
		Peers:           peerInfos,
		PolicyVersion:   policyVer,
		RevocationEpoch: revEpoch,
		Regions:         regStatuses,
		Nodes:           nodeSummaries,
		LatestSth:       latestSTH,
	}, nil
}

// PolicyEngine exposes this node's local lock-free policy evaluator synchronized via Raft.
func (s *ControlPlaneServer) PolicyEngine() *policy.Engine {
	return s.policyEngine
}

// PublishPolicyBundle compiles, canonically hashes, Ed25519-signs, and replicates a new monotonic
// PolicyBundle across the 3-node Raft cluster, triggering atomic hot-reload on all replicas.
func (s *ControlPlaneServer) PublishPolicyBundle(ctx context.Context, req *sovereignv1.PublishPolicyBundleRequest) (*sovereignv1.PublishPolicyBundleResponse, error) {
	if req == nil || len(req.GetRules()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "policy bundle must contain at least one rule")
	}

	if !s.raftNode.IsLeader() {
		leaderClient, err := s.resolveLeaderPolicyClient(ctx)
		if err != nil {
			return nil, err
		}
		return leaderClient.PublishPolicyBundle(s.withForwardHeader(ctx), req)
	}

	nextVersion := s.raftNode.FSM().PolicyVersion() + 1
	nowNs := s.clock().UnixNano()
	bundleID := fmt.Sprintf("bundle-v%d", nextVersion)

	bundle, err := s.policySigner.BuildAndSignBundle(nextVersion, bundleID, nowNs, req.GetRules())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "sign policy bundle: %v", err)
	}
	if _, err := policy.CompileBundle(bundle); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "compile policy bundle: %v", err)
	}
	rawBundle, err := proto.Marshal(bundle)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal policy bundle: %v", err)
	}

	cmd := raftcluster.Command{
		Type:            raftcluster.CmdSetPolicyVersion,
		AppliedAtUnixMs: nowNs / 1_000_000,
		PolicyMeta: &raftcluster.PolicyMetaData{
			Version:          nextVersion,
			BundleID:         bundleID,
			DigestHex:        hex.EncodeToString(bundle.GetSha256Digest()),
			BundleProtoBytes: rawBundle,
		},
	}

	if _, err := s.raftNode.ApplyCommand(cmd); err != nil {
		if isRaftLeadershipErr(err) {
			if leaderClient, fErr := s.resolveLeaderPolicyClient(ctx); fErr == nil {
				return leaderClient.PublishPolicyBundle(s.withForwardHeader(ctx), req)
			}
		}
		return nil, mapDomainError(err)
	}

	auditIdx := s.appendAudit(ctx, &sovereignv1.AuditEntry{
		TimestampUnixMs: nowNs / 1_000_000,
		EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_POLICY_PUBLISHED,
		Decision:        "PUBLISH_POLICY_BUNDLE",
		PolicyVersion:   nextVersion,
		Details:         fmt.Sprintf("bundle_id=%s rules=%d author=%s", bundleID, len(req.GetRules()), req.GetAuthor()),
	})

	return &sovereignv1.PublishPolicyBundleResponse{
		Bundle:         bundle,
		AuditLeafIndex: auditIdx,
	}, nil
}

// EvaluatePolicy runs lock-free sub-millisecond evaluation against the replica's active compiled policy.
func (s *ControlPlaneServer) EvaluatePolicy(_ context.Context, req *sovereignv1.EvaluatePolicyRequest) (*sovereignv1.EvaluatePolicyResponse, error) {
	resp := s.policyEngine.EvaluateProto(req)
	if s.metrics != nil && resp != nil {
		s.metrics.PolicyEvalDurationSeconds.Observe(float64(resp.GetEvalDurationNs()) / 1e9)
	}
	return resp, nil
}

// StreamPolicyBundles streams signed immutable PolicyBundles to regional gateways in real time.
func (s *ControlPlaneServer) StreamPolicyBundles(req *sovereignv1.StreamPolicyBundlesRequest, stream grpc.ServerStreamingServer[sovereignv1.PolicyBundle]) error {
	sub, cancel := s.raftNode.PolicyHub().Subscribe(req.GetKnownVersion())
	defer cancel()

	ctx := stream.Context()
	for {
		bundle, err := sub.Next(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				return nil
			}
			return status.Errorf(codes.Canceled, "policy stream ended: %v", err)
		}
		if err := stream.Send(bundle); err != nil {
			return err
		}
	}
}

// ShredTenantKeys destroys a tenant's regional encryption keys via clear() zeroization and commits
// an immutable crypto-shredding tombstone across the 3-node Raft cluster.
func (s *ControlPlaneServer) ShredTenantKeys(ctx context.Context, req *sovereignv1.ShredTenantKeysRequest) (*sovereignv1.ShredTenantKeysResponse, error) {
	if !region.IsValid(req.GetRegion()) {
		return nil, status.Errorf(codes.InvalidArgument, "invalid sovereign region %q", req.GetRegion())
	}
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}

	if !s.raftNode.IsLeader() {
		leaderClient, err := s.resolveLeaderPolicyClient(ctx)
		if err != nil {
			return nil, err
		}
		return leaderClient.ShredTenantKeys(s.withForwardHeader(ctx), req)
	}

	now := s.clock()
	var tomb kms.ShredTombstone
	if inst, ok := s.regionalKMS[req.GetRegion()]; ok {
		var err error
		tomb, err = inst.ShredTenant(req.GetTenantId(), req.GetReason(), req.GetRequestedBy(), now)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "regional KMS shred failed: %v", err)
		}
	} else {
		tmpKMS, err := kms.NewRegionalKMS(kms.Config{Region: req.GetRegion()})
		if err != nil {
			return nil, status.Errorf(codes.Internal, "construct tombstone context: %v", err)
		}
		tomb, _ = tmpKMS.ShredTenant(req.GetTenantId(), req.GetReason(), req.GetRequestedBy(), now)
		tmpKMS.Close()
	}

	cmd := raftcluster.Command{
		Type:            raftcluster.CmdShredTenantKeys,
		AppliedAtUnixMs: now.UnixMilli(),
		ShredTombstone:  &tomb,
	}

	if _, err := s.raftNode.ApplyCommand(cmd); err != nil {
		if isRaftLeadershipErr(err) {
			if leaderClient, fErr := s.resolveLeaderPolicyClient(ctx); fErr == nil {
				return leaderClient.ShredTenantKeys(s.withForwardHeader(ctx), req)
			}
		}
		return nil, mapDomainError(err)
	}

	auditIdx := s.appendAudit(ctx, &sovereignv1.AuditEntry{
		TimestampUnixMs: tomb.ShreddedAtUnixMs,
		EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_TENANT_CRYPTO_SHREDDED,
		SubjectNodeId:   req.GetTenantId(),
		SourceRegion:    req.GetRegion(),
		TargetRegion:    req.GetRegion(),
		Decision:        "CRYPTO_SHRED_TENANT_KEYS",
		Details:         fmt.Sprintf("destroyed_deks=%d tombstone=%s requested_by=%s reason=%s", tomb.DestroyedDEKCount, tomb.TombstoneHashHex, req.GetRequestedBy(), req.GetReason()),
	})

	return &sovereignv1.ShredTenantKeysResponse{
		Shredded:          true,
		DestroyedDekCount: tomb.DestroyedDEKCount,
		ShreddedAtUnixMs:  tomb.ShreddedAtUnixMs,
		TombstoneHashHex:  tomb.TombstoneHashHex,
		AuditLeafIndex:    auditIdx,
	}, nil
}

func (s *ControlPlaneServer) resolveLeaderIdentityClient(ctx context.Context) (sovereignv1.IdentityServiceClient, error) {
	conn, err := s.resolveLeaderConn(ctx)
	if err != nil {
		return nil, err
	}
	return sovereignv1.NewIdentityServiceClient(conn), nil
}

func (s *ControlPlaneServer) resolveLeaderPolicyClient(ctx context.Context) (sovereignv1.PolicyServiceClient, error) {
	conn, err := s.resolveLeaderConn(ctx)
	if err != nil {
		return nil, err
	}
	return sovereignv1.NewPolicyServiceClient(conn), nil
}

func (s *ControlPlaneServer) resolveLeaderConn(ctx context.Context) (*grpc.ClientConn, error) {
	leaderID, _, leaderGRPC := s.raftNode.LeaderInfo()
	if leaderID != "" || leaderGRPC != "" {
		_ = grpc.SetTrailer(ctx, metadata.Pairs(
			HeaderLeaderID, leaderID,
			HeaderLeaderAddr, leaderGRPC,
		))
	}

	if !s.forwardToLeader.Load() {
		if leaderID == "" {
			return nil, status.Error(codes.Unavailable, "no active raft leader elected")
		}
		return nil, status.Errorf(codes.FailedPrecondition,
			"node %s is a Raft follower; redirect mutating RPC to leader %s (%s)",
			s.raftNode.NodeID(), leaderID, leaderGRPC)
	}

	// Loop guard: allow at most 1 follower->leader hop per RPC
	if md, ok := metadata.FromIncomingContext(ctx); ok && len(md.Get(HeaderForwardedFrom)) > 0 {
		return nil, status.Errorf(codes.Unavailable, "raft leadership changed during forwarded RPC on %s", s.raftNode.NodeID())
	}

	// Wait briefly if an election is mid-flight
	if leaderGRPC == "" || leaderID == s.raftNode.NodeID() {
		waitCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		_, _ = s.raftNode.WaitForLeader(waitCtx)
		leaderID, _, leaderGRPC = s.raftNode.LeaderInfo()
	}
	if leaderGRPC == "" || leaderID == "" || leaderID == s.raftNode.NodeID() {
		return nil, status.Error(codes.Unavailable, "unable to resolve active raft leader for forwarding")
	}

	conn, err := s.getOrDialPeer(leaderID, leaderGRPC)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "dial raft leader %s (%s): %v", leaderID, leaderGRPC, err)
	}
	return conn, nil
}

func (s *ControlPlaneServer) getOrDialPeer(peerID, addr string) (*grpc.ClientConn, error) {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if cc, ok := s.peerConns[peerID]; ok {
		return cc, nil
	}
	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}
	if s.tracing != nil {
		dialOpts = append(dialOpts, grpc.WithUnaryInterceptor(s.tracing.UnaryClientInterceptor()))
	}
	cc, err := grpc.NewClient(addr, dialOpts...)
	if err != nil {
		return nil, err
	}
	s.peerConns[peerID] = cc
	return cc, nil
}

func (s *ControlPlaneServer) appendAudit(ctx context.Context, entry *sovereignv1.AuditEntry) uint64 {
	if s.auditLedger == nil || entry == nil {
		return 0
	}
	if entry.Metadata == nil {
		entry.Metadata = make(map[string]string, 2)
	}
	entry.Metadata["raft_leader_id"] = s.raftNode.NodeID()
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		entry.Metadata["trace_id"] = traceID
	}
	idx, _, sth, err := s.auditLedger.Append(entry)
	if err == nil && s.metrics != nil && sth != nil {
		s.metrics.MerkleTreeSize.Set(float64(sth.GetTreeSize()))
	}
	return idx
}

func (s *ControlPlaneServer) withForwardHeader(ctx context.Context) context.Context {
	return metadata.AppendToOutgoingContext(ctx, HeaderForwardedFrom, s.raftNode.NodeID())
}

func toProtoIssuedIdentity(b *pki.IssuedCertBundle, revEpoch uint64) *sovereignv1.IssuedIdentity {
	return &sovereignv1.IssuedIdentity{
		SpiffeId:          b.SPIFFEID,
		CertSerialHex:     b.SerialHex,
		LeafCertPem:       b.LeafPEM,
		IntermediateCaPem: b.IntermediatePEM,
		RootCaPem:         b.RootPEM,
		NotBeforeUnixMs:   b.NotBefore.UnixMilli(),
		NotAfterUnixMs:    b.NotAfter.UnixMilli(),
		GeoClaimToken:     b.GeoClaimToken,
		RevocationEpoch:   revEpoch,
	}
}

func isRaftLeadershipErr(err error) bool {
	return errors.Is(err, raft.ErrNotLeader) || errors.Is(err, raft.ErrLeadershipLost) || errors.Is(err, raft.ErrLeadershipTransferInProgress)
}

func mapDomainError(err error) error {
	switch {
	case errors.Is(err, raftcluster.ErrNonceReplayed):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, raftcluster.ErrChallengeExpired):
		return status.Error(codes.DeadlineExceeded, err.Error())
	case errors.Is(err, raftcluster.ErrChallengeNotFound), errors.Is(err, raftcluster.ErrNodeNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, raftcluster.ErrChallengeMismatch):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, raftcluster.ErrHardwareKeyMismatch),
		errors.Is(err, raftcluster.ErrRegionPinMismatch),
		errors.Is(err, raftcluster.ErrNodeQuarantined),
		errors.Is(err, raftcluster.ErrNodeRevoked):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, raftcluster.ErrPolicyRegression):
		return status.Error(codes.FailedPrecondition, err.Error())
	case isRaftLeadershipErr(err):
		return status.Error(codes.FailedPrecondition, err.Error())
	default:
		return status.Errorf(codes.Internal, "%v", err)
	}
}
