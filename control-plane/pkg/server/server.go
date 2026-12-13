// Package server implements the Sovereign Control Plane gRPC services (IdentityService and
// ControlPlaneAdminService) backed by the embedded Raft cluster, Hierarchical SPIFFE PKI,
// Ed25519 challenge-response attestation verifier, and Real-Time Revocation Hub.
package server

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/attest"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/raftcluster"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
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
	ListenAddr        string                      // e.g., "127.0.0.1:0"
	ChallengeTTL      time.Duration
	LeafCertTTL       time.Duration
	ForwardToLeader   bool // When true, followers transparently forward mutating RPCs to the Raft leader
	Clock             func() time.Time
}

// ControlPlaneServer serves IdentityService, PolicyService, and ControlPlaneAdminService over gRPC.
type ControlPlaneServer struct {
	sovereignv1.UnimplementedIdentityServiceServer
	sovereignv1.UnimplementedPolicyServiceServer
	sovereignv1.UnimplementedControlPlaneAdminServiceServer

	raftNode        *raftcluster.Node
	pki             *pki.Authority
	policySigner    *policy.Signer
	policyEngine    *policy.Engine
	regionalKMS     map[string]*kms.RegionalKMS
	challengeTTL    time.Duration
	leafCertTTL     time.Duration
	forwardToLeader atomic.Bool
	clock           func() time.Time

	grpcServer *grpc.Server
	listener   net.Listener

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

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen control-plane gRPC %s: %w", listenAddr, err)
	}
	cfg.RaftNode.SetGRPCAddr(ln.Addr().String())

	grpcSrv := grpc.NewServer()
	s := &ControlPlaneServer{
		raftNode:     cfg.RaftNode,
		pki:          cfg.PKI,
		policySigner: polSigner,
		policyEngine: polEngine,
		regionalKMS:  kmsMap,
		challengeTTL: chalTTL,
		leafCertTTL:  leafTTL,
		clock:        clockFn,
		grpcServer:   grpcSrv,
		listener:     ln,
		peerConns:    make(map[string]*grpc.ClientConn),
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

	go func() {
		_ = grpcSrv.Serve(ln)
	}()

	return s, nil
}

// Addr returns the bound TCP address of the gRPC server.
func (s *ControlPlaneServer) Addr() string {
	return s.listener.Addr().String()
}

// Close gracefully stops the gRPC server, closes peer forwarding channels, and shuts down the Raft node.
func (s *ControlPlaneServer) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.grpcServer.Stop()
		_ = s.listener.Close()

		s.connsMu.Lock()
		for id, cc := range s.peerConns {
			_ = cc.Close()
			delete(s.peerConns, id)
		}
		s.connsMu.Unlock()

		closeErr = s.raftNode.Close()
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

	return &sovereignv1.QuarantineNodeResponse{
		Quarantined:     true,
		RevocationEpoch: res.RevocationEpoch,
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

	return &sovereignv1.GetClusterOverviewResponse{
		RaftTerm:        term,
		RaftCommitIndex: commitIdx,
		LeaderId:        leaderID,
		Peers:           peerInfos,
		PolicyVersion:   policyVer,
		RevocationEpoch: revEpoch,
		Regions:         regStatuses,
		Nodes:           nodeSummaries,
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

	return &sovereignv1.PublishPolicyBundleResponse{
		Bundle: bundle,
	}, nil
}

// EvaluatePolicy runs lock-free sub-millisecond evaluation against the replica's active compiled policy.
func (s *ControlPlaneServer) EvaluatePolicy(_ context.Context, req *sovereignv1.EvaluatePolicyRequest) (*sovereignv1.EvaluatePolicyResponse, error) {
	return s.policyEngine.EvaluateProto(req), nil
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

	return &sovereignv1.ShredTenantKeysResponse{
		Shredded:          true,
		DestroyedDekCount: tomb.DestroyedDEKCount,
		ShreddedAtUnixMs:  tomb.ShreddedAtUnixMs,
		TombstoneHashHex:  tomb.TombstoneHashHex,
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
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	s.peerConns[peerID] = cc
	return cc, nil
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
