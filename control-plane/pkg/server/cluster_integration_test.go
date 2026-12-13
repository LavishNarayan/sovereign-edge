package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/attest"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/raftcluster"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/revocation"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/server"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/hashicorp/raft"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type testCluster struct {
	t         *testing.T
	authority *pki.Authority
	nodes     []*raftcluster.Node
	servers   []*server.ControlPlaneServer
	conns     []*grpc.ClientConn
	closed    []bool
	mu        sync.Mutex
}

func startThreeNodeCluster(t *testing.T, challengeTTL time.Duration) *testCluster {
	t.Helper()

	baseDir := t.TempDir()
	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{
		DefaultLeafTTL: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("BootstrapHierarchy: %v", err)
	}

	const count = 3
	nodes := make([]*raftcluster.Node, count)
	servers := make([]*server.ControlPlaneServer, count)
	conns := make([]*grpc.ClientConn, count)
	peers := make([]raftcluster.PeerConfig, count)

	for i := 0; i < count; i++ {
		nodeID := fmt.Sprintf("cp-%d", i+1)
		n, err := raftcluster.NewNode(raftcluster.NodeConfig{
			NodeID:            nodeID,
			DataDir:           filepath.Join(baseDir, nodeID),
			RaftBindAddr:      "127.0.0.1:0",
			FastTestTimeouts:  true,
			SnapshotThreshold: 64,
			ApplyTimeout:      4 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewNode(%s): %v", nodeID, err)
		}
		nodes[i] = n

		srv, err := server.New(server.Config{
			RaftNode:        n,
			PKI:             auth,
			ListenAddr:      "127.0.0.1:0",
			ChallengeTTL:    challengeTTL,
			LeafCertTTL:     5 * time.Minute,
			ForwardToLeader: true,
		})
		if err != nil {
			_ = n.Close()
			t.Fatalf("server.New(%s): %v", nodeID, err)
		}
		servers[i] = srv
		peers[i] = raftcluster.PeerConfig{
			NodeID:   nodeID,
			RaftAddr: n.RaftAddr(),
			GRPCAddr: srv.Addr(),
		}
	}

	for i := 0; i < count; i++ {
		nodes[i].RegisterPeers(peers)
	}
	if err := nodes[0].BootstrapCluster(peers); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}

	tc := &testCluster{
		t:         t,
		authority: auth,
		nodes:     nodes,
		servers:   servers,
		conns:     conns,
		closed:    make([]bool, count),
	}

	for i := 0; i < count; i++ {
		cc, err := grpc.NewClient(servers[i].Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			tc.shutdownAll()
			t.Fatalf("grpc.NewClient(%d): %v", i, err)
		}
		tc.conns[i] = cc
	}

	t.Cleanup(tc.shutdownAll)
	tc.waitForActiveLeader(5 * time.Second)
	return tc
}

func (tc *testCluster) shutdownNode(idx int) {
	tc.mu.Lock()
	if tc.closed[idx] {
		tc.mu.Unlock()
		return
	}
	tc.closed[idx] = true
	cc := tc.conns[idx]
	srv := tc.servers[idx]
	tc.mu.Unlock()

	if cc != nil {
		_ = cc.Close()
	}
	if srv != nil {
		if err := srv.Close(); err != nil {
			tc.t.Errorf("close server %d: %v", idx, err)
		}
	}
}

func (tc *testCluster) shutdownAll() {
	for i := range tc.servers {
		tc.shutdownNode(i)
	}
}

func (tc *testCluster) waitForActiveLeader(timeout time.Duration) int {
	tc.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for i, n := range tc.nodes {
			tc.mu.Lock()
			isClosed := tc.closed[i]
			tc.mu.Unlock()
			if !isClosed && n.IsLeader() {
				if err := n.VerifyLinearizableRead(); err == nil {
					return i
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	tc.t.Fatal("timed out waiting for verified Raft leader")
	return -1
}

func (tc *testCluster) findFollowerIndex(excludeIdx int) int {
	tc.t.Helper()
	for i, n := range tc.nodes {
		tc.mu.Lock()
		isClosed := tc.closed[i]
		tc.mu.Unlock()
		if !isClosed && i != excludeIdx && !n.IsLeader() {
			return i
		}
	}
	tc.t.Fatal("no active follower found")
	return -1
}

func attestHelper(
	t *testing.T,
	ctx context.Context,
	client sovereignv1.IdentityServiceClient,
	nodeID, reg, clusterID string,
) (*sovereignv1.IssuedIdentity, ed25519.PublicKey, ed25519.PrivateKey, *sovereignv1.AttestNodeRequest) {
	t.Helper()
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chalResp, err := client.RequestChallenge(ctx, &sovereignv1.RequestChallengeRequest{
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             clusterID,
		HardwarePubkeyEd25519: hwPub,
	})
	if err != nil {
		t.Fatalf("RequestChallenge(%s): %v", nodeID, err)
	}

	_, csrDER, err := pki.GenerateWorkloadCSR(nodeID)
	if err != nil {
		t.Fatal(err)
	}
	quoteSig, err := attest.SignTranscript(hwPriv, nodeID, reg, clusterID, chalResp.GetNonce(), csrDER)
	if err != nil {
		t.Fatal(err)
	}

	attReq := &sovereignv1.AttestNodeRequest{
		ChallengeId:           chalResp.GetChallengeId(),
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             clusterID,
		Nonce:                 chalResp.GetNonce(),
		CsrDer:                csrDER,
		QuoteSignatureEd25519: quoteSig,
		HardwarePubkeyEd25519: hwPub,
		ClientSubnetCidr:      "10.20.0.0/16",
		ClientAsn:             64500,
	}
	attResp, err := client.AttestNode(ctx, attReq)
	if err != nil {
		t.Fatalf("AttestNode(%s): %v", nodeID, err)
	}
	return attResp.GetIdentity(), hwPub, hwPriv, attReq
}

func TestThreeNodeRaftFollowerForwardingLeaderFailoverAndNonceReplay(t *testing.T) {
	tc := startThreeNodeCluster(t, 30*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	leader1Idx := tc.waitForActiveLeader(3 * time.Second)
	followerIdx := tc.findFollowerIndex(leader1Idx)

	followerIdentity := sovereignv1.NewIdentityServiceClient(tc.conns[followerIdx])
	followerAdmin := sovereignv1.NewControlPlaneAdminServiceClient(tc.conns[followerIdx])

	// 1. Mutating Attestation sent directly to a FOLLOWER succeeds via transparent leader forwarding!
	issuedEU, _, _, consumedReq := attestHelper(t, ctx, followerIdentity, "eu-edge-01", region.EUCentral, "cluster-fra")
	if _, err := tc.authority.VerifyRegionalLeaf(issuedEU.GetLeafCertPem(), region.EUCentral, time.Now().UTC()); err != nil {
		t.Fatalf("VerifyRegionalLeaf on follower-forwarded cert failed: %v", err)
	}

	// 2. Concurrent Replay Attack (10 goroutines replaying the exact consumed attestation nonce) -> ALL REJECTED
	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := followerIdentity.AttestNode(ctx, consumedReq)
			if status.Code(err) != codes.AlreadyExists {
				t.Errorf("expected AlreadyExists on replayed nonce, got: %v", err)
			}
		}()
	}
	wg.Wait()

	// 3. Follower Explicit Rejection Mode (ForwardToLeader=false) returns FailedPrecondition + Leader Hint Trailers
	tc.servers[followerIdx].SetForwardToLeader(false)
	var trailers metadata.MD
	_, rejectErr := followerIdentity.RevokeIdentity(ctx, &sovereignv1.RevokeIdentityRequest{
		SpiffeId: issuedEU.GetSpiffeId(),
		Reason:   sovereignv1.RevocationReason_REVOCATION_REASON_KEY_COMPROMISE,
	}, grpc.Trailer(&trailers))
	if status.Code(rejectErr) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition when forwarding disabled, got: %v", rejectErr)
	}
	if len(trailers.Get(server.HeaderLeaderID)) == 0 || len(trailers.Get(server.HeaderLeaderAddr)) == 0 {
		t.Fatalf("expected leader hint trailers, got: %v", trailers)
	}
	tc.servers[followerIdx].SetForwardToLeader(true)

	// 4. KILL Raft Leader 1 -> Verify automatic failover election -> Replay nonce against Leader 2 STILL REJECTED!
	tc.shutdownNode(leader1Idx)
	leader2Idx := tc.waitForActiveLeader(5 * time.Second)
	if leader2Idx == leader1Idx {
		t.Fatalf("expected a new leader different from killed node %d", leader1Idx)
	}

	leader2Client := sovereignv1.NewIdentityServiceClient(tc.conns[leader2Idx])
	if _, err := leader2Client.AttestNode(ctx, consumedReq); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("expected replayed nonce after leader failover to be rejected with AlreadyExists, got: %v", err)
	}

	// 5. Cross-region hardware key hijack check on Leader 2: re-registering eu-edge-01 in us-east MUST fail
	roguePub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, hijackErr := leader2Client.RequestChallenge(ctx, &sovereignv1.RequestChallengeRequest{
		NodeId:                "eu-edge-01",
		Region:                region.USEast,
		ClusterId:             "cluster-fra",
		HardwarePubkeyEd25519: roguePub,
	})
	if status.Code(hijackErr) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on region/key pin hijack after failover, got: %v", hijackErr)
	}

	// 6. Fresh attestation & certificate renewal on Leader 2 succeed seamlessly across remaining 2-node quorum
	issuedIN, _, _, _ := attestHelper(t, ctx, leader2Client, "in-edge-02", region.INWest, "cluster-bom")
	_, renewCSR, err := pki.GenerateWorkloadCSR("in-edge-02")
	if err != nil {
		t.Fatal(err)
	}
	renewResp, err := leader2Client.RenewIdentity(ctx, &sovereignv1.RenewIdentityRequest{
		SpiffeId:         issuedIN.GetSpiffeId(),
		CurrentSerialHex: issuedIN.GetCertSerialHex(),
		CsrDer:           renewCSR,
	})
	if err != nil {
		t.Fatalf("RenewIdentity after leader failover failed: %v", err)
	}
	if renewResp.GetIdentity().GetCertSerialHex() == issuedIN.GetCertSerialHex() {
		t.Fatal("expected rotated certificate to receive a distinct serial")
	}

	// 7. Quarantine eu-edge-01 and verify ClusterOverview tallies
	qResp, err := leader2Client.QuarantineNode(ctx, &sovereignv1.QuarantineNodeRequest{
		SpiffeId:            issuedEU.GetSpiffeId(),
		NodeId:              "eu-edge-01",
		Region:              region.EUCentral,
		ViolationReason:     "spoofed ASN geo-claim",
		DetectedByGatewayId: "gw-eu-1",
	})
	if err != nil || !qResp.GetQuarantined() {
		t.Fatalf("QuarantineNode failed: %v", err)
	}

	// Verify state replicated to surviving follower as well
	survivingFollowerIdx := -1
	for i := 0; i < 3; i++ {
		if i != leader1Idx && i != leader2Idx {
			survivingFollowerIdx = i
		}
	}
	followerAdmin = sovereignv1.NewControlPlaneAdminServiceClient(tc.conns[survivingFollowerIdx])
	deadline := time.Now().Add(2 * time.Second)
	for {
		ov, err := followerAdmin.GetClusterOverview(ctx, &sovereignv1.GetClusterOverviewRequest{})
		if err != nil {
			t.Fatalf("GetClusterOverview: %v", err)
		}
		if ov.GetRevocationEpoch() >= 1 && len(ov.GetNodes()) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower state did not converge to expected epoch/node count")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestChallengeExpiryAndSnapshotRestoreRecovery(t *testing.T) {
	tc := startThreeNodeCluster(t, 40*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	leaderIdx := tc.waitForActiveLeader(3 * time.Second)
	leaderClient := sovereignv1.NewIdentityServiceClient(tc.conns[leaderIdx])

	// 1. Challenge Expiry Test
	hwPub, hwPriv, _ := ed25519.GenerateKey(rand.Reader)
	chalResp, err := leaderClient.RequestChallenge(ctx, &sovereignv1.RequestChallengeRequest{
		NodeId:                "expiring-node",
		Region:                region.USEast,
		ClusterId:             "cluster-iad",
		HardwarePubkeyEd25519: hwPub,
	})
	if err != nil {
		t.Fatalf("RequestChallenge: %v", err)
	}
	time.Sleep(75 * time.Millisecond)

	_, csrDER, _ := pki.GenerateWorkloadCSR("expiring-node")
	sig, _ := attest.SignTranscript(hwPriv, "expiring-node", region.USEast, "cluster-iad", chalResp.GetNonce(), csrDER)
	_, expErr := leaderClient.AttestNode(ctx, &sovereignv1.AttestNodeRequest{
		ChallengeId:           chalResp.GetChallengeId(),
		NodeId:                "expiring-node",
		Region:                region.USEast,
		ClusterId:             "cluster-iad",
		Nonce:                 chalResp.GetNonce(),
		CsrDer:                csrDER,
		QuoteSignatureEd25519: sig,
		HardwarePubkeyEd25519: hwPub,
	})
	if status.Code(expErr) != codes.DeadlineExceeded {
		t.Fatalf("expected DeadlineExceeded on expired challenge nonce, got: %v", expErr)
	}

	// 2. Snapshot Compaction & Full Restore Verification
	revResp, err := leaderClient.RevokeIdentity(ctx, &sovereignv1.RevokeIdentityRequest{
		SpiffeId:      "spiffe://sovereign-edge/region/us-east/cluster/cluster-iad/node/snap-node-1",
		CertSerialHex: "00000000000000000000000000001234",
		Region:        region.USEast,
		Reason:        sovereignv1.RevocationReason_REVOCATION_REASON_KEY_COMPROMISE,
	})
	if err != nil {
		t.Fatalf("RevokeIdentity: %v", err)
	}

	if err := tc.nodes[leaderIdx].TakeSnapshot(); err != nil {
		t.Fatalf("TakeSnapshot on live Raft node failed: %v", err)
	}

	// Export FSM snapshot and restore into a brand-new FSM + RevocationHub to prove complete state recovery
	snap, err := tc.nodes[leaderIdx].FSM().Snapshot()
	if err != nil {
		t.Fatalf("FSM.Snapshot: %v", err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("Snapshot.Persist: %v", err)
	}

	restoredHub := revocation.NewHub()
	defer restoredHub.Close()
	restoredFSM := raftcluster.NewFSM(restoredHub)
	if err := restoredFSM.Restore(io.NopCloser(bytes.NewReader(sink.buf.Bytes()))); err != nil {
		t.Fatalf("FSM.Restore: %v", err)
	}

	if restoredHub.LatestEpoch() != revResp.GetRevocationEpoch() {
		t.Fatalf("restored epoch %d != expected %d", restoredHub.LatestEpoch(), revResp.GetRevocationEpoch())
	}
	if ok, _ := restoredHub.IsSerialRevoked("00000000000000000000000000001234"); !ok {
		t.Fatal("restored RevocationHub missing pre-snapshot revoked serial")
	}
}

func TestHundredNodeRevocationStormSub250msConvergence(t *testing.T) {
	tc := startThreeNodeCluster(t, 30*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	leaderIdx := tc.waitForActiveLeader(3 * time.Second)
	leaderClient := sovereignv1.NewIdentityServiceClient(tc.conns[leaderIdx])

	// Attest 100 edge nodes distributed across eu-central, in-west, and us-east
	const stormNodes = 100
	regions := region.SupportedRegions()
	targets := make([]*sovereignv1.RevokeIdentityRequest, stormNodes)
	for i := 0; i < stormNodes; i++ {
		reg := regions[i%len(regions)]
		nodeID := fmt.Sprintf("storm-node-%03d", i)
		id, _, _, _ := attestHelper(t, ctx, leaderClient, nodeID, reg, "cluster-prod")
		targets[i] = &sovereignv1.RevokeIdentityRequest{
			SpiffeId:      id.GetSpiffeId(),
			CertSerialHex: id.GetCertSerialHex(),
			Region:        reg,
			Reason:        sovereignv1.RevocationReason_REVOCATION_REASON_ADMIN_STORM,
		}
	}

	// Open 6 concurrent regional Gateway revocation streams spread across ALL 3 Raft nodes (Leader + 2 Followers)!
	const gatewaySubscribers = 6
	streams := make([]grpc.ServerStreamingClient[sovereignv1.RevocationDelta], gatewaySubscribers)
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()

	for g := 0; g < gatewaySubscribers; g++ {
		client := sovereignv1.NewIdentityServiceClient(tc.conns[g%3])
		st, err := client.StreamRevocations(streamCtx, &sovereignv1.StreamRevocationsRequest{
			GatewayId: fmt.Sprintf("gw-%d", g),
			Region:    regions[g%len(regions)],
			FromEpoch: 0,
		})
		if err != nil {
			t.Fatalf("StreamRevocations(%d): %v", g, err)
		}
		// Receive initial epoch-0 synchronization frame so TCP/HTTP2 handshake is established before storm timer starts
		initDelta, err := st.Recv()
		if err != nil || initDelta.GetLatestEpoch() != 0 {
			t.Fatalf("initial stream sync failed on subscriber %d: (%v, %+v)", g, err, initDelta)
		}
		streams[g] = st
	}

	latenciesMs := make([]float64, gatewaySubscribers)
	errCh := make(chan error, gatewaySubscribers)
	var wg sync.WaitGroup

	stormStart := time.Now()

	for g := 0; g < gatewaySubscribers; g++ {
		wg.Add(1)
		go func(idx int, st grpc.ServerStreamingClient[sovereignv1.RevocationDelta]) {
			defer wg.Done()
			receivedCount := 0
			var lastBloom *sovereignv1.BloomFilterSnapshot
			for {
				delta, err := st.Recv()
				if err != nil {
					errCh <- fmt.Errorf("subscriber %d Recv failed: %w", idx, err)
					return
				}
				receivedCount += len(delta.GetEntries())
				lastBloom = delta.GetBloomFilter()
				if delta.GetLatestEpoch() >= stormNodes {
					latenciesMs[idx] = float64(time.Since(stormStart).Microseconds()) / 1000.0
					if receivedCount != stormNodes {
						errCh <- fmt.Errorf("subscriber %d received %d entries, want %d", idx, receivedCount, stormNodes)
						return
					}
					bf, bErr := revocation.BloomFilterFromProto(lastBloom)
					if bErr != nil {
						errCh <- bErr
						return
					}
					for _, target := range targets {
						if !bf.MightContainSerial(target.CertSerialHex) {
							errCh <- fmt.Errorf("subscriber %d bloom missing serial %s", idx, target.CertSerialHex)
							return
						}
					}
					return
				}
			}
		}(g, streams[g])
	}

	batchResp, err := leaderClient.BatchRevoke(ctx, &sovereignv1.BatchRevokeRequest{Targets: targets})
	if err != nil {
		t.Fatalf("BatchRevoke(100 nodes) failed: %v", err)
	}
	if batchResp.GetLatestRevocationEpoch() != stormNodes || batchResp.GetRevokedCount() != stormNodes {
		t.Fatalf("unexpected BatchRevoke response: %+v", batchResp)
	}

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	sort.Float64s(latenciesMs)
	p50 := latenciesMs[len(latenciesMs)/2]
	p99 := latenciesMs[len(latenciesMs)-1]
	t.Logf("100-Node Revocation Storm Global Convergence (3 Raft Nodes -> 6 Gateways): p50=%.2f ms | p99/max=%.2f ms (Target < 250.00 ms)", p50, p99)

	if p99 >= 250.0 {
		t.Fatalf("100-node revocation storm p99 latency %.2f ms exceeded 250 ms SLO", p99)
	}
}

type memSnapshotSink struct {
	buf bytes.Buffer
}

func (m *memSnapshotSink) Write(p []byte) (int, error) { return m.buf.Write(p) }
func (m *memSnapshotSink) Close() error                { return nil }
func (m *memSnapshotSink) ID() string                  { return "mem-snap-1" }
func (m *memSnapshotSink) Cancel() error               { return nil }

var _ raft.SnapshotSink = (*memSnapshotSink)(nil)
