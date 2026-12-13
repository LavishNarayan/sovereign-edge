package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/raftcluster"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/revocation"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/server"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestPhase2RaftPolicyReplicationAndDistributedCryptoShredding(t *testing.T) {
	baseDir := t.TempDir()

	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	polSigner, err := policy.NewSigner()
	if err != nil {
		t.Fatal(err)
	}

	sharedEUKEK := make([]byte, kms.AES256KeySize)
	if _, err := rand.Read(sharedEUKEK); err != nil {
		t.Fatal(err)
	}

	const count = 3
	nodes := make([]*raftcluster.Node, count)
	servers := make([]*server.ControlPlaneServer, count)
	euKMSInstances := make([]*kms.RegionalKMS, count)
	conns := make([]*grpc.ClientConn, count)
	peers := make([]raftcluster.PeerConfig, count)

	for i := 0; i < count; i++ {
		nodeID := fmt.Sprintf("cp-p2-%d", i+1)
		n, err := raftcluster.NewNode(raftcluster.NodeConfig{
			NodeID:           nodeID,
			DataDir:          filepath.Join(baseDir, nodeID),
			RaftBindAddr:     "127.0.0.1:0",
			FastTestTimeouts: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		nodes[i] = n

		kEU, err := kms.NewRegionalKMS(kms.Config{
			Region:     region.EUCentral,
			InitialKEK: sharedEUKEK,
		})
		if err != nil {
			t.Fatal(err)
		}
		euKMSInstances[i] = kEU

		srv, err := server.New(server.Config{
			RaftNode:        n,
			PKI:             auth,
			PolicySigner:    polSigner,
			RegionalKMS:     map[string]*kms.RegionalKMS{region.EUCentral: kEU},
			ListenAddr:      "127.0.0.1:0",
			ForwardToLeader: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		servers[i] = srv
		peers[i] = raftcluster.PeerConfig{
			NodeID:   nodeID,
			RaftAddr: n.RaftAddr(),
			GRPCAddr: srv.Addr(),
		}
	}

	t.Cleanup(func() {
		for i := 0; i < count; i++ {
			if conns[i] != nil {
				_ = conns[i].Close()
			}
			if servers[i] != nil {
				_ = servers[i].Close()
			}
			if euKMSInstances[i] != nil {
				euKMSInstances[i].Close()
			}
		}
	})

	for i := 0; i < count; i++ {
		nodes[i].RegisterPeers(peers)
		cc, err := grpc.NewClient(servers[i].Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = cc
	}
	if err := nodes[0].BootstrapCluster(peers); err != nil {
		t.Fatal(err)
	}

	// Wait for leader election
	leaderIdx := -1
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for i, n := range nodes {
			if n.IsLeader() && n.VerifyLinearizableRead() == nil {
				leaderIdx = i
				break
			}
		}
		if leaderIdx != -1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaderIdx == -1 {
		t.Fatal("no raft leader elected")
	}

	followerIdx := (leaderIdx + 1) % count
	followerPolicyClient := sovereignv1.NewPolicyServiceClient(conns[followerIdx])

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Subscribe to StreamPolicyBundles on a FOLLOWER before publishing
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	bundleStream, err := followerPolicyClient.StreamPolicyBundles(streamCtx, &sovereignv1.StreamPolicyBundlesRequest{
		GatewayId:    "gw-eu-1",
		Region:       region.EUCentral,
		KnownVersion: 0,
	})
	if err != nil {
		t.Fatalf("StreamPolicyBundles failed: %v", err)
	}

	// 1. Publish signed PolicyBundle via FOLLOWER (forwarded to Leader, committed to Raft, broadcast everywhere)
	pubResp, err := followerPolicyClient.PublishPolicyBundle(ctx, &sovereignv1.PublishPolicyBundleRequest{
		Rules:  policy.DefaultSovereignRules(),
		Author: "secops@sovereign-edge",
	})
	if err != nil {
		t.Fatalf("PublishPolicyBundle via follower failed: %v", err)
	}
	if pubResp.GetBundle().GetVersion() != 1 {
		t.Fatalf("expected bundle version 1, got %d", pubResp.GetBundle().GetVersion())
	}

	streamedBundle, err := bundleStream.Recv()
	if err != nil {
		t.Fatalf("bundleStream.Recv failed: %v", err)
	}
	if err := policy.VerifyBundle(streamedBundle, polSigner.PublicKey); err != nil {
		t.Fatalf("streamed bundle signature verification failed: %v", err)
	}

	// 2. Verify EvaluatePolicy works across all 3 Raft replicas at policy version 1
	for i := 0; i < count; i++ {
		c := sovereignv1.NewPolicyServiceClient(conns[i])
		var evalResp *sovereignv1.EvaluatePolicyResponse
		waitUntil := time.Now().Add(2 * time.Second)
		for {
			evalResp, err = c.EvaluatePolicy(ctx, &sovereignv1.EvaluatePolicyRequest{
				SourceRegion:      region.INWest,
				DestinationRegion: region.EUCentral,
				SpiffeId:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-01",
				Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
				EgressTarget:      policy.SectorPaymentRBI,
			})
			if err != nil {
				t.Fatalf("EvaluatePolicy on node %d: %v", i, err)
			}
			if evalResp.GetPolicyVersion() == 1 {
				break
			}
			if time.Now().After(waitUntil) {
				t.Fatalf("node %d did not hot-reload policy version 1 in time", i)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if evalResp.GetEffect() != sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE ||
			evalResp.GetDenialReason() != policy.ReasonDPDPRBISectoralLocalization {
			t.Fatalf("unexpected RBI localization decision on replica %d: %+v", i, evalResp)
		}
	}

	// 3. Seal sovereign envelopes across KMS replicas, then invoke ShredTenantKeys via Follower -> Raft Tombstone Replication!
	envs := make([]*sovereignv1.EncryptedRegionalEnvelope, count)
	for i := 0; i < count; i++ {
		env, err := euKMSInstances[i].SealEnvelope(
			region.EUCentral,
			"tenant-erase-me",
			sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			1, 1, 1,
			[]byte("gdpr-personal-record"),
		)
		if err != nil {
			t.Fatalf("SealEnvelope on replica %d: %v", i, err)
		}
		envs[i] = env
	}

	shredResp, err := followerPolicyClient.ShredTenantKeys(ctx, &sovereignv1.ShredTenantKeysRequest{
		Region:      region.EUCentral,
		TenantId:    "tenant-erase-me",
		Reason:      "GDPR Art. 17 Right to Erasure",
		RequestedBy: "dpo@tenant",
	})
	if err != nil || !shredResp.GetShredded() {
		t.Fatalf("ShredTenantKeys via follower failed: %v (%+v)", err, shredResp)
	}

	// Wait for Raft tombstone commit to zeroize keys across ALL 3 replicas and assert ErrKeyShredded everywhere
	for i := 0; i < count; i++ {
		waitUntil := time.Now().Add(2 * time.Second)
		for {
			shredded, _ := nodes[i].FSM().IsTenantShredded(region.EUCentral, "tenant-erase-me")
			if shredded {
				break
			}
			if time.Now().After(waitUntil) {
				t.Fatalf("replica %d did not apply replicated shred tombstone", i)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := euKMSInstances[i].OpenEnvelope(envs[i], "tenant-erase-me", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrKeyShredded) {
			t.Fatalf("expected ErrKeyShredded on replica %d after Raft shred replication, got: %v", i, err)
		}
	}

	// 4. Verify Raft Snapshot + Restore preserves both active PolicyBundle and ShreddedTenant Tombstones!
	snap, err := nodes[leaderIdx].FSM().Snapshot()
	if err != nil {
		t.Fatalf("FSM.Snapshot: %v", err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("Snapshot.Persist: %v", err)
	}

	restoredKMS, err := kms.NewRegionalKMS(kms.Config{Region: region.EUCentral, InitialKEK: sharedEUKEK})
	if err != nil {
		t.Fatal(err)
	}
	defer restoredKMS.Close()
	preRestoredEnv, err := restoredKMS.SealEnvelope(region.EUCentral, "tenant-erase-me", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT, 1, 1, 1, []byte("stale"))
	if err != nil {
		t.Fatal(err)
	}

	restoredEngine, _ := policy.NewEngine(polSigner.PublicKey)
	restoredHub := revocation.NewHub()
	defer restoredHub.Close()
	restoredFSM := raftcluster.NewFSM(restoredHub)
	restoredFSM.SetReplicationHooks(
		func(b *sovereignv1.PolicyBundle) { _ = restoredEngine.VerifyAndReload(b) },
		func(tomb kms.ShredTombstone) { restoredKMS.ApplyReplicatedTombstone(tomb) },
	)
	if err := restoredFSM.Restore(io.NopCloser(bytes.NewReader(sink.buf.Bytes()))); err != nil {
		t.Fatalf("FSM.Restore: %v", err)
	}

	if restoredEngine.ActiveVersion() != 1 {
		t.Fatalf("expected restored policy engine version 1, got %d", restoredEngine.ActiveVersion())
	}
	if _, err := restoredKMS.OpenEnvelope(preRestoredEnv, "tenant-erase-me", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrKeyShredded) {
		t.Fatalf("expected restored snapshot tombstone to shred tenant keys immediately, got: %v", err)
	}
}
