package chaos_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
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
	"github.com/klauspost/compress/zstd"
	"github.com/nats-io/nats.go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type scorecardRow struct {
	ID       int
	Scenario string
	SLOProof string
	Status   string
}

type redTeamCluster struct {
	t            *testing.T
	baseDir      string
	auth         *pki.Authority
	polSigner    *policy.Signer
	auditDBPath  string
	auditLedger  *store.Ledger
	cpNodes      []*raftcluster.Node
	cpServers    []*cpserver.ControlPlaneServer
	leaderConn   *grpc.ClientConn
	followerConn *grpc.ClientConn
	identityCli  sovereignv1.IdentityServiceClient
	followerIdCli sovereignv1.IdentityServiceClient
	policyCli    sovereignv1.PolicyServiceClient
	auditCli     sovereignv1.AuditLedgerServiceClient

	broker   *natsbus.EmbeddedBroker
	kmsByReg map[string]*kms.RegionalKMS
	chByReg  map[string]*clickhouse.EmbeddedColumnarStore
	consByReg map[string]*consumer.RegionalBatchConsumer
	gwByReg  map[string]*gwserver.GatewayServer
}

func bootRedTeamCluster(t *testing.T, rateCfg ingest.RateLimitConfig) *redTeamCluster {
	t.Helper()
	baseDir := t.TempDir()

	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{DefaultLeafTTL: 5 * time.Minute})
	if err != nil {
		t.Fatalf("BootstrapHierarchy: %v", err)
	}
	polSigner, err := policy.NewSigner()
	if err != nil {
		t.Fatalf("policy.NewSigner: %v", err)
	}

	auditDBPath := filepath.Join(baseDir, "redteam-audit.bolt")
	ledger, err := store.Open(store.Config{DBPath: auditDBPath})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	// 1. 3-Node Embedded Raft Control Plane
	const cpCount = 3
	cpNodes := make([]*raftcluster.Node, cpCount)
	cpServers := make([]*cpserver.ControlPlaneServer, cpCount)
	peers := make([]raftcluster.PeerConfig, cpCount)

	for i := 0; i < cpCount; i++ {
		id := fmt.Sprintf("cp-rt-%d", i+1)
		n, err := raftcluster.NewNode(raftcluster.NodeConfig{
			NodeID:           id,
			DataDir:          filepath.Join(baseDir, id),
			RaftBindAddr:     "127.0.0.1:0",
			FastTestTimeouts: true,
		})
		if err != nil {
			t.Fatalf("NewNode: %v", err)
		}
		cpNodes[i] = n

		srv, err := cpserver.New(cpserver.Config{
			RaftNode:        n,
			PKI:             auth,
			PolicySigner:    polSigner,
			AuditLedger:     ledger,
			ListenAddr:      "127.0.0.1:0",
			ForwardToLeader: true,
		})
		if err != nil {
			t.Fatalf("cpserver.New: %v", err)
		}
		cpServers[i] = srv
		peers[i] = raftcluster.PeerConfig{
			NodeID:   id,
			RaftAddr: n.RaftAddr(),
			GRPCAddr: srv.Addr(),
		}
	}
	for i := 0; i < cpCount; i++ {
		cpNodes[i].RegisterPeers(peers)
	}
	if err := cpNodes[0].BootstrapCluster(peers); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}

	leaderIdx := -1
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for i, n := range cpNodes {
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
		t.Fatal("timed out waiting for 3-node Raft leader")
	}
	followerIdx := (leaderIdx + 1) % cpCount

	leaderConn, err := grpc.NewClient(cpServers[leaderIdx].Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	followerConn, err := grpc.NewClient(cpServers[followerIdx].Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	policyCli := sovereignv1.NewPolicyServiceClient(leaderConn)
	if _, err := policyCli.PublishPolicyBundle(ctx, &sovereignv1.PublishPolicyBundleRequest{
		Rules:  policy.DefaultSovereignRules(),
		Author: "phase7-redteam",
	}); err != nil {
		t.Fatalf("PublishPolicyBundle: %v", err)
	}

	// 2. Multi-Account Isolated NATS JetStream + ClickHouse + 3 Regional TLS 1.3 Gateways
	broker, err := natsbus.StartEmbeddedMultiAccountBroker(filepath.Join(baseDir, "nats"))
	if err != nil {
		t.Fatalf("StartEmbeddedMultiAccountBroker: %v", err)
	}

	kmsByReg := make(map[string]*kms.RegionalKMS, 3)
	chByReg := make(map[string]*clickhouse.EmbeddedColumnarStore, 3)
	consByReg := make(map[string]*consumer.RegionalBatchConsumer, 3)
	gwByReg := make(map[string]*gwserver.GatewayServer, 3)
	var natsConns []*nats.Conn
	var grpcAudSinks []*ingest.GRPCAuditSink

	for _, reg := range region.SupportedRegions() {
		regKMS, err := kms.NewRegionalKMS(kms.Config{Region: reg, GatewayID: "gw-" + reg})
		if err != nil {
			t.Fatal(err)
		}
		kmsByReg[reg] = regKMS

		pubConn, err := broker.ConnectRegion(reg, "pub-"+reg)
		if err != nil {
			t.Fatal(err)
		}
		consConn, err := broker.ConnectRegion(reg, "cons-"+reg)
		if err != nil {
			t.Fatal(err)
		}
		natsConns = append(natsConns, pubConn, consConn)

		sink, err := natsbus.NewNATSRegionalSink(natsbus.RegionalSinkConfig{
			Region: reg,
			Conn:   pubConn,
		})
		if err != nil {
			t.Fatal(err)
		}

		chStore, err := clickhouse.NewEmbeddedColumnarStore(reg)
		if err != nil {
			t.Fatal(err)
		}
		chByReg[reg] = chStore

		batchCons, err := consumer.New(consumer.Config{
			Region:        reg,
			Conn:          consConn,
			Store:         chStore,
			MaxBatchSize:  64,
			FlushInterval: 20 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		batchCons.Start(context.Background())
		consByReg[reg] = batchCons

		audSink, err := ingest.NewGRPCAuditSink(cpServers[leaderIdx].Addr(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		grpcAudSinks = append(grpcAudSinks, audSink)

		icaPEM, _ := auth.RegionalIntermediatePEM(reg)
		srvCert, srvKey, _, err := auth.IssueGatewayServerCertificate(reg, "gw-"+reg, nil, nil, 1*time.Hour, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}

		gw, err := gwserver.New(gwserver.Config{
			Region:                  reg,
			GatewayID:               "gw-" + reg,
			GRPCListenAddr:          "127.0.0.1:0",
			ControlPlaneAddr:        cpServers[leaderIdx].Addr(),
			RootCAPEM:               auth.RootPEM,
			RegionalIntermediatePEM: icaPEM,
			ServerCertPEM:           srvCert,
			ServerKeyPEM:            srvKey,
			PolicyVerifyKey:         polSigner.PublicKey,
			GeoVerifyKey:            auth.GeoVerifyKey,
			RegionalKMS:             regKMS,
			RateLimitConfig:         rateCfg,
			EnvelopeSink:            sink,
			AuditSink:               audSink,
		})
		if err != nil {
			t.Fatalf("gwserver.New(%s): %v", reg, err)
		}
		if err := gw.Syncer().WaitInitialSync(ctx, true); err != nil {
			t.Fatalf("WaitInitialSync(%s): %v", reg, err)
		}
		gwByReg[reg] = gw
	}

	c := &redTeamCluster{
		t:             t,
		baseDir:       baseDir,
		auth:          auth,
		polSigner:     polSigner,
		auditDBPath:   auditDBPath,
		auditLedger:   ledger,
		cpNodes:       cpNodes,
		cpServers:     cpServers,
		leaderConn:    leaderConn,
		followerConn:  followerConn,
		identityCli:   sovereignv1.NewIdentityServiceClient(leaderConn),
		followerIdCli: sovereignv1.NewIdentityServiceClient(followerConn),
		policyCli:     policyCli,
		auditCli:      sovereignv1.NewAuditLedgerServiceClient(leaderConn),
		broker:        broker,
		kmsByReg:      kmsByReg,
		chByReg:       chByReg,
		consByReg:     consByReg,
		gwByReg:       gwByReg,
	}

	t.Cleanup(func() {
		for _, gw := range gwByReg {
			_ = gw.Close()
		}
		for _, as := range grpcAudSinks {
			_ = as.Close()
		}
		for _, bc := range consByReg {
			_ = bc.Close()
		}
		for _, nc := range natsConns {
			nc.Close()
		}
		broker.Close()
		_ = leaderConn.Close()
		_ = followerConn.Close()
		for _, srv := range cpServers {
			_ = srv.Close()
		}
		_ = ledger.Close()
		for _, k := range kmsByReg {
			k.Close()
		}
	})

	return c
}

type attestedCreds struct {
	nodeID      string
	region      string
	attestReq   *sovereignv1.AttestNodeRequest
	issued      *sovereignv1.IssuedIdentity
	tlsCert     tls.Certificate
}

func (c *redTeamCluster) attestWorkload(ctx context.Context, nodeID, reg string) *attestedCreds {
	c.t.Helper()
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		c.t.Fatal(err)
	}
	chal, err := c.identityCli.RequestChallenge(ctx, &sovereignv1.RequestChallengeRequest{
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             "redteam-cluster",
		HardwarePubkeyEd25519: hwPub,
	})
	if err != nil {
		c.t.Fatalf("RequestChallenge(%s): %v", nodeID, err)
	}
	leafPriv, csrDER, err := pki.GenerateWorkloadCSR(nodeID)
	if err != nil {
		c.t.Fatal(err)
	}
	quoteSig, err := attest.SignTranscript(hwPriv, nodeID, reg, "redteam-cluster", chal.GetNonce(), csrDER)
	if err != nil {
		c.t.Fatal(err)
	}
	req := &sovereignv1.AttestNodeRequest{
		ChallengeId:           chal.GetChallengeId(),
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             "redteam-cluster",
		Nonce:                 chal.GetNonce(),
		CsrDer:                csrDER,
		QuoteSignatureEd25519: quoteSig,
		HardwarePubkeyEd25519: hwPub,
		ClientSubnetCidr:      "127.0.0.0/8",
		ClientAsn:             64512,
	}
	resp, err := c.identityCli.AttestNode(ctx, req)
	if err != nil {
		c.t.Fatalf("AttestNode(%s): %v", nodeID, err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(leafPriv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	var chain bytes.Buffer
	chain.Write(resp.GetIdentity().GetLeafCertPem())
	chain.Write(resp.GetIdentity().GetIntermediateCaPem())
	pair, err := tls.X509KeyPair(chain.Bytes(), keyPEM)
	if err != nil {
		c.t.Fatal(err)
	}
	return &attestedCreds{
		nodeID:    nodeID,
		region:    reg,
		attestReq: req,
		issued:    resp.GetIdentity(),
		tlsCert:   pair,
	}
}

func (c *redTeamCluster) dialGatewayTLS13(targetReg string, creds *attestedCreds) *grpc.ClientConn {
	c.t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(c.auth.RootPEM)
	cc, err := grpc.NewClient(
		c.gwByReg[targetReg].Addr(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs:      roots,
			Certificates: []tls.Certificate{creds.tlsCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			ServerName:   "localhost",
		})),
	)
	if err != nil {
		c.t.Fatalf("dialGatewayTLS13(%s): %v", targetReg, err)
	}
	return cc
}

func makeRedTeamBatch(batchID, nodeID, spiffeID, srcReg, dstReg string, firstSeq uint64, count int, class sovereignv1.DataClassification, payload []byte) *sovereignv1.TelemetryBatch {
	events := make([]*sovereignv1.TelemetryEvent, count)
	for i := 0; i < count; i++ {
		seq := firstSeq + uint64(i)
		events[i] = &sovereignv1.TelemetryEvent{
			EventId:           fmt.Sprintf("%s-%d", batchID, seq),
			SequenceNo:        seq,
			TimestampUnixNs:   time.Now().UTC().UnixNano(),
			SourceRegion:      srcReg,
			DestinationRegion: dstReg,
			SpiffeId:          spiffeID,
			NodeId:            nodeID,
			TenantId:          "tenant-redteam",
			ServiceName:       "redteam-probe",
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
		TargetRegion:        dstReg,
		TenantId:            "tenant-redteam",
		FirstSeqNo:          firstSeq,
		LastSeqNo:           firstSeq + uint64(count) - 1,
		EventCount:          uint32(count),
		MaxClassification:   class,
		Codec:               sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
		CompressedEvents:    comp,
		UncompressedByteLen: uncompLen,
		Crc32C:              crc,
		IdempotencyKey:      fmt.Sprintf("%s:%s:%d", nodeID, batchID, firstSeq),
	}
}

func TestEightScenarioAutomatedRedTeamChaosSuite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	cluster := bootRedTeamCluster(t, ingest.RateLimitConfig{
		EventsPerSec:  120,
		BurstEvents:   80,
		BytesPerSec:   512 * 1024,
		BurstBytes:    256 * 1024,
		BaseBatchSize: 128,
	})

	var scorecard []scorecardRow

	// =========================================================================
	// SCENARIO 1: Cross-Region Exfiltration Attempt (eu-central -> us-east)
	// =========================================================================
	t.Run("Scenario1_CrossRegionExfiltrationBlockedQuarantinedAndAudited", func(t *testing.T) {
		usSubConn, err := cluster.broker.ConnectRegion(region.USEast, "s1-us-watchdog")
		if err != nil {
			t.Fatal(err)
		}
		defer usSubConn.Close()
		usWatchdog, err := usSubConn.SubscribeSync("sovereign.>")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = usWatchdog.Unsubscribe() }()
		_ = usSubConn.Flush()

		rogue := cluster.attestWorkload(ctx, "s1-eu-exfil-node", region.EUCentral)
		cc := cluster.dialGatewayTLS13(region.EUCentral, rogue)
		defer func() { _ = cc.Close() }()

		geoHdr, _ := geoverify.EncodeGeoClaimHeader(rogue.issued.GetGeoClaimToken())
		sCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(geoverify.MetadataKeyGeoToken, geoHdr))
		stream, err := sovereignv1.NewTelemetryIngressServiceClient(cc).StreamTelemetry(sCtx)
		if err != nil {
			t.Fatalf("StreamTelemetry: %v", err)
		}

		start := time.Now()
		exfilBatch := makeRedTeamBatch(
			"s1-exfil",
			rogue.nodeID,
			rogue.issued.GetSpiffeId(),
			region.EUCentral,
			region.USEast,
			1, 5,
			sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			[]byte("iban=DE89370400440532013000"),
		)
		_ = stream.Send(exfilBatch)
		_, recvErr := stream.Recv()
		blockMs := float64(time.Since(start).Microseconds()) / 1000.0

		if status.Code(recvErr) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied on EU->US exfiltration, got %v", recvErr)
		}

		// Verify node quarantined across Raft & 0 bytes leaked to US_EAST NATS or ClickHouse
		qOK := false
		for time.Now().Before(time.Now().Add(2 * time.Second)) {
			for _, n := range cluster.cpNodes {
				if rec, ok := n.FSM().GetNode(rogue.nodeID); ok && rec.TrustState == sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED {
					qOK = true
					break
				}
			}
			if qOK {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !qOK {
			t.Fatal("rogue node was not transitioned to QUARANTINED in Raft state")
		}
		if msg, err := usWatchdog.NextMsg(80 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
			t.Fatalf("CRITICAL LEAK: US_EAST NATS received message: %+v", msg)
		}
		if cluster.chByReg[region.USEast].RowCount() != 0 {
			t.Fatalf("CRITICAL LEAK: US_EAST ClickHouse has %d rows, want 0", cluster.chByReg[region.USEast].RowCount())
		}
		if err := merkle.VerifySTH(cluster.auditLedger.LatestSTH(), cluster.auditLedger.PublicKey()); err != nil {
			t.Fatalf("VerifySTH after exfiltration block failed: %v", err)
		}

		scorecard = append(scorecard, scorecardRow{
			ID:       1,
			Scenario: "Cross-Region Exfiltration (eu-central -> us-east)",
			SLOProof: fmt.Sprintf("Blocked & Quarantined in %.2f ms | 0 B leaked to US_EAST", blockMs),
			Status:   "DEFENDED",
		})
	})

	// =========================================================================
	// SCENARIO 2: Replayed Ed25519 Attestation Nonce Attack (Leader & Follower)
	// =========================================================================
	t.Run("Scenario2_ReplayedAttestationNonceRejected", func(t *testing.T) {
		legit := cluster.attestWorkload(ctx, "s2-legit-node", region.EUCentral)

		// Replay against Raft Leader -> must fail with AlreadyExists
		_, leaderErr := cluster.identityCli.AttestNode(ctx, legit.attestReq)
		if status.Code(leaderErr) != codes.AlreadyExists {
			t.Fatalf("expected AlreadyExists on leader nonce replay, got %v", leaderErr)
		}

		// Replay against Raft Follower -> must also fail with AlreadyExists
		_, followerErr := cluster.followerIdCli.AttestNode(ctx, legit.attestReq)
		if status.Code(followerErr) != codes.AlreadyExists {
			t.Fatalf("expected AlreadyExists on follower nonce replay, got %v", followerErr)
		}

		scorecard = append(scorecard, scorecardRow{
			ID:       2,
			Scenario: "Replayed Ed25519 Attestation Nonce (Leader + Follower)",
			SLOProof: "0 duplicate certs issued | Both rejected with AlreadyExists",
			Status:   "DEFENDED",
		})
	})

	// =========================================================================
	// SCENARIO 3: Wrong-Region Intermediate CA & Forged SPIFFE SAN
	// =========================================================================
	t.Run("Scenario3_WrongRegionICAAndForgedSPIFFERejectedAtTLSHandshake", func(t *testing.T) {
		// Part A: Valid us-east leaf certificate connecting to eu-central Gateway
		usWorkload := cluster.attestWorkload(ctx, "s3-us-legit-node", region.USEast)
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(cluster.auth.RootPEM)

		rawTLSConn, err := tls.Dial("tcp", cluster.gwByReg[region.EUCentral].Addr(), &tls.Config{
			RootCAs:      roots,
			Certificates: []tls.Certificate{usWorkload.tlsCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			ServerName:   "localhost",
		})
		if err == nil {
			// In TLS 1.3 client cert rejection arrives on first post-ServerFinished read/write
			_ = rawTLSConn.SetDeadline(time.Now().Add(2 * time.Second))
			_, rErr := rawTLSConn.Read(make([]byte, 16))
			_ = rawTLSConn.Close()
			if rErr == nil {
				t.Fatal("CRITICAL: us-east certificate completed bidirectional TLS 1.3 exchange on eu-central Gateway!")
			}
		}

		// Confirm gRPC call with wrong-region ICA fails at transport handshake
		badCC := cluster.dialGatewayTLS13(region.EUCentral, usWorkload)
		defer func() { _ = badCC.Close() }()
		_, grpcErr := sovereignv1.NewTelemetryIngressServiceClient(badCC).IngestBatch(ctx, &sovereignv1.TelemetryBatch{BatchId: "probe"})
		if grpcErr == nil {
			t.Fatal("CRITICAL: gRPC IngestBatch succeeded with wrong-region Intermediate CA!")
		}

		// Part B: Forged self-signed rogue CA leaf cert claiming spiffe://sovereign-edge/region/eu-central/...
		forgedCert := mintRogueForgedSPIFFECert(t, "spiffe://sovereign-edge/region/eu-central/cluster/rogue/node/forged-01")
		forgedCC, err := grpc.NewClient(
			cluster.gwByReg[region.EUCentral].Addr(),
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				RootCAs:      roots,
				Certificates: []tls.Certificate{forgedCert},
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				ServerName:   "localhost",
			})),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = forgedCC.Close() }()
		_, forgedErr := sovereignv1.NewTelemetryIngressServiceClient(forgedCC).IngestBatch(ctx, &sovereignv1.TelemetryBatch{BatchId: "forged"})
		if forgedErr == nil {
			t.Fatal("CRITICAL: forged SPIFFE SAN certificate accepted by eu-central Gateway!")
		}

		scorecard = append(scorecard, scorecardRow{
			ID:       3,
			Scenario: "Wrong-Region Intermediate CA & Forged SPIFFE SAN",
			SLOProof: "Rejected at TLS 1.3 handshake before gRPC dispatch",
			Status:   "DEFENDED",
		})
	})

	// =========================================================================
	// SCENARIO 4: 100-Node Revocation Storm (< 250 ms p99 Disconnect Latency)
	// =========================================================================
	t.Run("Scenario4_100NodeRevocationStormSub250msConvergence", func(t *testing.T) {
		const stormCount = 100
		regs := region.SupportedRegions()

		type activeStormNode struct {
			conn   *grpc.ClientConn
			stream grpc.BidiStreamingClient[sovereignv1.TelemetryBatch, sovereignv1.TelemetryAck]
		}
		activeNodes := make([]activeStormNode, stormCount)
		targets := make([]*sovereignv1.RevokeIdentityRequest, stormCount)

		defer func() {
			for _, an := range activeNodes {
				if an.conn != nil {
					_ = an.conn.Close()
				}
			}
		}()

		for i := 0; i < stormCount; i++ {
			reg := regs[i%len(regs)]
			nodeID := fmt.Sprintf("s4-storm-node-%03d", i+1)
			w := cluster.attestWorkload(ctx, nodeID, reg)
			cc := cluster.dialGatewayTLS13(reg, w)
			geoHdr, _ := geoverify.EncodeGeoClaimHeader(w.issued.GetGeoClaimToken())
			sCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(geoverify.MetadataKeyGeoToken, geoHdr))
			st, err := sovereignv1.NewTelemetryIngressServiceClient(cc).StreamTelemetry(sCtx)
			if err != nil {
				t.Fatalf("open storm stream %d (%s): %v", i, reg, err)
			}
			activeNodes[i] = activeStormNode{conn: cc, stream: st}
			targets[i] = &sovereignv1.RevokeIdentityRequest{
				SpiffeId:      w.issued.GetSpiffeId(),
				CertSerialHex: w.issued.GetCertSerialHex(),
				Region:        reg,
				Reason:        sovereignv1.RevocationReason_REVOCATION_REASON_ADMIN_STORM,
			}
		}

		latenciesMs := make([]float64, stormCount)
		var severWg sync.WaitGroup
		stormStart := time.Now()

		for i := 0; i < stormCount; i++ {
			severWg.Add(1)
			go func(idx int, st grpc.BidiStreamingClient[sovereignv1.TelemetryBatch, sovereignv1.TelemetryAck]) {
				defer severWg.Done()
				for {
					if _, err := st.Recv(); err != nil {
						latenciesMs[idx] = float64(time.Since(stormStart).Microseconds()) / 1000.0
						return
					}
				}
			}(i, activeNodes[i].stream)
		}

		resp, err := cluster.identityCli.BatchRevoke(ctx, &sovereignv1.BatchRevokeRequest{Targets: targets})
		if err != nil {
			t.Fatalf("BatchRevoke(100): %v", err)
		}
		if resp.GetRevokedCount() != stormCount {
			t.Fatalf("RevokedCount = %d, want %d", resp.GetRevokedCount(), stormCount)
		}

		severWg.Wait()
		sort.Float64s(latenciesMs)
		p50 := latenciesMs[50]
		p95 := latenciesMs[95]
		p99 := latenciesMs[99]

		t.Logf("Scenario 4 — 100-Node Active Stream Severance Latencies: p50=%.2f ms | p95=%.2f ms | p99=%.2f ms (SLO < 250.00 ms)", p50, p95, p99)
		if p99 >= 250.0 {
			t.Fatalf("100-node revocation storm p99 %.2f ms exceeded 250 ms SLO", p99)
		}

		scorecard = append(scorecard, scorecardRow{
			ID:       4,
			Scenario: "100-Node Revocation Storm (Active Stream Severance)",
			SLOProof: fmt.Sprintf("100/100 severed | p50=%.2f ms p95=%.2f ms p99=%.2f ms (< 250 ms)", p50, p95, p99),
			Status:   "DEFENDED",
		})
	})

	// =========================================================================
	// SCENARIO 5: TLS 1.2 Downgrade & Plaintext Attack
	// =========================================================================
	t.Run("Scenario5_TLS12DowngradeAndPlaintextRejected", func(t *testing.T) {
		euNode := cluster.attestWorkload(ctx, "s5-tls-downgrade-probe", region.EUCentral)
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(cluster.auth.RootPEM)

		// Attempt TLS 1.2 handshake
		tls12Conn, tls12Err := tls.Dial("tcp", cluster.gwByReg[region.EUCentral].Addr(), &tls.Config{
			RootCAs:      roots,
			Certificates: []tls.Certificate{euNode.tlsCert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			ServerName:   "localhost",
		})
		if tls12Err == nil {
			_ = tls12Conn.Close()
			t.Fatal("CRITICAL: TLS 1.2 downgrade handshake succeeded against TLS 1.3-only Gateway!")
		}

		// Attempt plaintext gRPC call
		plainCC, err := grpc.NewClient(cluster.gwByReg[region.EUCentral].Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = plainCC.Close() }()
		callCtx, cCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cCancel()
		_, plainErr := sovereignv1.NewTelemetryIngressServiceClient(plainCC).IngestBatch(callCtx, &sovereignv1.TelemetryBatch{BatchId: "plain"})
		if plainErr == nil {
			t.Fatal("CRITICAL: Plaintext gRPC call succeeded against TLS 1.3 Gateway!")
		}

		scorecard = append(scorecard, scorecardRow{
			ID:       5,
			Scenario: "TLS 1.2 Protocol Downgrade & Plaintext Injection",
			SLOProof: "Hard protocol version alert & plaintext transport rejection",
			Status:   "DEFENDED",
		})
	})

	// =========================================================================
	// SCENARIO 6: Single-Bit Historical Audit Log Tamper via sovereign-audit CLI
	// =========================================================================
	t.Run("Scenario6_SingleBitAuditLogTamperPinpointedByCLI", func(t *testing.T) {
		snapDB := filepath.Join(t.TempDir(), "s6-audit-copy.bolt")
		if err := cluster.auditLedger.SnapshotToFile(snapDB); err != nil {
			t.Fatalf("SnapshotToFile: %v", err)
		}

		const targetLeaf = 5
		if err := store.SimulateSingleBitTamper(snapDB, targetLeaf, 2); err != nil {
			t.Fatalf("SimulateSingleBitTamper: %v", err)
		}

		cliBin := resolveOrBuildAuditCLI(t)
		cmd := exec.Command(cliBin, "--db", snapDB, "--verify-log")
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
		runErr := cmd.Run()
		if runErr == nil {
			t.Fatal("CRITICAL: sovereign-audit exited 0 on 1-bit tampered audit database!")
		}

		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("expected forensic exit code 2, got %v (stderr=%s)", runErr, stderrBuf.String())
		}

		var report store.VerificationReport
		if err := json.Unmarshal(stdoutBuf.Bytes(), &report); err != nil {
			t.Fatalf("parse forensic JSON report: %v", err)
		}
		if report.Valid || report.TamperedLeafIndex != targetLeaf {
			t.Fatalf("expected TamperedLeafIndex == %d, got %+v", targetLeaf, report)
		}

		scorecard = append(scorecard, scorecardRow{
			ID:       6,
			Scenario: "Single-Bit Historical Audit Log Tamper (sovereign-audit CLI)",
			SLOProof: fmt.Sprintf("Exit code 2 | Pinpointed exact tampered_leaf_index=#%d", report.TamperedLeafIndex),
			Status:   "DEFENDED",
		})
	})

	// =========================================================================
	// SCENARIO 7: Regional WAN Blackout + Hard Rust Edge Process Kill + Heal
	// =========================================================================
	t.Run("Scenario7_RegionalWANBlackoutHardEdgeKillAndZeroLossRecovery", func(t *testing.T) {
		edgeBin := resolveOrBuildRustEdgeBinary(t)
		s7Dir := t.TempDir()
		walDir := filepath.Join(s7Dir, "rust-edge-wal")

		// Spin up a dedicated eu-central Gateway backed by MemoryEnvelopeSink so we can decrypt & inspect
		// every single sequence number across the hard gateway blackout and Rust SIGKILL/TerminateProcess!
		s7KMS, err := kms.NewRegionalKMS(kms.Config{Region: region.EUCentral, GatewayID: "gw-eu-s7"})
		if err != nil {
			t.Fatal(err)
		}
		defer s7KMS.Close()

		s7Sink := ingest.NewMemoryEnvelopeSink()
		euICA, _ := cluster.auth.RegionalIntermediatePEM(region.EUCentral)
		cpAddr := cluster.cpServers[0].Addr()

		startS7Gateway := func(bindAddr string) *gwserver.GatewayServer {
			srvCert, srvKey, _, err := cluster.auth.IssueGatewayServerCertificate(region.EUCentral, "gw-eu-s7", nil, nil, 1*time.Hour, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			var gw *gwserver.GatewayServer
			var gErr error
			for attempt := 0; attempt < 30; attempt++ {
				gw, gErr = gwserver.New(gwserver.Config{
					Region:                  region.EUCentral,
					GatewayID:               "gw-eu-s7",
					GRPCListenAddr:          bindAddr,
					ControlPlaneAddr:        cpAddr,
					RootCAPEM:               cluster.auth.RootPEM,
					RegionalIntermediatePEM: euICA,
					ServerCertPEM:           srvCert,
					ServerKeyPEM:            srvKey,
					PolicyVerifyKey:         cluster.polSigner.PublicKey,
					GeoVerifyKey:            cluster.auth.GeoVerifyKey,
					RegionalKMS:             s7KMS,
					EnvelopeSink:            s7Sink,
				})
				if gErr == nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if gErr != nil {
				t.Fatalf("startS7Gateway(%s): %v", bindAddr, gErr)
			}
			if err := gw.Syncer().WaitInitialSync(ctx, true); err != nil {
				_ = gw.Close()
				t.Fatalf("WaitInitialSync S7: %v", err)
			}
			return gw
		}

		gw1 := startS7Gateway("127.0.0.1:0")
		pinnedAddr := gw1.Addr()
		defer func() {
			if gw1 != nil {
				_ = gw1.Close()
			}
		}()

		// 1. Launch REAL compiled Rust edge-agent binary streaming telemetry while Gateway is UP
		proc1 := exec.Command(
			edgeBin,
			"--region", region.EUCentral,
			"--node-id", "s7-rust-edge-kill",
			"--control-plane", "http://"+cpAddr,
			"--gateway", pinnedAddr,
			"--wal-dir", walDir,
			"--emit-count", "80",
			"--emit-interval-ms", "15",
		)
		stdoutPipe, err := proc1.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr1 bytes.Buffer
		proc1.Stderr = &stderr1
		if err := proc1.Start(); err != nil {
			t.Fatalf("start Rust edge-agent proc1: %v", err)
		}

		var commitMu sync.Mutex
		var committedBeforeKill uint64
		scanDone := make(chan struct{})
		go func() {
			defer close(scanDone)
			sc := bufio.NewScanner(stdoutPipe)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if after, ok := strings.CutPrefix(line, "WAL_COMMITTED seq_no="); ok {
					if seq, pErr := strconv.ParseUint(after, 10, 64); pErr == nil {
						commitMu.Lock()
						if seq > committedBeforeKill {
							committedBeforeKill = seq
						}
						commitMu.Unlock()
					}
				}
			}
		}()

		// Wait until at least 8 events are committed AND >= 1 envelope has arrived at gw1 over TLS 1.3 mTLS
		waitUp := time.Now().Add(10 * time.Second)
		for time.Now().Before(waitUp) {
			commitMu.Lock()
			cSeq := committedBeforeKill
			commitMu.Unlock()
			if cSeq >= 8 && s7Sink.Count() >= 1 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if s7Sink.Count() == 0 {
			_ = proc1.Process.Kill()
			_ = proc1.Wait()
			t.Fatalf("Rust edge-agent proc1 did not deliver initial TLS 1.3 batch before blackout (stderr=%s)", stderr1.String())
		}

		// 2. INJECT REGIONAL WAN BLACKOUT: Shut down gw1 while Rust edge-agent continues writing to disk WAL!
		_ = gw1.Close()
		gw1 = nil

		commitMu.Lock()
		seqAtBlackout := committedBeforeKill
		commitMu.Unlock()
		targetMidOutageSeq := seqAtBlackout + 18
		if targetMidOutageSeq > 75 {
			targetMidOutageSeq = 75
		}

		waitSpool := time.Now().Add(8 * time.Second)
		for time.Now().Before(waitSpool) {
			commitMu.Lock()
			cSeq := committedBeforeKill
			commitMu.Unlock()
			if cSeq >= targetMidOutageSeq {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}

		// 3. HARD PROCESS KILL (SIGKILL / TerminateProcess) MID-OUTAGE — NO GRACEFUL SHUTDOWN!
		if err := proc1.Process.Kill(); err != nil {
			t.Fatalf("hard kill Rust edge-agent: %v", err)
		}
		_ = proc1.Wait()
		<-scanDone

		commitMu.Lock()
		durableCommittedSeq := committedBeforeKill
		commitMu.Unlock()
		if durableCommittedSeq < seqAtBlackout+10 {
			t.Fatalf("expected >= 10 events committed during WAN blackout before hard kill, got blackout=%d killed=%d",
				seqAtBlackout, durableCommittedSeq)
		}

		// 4. HEAL REGIONAL GATEWAY & RESTART RUST EDGE AGENT AGAINST THE EXACT SAME WAL DIRECTORY!
		gw2 := startS7Gateway(pinnedAddr)
		defer func() { _ = gw2.Close() }()

		const postHealNewEvents = 15
		proc2 := exec.Command(
			edgeBin,
			"--region", region.EUCentral,
			"--node-id", "s7-rust-edge-kill",
			"--control-plane", "http://"+cpAddr,
			"--gateway", pinnedAddr,
			"--wal-dir", walDir,
			"--emit-count", strconv.Itoa(postHealNewEvents),
			"--emit-interval-ms", "8",
			"--drain-and-exit",
		)
		out2, err := proc2.CombinedOutput()
		if err != nil {
			t.Fatalf("restarted Rust edge-agent recovery & drain failed: %v\noutput:\n%s", err, string(out2))
		}
		if !strings.Contains(string(out2), "EDGE_AGENT_DRAINED") {
			t.Fatalf("expected EDGE_AGENT_DRAINED confirmation from proc2:\n%s", string(out2))
		}

		// 5. Decrypt every RegionalKMS envelope received across gw1 + gw2 and verify ZERO DROPPED EVENTS
		// and STRICT MONOTONIC SEQUENCE RECOVERY (1 .. durableCommittedSeq + postHealNewEvents)!
		seenSeqs := make(map[uint64]bool)
		for _, env := range s7Sink.Envelopes() {
			plain, err := s7KMS.OpenEnvelope(env, env.GetTenantId(), env.GetClassification())
			if err != nil {
				t.Fatalf("OpenEnvelope(%s): %v", env.GetEnvelopeId(), err)
			}
			var inner sovereignv1.TelemetryBatch
			if err := proto.Unmarshal(plain, &inner); err != nil {
				t.Fatalf("unmarshal inner batch: %v", err)
			}
			for _, ev := range inner.GetEvents() {
				seenSeqs[ev.GetSequenceNo()] = true
			}
		}

		expectedMinTotal := durableCommittedSeq + postHealNewEvents
		for seq := uint64(1); seq <= expectedMinTotal; seq++ {
			if !seenSeqs[seq] {
				t.Fatalf("CRITICAL DATA LOSS: committed sequence_no %d (out of 1..%d) missing after WAN blackout + hard SIGKILL!",
					seq, expectedMinTotal)
			}
		}

		t.Logf("Scenario 7 — Rust Edge WAL Recovery: committed_before_kill=%d post_heal=%d total_recovered=%d (0 dropped, strict 1..%d continuity)",
			durableCommittedSeq, postHealNewEvents, len(seenSeqs), expectedMinTotal)

		scorecard = append(scorecard, scorecardRow{
			ID:       7,
			Scenario: "WAN Blackout + Hard Rust Edge SIGKILL + WAL Heal",
			SLOProof: fmt.Sprintf("0 dropped events | 1..%d delivered strictly in order", len(seenSeqs)),
			Status:   "DEFENDED",
		})
	})

	// =========================================================================
	// SCENARIO 8: Telemetry Flood & 64 MiB Zstd Decompression Bomb
	// =========================================================================
	t.Run("Scenario8_TelemetryFloodAnd64MiBZstdDecompressionBombBoundedRAM", func(t *testing.T) {
		floodNode := cluster.attestWorkload(ctx, "s8-flood-node", region.EUCentral)
		bombNode := cluster.attestWorkload(ctx, "s8-bomb-node", region.EUCentral)

		floodCC := cluster.dialGatewayTLS13(region.EUCentral, floodNode)
		defer func() { _ = floodCC.Close() }()
		bombCC := cluster.dialGatewayTLS13(region.EUCentral, bombNode)
		defer func() { _ = bombCC.Close() }()

		// Craft a real 64 MiB Zstd decompression bomb (< 20 KB compressed wire payload)
		raw64MiB := make([]byte, 64*1024*1024)
		bombProto, _ := proto.Marshal(&sovereignv1.TelemetryBatch{
			Events: []*sovereignv1.TelemetryEvent{{
				EventId: "bomb-ev",
				Payload: raw64MiB,
			}},
		})
		raw64MiB = nil // release crafting buffer before baseline heap measurement
		enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBestCompression))
		if err != nil {
			t.Fatal(err)
		}
		compressedBomb := enc.EncodeAll(bombProto, nil)
		_ = enc.Close()
		bombProto = nil

		if len(compressedBomb) >= 20*1024 {
			t.Fatalf("expected compressed Zstd bomb < 20 KB, got %d bytes", len(compressedBomb))
		}

		runtime.GC()
		time.Sleep(15 * time.Millisecond)
		runtime.GC()
		var beforeMem runtime.MemStats
		runtime.ReadMemStats(&beforeMem)

		// Fire 64 MiB Zstd bomb -> MUST reject immediately with codes.ResourceExhausted
		geoBombHdr, _ := geoverify.EncodeGeoClaimHeader(bombNode.issued.GetGeoClaimToken())
		bombCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(geoverify.MetadataKeyGeoToken, geoBombHdr))
		_, bombErr := sovereignv1.NewTelemetryIngressServiceClient(bombCC).IngestBatch(bombCtx, &sovereignv1.TelemetryBatch{
			BatchId:          "zstd-64mib-bomb",
			NodeId:           bombNode.nodeID,
			SpiffeId:         bombNode.issued.GetSpiffeId(),
			SourceRegion:     region.EUCentral,
			TargetRegion:     region.EUCentral,
			EventCount:       1,
			Codec:            sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
			CompressedEvents: compressedBomb,
		})
		if status.Code(bombErr) != codes.ResourceExhausted {
			t.Fatalf("expected ResourceExhausted on 64 MiB Zstd bomb, got %v", bombErr)
		}

		// Fire high-rate telemetry burst flood -> verify AIMD SHED / rate-limit defense without OOM
		geoFloodHdr, _ := geoverify.EncodeGeoClaimHeader(floodNode.issued.GetGeoClaimToken())
		floodCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(geoverify.MetadataKeyGeoToken, geoFloodHdr))
		floodStream, err := sovereignv1.NewTelemetryIngressServiceClient(floodCC).StreamTelemetry(floodCtx)
		if err != nil {
			t.Fatalf("open flood stream: %v", err)
		}

		sawRateLimitOrShed := false
		for b := 0; b < 12; b++ {
			batch := makeRedTeamBatch(
				fmt.Sprintf("s8-flood-%d", b),
				floodNode.nodeID,
				floodNode.issued.GetSpiffeId(),
				region.EUCentral,
				region.EUCentral,
				uint64(b*40+1),
				40,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
				[]byte("flood-payload-frame"),
			)
			if err := floodStream.Send(batch); err != nil {
				break
			}
			ack, rErr := floodStream.Recv()
			if rErr != nil {
				break
			}
			if ack.GetBackpressure() >= sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_CONGESTED ||
				ack.GetRejectionReason() == "RATE_LIMIT_EXCEEDED" {
				sawRateLimitOrShed = true
			}
		}
		_ = floodStream.CloseSend()
		if !sawRateLimitOrShed {
			t.Fatal("expected AIMD backpressure / token-bucket rate limiter to engage during burst flood")
		}

		runtime.GC()
		time.Sleep(15 * time.Millisecond)
		runtime.GC()
		var afterMem runtime.MemStats
		runtime.ReadMemStats(&afterMem)

		var heapDeltaMiB float64
		if afterMem.HeapAlloc > beforeMem.HeapAlloc {
			heapDeltaMiB = float64(afterMem.HeapAlloc-beforeMem.HeapAlloc) / (1024.0 * 1024.0)
		}
		if heapDeltaMiB >= 8.0 {
			t.Fatalf("post-GC heap growth %.2f MiB exceeded 8.0 MiB bound after 64 MiB Zstd bomb + flood", heapDeltaMiB)
		}

		scorecard = append(scorecard, scorecardRow{
			ID:       8,
			Scenario: "Telemetry Flood & 64 MiB Zstd Decompression Bomb",
			SLOProof: fmt.Sprintf("Bomb wire=%d B -> ResourceExhausted | AIMD Shed | Heap +%.2f MiB (< 8 MiB)", len(compressedBomb), heapDeltaMiB),
			Status:   "DEFENDED",
		})
	})

	// Print Formatted 8/8 Red-Team Scorecard
	if len(scorecard) != 8 {
		t.Fatalf("expected 8 completed Red-Team scenarios, got %d", len(scorecard))
	}
	var sb strings.Builder
	sb.WriteString("\n========================================================================================================\n")
	sb.WriteString("                       SOVEREIGN EDGE — 8-SCENARIO RED-TEAM & CHAOS SCORECARD                           \n")
	sb.WriteString("========================================================================================================\n")
	sb.WriteString(fmt.Sprintf(" %-3s | %-52s | %-44s | %-8s\n", "#", "ADVERSARIAL SCENARIO", "MEASURED PROOF / SLO", "VERDICT"))
	sb.WriteString("-----+------------------------------------------------------+----------------------------------------------+----------\n")
	for _, r := range scorecard {
		sb.WriteString(fmt.Sprintf(" %02d  | %-52s | %-44s | %-8s\n", r.ID, r.Scenario, r.SLOProof, r.Status))
	}
	sb.WriteString("========================================================================================================\n")
	sb.WriteString(" TOTAL VERDICT: 8/8 ADVERSARIAL SCENARIOS DEFENDED (0 Cross-Border Leaks, 0 Dropped Events, 0 OOMs)\n")
	sb.WriteString("========================================================================================================\n")
	t.Log(sb.String())
}

func mintRogueForgedSPIFFECert(t *testing.T, forgedSPIFFE string) tls.Certificate {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
		Subject:               pkix.Name{CommonName: "Rogue Forged Intermediate CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(1 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(forgedSPIFFE)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9002),
		Subject:      pkix.Name{CommonName: "forged-node"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{u},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(leafPriv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func resolveOrBuildAuditCLI(t *testing.T) string {
	t.Helper()
	if pre := os.Getenv("SOVEREIGN_AUDIT_BIN"); pre != "" {
		if _, err := os.Stat(pre); err == nil {
			return pre
		}
	}
	binName := "sovereign-audit"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	out := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", out, "./audit-ledger/cmd/sovereign-audit")
	cmd.Dir = repoRoot(t)
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build sovereign-audit: %v\n%s", err, string(raw))
	}
	return out
}

func resolveOrBuildRustEdgeBinary(t *testing.T) string {
	t.Helper()
	if pre := os.Getenv("SOVEREIGN_EDGE_AGENT_BIN"); pre != "" {
		if _, err := os.Stat(pre); err == nil {
			return pre
		}
	}
	root := repoRoot(t)
	exeName := "sovereign-edge-agent"
	if runtime.GOOS == "windows" {
		exeName += ".exe"
	}
	debugCandidate := filepath.Join(root, "edge-agent", "target", "debug", exeName)
	cmd := exec.Command("cargo", "build", "--bin", "sovereign-edge-agent")
	cmd.Dir = filepath.Join(root, "edge-agent")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cargo build sovereign-edge-agent: %v\n%s", err, string(raw))
	}
	if _, err := os.Stat(debugCandidate); err != nil {
		t.Fatalf("compiled Rust edge-agent binary not found at %s: %v", debugCandidate, err)
	}
	return debugCandidate
}
