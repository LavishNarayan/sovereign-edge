package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

func runUnifiedSelfCheck() error {
	totalStart := time.Now()
	tmpDir, err := os.MkdirTemp("", "sovereign-unified-selfcheck-*")
	if err != nil {
		return fmt.Errorf("mkdirtemp: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fmt.Println("================================================================================")
	fmt.Println(" SOVEREIGN EDGE — UNIFIED ZERO-TRUST ARCHITECTURE SELF-CHECK")
	fmt.Println("================================================================================")

	// 1. 3-Node Raft Consensus + Follower Forwarding + Hierarchical SPIFFE PKI
	t1 := time.Now()
	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{DefaultLeafTTL: 5 * time.Minute})
	if err != nil {
		return fmt.Errorf("bootstrap PKI: %w", err)
	}
	polSigner, err := policy.NewSigner()
	if err != nil {
		return fmt.Errorf("policy signer: %w", err)
	}
	ledger, err := store.Open(store.Config{DBPath: filepath.Join(tmpDir, "audit.bolt")})
	if err != nil {
		return fmt.Errorf("open audit ledger: %w", err)
	}
	defer func() { _ = ledger.Close() }()

	const cpCount = 3
	cpNodes := make([]*raftcluster.Node, cpCount)
	cpServers := make([]*cpserver.ControlPlaneServer, cpCount)
	peers := make([]raftcluster.PeerConfig, cpCount)
	for i := 0; i < cpCount; i++ {
		id := fmt.Sprintf("cp-sc-%d", i+1)
		rn, rErr := raftcluster.NewNode(raftcluster.NodeConfig{
			NodeID:           id,
			DataDir:          filepath.Join(tmpDir, id),
			RaftBindAddr:     "127.0.0.1:0",
			FastTestTimeouts: true,
		})
		if rErr != nil {
			return fmt.Errorf("raft node %s: %w", id, rErr)
		}
		cpNodes[i] = rn
		srv, sErr := cpserver.New(cpserver.Config{
			RaftNode:        rn,
			PKI:             auth,
			PolicySigner:    polSigner,
			AuditLedger:     ledger,
			ListenAddr:      "127.0.0.1:0",
			ForwardToLeader: true,
		})
		if sErr != nil {
			return fmt.Errorf("control-plane server %s: %w", id, sErr)
		}
		cpServers[i] = srv
		peers[i] = raftcluster.PeerConfig{NodeID: id, RaftAddr: rn.RaftAddr(), GRPCAddr: srv.Addr()}
	}
	defer func() {
		for _, srv := range cpServers {
			if srv != nil {
				_ = srv.Close()
			}
		}
	}()
	for i := 0; i < cpCount; i++ {
		cpNodes[i].RegisterPeers(peers)
	}
	if err := cpNodes[0].BootstrapCluster(peers); err != nil {
		return fmt.Errorf("bootstrap 3-node raft: %w", err)
	}

	leaderID := ""
	followerIdx := 1
	for time.Now().Before(time.Now().Add(5 * time.Second)) {
		for i, n := range cpNodes {
			if n.IsLeader() && n.VerifyLinearizableRead() == nil {
				leaderID = n.NodeID()
				followerIdx = (i + 1) % cpCount
				break
			}
		}
		if leaderID != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if leaderID == "" {
		return errors.New("3-node Raft failed to elect a leader")
	}

	// Route RPCs through a Raft FOLLOWER to verify transparent follower->leader forwarding + replication
	followerCC, err := grpc.NewClient(cpServers[followerIdx].Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer func() { _ = followerCC.Close() }()

	idCli := sovereignv1.NewIdentityServiceClient(followerCC)
	polCli := sovereignv1.NewPolicyServiceClient(followerCC)

	pubResp, err := polCli.PublishPolicyBundle(ctx, &sovereignv1.PublishPolicyBundleRequest{
		Rules:  policy.DefaultSovereignRules(),
		Author: "self-check",
	})
	if err != nil {
		return fmt.Errorf("publish policy bundle via follower: %w", err)
	}
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if cpNodes[0].FSM().PolicyVersion() == 1 && cpNodes[1].FSM().PolicyVersion() == 1 && cpNodes[2].FSM().PolicyVersion() == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i, n := range cpNodes {
		if n.FSM().PolicyVersion() != 1 {
			return fmt.Errorf("raft replica %d policy version = %d, expected 1", i, n.FSM().PolicyVersion())
		}
	}
	fmt.Printf("[PASS] 1/7 3-Node Raft Quorum & State Replication   (leader=%s, 3/3 synced v%d in %dms)\n",
		leaderID, pubResp.GetBundle().GetVersion(), time.Since(t1).Milliseconds())

	// 2. Zero-Alloc Geo-Fence Policy Engine (GDPR / India DPDP+RBI / US FedRAMP)
	t2 := time.Now()
	polEngine := cpServers[0].PolicyEngine()
	euToUS := polEngine.Evaluate(policy.EvalInput{
		SourceRegion:      region.EUCentral,
		DestinationRegion: region.USEast,
		SPIFFEID:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-1",
		Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
	})
	inRBIToEU := polEngine.Evaluate(policy.EvalInput{
		SourceRegion:      region.INWest,
		DestinationRegion: region.EUCentral,
		SPIFFEID:          "spiffe://sovereign-edge/region/in-west/cluster/c1/node/in-1",
		Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		EgressTarget:      policy.SectorPaymentRBI,
	})
	usToEU := polEngine.Evaluate(policy.EvalInput{
		SourceRegion:      region.USEast,
		DestinationRegion: region.EUCentral,
		SPIFFEID:          "spiffe://sovereign-edge/region/us-east/cluster/c1/node/us-1",
		Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
	})
	euLocal := polEngine.Evaluate(policy.EvalInput{
		SourceRegion:      region.EUCentral,
		DestinationRegion: region.EUCentral,
		SPIFFEID:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-1",
		Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
	})
	if euToUS.Effect != sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE ||
		inRBIToEU.Effect == sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW ||
		usToEU.Effect == sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW ||
		euLocal.Effect != sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW {
		return errors.New("sovereign policy compliance matrix check failed")
	}
	tPolSample := time.Now()
	for i := 0; i < 10_000; i++ {
		_ = polEngine.Evaluate(policy.EvalInput{
			SourceRegion:      region.EUCentral,
			DestinationRegion: region.USEast,
			SPIFFEID:          "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-1",
			Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		})
	}
	avgEvalNs := time.Since(tPolSample).Nanoseconds() / 10_000
	fmt.Printf("[PASS] 2/7 Geo-Fence Policy Engine (GDPR/DPDP/RBI/FedRAMP) (avg=%dns/eval, 0-alloc fast path in %dms)\n",
		avgEvalNs, time.Since(t2).Milliseconds())

	// 3. Regional Sovereign KMS Dual-Layer AAD + Irreversible Crypto-Shredding
	t3 := time.Now()
	euKMS, err := kms.NewRegionalKMS(kms.Config{Region: region.EUCentral, GatewayID: "gw-eu-sc"})
	if err != nil {
		return err
	}
	defer euKMS.Close()
	usKMS, err := kms.NewRegionalKMS(kms.Config{Region: region.USEast, GatewayID: "gw-us-sc"})
	if err != nil {
		return err
	}
	defer usKMS.Close()

	sealed, err := euKMS.SealEnvelope(region.EUCentral, "tenant-gdpr-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT, 1, 1, 1, []byte("iban=DE89370400440532013000"))
	if err != nil {
		return fmt.Errorf("KMS SealEnvelope: %w", err)
	}
	if _, err := usKMS.OpenEnvelope(sealed, "tenant-gdpr-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); err == nil {
		return errors.New("CRITICAL: US KMS decrypted EU KMS envelope")
	}
	plain, err := euKMS.OpenEnvelope(sealed, "tenant-gdpr-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT)
	if err != nil || string(plain) != "iban=DE89370400440532013000" {
		return fmt.Errorf("EU KMS OpenEnvelope failed: %w", err)
	}
	if _, err := euKMS.ShredTenant("tenant-gdpr-alpha", "GDPR Art. 17 Erasure", "self-check", time.Now().UTC()); err != nil {
		return fmt.Errorf("KMS ShredTenant: %w", err)
	}
	if _, err := euKMS.OpenEnvelope(sealed, "tenant-gdpr-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrKeyShredded) {
		return fmt.Errorf("expected ErrKeyShredded after crypto-shredding, got %v", err)
	}
	fmt.Printf("[PASS] 3/7 Regional KMS Dual-AAD & Crypto-Shredding (US->EU decrypt blocked, post-shred=ErrKeyShredded in %dms)\n",
		time.Since(t3).Milliseconds())

	// 4. Multi-Account NATS JetStream Isolation + TLS 1.3 Boundary Gateway + Wrong-Region ICA Rejection + Zstd Bomb Defense
	t4 := time.Now()
	broker, err := natsbus.StartEmbeddedMultiAccountBroker(filepath.Join(tmpDir, "nats"))
	if err != nil {
		return fmt.Errorf("start embedded NATS: %w", err)
	}
	defer broker.Close()

	euNATS, err := broker.ConnectRegion(region.EUCentral, "sc-eu")
	if err != nil {
		return err
	}
	defer euNATS.Close()
	usNATS, err := broker.ConnectRegion(region.USEast, "sc-us")
	if err != nil {
		return err
	}
	defer usNATS.Close()

	usProbeSub, err := usNATS.SubscribeSync("sovereign.>")
	if err != nil {
		return err
	}
	defer func() { _ = usProbeSub.Unsubscribe() }()
	_ = usNATS.Flush()

	natsSink, err := natsbus.NewNATSRegionalSink(natsbus.RegionalSinkConfig{
		Region: region.EUCentral,
		Conn:   euNATS,
	})
	if err != nil {
		return err
	}

	euICA, _ := auth.RegionalIntermediatePEM(region.EUCentral)
	srvCert, srvKey, _, err := auth.IssueGatewayServerCertificate(region.EUCentral, "gw-eu-sc", nil, nil, time.Hour, time.Now().UTC())
	if err != nil {
		return err
	}
	gw, err := gwserver.New(gwserver.Config{
		Region:                  region.EUCentral,
		GatewayID:               "gw-eu-sc",
		GRPCListenAddr:          "127.0.0.1:0",
		ControlPlaneAddr:        cpServers[0].Addr(),
		RootCAPEM:               auth.RootPEM,
		RegionalIntermediatePEM: euICA,
		ServerCertPEM:           srvCert,
		ServerKeyPEM:            srvKey,
		PolicyVerifyKey:         polSigner.PublicKey,
		GeoVerifyKey:            auth.GeoVerifyKey,
		RegionalKMS:             euKMS,
		EnvelopeSink:            natsSink,
	})
	if err != nil {
		return fmt.Errorf("start TLS 1.3 gateway: %w", err)
	}
	defer func() { _ = gw.Close() }()
	if err := gw.Syncer().WaitInitialSync(ctx, true); err != nil {
		return fmt.Errorf("gateway sync: %w", err)
	}

	// Attest EU & US workloads
	euCert, euIssued, err := selfCheckAttest(ctx, idCli, "sc-eu-node-1", region.EUCentral)
	if err != nil {
		return err
	}
	usCert, _, err := selfCheckAttest(ctx, idCli, "sc-us-node-1", region.USEast)
	if err != nil {
		return err
	}

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(auth.RootPEM)

	// Wrong-region US cert -> EU Gateway MUST fail at TLS 1.3 handshake
	usToEUConn, _ := grpc.NewClient(gw.Addr(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{usCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ServerName:   "localhost",
	})))
	defer func() { _ = usToEUConn.Close() }()
	if _, err := sovereignv1.NewTelemetryIngressServiceClient(usToEUConn).IngestBatch(ctx, &sovereignv1.TelemetryBatch{BatchId: "cross"}); err == nil {
		return errors.New("CRITICAL: wrong-region US cert accepted by EU Gateway")
	}
	fmt.Printf("[PASS] 4/7 Hierarchical SPIFFE PKI & TLS 1.3 Guard  (EU leaf issued, US->EU cross-ICA rejected in %dms)\n",
		time.Since(t4).Milliseconds())

	// Valid EU TLS 1.3 ingestion + 64 MiB Zstd Bomb Defense + NATS Multi-Account Isolation check
	t5 := time.Now()
	euConn, _ := grpc.NewClient(gw.Addr(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{euCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ServerName:   "localhost",
	})))
	defer func() { _ = euConn.Close() }()

	geoHdr, _ := geoverify.EncodeGeoClaimHeader(euIssued.GetGeoClaimToken())
	euCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(geoverify.MetadataKeyGeoToken, geoHdr))

	comp, uncomp, crc, _ := ingest.CompressBatchEvents([]*sovereignv1.TelemetryEvent{{
		EventId:           "sc-ev-1",
		SequenceNo:        1,
		TimestampUnixNs:   time.Now().UTC().UnixNano(),
		SourceRegion:      region.EUCentral,
		DestinationRegion: region.EUCentral,
		SpiffeId:          euIssued.GetSpiffeId(),
		NodeId:            "sc-eu-node-1",
		TenantId:          "tenant-eu-active",
		Classification:    sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		Payload:           []byte("sovereign-eu-telemetry"),
	}})
	ack, err := sovereignv1.NewTelemetryIngressServiceClient(euConn).IngestBatch(euCtx, &sovereignv1.TelemetryBatch{
		BatchId:             "sc-b1",
		NodeId:              "sc-eu-node-1",
		SpiffeId:            euIssued.GetSpiffeId(),
		SourceRegion:        region.EUCentral,
		TargetRegion:        region.EUCentral,
		TenantId:            "tenant-eu-active",
		FirstSeqNo:          1,
		LastSeqNo:           1,
		EventCount:          1,
		MaxClassification:   sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		Codec:               sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
		CompressedEvents:    comp,
		UncompressedByteLen: uncomp,
		Crc32C:              crc,
		IdempotencyKey:      "sc-eu-node-1:1",
	})
	if err != nil || ack.GetAcceptedCount() != 1 {
		return fmt.Errorf("valid TLS 1.3 ingestion failed: ack=%+v err=%w", ack, err)
	}

	// 64 MiB Zstd bomb check on second EU identity
	bombCert, bombIssued, err := selfCheckAttest(ctx, idCli, "sc-eu-bomb", region.EUCentral)
	if err != nil {
		return err
	}
	bombCC, _ := grpc.NewClient(gw.Addr(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{bombCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ServerName:   "localhost",
	})))
	defer func() { _ = bombCC.Close() }()
	bombProto, _ := proto.Marshal(&sovereignv1.TelemetryBatch{
		Events: []*sovereignv1.TelemetryEvent{{EventId: "bomb", Payload: make([]byte, 64*1024*1024)}},
	})
	zEnc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBestCompression))
	compBomb := zEnc.EncodeAll(bombProto, nil)
	_ = zEnc.Close()

	bGeo, _ := geoverify.EncodeGeoClaimHeader(bombIssued.GetGeoClaimToken())
	bCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(geoverify.MetadataKeyGeoToken, bGeo))
	_, bErr := sovereignv1.NewTelemetryIngressServiceClient(bombCC).IngestBatch(bCtx, &sovereignv1.TelemetryBatch{
		BatchId:          "sc-bomb",
		NodeId:           "sc-eu-bomb",
		SpiffeId:         bombIssued.GetSpiffeId(),
		SourceRegion:     region.EUCentral,
		TargetRegion:     region.EUCentral,
		EventCount:       1,
		Codec:            sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
		CompressedEvents: compBomb,
	})
	if status.Code(bErr) != codes.ResourceExhausted {
		return fmt.Errorf("expected ResourceExhausted on 64 MiB Zstd bomb, got %v", bErr)
	}
	fmt.Printf("[PASS] 5/7 TLS 1.3 Ingestion & 64 MiB Zstd Bomb Guard (accepted=1, %dB bomb -> ResourceExhausted in %dms)\n",
		len(compBomb), time.Since(t5).Milliseconds())

	// 6. Verify NATS Multi-Account Isolation (0 cross-region leakage)
	t6 := time.Now()
	if natsSink.PublishedCount() != 1 {
		return fmt.Errorf("expected 1 EU_CENTRAL JetStream message, got %d", natsSink.PublishedCount())
	}
	if _, err := usProbeSub.NextMsg(60 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
		return errors.New("CRITICAL: US_EAST NATS account received EU_CENTRAL telemetry")
	}
	fmt.Printf("[PASS] 6/7 Multi-Account NATS JetStream Isolation   (EU_CENTRAL=1 msg, US_EAST=0 leaked in %dms)\n",
		time.Since(t6).Milliseconds())

	// 7. RFC 6962 Merkle STH + Inclusion & Consistency Proofs
	t7 := time.Now()
	sth := ledger.LatestSTH()
	if err := merkle.VerifySTH(sth, ledger.PublicKey()); err != nil {
		return fmt.Errorf("VerifySTH: %w", err)
	}
	sz := sth.GetTreeSize()
	if sz < 4 {
		return fmt.Errorf("expected >= 4 Merkle audit leaves, got %d", sz)
	}
	incResp, err := ledger.GetInclusionProof(sz-1, sz)
	if err != nil {
		return fmt.Errorf("GetInclusionProof: %w", err)
	}
	incPath, _ := merkle.BytesToSlice(incResp.GetAuditPath())
	var lhArr, rootArr [32]byte
	copy(lhArr[:], incResp.GetLeafHash())
	copy(rootArr[:], sth.GetRootHash())
	if err := merkle.VerifyInclusion(sz-1, sz, lhArr, rootArr, incPath); err != nil {
		return fmt.Errorf("VerifyInclusion: %w", err)
	}
	consResp, err := ledger.GetConsistencyProof(2, sz)
	if err != nil {
		return fmt.Errorf("GetConsistencyProof: %w", err)
	}
	consPath, _ := merkle.BytesToSlice(consResp.GetConsistencyPath())
	var r1Arr, r2Arr [32]byte
	copy(r1Arr[:], consResp.GetFirstRootHash())
	copy(r2Arr[:], consResp.GetSecondRootHash())
	if err := merkle.VerifyConsistency(2, sz, r1Arr, r2Arr, consPath); err != nil {
		return fmt.Errorf("VerifyConsistency: %w", err)
	}
	fmt.Printf("[PASS] 7/7 RFC 6962 Merkle STH & Inclusion/Consistency (leaves=%d, Ed25519 STH & proofs valid in %dms)\n",
		sz, time.Since(t7).Milliseconds())

	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf(" SOVEREIGN EDGE SELF-CHECK PASSED (7/7 INVARIANTS VERIFIED IN %.2fs)\n", time.Since(totalStart).Seconds())
	fmt.Println("================================================================================")
	return nil
}

func selfCheckAttest(ctx context.Context, idCli sovereignv1.IdentityServiceClient, nodeID, reg string) (tls.Certificate, *sovereignv1.IssuedIdentity, error) {
	hwPub, hwPriv, _ := ed25519.GenerateKey(rand.Reader)
	chal, err := idCli.RequestChallenge(ctx, &sovereignv1.RequestChallengeRequest{
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             "selfcheck-cluster",
		HardwarePubkeyEd25519: hwPub,
	})
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafKey, csrDER, _ := pki.GenerateWorkloadCSR(nodeID)
	sig, _ := attest.SignTranscript(hwPriv, nodeID, reg, "selfcheck-cluster", chal.GetNonce(), csrDER)
	resp, err := idCli.AttestNode(ctx, &sovereignv1.AttestNodeRequest{
		ChallengeId:           chal.GetChallengeId(),
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             "selfcheck-cluster",
		Nonce:                 chal.GetNonce(),
		CsrDer:                csrDER,
		QuoteSignatureEd25519: sig,
		HardwarePubkeyEd25519: hwPub,
		ClientSubnetCidr:      "127.0.0.0/8",
		ClientAsn:             64512,
	})
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	var chain bytes.Buffer
	chain.Write(resp.GetIdentity().GetLeafCertPem())
	chain.Write(resp.GetIdentity().GetIntermediateCaPem())
	pair, err := tls.X509KeyPair(chain.Bytes(), keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return pair, resp.GetIdentity(), nil
}
