package consumer_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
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
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func TestEndToEndTelemetrySpineClickHouseMerkleAuditAndObservability(t *testing.T) {
	baseDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Validate production ClickHouse SQL migration DDL & low-memory XML config files
	migrationPath := filepath.Join(repoRoot(t), "deploy", "clickhouse", "migrations", "001_sovereign_telemetry.sql")
	migrationSQL, err := os.ReadFile(migrationPath)
	if err != nil {
		t.Fatalf("read ClickHouse migration SQL: %v", err)
	}
	lowMemXMLPath := filepath.Join(repoRoot(t), "deploy", "clickhouse", "config.d", "low-memory.xml")
	lowMemXML, err := os.ReadFile(lowMemXMLPath)
	if err != nil {
		t.Fatalf("read ClickHouse low-memory.xml: %v", err)
	}
	if !strings.Contains(string(lowMemXML), "<max_server_memory_usage>536870912</max_server_memory_usage>") {
		t.Fatal("low-memory.xml missing 512 MiB max_server_memory_usage cap")
	}

	chStore, err := clickhouse.NewEmbeddedColumnarStore(region.EUCentral)
	if err != nil {
		t.Fatalf("NewEmbeddedColumnarStore: %v", err)
	}
	if err := chStore.ApplyMigrationSQL(ctx, string(migrationSQL)); err != nil {
		t.Fatalf("ApplyMigrationSQL: %v", err)
	}

	// Cross-region columnar partition guard check
	if err := chStore.InsertEnvelopeBatch(ctx, []clickhouse.EnvelopeRow{{
		EnvelopeID: "bad-us-row",
		Region:     region.USEast,
		EventCount: 1,
	}}); err == nil {
		t.Fatal("expected ClickHouse store to reject cross-region us-east row in eu-central partition")
	}

	// 2. Boot Multi-Account Embedded NATS JetStream Broker & EU Batch Consumer
	broker, err := natsbus.StartEmbeddedMultiAccountBroker(filepath.Join(baseDir, "nats"))
	if err != nil {
		t.Fatalf("StartEmbeddedMultiAccountBroker: %v", err)
	}
	defer broker.Close()

	gwNATSConn, err := broker.ConnectRegion(region.EUCentral, "gw-eu-publisher")
	if err != nil {
		t.Fatalf("ConnectRegion publisher: %v", err)
	}
	defer gwNATSConn.Close()

	consNATSConn, err := broker.ConnectRegion(region.EUCentral, "ch-eu-consumer")
	if err != nil {
		t.Fatalf("ConnectRegion consumer: %v", err)
	}
	defer consNATSConn.Close()

	gwTracing := observability.NewTracingProvider("gateway-eu-central")
	defer func() { _ = gwTracing.Shutdown(context.Background()) }()

	consTracing := observability.NewTracingProvider("clickhouse-consumer-eu-central")
	defer func() { _ = consTracing.Shutdown(context.Background()) }()

	natsSink, err := natsbus.NewNATSRegionalSink(natsbus.RegionalSinkConfig{
		Region:  region.EUCentral,
		Conn:    gwNATSConn,
		Tracing: gwTracing,
	})
	if err != nil {
		t.Fatalf("NewNATSRegionalSink: %v", err)
	}

	batchConsumer, err := consumer.New(consumer.Config{
		Region:        region.EUCentral,
		Conn:          consNATSConn,
		Store:         chStore,
		MaxBatchSize:  32,
		FlushInterval: 20 * time.Millisecond,
		Tracing:       consTracing,
	})
	if err != nil {
		t.Fatalf("consumer.New: %v", err)
	}
	batchConsumer.Start(ctx)
	defer func() { _ = batchConsumer.Close() }()

	// 3. Boot Raft Control Plane wired with durable RFC 6962 Merkle Audit Ledger + Prometheus /metrics
	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{DefaultLeafTTL: 5 * time.Minute})
	if err != nil {
		t.Fatalf("BootstrapHierarchy: %v", err)
	}
	polSigner, err := policy.NewSigner()
	if err != nil {
		t.Fatalf("policy.NewSigner: %v", err)
	}

	raftNode, err := raftcluster.NewNode(raftcluster.NodeConfig{
		NodeID:           "cp-spine-1",
		DataDir:          filepath.Join(baseDir, "cp-raft"),
		RaftBindAddr:     "127.0.0.1:0",
		FastTestTimeouts: true,
	})
	if err != nil {
		t.Fatalf("raftcluster.NewNode: %v", err)
	}

	cpTracing := observability.NewTracingProvider("control-plane")
	defer func() { _ = cpTracing.Shutdown(context.Background()) }()

	auditDBPath := filepath.Join(baseDir, "cp-audit-merkle.bolt")
	cpSrv, err := cpserver.New(cpserver.Config{
		RaftNode:          raftNode,
		PKI:               auth,
		PolicySigner:      polSigner,
		AuditDBPath:       auditDBPath,
		MetricsListenAddr: "127.0.0.1:0",
		Tracing:           cpTracing,
		ListenAddr:        "127.0.0.1:0",
		ForwardToLeader:   true,
	})
	if err != nil {
		_ = raftNode.Close()
		t.Fatalf("cpserver.New: %v", err)
	}
	defer func() { _ = cpSrv.Close() }()

	peer := raftcluster.PeerConfig{
		NodeID:   "cp-spine-1",
		RaftAddr: raftNode.RaftAddr(),
		GRPCAddr: cpSrv.Addr(),
	}
	raftNode.RegisterPeers([]raftcluster.PeerConfig{peer})
	if err := raftNode.BootstrapCluster([]raftcluster.PeerConfig{peer}); err != nil {
		t.Fatalf("BootstrapCluster: %v", err)
	}
	if _, err := raftNode.WaitForLeader(ctx); err != nil {
		t.Fatalf("WaitForLeader: %v", err)
	}

	cpConn, err := grpc.NewClient(
		cpSrv.Addr(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(cpTracing.UnaryClientInterceptor()),
	)
	if err != nil {
		t.Fatalf("dial control plane: %v", err)
	}
	defer func() { _ = cpConn.Close() }()

	identityCli := sovereignv1.NewIdentityServiceClient(cpConn)
	policyCli := sovereignv1.NewPolicyServiceClient(cpConn)
	auditCli := sovereignv1.NewAuditLedgerServiceClient(cpConn)
	adminCli := sovereignv1.NewControlPlaneAdminServiceClient(cpConn)

	// Publish DefaultSovereignRules (bundle v1) -> commits Leaf #0 to Merkle Audit Ledger
	if _, err := policyCli.PublishPolicyBundle(ctx, &sovereignv1.PublishPolicyBundleRequest{
		Rules:  policy.DefaultSovereignRules(),
		Author: "phase5-e2e",
	}); err != nil {
		t.Fatalf("PublishPolicyBundle: %v", err)
	}

	// 4. Boot TLS 1.3 EU-Central Boundary Gateway wired to NATSRegionalSink + GRPCAuditSink + /metrics
	euKMS, err := kms.NewRegionalKMS(kms.Config{Region: region.EUCentral, GatewayID: "gw-eu-spine"})
	if err != nil {
		t.Fatalf("NewRegionalKMS: %v", err)
	}
	defer euKMS.Close()

	euICAPEM, _ := auth.RegionalIntermediatePEM(region.EUCentral)
	srvCertPEM, srvKeyPEM, _, err := auth.IssueGatewayServerCertificate(region.EUCentral, "gw-eu-spine", nil, nil, 30*time.Minute, time.Now().UTC())
	if err != nil {
		t.Fatalf("IssueGatewayServerCertificate: %v", err)
	}

	localAuditMirror := ingest.NewMemoryAuditSink()
	grpcAuditSink, err := ingest.NewGRPCAuditSink(cpSrv.Addr(), gwTracing, localAuditMirror)
	if err != nil {
		t.Fatalf("NewGRPCAuditSink: %v", err)
	}
	defer func() { _ = grpcAuditSink.Close() }()

	euGW, err := gwserver.New(gwserver.Config{
		Region:                  region.EUCentral,
		GatewayID:               "gw-eu-spine",
		GRPCListenAddr:          "127.0.0.1:0",
		HealthListenAddr:        "127.0.0.1:0",
		ControlPlaneAddr:        cpSrv.Addr(),
		RootCAPEM:               auth.RootPEM,
		RegionalIntermediatePEM: euICAPEM,
		ServerCertPEM:           srvCertPEM,
		ServerKeyPEM:            srvKeyPEM,
		PolicyVerifyKey:         polSigner.PublicKey,
		GeoVerifyKey:            auth.GeoVerifyKey,
		RegionalKMS:             euKMS,
		EnvelopeSink:            natsSink,
		AuditSink:               grpcAuditSink,
		Tracing:                 gwTracing,
	})
	if err != nil {
		t.Fatalf("gwserver.New: %v", err)
	}
	defer func() { _ = euGW.Close() }()

	if err := euGW.Syncer().WaitInitialSync(ctx, true); err != nil {
		t.Fatalf("WaitInitialSync: %v", err)
	}

	// 5. Attest an EU edge workload (commits NODE_ATTESTED leaf to Merkle Ledger)
	workloadCert, issued := attestTestEdgeNode(t, ctx, identityCli, "eu-edge-spine-1", region.EUCentral)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(auth.RootPEM)
	gwClientConn, err := grpc.NewClient(
		euGW.Addr(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs:      roots,
			Certificates: []tls.Certificate{workloadCert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			ServerName:   "localhost",
		})),
	)
	if err != nil {
		t.Fatalf("dial TLS 1.3 gateway: %v", err)
	}
	defer func() { _ = gwClientConn.Close() }()

	telemCli := sovereignv1.NewTelemetryIngressServiceClient(gwClientConn)

	// 6. Stream 2 valid sovereign batches with an explicit W3C traceparent header!
	edgeTraceParent, expectedTraceID, _ := observability.NewW3CTraceParent()
	geoHdr, err := geoverify.EncodeGeoClaimHeader(issued.GetGeoClaimToken())
	if err != nil {
		t.Fatalf("EncodeGeoClaimHeader: %v", err)
	}
	streamCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		geoverify.MetadataKeyGeoToken, geoHdr,
		observability.TraceParentHeader, edgeTraceParent,
	))

	stream, err := telemCli.StreamTelemetry(streamCtx)
	if err != nil {
		t.Fatalf("StreamTelemetry open: %v", err)
	}

	batch1 := buildCompressedBatch("b-1", "eu-edge-spine-1", issued.GetSpiffeId(), region.EUCentral, region.EUCentral, "tenant-eu-alpha", 1, 12, sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT)
	if err := stream.Send(batch1); err != nil {
		t.Fatalf("send batch1: %v", err)
	}
	ack1, err := stream.Recv()
	if err != nil || ack1.GetAcceptedCount() != 12 {
		t.Fatalf("recv ack1: ack=%+v err=%v", ack1, err)
	}

	batch2 := buildCompressedBatch("b-2", "eu-edge-spine-1", issued.GetSpiffeId(), region.EUCentral, region.EUCentral, "tenant-eu-alpha", 13, 8, sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII)
	if err := stream.Send(batch2); err != nil {
		t.Fatalf("send batch2: %v", err)
	}
	ack2, err := stream.Recv()
	if err != nil || ack2.GetAcceptedCount() != 8 {
		t.Fatalf("recv ack2: ack=%+v err=%v", ack2, err)
	}

	// 7. Attempt unauthorized cross-border EU -> US exfiltration of SOVEREIGN_STRICT data!
	// Must be denied & quarantined, increment blocked metrics, and record Merkle audit leaf!
	exfilBatch := buildCompressedBatch("b-exfil", "eu-edge-spine-1", issued.GetSpiffeId(), region.EUCentral, region.USEast, "tenant-eu-alpha", 21, 5, sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT)
	_ = stream.Send(exfilBatch)
	_, exfilErr := stream.Recv()
	if status.Code(exfilErr) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on EU->US exfiltration, got %v", exfilErr)
	}

	// 8. Wait for RegionalBatchConsumer to drain both valid envelopes from NATS JetStream into ClickHouse
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if chStore.RowCount() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if chStore.RowCount() != 2 {
		t.Fatalf("ClickHouse RowCount = %d, want 2 valid envelopes (exfiltration batch blocked)", chStore.RowCount())
	}

	// Verify ClickHouse materialized rollups (mv_regional_security_stats & mv_classification_throughput)
	rollup, err := chStore.QueryRegionalRollup(ctx)
	if err != nil {
		t.Fatalf("QueryRegionalRollup: %v", err)
	}
	if rollup.EnvelopeCount != 2 || rollup.TotalEvents != 20 || rollup.SovereignStrictEvents != 12 || rollup.RestrictedPIIEvents != 8 {
		t.Fatalf("unexpected ClickHouse RegionalSecurityRollup: %+v", rollup)
	}
	classThroughput, err := chStore.QueryClassificationThroughput(ctx)
	if err != nil || len(classThroughput) != 2 {
		t.Fatalf("QueryClassificationThroughput: rows=%+v err=%v", classThroughput, err)
	}

	// 9. Verify End-to-End W3C OpenTelemetry traceparent propagation (Edge -> Gateway -> NATS -> ClickHouse)
	storedRows := chStore.Rows()
	for i, r := range storedRows {
		if r.TraceID != expectedTraceID {
			t.Fatalf("ClickHouse row[%d] TraceID = %q, want propagated W3C trace_id %q", i, r.TraceID, expectedTraceID)
		}
	}
	gwSpans := gwTracing.Recorder.Spans()
	consSpans := consTracing.Recorder.Spans()
	if !hasTraceID(gwSpans, expectedTraceID) || !hasTraceID(consSpans, expectedTraceID) {
		t.Fatalf("missing expected W3C trace_id %s across recorded OTel spans (gw=%d cons=%d)",
			expectedTraceID, len(gwSpans), len(consSpans))
	}

	// 10. Verify Merkle Audit Ledger STH, Inclusion Proof, Consistency Proof, and GetClusterOverview STH
	// Wait briefly for async Quarantine reporting + GRPCAuditSink delivery
	var sthResp *sovereignv1.GetSignedTreeHeadResponse
	for time.Now().Before(time.Now().Add(3 * time.Second)) {
		sthResp, err = auditCli.GetSignedTreeHead(ctx, &sovereignv1.GetSignedTreeHeadRequest{})
		if err == nil && sthResp.GetSth().GetTreeSize() >= 4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || sthResp.GetSth().GetTreeSize() < 4 {
		t.Fatalf("expected >= 4 Merkle audit leaves (policy, attest, exfil_blocked, quarantine), got %+v (err=%v)", sthResp, err)
	}
	if err := merkle.VerifySTH(sthResp.GetSth(), nil); err != nil {
		t.Fatalf("VerifySTH on Control Plane STH failed: %v", err)
	}

	treeSz := sthResp.GetSth().GetTreeSize()
	incProof, err := auditCli.GetInclusionProof(ctx, &sovereignv1.GetInclusionProofRequest{
		LeafIndex: treeSz - 1,
		TreeSize:  treeSz,
	})
	if err != nil {
		t.Fatalf("GetInclusionProof: %v", err)
	}
	pathSlice, err := merkle.BytesToSlice(incProof.GetAuditPath())
	if err != nil {
		t.Fatalf("BytesToSlice inclusion: %v", err)
	}
	var lhArr, rootArr [32]byte
	copy(lhArr[:], incProof.GetLeafHash())
	copy(rootArr[:], incProof.GetSth().GetRootHash())
	if err := merkle.VerifyInclusion(incProof.GetLeafIndex(), incProof.GetTreeSize(), lhArr, rootArr, pathSlice); err != nil {
		t.Fatalf("VerifyInclusion via gRPC failed: %v", err)
	}

	consProof, err := auditCli.GetConsistencyProof(ctx, &sovereignv1.GetConsistencyProofRequest{
		FirstTreeSize:  2,
		SecondTreeSize: treeSz,
	})
	if err != nil {
		t.Fatalf("GetConsistencyProof(2 -> %d): %v", treeSz, err)
	}
	consSlice, _ := merkle.BytesToSlice(consProof.GetConsistencyPath())
	var r1Arr, r2Arr [32]byte
	copy(r1Arr[:], consProof.GetFirstRootHash())
	copy(r2Arr[:], consProof.GetSecondRootHash())
	if err := merkle.VerifyConsistency(2, treeSz, r1Arr, r2Arr, consSlice); err != nil {
		t.Fatalf("VerifyConsistency(2 -> %d) via gRPC failed: %v", treeSz, err)
	}

	overview, err := adminCli.GetClusterOverview(ctx, &sovereignv1.GetClusterOverviewRequest{})
	if err != nil || overview.GetLatestSth().GetTreeSize() < 4 {
		t.Fatalf("GetClusterOverview LatestSth missing: %+v err=%v", overview, err)
	}

	// 11. Scrape live Prometheus /metrics HTTP endpoints on BOTH Gateway and Control Plane
	gwMetricsText := scrapeMetrics(t, "http://"+euGW.HealthAddr()+"/metrics")
	for _, requiredMetric := range []string{
		"sovereign_policy_eval_duration_seconds_count",
		`sovereign_telemetry_events_ingested_total{classification="DATA_CLASSIFICATION_SOVEREIGN_STRICT",region="eu-central"} 12`,
		`sovereign_telemetry_events_ingested_total{classification="DATA_CLASSIFICATION_RESTRICTED_PII",region="eu-central"} 8`,
		`sovereign_exfiltration_blocked_total{`,
		`sovereign_quarantined_nodes_total{region="eu-central"} 1`,
	} {
		if !strings.Contains(gwMetricsText, requiredMetric) {
			t.Fatalf("Gateway /metrics missing expected series %q:\n%s", requiredMetric, gwMetricsText)
		}
	}

	cpMetricsText := scrapeMetrics(t, "http://"+cpSrv.MetricsAddr()+"/metrics")
	for _, requiredCPMetric := range []string{
		"sovereign_merkle_tree_size",
		`sovereign_quarantined_nodes_total{region="eu-central"} 1`,
	} {
		if !strings.Contains(cpMetricsText, requiredCPMetric) {
			t.Fatalf("Control Plane /metrics missing expected series %q:\n%s", requiredCPMetric, cpMetricsText)
		}
	}

	t.Logf("Spine E2E Verified: envelopes=%d events=%d trace_id=%s merkle_leaves=%d",
		rollup.EnvelopeCount, rollup.TotalEvents, expectedTraceID, treeSz)
}

func attestTestEdgeNode(t *testing.T, ctx context.Context, identityCli sovereignv1.IdentityServiceClient, nodeID, reg string) (tls.Certificate, *sovereignv1.IssuedIdentity) {
	t.Helper()
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chal, err := identityCli.RequestChallenge(ctx, &sovereignv1.RequestChallengeRequest{
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             "spine-cluster",
		HardwarePubkeyEd25519: hwPub,
	})
	if err != nil {
		t.Fatalf("RequestChallenge: %v", err)
	}
	leafPriv, csrDER, err := pki.GenerateWorkloadCSR(nodeID)
	if err != nil {
		t.Fatal(err)
	}
	quoteSig, err := attest.SignTranscript(hwPriv, nodeID, reg, "spine-cluster", chal.GetNonce(), csrDER)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := identityCli.AttestNode(ctx, &sovereignv1.AttestNodeRequest{
		ChallengeId:           chal.GetChallengeId(),
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             "spine-cluster",
		Nonce:                 chal.GetNonce(),
		CsrDer:                csrDER,
		QuoteSignatureEd25519: quoteSig,
		HardwarePubkeyEd25519: hwPub,
		ClientSubnetCidr:      "127.0.0.0/8",
		ClientAsn:             64512,
	})
	if err != nil {
		t.Fatalf("AttestNode: %v", err)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	var chain bytes.Buffer
	chain.Write(resp.GetIdentity().GetLeafCertPem())
	chain.Write(resp.GetIdentity().GetIntermediateCaPem())
	pair, err := tls.X509KeyPair(chain.Bytes(), keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return pair, resp.GetIdentity()
}

func buildCompressedBatch(batchID, nodeID, spiffeID, srcReg, targetReg, tenantID string, firstSeq uint64, count int, class sovereignv1.DataClassification) *sovereignv1.TelemetryBatch {
	events := make([]*sovereignv1.TelemetryEvent, count)
	for i := 0; i < count; i++ {
		seq := firstSeq + uint64(i)
		events[i] = &sovereignv1.TelemetryEvent{
			EventId:           fmt.Sprintf("%s-%d", batchID, seq),
			SequenceNo:        seq,
			TimestampUnixNs:   time.Now().UTC().UnixNano(),
			SourceRegion:      srcReg,
			DestinationRegion: targetReg,
			SpiffeId:          spiffeID,
			NodeId:            nodeID,
			TenantId:          tenantID,
			ServiceName:       "spine-e2e-svc",
			Classification:    class,
			Payload:           []byte("sovereign-telemetry-payload"),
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
		IdempotencyKey:      fmt.Sprintf("%s:%d:%d", nodeID, firstSeq, count),
	}
}

func scrapeMetrics(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", url, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read metrics body: %v", err)
	}
	return string(body)
}

func hasTraceID(spans []observability.RecordedSpan, wantTraceID string) bool {
	for _, s := range spans {
		if s.TraceID == wantTraceID {
			return true
		}
	}
	return false
}
