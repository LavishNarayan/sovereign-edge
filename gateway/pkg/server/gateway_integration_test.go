package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime"
	"testing"
	"time"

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
	"github.com/klauspost/compress/zstd"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type gatewayTestHarness struct {
	t           *testing.T
	authority   *pki.Authority
	polSigner   *policy.Signer
	cpNodes     []*raftcluster.Node
	cpServers   []*cpserver.ControlPlaneServer
	cpConn      *grpc.ClientConn
	identityCli sovereignv1.IdentityServiceClient
	policyCli   sovereignv1.PolicyServiceClient
	adminCli    sovereignv1.ControlPlaneAdminServiceClient

	euKMS     *kms.RegionalKMS
	usKMS     *kms.RegionalKMS
	envSink   *ingest.MemoryEnvelopeSink
	auditSink *ingest.MemoryAuditSink
	euGateway *gwserver.GatewayServer
}

func newGatewayTestHarness(t *testing.T, rateCfg ingest.RateLimitConfig) *gatewayTestHarness {
	t.Helper()
	baseDir := t.TempDir()

	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{DefaultLeafTTL: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	polSigner, err := policy.NewSigner()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Boot 3-Node Embedded Raft Control Plane
	const cpCount = 3
	cpNodes := make([]*raftcluster.Node, cpCount)
	cpServers := make([]*cpserver.ControlPlaneServer, cpCount)
	peers := make([]raftcluster.PeerConfig, cpCount)

	for i := 0; i < cpCount; i++ {
		id := fmt.Sprintf("cp-p3-%d", i+1)
		n, err := raftcluster.NewNode(raftcluster.NodeConfig{
			NodeID:           id,
			DataDir:          filepath.Join(baseDir, id),
			RaftBindAddr:     "127.0.0.1:0",
			FastTestTimeouts: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cpNodes[i] = n

		srv, err := cpserver.New(cpserver.Config{
			RaftNode:        n,
			PKI:             auth,
			PolicySigner:    polSigner,
			ListenAddr:      "127.0.0.1:0",
			ForwardToLeader: true,
		})
		if err != nil {
			t.Fatal(err)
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
		t.Fatal(err)
	}

	// Wait for Raft leader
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
		t.Fatal("timed out waiting for Raft leader")
	}

	cpConn, err := grpc.NewClient(cpServers[leaderIdx].Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}

	identityCli := sovereignv1.NewIdentityServiceClient(cpConn)
	policyCli := sovereignv1.NewPolicyServiceClient(cpConn)
	adminCli := sovereignv1.NewControlPlaneAdminServiceClient(cpConn)

	// Publish initial signed sovereign policy bundle (v1) to Raft Control Plane
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := policyCli.PublishPolicyBundle(ctx, &sovereignv1.PublishPolicyBundleRequest{
		Rules:  policy.DefaultSovereignRules(),
		Author: "phase3-test",
	}); err != nil {
		t.Fatalf("PublishPolicyBundle: %v", err)
	}

	// 2. Boot EU-Central Sovereign Boundary Gateway wired live to Control Plane
	euKMS, err := kms.NewRegionalKMS(kms.Config{Region: region.EUCentral, GatewayID: "gw-eu-1"})
	if err != nil {
		t.Fatal(err)
	}
	usKMS, err := kms.NewRegionalKMS(kms.Config{Region: region.USEast, GatewayID: "gw-us-1"})
	if err != nil {
		t.Fatal(err)
	}

	euICAPEM, err := auth.RegionalIntermediatePEM(region.EUCentral)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM, srvKeyPEM, _, err := auth.IssueGatewayServerCertificate(region.EUCentral, "gw-eu-1", nil, nil, 30*time.Minute, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	envSink := ingest.NewMemoryEnvelopeSink()
	auditSink := ingest.NewMemoryAuditSink()

	euGW, err := gwserver.New(gwserver.Config{
		Region:                  region.EUCentral,
		GatewayID:               "gw-eu-1",
		GRPCListenAddr:          "127.0.0.1:0",
		HealthListenAddr:        "127.0.0.1:0",
		ControlPlaneAddr:        cpServers[leaderIdx].Addr(),
		RootCAPEM:               auth.RootPEM,
		RegionalIntermediatePEM: euICAPEM,
		ServerCertPEM:           srvCertPEM,
		ServerKeyPEM:            srvKeyPEM,
		PolicyVerifyKey:         polSigner.PublicKey,
		GeoVerifyKey:            auth.GeoVerifyKey,
		RegionalKMS:             euKMS,
		RateLimitConfig:         rateCfg,
		EnvelopeSink:            envSink,
		AuditSink:               auditSink,
	})
	if err != nil {
		t.Fatalf("gwserver.New: %v", err)
	}

	t.Cleanup(func() {
		_ = euGW.Close()
		_ = cpConn.Close()
		for _, srv := range cpServers {
			if srv != nil {
				_ = srv.Close()
			}
		}
		euKMS.Close()
		usKMS.Close()
	})

	// Wait for Gateway ControlSyncer to synchronize initial revocation baseline and signed policy bundle v1
	syncCtx, syncCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer syncCancel()
	if err := euGW.Syncer().WaitInitialSync(syncCtx, true); err != nil {
		t.Fatalf("gateway initial control-plane sync failed: %v", err)
	}

	return &gatewayTestHarness{
		t:           t,
		authority:   auth,
		polSigner:   polSigner,
		cpNodes:     cpNodes,
		cpServers:   cpServers,
		cpConn:      cpConn,
		identityCli: identityCli,
		policyCli:   policyCli,
		adminCli:    adminCli,
		euKMS:       euKMS,
		usKMS:       usKMS,
		envSink:     envSink,
		auditSink:   auditSink,
		euGateway:   euGW,
	}
}

type attestedWorkload struct {
	nodeID   string
	reg      string
	identity *sovereignv1.IssuedIdentity
	leafKey  *ecdsa.PrivateKey
	tlsCert  tls.Certificate
}

func (h *gatewayTestHarness) attestEdgeNode(nodeID, reg, subnetCIDR string) *attestedWorkload {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		h.t.Fatal(err)
	}
	chal, err := h.identityCli.RequestChallenge(ctx, &sovereignv1.RequestChallengeRequest{
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             "cluster-edge",
		HardwarePubkeyEd25519: hwPub,
	})
	if err != nil {
		h.t.Fatalf("RequestChallenge(%s): %v", nodeID, err)
	}

	leafPriv, csrDER, err := pki.GenerateWorkloadCSR(nodeID)
	if err != nil {
		h.t.Fatal(err)
	}
	quoteSig, err := attest.SignTranscript(hwPriv, nodeID, reg, "cluster-edge", chal.GetNonce(), csrDER)
	if err != nil {
		h.t.Fatal(err)
	}

	if subnetCIDR == "" {
		subnetCIDR = "127.0.0.0/8"
	}
	attResp, err := h.identityCli.AttestNode(ctx, &sovereignv1.AttestNodeRequest{
		ChallengeId:           chal.GetChallengeId(),
		NodeId:                nodeID,
		Region:                reg,
		ClusterId:             "cluster-edge",
		Nonce:                 chal.GetNonce(),
		CsrDer:                csrDER,
		QuoteSignatureEd25519: quoteSig,
		HardwarePubkeyEd25519: hwPub,
		ClientSubnetCidr:      subnetCIDR,
		ClientAsn:             64512,
	})
	if err != nil {
		h.t.Fatalf("AttestNode(%s): %v", nodeID, err)
	}

	pkcs8Key, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		h.t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Key})

	var fullChain bytes.Buffer
	fullChain.Write(attResp.GetIdentity().GetLeafCertPem())
	fullChain.Write(attResp.GetIdentity().GetIntermediateCaPem())

	pair, err := tls.X509KeyPair(fullChain.Bytes(), keyPEM)
	if err != nil {
		h.t.Fatalf("tls.X509KeyPair: %v", err)
	}

	return &attestedWorkload{
		nodeID:   nodeID,
		reg:      reg,
		identity: attResp.GetIdentity(),
		leafKey:  leafPriv,
		tlsCert:  pair,
	}
}

func (h *gatewayTestHarness) clientTLSConfig(w *attestedWorkload, maxTLS uint16) *tls.Config {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(h.authority.RootPEM)
	cfg := &tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{w.tlsCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ServerName:   "localhost",
	}
	if maxTLS != 0 {
		cfg.MinVersion = tls.VersionTLS12
		cfg.MaxVersion = maxTLS
	}
	return cfg
}

func (h *gatewayTestHarness) dialGateway(w *attestedWorkload) *grpc.ClientConn {
	h.t.Helper()
	cc, err := grpc.NewClient(
		h.euGateway.Addr(),
		grpc.WithTransportCredentials(credentials.NewTLS(h.clientTLSConfig(w, 0))),
	)
	if err != nil {
		h.t.Fatalf("grpc.NewClient gateway: %v", err)
	}
	h.t.Cleanup(func() { _ = cc.Close() })
	return cc
}

func makeZstdBatch(batchID, nodeID, spiffeID, srcReg, targetReg, tenantID string, firstSeq uint64, count int, class sovereignv1.DataClassification) *sovereignv1.TelemetryBatch {
	events := make([]*sovereignv1.TelemetryEvent, count)
	for i := 0; i < count; i++ {
		seq := firstSeq + uint64(i)
		events[i] = &sovereignv1.TelemetryEvent{
			EventId:           fmt.Sprintf("%s-evt-%d", batchID, seq),
			SequenceNo:        seq,
			TimestampUnixNs:   time.Now().UTC().UnixNano(),
			SourceRegion:      srcReg,
			DestinationRegion: targetReg,
			SpiffeId:          spiffeID,
			NodeId:            nodeID,
			TenantId:          tenantID,
			ServiceName:       "payments-edge",
			Classification:    class,
			Payload:           []byte("iban=DE89370400440532013000"),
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
		IdempotencyKey:      fmt.Sprintf("%s:%d", nodeID, firstSeq),
	}
}

func attachGeoClaim(ctx context.Context, tok *sovereignv1.GeoClaimToken) context.Context {
	hdr, err := geoverify.EncodeGeoClaimHeader(tok)
	if err != nil {
		panic(err)
	}
	return metadata.AppendToOutgoingContext(ctx, geoverify.MetadataKeyGeoToken, hdr)
}

func TestEndToEndTLS13StreamIngestionHealthProbesAndCertRotation(t *testing.T) {
	h := newGatewayTestHarness(t, ingest.RateLimitConfig{})

	// 1. Verify /healthz and /readyz return 200 OK
	for _, endpoint := range []string{"/healthz", "/readyz"} {
		resp, err := http.Get("http://" + h.euGateway.HealthAddr() + endpoint)
		if err != nil {
			t.Fatalf("GET %s failed: %v", endpoint, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned status %d, want 200", endpoint, resp.StatusCode)
		}
	}

	// 2. Attest EU edge node and stream Zstd-compressed SOVEREIGN_STRICT telemetry over TLS 1.3 mTLS
	euNode := h.attestEdgeNode("eu-agent-01", region.EUCentral, "127.0.0.0/8")
	conn := h.dialGateway(euNode)
	client := sovereignv1.NewTelemetryIngressServiceClient(conn)

	ctx, cancel := context.WithTimeout(attachGeoClaim(context.Background(), euNode.identity.GetGeoClaimToken()), 8*time.Second)
	defer cancel()

	stream, err := client.StreamTelemetry(ctx)
	if err != nil {
		t.Fatalf("StreamTelemetry open: %v", err)
	}

	batch := makeZstdBatch("b-eu-1", euNode.nodeID, euNode.identity.GetSpiffeId(),
		region.EUCentral, region.EUCentral, "tenant-eu-bank", 1, 5,
		sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT)

	if err := stream.Send(batch); err != nil {
		t.Fatalf("stream.Send: %v", err)
	}
	ack, err := stream.Recv()
	if err != nil {
		t.Fatalf("stream.Recv: %v", err)
	}
	if ack.GetAcceptedCount() != 5 || ack.GetAckedUpToSeqNo() != 5 {
		t.Fatalf("unexpected TelemetryAck: %+v", ack)
	}
	_ = stream.CloseSend()

	// 3. Verify envelope sealed inside EU RegionalKMS and cryptographically unreadable by US RegionalKMS
	envs := h.envSink.Envelopes()
	if len(envs) != 1 {
		t.Fatalf("expected 1 sealed envelope, got %d", len(envs))
	}
	plain, err := h.euKMS.OpenEnvelope(envs[0], "tenant-eu-bank", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT)
	if err != nil {
		t.Fatalf("euKMS.OpenEnvelope failed: %v", err)
	}
	var decodedInner sovereignv1.TelemetryBatch
	if err := proto.Unmarshal(plain, &decodedInner); err != nil || len(decodedInner.GetEvents()) != 5 {
		t.Fatalf("unexpected decrypted inner events: err=%v count=%d", err, len(decodedInner.GetEvents()))
	}
	if _, err := h.usKMS.OpenEnvelope(envs[0], "tenant-eu-bank", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); err == nil {
		t.Fatal("expected US RegionalKMS to reject EU encrypted envelope")
	}

	// 4. Atomic Zero-Downtime Gateway Server Certificate Rotation
	oldSerial := h.euGateway.TLSGuard().ServerSerialHex()
	newCertPEM, newKeyPEM, newSerial, err := h.authority.IssueGatewayServerCertificate(region.EUCentral, "gw-eu-1", nil, nil, 30*time.Minute, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := h.euGateway.TLSGuard().RotateServerCertificate(newCertPEM, newKeyPEM); err != nil {
		t.Fatalf("RotateServerCertificate: %v", err)
	}
	if h.euGateway.TLSGuard().ServerSerialHex() == oldSerial || h.euGateway.TLSGuard().ServerSerialHex() != newSerial {
		t.Fatal("gateway server certificate serial did not rotate atomically")
	}
}

func TestTLS12DowngradePlaintextAndCrossRegionCertHandshakeRejection(t *testing.T) {
	h := newGatewayTestHarness(t, ingest.RateLimitConfig{})
	euNode := h.attestEdgeNode("eu-agent-tls", region.EUCentral, "127.0.0.0/8")

	// 1. TLS 1.2 Downgrade Attempt -> MUST fail at raw TLS handshake
	tls12Conn, err := tls.Dial("tcp", h.euGateway.Addr(), h.clientTLSConfig(euNode, tls.VersionTLS12))
	if err == nil {
		_ = tls12Conn.Close()
		t.Fatal("expected TLS 1.2 downgrade attempt to be rejected at TLS handshake")
	}

	// 2. Plaintext gRPC Downgrade Attempt -> MUST fail
	plainCC, err := grpc.NewClient(h.euGateway.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer plainCC.Close()
	pCtx, pCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer pCancel()
	if _, err := sovereignv1.NewTelemetryIngressServiceClient(plainCC).IngestBatch(pCtx, &sovereignv1.TelemetryBatch{BatchId: "plain"}); err == nil {
		t.Fatal("expected plaintext gRPC downgrade to fail against TLS 1.3 gateway")
	}

	// 3. Valid US-East Attested Certificate Connecting to EU-Central Gateway -> REJECTED at TLS 1.3 Handshake!
	usNode := h.attestEdgeNode("us-agent-cross", region.USEast, "127.0.0.0/8")
	crossTLSConn, err := tls.Dial("tcp", h.euGateway.Addr(), h.clientTLSConfig(usNode, 0))
	if err == nil {
		// In TLS 1.3 client handshake finishes upon ServerFinished, while Server rejects ClientCertificate
		// asynchronously with an alert on the first read/write; verify read/write surfaces the alert immediately!
		_ = crossTLSConn.SetDeadline(time.Now().Add(2 * time.Second))
		var buf [16]byte
		_, rErr := crossTLSConn.Read(buf[:])
		_ = crossTLSConn.Close()
		if rErr == nil {
			t.Fatal("expected US-East client certificate to be rejected by EU-Central TLS 1.3 gateway")
		}
	}

	// Also verify over full gRPC client call
	usCC := h.dialGateway(usNode)
	gCtx, gCancel := context.WithTimeout(attachGeoClaim(context.Background(), usNode.identity.GetGeoClaimToken()), 3*time.Second)
	defer gCancel()
	if _, err := sovereignv1.NewTelemetryIngressServiceClient(usCC).IngestBatch(gCtx, &sovereignv1.TelemetryBatch{BatchId: "cross"}); err == nil {
		t.Fatal("expected gRPC RPC with US-East certificate to fail against EU-Central gateway")
	}
}

func TestSpoofedGeoClaimsAndExfiltrationTriggerAutoQuarantineAndReconnectBlock(t *testing.T) {
	h := newGatewayTestHarness(t, ingest.RateLimitConfig{})

	// Case A: Unauthorized Source IP Subnet (node attested for 198.51.100.0/24 connecting from 127.0.0.1)
	badSubnetNode := h.attestEdgeNode("eu-bad-subnet", region.EUCentral, "198.51.100.0/24")
	badSubnetCC := h.dialGateway(badSubnetNode)
	badSubnetCli := sovereignv1.NewTelemetryIngressServiceClient(badSubnetCC)

	ctxA, cancelA := context.WithTimeout(attachGeoClaim(context.Background(), badSubnetNode.identity.GetGeoClaimToken()), 4*time.Second)
	defer cancelA()
	_, err := badSubnetCli.IngestBatch(ctxA, makeZstdBatch("b-sub", badSubnetNode.nodeID, badSubnetNode.identity.GetSpiffeId(),
		region.EUCentral, region.EUCentral, "t1", 1, 1, sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC))
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on subnet geo-claim mismatch, got: %v", err)
	}
	if q, _ := h.euGateway.Quarantine().IsQuarantined(badSubnetNode.nodeID, ""); !q {
		t.Fatal("expected bad-subnet node to be transitioned to QUARANTINED")
	}

	// Subsequent fresh TLS 1.3 handshake by quarantined node MUST fail during VerifyConnection!
	reConn := h.dialGateway(badSubnetNode)
	reCtx, reCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer reCancel()
	if _, err := sovereignv1.NewTelemetryIngressServiceClient(reConn).IngestBatch(reCtx, &sovereignv1.TelemetryBatch{BatchId: "reconnect"}); err == nil {
		t.Fatal("expected quarantined node reconnect to be blocked at TLS handshake")
	}

	// Case B: Replayed GeoClaimToken Nonce -> Second session replaying same token nonce is rejected & quarantined!
	replayNode := h.attestEdgeNode("eu-replay-geo", region.EUCentral, "127.0.0.0/8")
	replayCC := h.dialGateway(replayNode)
	replayCli := sovereignv1.NewTelemetryIngressServiceClient(replayCC)

	ctxB1, cancelB1 := context.WithTimeout(attachGeoClaim(context.Background(), replayNode.identity.GetGeoClaimToken()), 4*time.Second)
	defer cancelB1()
	batch1 := makeZstdBatch("b-ok", replayNode.nodeID, replayNode.identity.GetSpiffeId(),
		region.EUCentral, region.EUCentral, "t1", 1, 1, sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC)
	if _, err := replayCli.IngestBatch(ctxB1, batch1); err != nil {
		t.Fatalf("first valid use of GeoClaimToken failed: %v", err)
	}

	// Replay exact same GeoClaimToken nonce on a second call -> REJECTED + QUARANTINED
	ctxB2, cancelB2 := context.WithTimeout(attachGeoClaim(context.Background(), replayNode.identity.GetGeoClaimToken()), 4*time.Second)
	defer cancelB2()
	if _, err := replayCli.IngestBatch(ctxB2, batch1); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on replayed GeoClaimToken nonce, got: %v", err)
	}
	if q, _ := h.euGateway.Quarantine().IsQuarantined(replayNode.nodeID, ""); !q {
		t.Fatal("expected geo-nonce replay node to be quarantined")
	}

	// Case C: Cross-Border EU -> US RESTRICTED_PII Exfiltration Attempt -> Blocked, Audited & Auto-Quarantined
	exfilNode := h.attestEdgeNode("eu-exfil-node", region.EUCentral, "127.0.0.0/8")
	exfilCC := h.dialGateway(exfilNode)
	exfilCli := sovereignv1.NewTelemetryIngressServiceClient(exfilCC)

	ctxC, cancelC := context.WithTimeout(attachGeoClaim(context.Background(), exfilNode.identity.GetGeoClaimToken()), 4*time.Second)
	defer cancelC()
	stC, err := exfilCli.StreamTelemetry(ctxC)
	if err != nil {
		t.Fatal(err)
	}
	exfilBatch := makeZstdBatch("b-exfil", exfilNode.nodeID, exfilNode.identity.GetSpiffeId(),
		region.EUCentral, region.USEast, "t-gdpr", 1, 2, sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII)
	if err := stC.Send(exfilBatch); err != nil {
		t.Fatal(err)
	}
	_, recvErr := stC.Recv()
	if status.Code(recvErr) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied on EU->US GDPR exfiltration, got: %v", recvErr)
	}
	if q, _ := h.euGateway.Quarantine().IsQuarantined(exfilNode.nodeID, ""); !q {
		t.Fatal("expected exfiltration node to be auto-quarantined")
	}

	// Confirm quarantine propagated back to the 3-Node Raft Control Plane!
	waitDeadline := time.Now().Add(3 * time.Second)
	foundInRaft := false
	for time.Now().Before(waitDeadline) {
		ov, err := h.adminCli.GetClusterOverview(context.Background(), &sovereignv1.GetClusterOverviewRequest{})
		if err == nil {
			for _, n := range ov.GetNodes() {
				if n.GetNodeId() == exfilNode.nodeID && n.GetTrustState() == sovereignv1.NodeTrustState_NODE_TRUST_STATE_QUARANTINED {
					foundInRaft = true
					break
				}
			}
		}
		if foundInRaft {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !foundInRaft {
		t.Fatal("expected gateway quarantine state to propagate to 3-node Raft Control Plane")
	}
}

func TestMidStreamRevocationKillSub250ms(t *testing.T) {
	h := newGatewayTestHarness(t, ingest.RateLimitConfig{})
	victimNode := h.attestEdgeNode("eu-victim-stream", region.EUCentral, "127.0.0.0/8")

	conn := h.dialGateway(victimNode)
	client := sovereignv1.NewTelemetryIngressServiceClient(conn)

	ctx, cancel := context.WithTimeout(attachGeoClaim(context.Background(), victimNode.identity.GetGeoClaimToken()), 10*time.Second)
	defer cancel()

	stream, err := client.StreamTelemetry(ctx)
	if err != nil {
		t.Fatalf("StreamTelemetry: %v", err)
	}

	// Send initial healthy batch to confirm active bidirectional session is live and registered
	firstBatch := makeZstdBatch("b-live-1", victimNode.nodeID, victimNode.identity.GetSpiffeId(),
		region.EUCentral, region.EUCentral, "t-live", 1, 2, sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT)
	if err := stream.Send(firstBatch); err != nil {
		t.Fatalf("initial Send: %v", err)
	}
	if ack, err := stream.Recv(); err != nil || ack.GetAckedUpToSeqNo() != 2 {
		t.Fatalf("initial Recv failed: err=%v ack=%+v", err, ack)
	}
	if h.euGateway.Sessions().ActiveCount() != 1 {
		t.Fatalf("expected 1 active gateway session, got %d", h.euGateway.Sessions().ActiveCount())
	}

	// Wait on stream.Recv() asynchronously while firing RevokeIdentity on the 3-node Raft Control Plane
	severErrCh := make(chan error, 1)
	go func() {
		_, rErr := stream.Recv()
		severErrCh <- rErr
	}()

	revokeStart := time.Now()
	if _, err := h.identityCli.RevokeIdentity(context.Background(), &sovereignv1.RevokeIdentityRequest{
		SpiffeId:      victimNode.identity.GetSpiffeId(),
		CertSerialHex: victimNode.identity.GetCertSerialHex(),
		Region:        region.EUCentral,
		Reason:        sovereignv1.RevocationReason_REVOCATION_REASON_KEY_COMPROMISE,
	}); err != nil {
		t.Fatalf("RevokeIdentity on Raft Control Plane failed: %v", err)
	}

	var severErr error
	select {
	case severErr = <-severErrCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for active stream to be severed after revocation")
	}
	disconnectMs := float64(time.Since(revokeStart).Microseconds()) / 1000.0
	t.Logf("Mid-Stream Revocation Severance Latency (3-Node Raft Commit -> Gateway Push -> Active Stream Kill): %.2f ms (Target < 250.00 ms)", disconnectMs)

	if severErr == nil {
		t.Fatal("expected active stream Recv to terminate with error upon revocation")
	}
	if code := status.Code(severErr); code != codes.PermissionDenied && code != codes.Unavailable {
		t.Fatalf("expected PermissionDenied or transport close Unavailable on severed stream, got %v (%v)", code, severErr)
	}
	if disconnectMs >= 250.0 {
		t.Fatalf("mid-stream revocation disconnect latency %.2f ms exceeded 250 ms SLO", disconnectMs)
	}
	if h.euGateway.Sessions().SeveredCount() < 1 {
		t.Fatal("expected gateway SeveredCount >= 1")
	}

	// Verify subsequent TLS 1.3 handshake with the revoked certificate is rejected immediately
	reConn := h.dialGateway(victimNode)
	reCtx, reCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer reCancel()
	if _, err := sovereignv1.NewTelemetryIngressServiceClient(reConn).IngestBatch(reCtx, firstBatch); err == nil {
		t.Fatal("expected revoked certificate reconnect to fail at TLS 1.3 handshake")
	}
}

func TestDecompressionBombAndAdaptiveRateLimitBackpressureOverGRPC(t *testing.T) {
	// Configure tight per-node token bucket (Burst=10 events) to verify NORMAL -> ELEVATED -> CONGESTED -> SHED
	h := newGatewayTestHarness(t, ingest.RateLimitConfig{
		EventsPerSec:  1,
		BurstEvents:   10,
		BaseBatchSize: 256,
		MinBatchSize:  16,
	})

	// 1. Decompression Bomb Defense Over Live TLS 1.3 Stream (64 MiB zero bomb compressed to ~5 KB)
	bombNode := h.attestEdgeNode("eu-bomb-sender", region.EUCentral, "127.0.0.0/8")
	bombCC := h.dialGateway(bombNode)
	bombCli := sovereignv1.NewTelemetryIngressServiceClient(bombCC)

	var bombBuf bytes.Buffer
	zw, err := zstd.NewWriter(&bombBuf, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	oneMB := make([]byte, 1024*1024)
	for i := 0; i < 64; i++ {
		_, _ = zw.Write(oneMB)
	}
	_ = zw.Close()
	bombCompressed := bombBuf.Bytes()

	runtime.GC()
	var memBefore, memAfter runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	bCtx, bCancel := context.WithTimeout(attachGeoClaim(context.Background(), bombNode.identity.GetGeoClaimToken()), 5*time.Second)
	defer bCancel()
	bStream, err := bombCli.StreamTelemetry(bCtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := bStream.Send(&sovereignv1.TelemetryBatch{
		BatchId:             "zstd-bomb-64mb",
		NodeId:              bombNode.nodeID,
		SpiffeId:            bombNode.identity.GetSpiffeId(),
		SourceRegion:        region.EUCentral,
		TargetRegion:        region.EUCentral,
		TenantId:            "t-bomb",
		EventCount:          1,
		MaxClassification:   sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
		Codec:               sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
		CompressedEvents:    bombCompressed,
		UncompressedByteLen: 2048, // Deliberately lying header
		Crc32C:              ingest.ComputeCRC32C(bombCompressed),
	}); err != nil {
		t.Fatal(err)
	}
	_, bombErr := bStream.Recv()
	if status.Code(bombErr) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted on 64 MiB Zstd decompression bomb, got: %v", bombErr)
	}

	runtime.GC()
	runtime.ReadMemStats(&memAfter)
	var heapGrowth int64
	if memAfter.HeapAlloc > memBefore.HeapAlloc {
		heapGrowth = int64(memAfter.HeapAlloc - memBefore.HeapAlloc)
	}
	t.Logf("64 MiB Zstd Bomb Rejected with ResourceExhausted | Post-GC Heap Delta: %.2f MiB (Bounded << 64 MiB)", float64(heapGrowth)/(1024*1024))
	if heapGrowth > 16*1024*1024 {
		t.Fatalf("heap grew by %d bytes (>16 MiB) during bomb rejection", heapGrowth)
	}

	// 2. Adaptive Token-Bucket Rate Limiter & Backpressure Signaling Test
	rlNode := h.attestEdgeNode("eu-ratelimit-node", region.EUCentral, "127.0.0.0/8")
	rlCC := h.dialGateway(rlNode)
	rlCli := sovereignv1.NewTelemetryIngressServiceClient(rlCC)

	rCtx, rCancel := context.WithTimeout(attachGeoClaim(context.Background(), rlNode.identity.GetGeoClaimToken()), 5*time.Second)
	defer rCancel()
	rStream, err := rlCli.StreamTelemetry(rCtx)
	if err != nil {
		t.Fatal(err)
	}

	// Batch 1: 3 events (7/10 tokens remain = 70% -> NORMAL, recBatch=256)
	if err := rStream.Send(makeZstdBatch("rl-1", rlNode.nodeID, rlNode.identity.GetSpiffeId(),
		region.EUCentral, region.EUCentral, "t-rl", 1, 3, sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC)); err != nil {
		t.Fatal(err)
	}
	ack1, err := rStream.Recv()
	if err != nil || ack1.GetBackpressure() != sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_NORMAL || ack1.GetRecommendedBatchSize() != 256 {
		t.Fatalf("expected NORMAL backpressure on batch 1, got: %+v (err=%v)", ack1, err)
	}

	// Batch 2: 3 events (~4/10 tokens remain = 40% -> ELEVATED, recBatch=128)
	if err := rStream.Send(makeZstdBatch("rl-2", rlNode.nodeID, rlNode.identity.GetSpiffeId(),
		region.EUCentral, region.EUCentral, "t-rl", 4, 3, sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC)); err != nil {
		t.Fatal(err)
	}
	ack2, err := rStream.Recv()
	if err != nil || ack2.GetBackpressure() != sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_ELEVATED || ack2.GetRecommendedBatchSize() != 128 {
		t.Fatalf("expected ELEVATED backpressure on batch 2, got: %+v (err=%v)", ack2, err)
	}

	// Batch 3: 3 events (~1/10 tokens remain = 10% -> CONGESTED, recBatch=64, ackedUpTo=9)
	if err := rStream.Send(makeZstdBatch("rl-3", rlNode.nodeID, rlNode.identity.GetSpiffeId(),
		region.EUCentral, region.EUCentral, "t-rl", 7, 3, sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC)); err != nil {
		t.Fatal(err)
	}
	ack3, err := rStream.Recv()
	if err != nil || ack3.GetBackpressure() != sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_CONGESTED || ack3.GetAckedUpToSeqNo() != 9 {
		t.Fatalf("expected CONGESTED backpressure on batch 3, got: %+v (err=%v)", ack3, err)
	}

	// Batch 4: 5 events (> remaining tokens -> SHED, Accepted=0, Rejected=5, AckedUpToSeqNo stays 9!)
	if err := rStream.Send(makeZstdBatch("rl-4", rlNode.nodeID, rlNode.identity.GetSpiffeId(),
		region.EUCentral, region.EUCentral, "t-rl", 10, 5, sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC)); err != nil {
		t.Fatal(err)
	}
	ack4, err := rStream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if ack4.GetBackpressure() != sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_SHED ||
		ack4.GetAcceptedCount() != 0 ||
		ack4.GetRejectedCount() != 5 ||
		ack4.GetAckedUpToSeqNo() != 9 ||
		ack4.GetRecommendedBatchSize() != 16 {
		t.Fatalf("expected SHED backpressure preserving AckedUpToSeqNo=9, got: %+v", ack4)
	}
}
