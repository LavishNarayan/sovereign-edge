// Command sovereign-devstack runs an embedded real Go Control Plane (Raft + SPIFFE PKI + Signed Policy)
// and an eu-central TLS 1.3 mTLS Sovereign Boundary Gateway (with RegionalKMS envelope decryption
// inspection and live gateway stop/restart endpoints) for polyglot Rust<->Go integration tests.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/opsapi"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/raftcluster"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	cpserver "github.com/LavishNarayan/sovereign-edge/control-plane/pkg/server"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/ingest"
	gwserver "github.com/LavishNarayan/sovereign-edge/gateway/pkg/server"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/protobuf/proto"
)

type readyPayload struct {
	Region           string `json:"region"`
	ControlPlaneAddr string `json:"control_plane_addr"`
	GatewayAddr      string `json:"gateway_addr"`
	AdminHTTPURL     string `json:"admin_http_url"`
}

type inspectedEvent struct {
	EventID        string `json:"event_id"`
	SequenceNo     uint64 `json:"sequence_no"`
	NodeID         string `json:"node_id"`
	TenantID       string `json:"tenant_id"`
	Classification int32  `json:"classification"`
	DlpUpgraded    bool   `json:"dlp_upgraded"`
}

type inspectionResponse struct {
	EnvelopeCount    int              `json:"envelope_count"`
	Events           []inspectedEvent `json:"events"`
	ActiveCertSerial string           `json:"active_cert_serial"`
	NodeTrustState   string           `json:"node_trust_state"`
	GatewayRunning   bool             `json:"gateway_running"`
}

func main() {
	reg := flag.String("region", region.EUCentral, "Sovereign region for boundary gateway")
	leafTTL := flag.Duration("leaf-ttl", 5*time.Minute, "Issued leaf certificate TTL")
	dataDir := flag.String("data-dir", "", "Temporary data directory for Raft BoltDB")
	demoConsole := flag.Bool("demo-console", false, "Boot full 3-node Raft + 3-region TLS 1.3 + NATS + Merkle War-Room Console on --http-addr")
	selfCheck := flag.Bool("self-check", false, "Execute unified 7-invariant Zero-Trust architecture self-check (<15s) and exit")
	httpAddr := flag.String("http-addr", "127.0.0.1:8080", "HTTP bind address for --demo-console War-Room Console (honors 0.0.0.0:$PORT when omitted)")
	webDist := flag.String("web-dist", filepath.Join("web", "dist"), "Path to compiled web/dist frontend bundle for --demo-console")
	flag.Parse()

	explicitFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	if *selfCheck {
		if err := runUnifiedSelfCheck(); err != nil {
			fmt.Fprintf(os.Stderr, "sovereign-devstack SELF-CHECK FAILED: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *demoConsole {
		resolvedAddr := *httpAddr
		if !explicitFlags["http-addr"] {
			if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
				resolvedAddr = "0.0.0.0:" + port
			}
		}
		resolvedWebDist := *webDist
		if !explicitFlags["web-dist"] {
			if _, err := os.Stat(filepath.Join(resolvedWebDist, "index.html")); err != nil {
				if _, containerErr := os.Stat("/app/web/dist/index.html"); containerErr == nil {
					resolvedWebDist = "/app/web/dist"
				}
			}
		}
		runDemoWarRoomConsole(resolvedAddr, resolvedWebDist, *dataDir, *leafTTL)
		return
	}

	dir := *dataDir
	var cleanDir bool
	if dir == "" {
		var err error
		dir, err = os.MkdirTemp("", "sovereign-devstack-*")
		if err != nil {
			fmt.Fprintf(os.Stderr, "mkdirtemp: %v\n", err)
			os.Exit(1)
		}
		cleanDir = true
	}
	defer func() {
		if cleanDir {
			_ = os.RemoveAll(dir)
		}
	}()

	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{DefaultLeafTTL: *leafTTL})
	if err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap PKI: %v\n", err)
		os.Exit(1)
	}
	polSigner, err := policy.NewSigner()
	if err != nil {
		fmt.Fprintf(os.Stderr, "init policy signer: %v\n", err)
		os.Exit(1)
	}

	rNode, err := raftcluster.NewNode(raftcluster.NodeConfig{
		NodeID:           "cp-dev-1",
		DataDir:          filepath.Join(dir, "cp-dev-1"),
		RaftBindAddr:     "127.0.0.1:0",
		FastTestTimeouts: true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "new raft node: %v\n", err)
		os.Exit(1)
	}

	cpSrv, err := cpserver.New(cpserver.Config{
		RaftNode:        rNode,
		PKI:             auth,
		PolicySigner:    polSigner,
		ListenAddr:      "127.0.0.1:0",
		LeafCertTTL:     *leafTTL,
		ForwardToLeader: true,
	})
	if err != nil {
		_ = rNode.Close()
		fmt.Fprintf(os.Stderr, "start control plane: %v\n", err)
		os.Exit(1)
	}

	peer := raftcluster.PeerConfig{
		NodeID:   "cp-dev-1",
		RaftAddr: rNode.RaftAddr(),
		GRPCAddr: cpSrv.Addr(),
	}
	if err := rNode.BootstrapCluster([]raftcluster.PeerConfig{peer}); err != nil {
		_ = cpSrv.Close()
		fmt.Fprintf(os.Stderr, "bootstrap raft: %v\n", err)
		os.Exit(1)
	}

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := rNode.WaitForLeader(waitCtx); err != nil {
		waitCancel()
		_ = cpSrv.Close()
		fmt.Fprintf(os.Stderr, "wait leader: %v\n", err)
		os.Exit(1)
	}
	waitCancel()

	// Publish default sovereign policy bundle v1
	pubCtx, pubCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := cpSrv.PublishPolicyBundle(pubCtx, &sovereignv1.PublishPolicyBundleRequest{
		Rules:  policy.DefaultSovereignRules(),
		Author: "devstack",
	}); err != nil {
		pubCancel()
		_ = cpSrv.Close()
		fmt.Fprintf(os.Stderr, "publish default policy: %v\n", err)
		os.Exit(1)
	}
	pubCancel()

	regKMS, err := kms.NewRegionalKMS(kms.Config{Region: *reg, GatewayID: "gw-" + *reg})
	if err != nil {
		_ = cpSrv.Close()
		fmt.Fprintf(os.Stderr, "init regional kms: %v\n", err)
		os.Exit(1)
	}
	envSink := ingest.NewMemoryEnvelopeSink()
	auditSink := ingest.NewMemoryAuditSink()
	icaPEM, err := auth.RegionalIntermediatePEM(*reg)
	if err != nil {
		_ = cpSrv.Close()
		fmt.Fprintf(os.Stderr, "ica pem: %v\n", err)
		os.Exit(1)
	}

	var gwMu sync.Mutex
	var activeGW *gwserver.GatewayServer
	var pinnedGWAddr string

	startGatewayLocked := func() error {
		if activeGW != nil {
			return nil
		}
		listenAddr := pinnedGWAddr
		if listenAddr == "" {
			listenAddr = "127.0.0.1:0"
		}
		srvCert, srvKey, _, err := auth.IssueGatewayServerCertificate(*reg, "gw-"+*reg, nil, nil, 1*time.Hour, time.Now().UTC())
		if err != nil {
			return err
		}
		gw, err := gwserver.New(gwserver.Config{
			Region:                  *reg,
			GatewayID:               "gw-" + *reg,
			GRPCListenAddr:          listenAddr,
			ControlPlaneAddr:        cpSrv.Addr(),
			RootCAPEM:               auth.RootPEM,
			RegionalIntermediatePEM: icaPEM,
			ServerCertPEM:           srvCert,
			ServerKeyPEM:            srvKey,
			PolicyVerifyKey:         polSigner.PublicKey,
			GeoVerifyKey:            auth.GeoVerifyKey,
			RegionalKMS:             regKMS,
			EnvelopeSink:            envSink,
			AuditSink:               auditSink,
		})
		if err != nil {
			return err
		}
		sCtx, sCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer sCancel()
		if err := gw.Syncer().WaitInitialSync(sCtx, true); err != nil {
			_ = gw.Close()
			return err
		}
		pinnedGWAddr = gw.Addr()
		activeGW = gw
		return nil
	}

	stopGatewayLocked := func() {
		if activeGW != nil {
			_ = activeGW.Close()
			activeGW = nil
		}
	}

	gwMu.Lock()
	if err := startGatewayLocked(); err != nil {
		gwMu.Unlock()
		_ = cpSrv.Close()
		regKMS.Close()
		fmt.Fprintf(os.Stderr, "start gateway: %v\n", err)
		os.Exit(1)
	}
	gwMu.Unlock()

	shutdownCh := make(chan struct{})
	var shutdownOnce sync.Once
	triggerShutdown := func() {
		shutdownOnce.Do(func() { close(shutdownCh) })
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/gateway/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		gwMu.Lock()
		stopGatewayLocked()
		gwMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"stopped":true}`))
	})

	mux.HandleFunc("/gateway/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		gwMu.Lock()
		// Retry briefly in case Windows TCP TIME_WAIT/port release takes a few milliseconds
		var startErr error
		for attempt := 0; attempt < 25; attempt++ {
			startErr = startGatewayLocked()
			if startErr == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		gwMu.Unlock()
		if startErr != nil {
			http.Error(w, startErr.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"started":true}`))
	})

	mux.HandleFunc("/inspected-events", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.URL.Query().Get("node_id")
		envs := envSink.Envelopes()
		events := make([]inspectedEvent, 0, len(envs)*4)

		for _, env := range envs {
			plain, err := regKMS.OpenEnvelope(env, env.GetTenantId(), env.GetClassification())
			if err != nil {
				http.Error(w, fmt.Sprintf("open envelope %s failed: %v", env.GetEnvelopeId(), err), http.StatusInternalServerError)
				return
			}
			var inner sovereignv1.TelemetryBatch
			if err := proto.Unmarshal(plain, &inner); err != nil {
				http.Error(w, fmt.Sprintf("unmarshal inner batch: %v", err), http.StatusInternalServerError)
				return
			}
			for _, ev := range inner.GetEvents() {
				events = append(events, inspectedEvent{
					EventID:        ev.GetEventId(),
					SequenceNo:     ev.GetSequenceNo(),
					NodeID:         ev.GetNodeId(),
					TenantID:       ev.GetTenantId(),
					Classification: int32(ev.GetClassification()),
					DlpUpgraded:    ev.GetDlpUpgraded(),
				})
			}
		}

		var serial, trust string
		if nodeID != "" {
			if rec, ok := rNode.FSM().GetNode(nodeID); ok {
				serial = rec.CertSerialHex
				trust = rec.TrustState.String()
			}
		}

		gwMu.Lock()
		running := activeGW != nil
		gwMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(inspectionResponse{
			EnvelopeCount:    len(envs),
			Events:           events,
			ActiveCertSerial: serial,
			NodeTrustState:   trust,
			GatewayRunning:   running,
		})
	})

	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"shutting_down":true}`))
		triggerShutdown()
	})

	adminLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		gwMu.Lock()
		stopGatewayLocked()
		gwMu.Unlock()
		_ = cpSrv.Close()
		regKMS.Close()
		fmt.Fprintf(os.Stderr, "admin listen: %v\n", err)
		os.Exit(1)
	}
	adminSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	go func() {
		_ = adminSrv.Serve(adminLn)
	}()

	readyJSON, _ := json.Marshal(readyPayload{
		Region:           *reg,
		ControlPlaneAddr: cpSrv.Addr(),
		GatewayAddr:      pinnedGWAddr,
		AdminHTTPURL:     "http://" + adminLn.Addr().String(),
	})
	fmt.Println(string(readyJSON))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-shutdownCh:
	}

	_ = adminSrv.Close()
	gwMu.Lock()
	stopGatewayLocked()
	gwMu.Unlock()
	_ = cpSrv.Close()
	regKMS.Close()
}

func runDemoWarRoomConsole(httpAddr, webDist, dataDir string, leafTTL time.Duration) {
	if leafTTL <= 0 || leafTTL == 5*time.Minute {
		// Default to 90s leaf TTL in interactive War-Room demo so live 70%-TTL mTLS rotations are visibly observable!
		leafTTL = 90 * time.Second
	}
	fmt.Println("Booting Sovereign Edge Multi-Region Zero-Trust Stack (3-Node Raft + 3 TLS 1.3 Gateways + NATS JetStream + RFC 6962 Merkle Ledger)...")
	stack, err := opsapi.NewLiveMultiRegionStack(opsapi.StackConfig{
		DataDir:                 dataDir,
		LeafCertTTL:             leafTTL,
		EnableBackgroundTraffic: true,
		TrafficInterval:         900 * time.Millisecond,
		LowCPUMode:              true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "boot live multi-region stack failed: %v\n", err)
		os.Exit(1)
	}
	defer stack.Close()

	srv, err := opsapi.NewServer(opsapi.ServerConfig{
		ListenAddr: httpAddr,
		Stack:      stack,
		StaticDir:  webDist,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "start ops console HTTP server failed: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = srv.Close() }()

	fmt.Printf("Sovereign Edge War-Room Console LIVE at %s (API: %s/api/v1/topology | SSE: %s/api/v1/events/stream)\n",
		srv.URL(), srv.URL(), srv.URL())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Println("\nShutting down Sovereign Edge War-Room Console cleanly...")
}
