// Package server composes the Sovereign Boundary Gateway enforcement planes:
//   - Strict TLS 1.3 mTLS Guard with Regional Intermediate CA pinning & atomic cert rotation
//   - Live Control Plane Revocation & Signed Policy Bundle Streaming Syncer
//   - Cryptographic Geo-Claim Verifier & Automatic Node Quarantine State Machine
//   - Hardened Bidirectional gRPC Telemetry Ingestor + /healthz & /readyz HTTP probes
package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/boundary"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/controlsync"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/geoverify"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/ingest"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/tlsguard"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/observability"
	"google.golang.org/grpc"
)

// Config defines all cryptographic, policy, rate-limiting, and network parameters for a Regional Boundary Gateway.
type Config struct {
	Region                  string
	GatewayID               string
	GRPCListenAddr          string // e.g., "127.0.0.1:0"
	HealthListenAddr        string // Optional "/healthz" & "/readyz" HTTP bind address (e.g., "127.0.0.1:0")
	ControlPlaneAddr        string // Optional Control Plane gRPC endpoint for live revocation & policy streaming
	ControlPlaneDialOpts    []grpc.DialOption
	RootCAPEM               []byte
	RegionalIntermediatePEM []byte
	ServerCertPEM           []byte
	ServerKeyPEM            []byte
	PolicyVerifyKey         ed25519.PublicKey
	InitialPolicyBundle     *sovereignv1.PolicyBundle
	GeoVerifyKey            ed25519.PublicKey
	RegionalKMS             *kms.RegionalKMS
	RateLimitConfig         ingest.RateLimitConfig
	DecompressLimits        ingest.DecompressLimits
	MaxRecvMsgSize          int
	EnvelopeSink            ingest.EnvelopeSink
	AuditSink               ingest.AuditSink
	Metrics                 *observability.Metrics
	Tracing                 *observability.TracingProvider
}

type accessBridge struct {
	revocations *controlsync.RevocationMirror
	quarantine  *geoverify.QuarantineManager
}

func (a *accessBridge) IsRevoked(serialHex, spiffeID string) (bool, string) {
	if a.revocations == nil {
		return false, ""
	}
	return a.revocations.IsRevoked(serialHex, spiffeID)
}

func (a *accessBridge) IsQuarantined(nodeID, spiffeID string) (bool, string) {
	if a.quarantine == nil {
		return false, ""
	}
	return a.quarantine.IsQuarantined(nodeID, spiffeID)
}

// GatewayServer runs a Region-Scoped Sovereign Boundary Gateway.
type GatewayServer struct {
	region       string
	gatewayID    string
	tlsGuard     *tlsguard.Guard
	sessions     *controlsync.SessionRegistry
	revocations  *controlsync.RevocationMirror
	syncer       *controlsync.Syncer
	quarantine   *geoverify.QuarantineManager
	geoVerifier  *geoverify.Verifier
	policyEngine *policy.Engine
	kms          *kms.RegionalKMS
	ingestor     *ingest.Ingestor
	envSink      ingest.EnvelopeSink
	auditSink    ingest.AuditSink
	metrics      *observability.Metrics
	tracing      *observability.TracingProvider
	ownsTracing  bool

	grpcServer *grpc.Server
	grpcLn     net.Listener
	httpServer *http.Server
	httpLn     net.Listener

	closed    atomic.Bool
	closeOnce sync.Once
}

// New constructs and starts a Regional Boundary Gateway gRPC (TLS 1.3 mTLS) and HTTP health server.
func New(cfg Config) (*GatewayServer, error) {
	if _, err := boundary.NewConfig(cfg.Region); err != nil {
		return nil, err
	}
	if cfg.RegionalKMS == nil {
		return nil, errors.New("GatewayServer requires a non-nil RegionalKMS")
	}
	if cfg.RegionalKMS.Region() != cfg.Region {
		return nil, fmt.Errorf("RegionalKMS region %q != gateway region %q", cfg.RegionalKMS.Region(), cfg.Region)
	}

	gwID := cfg.GatewayID
	if gwID == "" {
		gwID = "gw-" + cfg.Region
	}
	grpcAddr := cfg.GRPCListenAddr
	if grpcAddr == "" {
		grpcAddr = "127.0.0.1:0"
	}

	polEngine, err := policy.NewEngine(cfg.PolicyVerifyKey)
	if err != nil {
		return nil, fmt.Errorf("init gateway policy engine: %w", err)
	}
	if cfg.InitialPolicyBundle != nil {
		if err := polEngine.VerifyAndReload(cfg.InitialPolicyBundle); err != nil {
			return nil, fmt.Errorf("load initial policy bundle: %w", err)
		}
	}

	metrics := cfg.Metrics
	if metrics == nil {
		metrics = observability.NewMetrics()
	}
	tracing := cfg.Tracing
	ownsTracing := false
	if tracing == nil {
		tracing = observability.NewTracingProvider("sovereign-gateway-" + cfg.Region)
		ownsTracing = true
	}

	envSink := cfg.EnvelopeSink
	if envSink == nil {
		envSink = ingest.NewMemoryEnvelopeSink()
	}
	audSink := cfg.AuditSink
	if audSink == nil {
		audSink = ingest.NewMemoryAuditSink()
	}
	recordAudit := func(e *sovereignv1.AuditEntry) {
		if e != nil {
			switch e.GetEventType() {
			case sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_NODE_QUARANTINED:
				metrics.QuarantinedNodesTotal.WithLabelValues(cfg.Region).Inc()
			case sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_GEO_CLAIM_REJECTED:
				metrics.ExfiltrationBlocked.WithLabelValues(cfg.Region, "geo_claim_rejected").Inc()
			case sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_MTLS_HANDSHAKE_REJECTED:
				metrics.ExfiltrationBlocked.WithLabelValues(cfg.Region, "mtls_handshake_rejected").Inc()
			}
		}
		audSink.RecordAudit(e)
	}

	sessions := controlsync.NewSessionRegistry()
	revMirror := controlsync.NewRevocationMirror()

	var syncer *controlsync.Syncer
	if cfg.ControlPlaneAddr != "" {
		syncer, err = controlsync.NewSyncer(controlsync.SyncerConfig{
			GatewayID:        gwID,
			Region:           cfg.Region,
			ControlPlaneAddr: cfg.ControlPlaneAddr,
			DialOpts:         cfg.ControlPlaneDialOpts,
			PolicyEngine:     polEngine,
			Revocations:      revMirror,
			Sessions:         sessions,
			OnSevered:        recordAudit,
			OnRevocationConvergence: func(latencyMs float64) {
				metrics.RevocationConvergenceMs.Observe(latencyMs)
			},
		})
		if err != nil {
			return nil, err
		}
	}

	var reporter geoverify.QuarantineReporter
	if syncer != nil {
		reporter = syncer
	}
	quarantine := geoverify.NewQuarantineManager(geoverify.QuarantineConfig{
		Region:         cfg.Region,
		GatewayID:      gwID,
		Sessions:       sessions,
		Reporter:       reporter,
		OnAudit:        recordAudit,
		AbuseThreshold: 2,
	})

	geoVerifier, err := geoverify.NewVerifier(geoverify.VerifierConfig{
		GatewayRegion: cfg.Region,
		GeoVerifyKey:  cfg.GeoVerifyKey,
		Quarantine:    quarantine,
		OnAudit:       recordAudit,
	})
	if err != nil {
		if syncer != nil {
			_ = syncer.Close()
		}
		return nil, err
	}

	guard, err := tlsguard.New(tlsguard.Config{
		Region:                  cfg.Region,
		GatewayID:               gwID,
		RootCAPEM:               cfg.RootCAPEM,
		RegionalIntermediatePEM: cfg.RegionalIntermediatePEM,
		ServerCertPEM:           cfg.ServerCertPEM,
		ServerKeyPEM:            cfg.ServerKeyPEM,
		AccessChecker:           &accessBridge{revocations: revMirror, quarantine: quarantine},
		OnHandshakeRejected:     recordAudit,
	})
	if err != nil {
		if syncer != nil {
			_ = syncer.Close()
		}
		return nil, err
	}

	ingestor, err := ingest.New(ingest.Config{
		Region:           cfg.Region,
		GatewayID:        gwID,
		PolicyEngine:     polEngine,
		RegionalKMS:      cfg.RegionalKMS,
		Revocations:      revMirror,
		Sessions:         sessions,
		GeoVerifier:      geoVerifier,
		Quarantine:       quarantine,
		RateLimiter:      ingest.NewNodeRateLimiter(cfg.RateLimitConfig),
		DecompressLimits: cfg.DecompressLimits,
		EnvelopeSink:     envSink,
		AuditSink:        audSink,
		Metrics:          metrics,
		Tracing:          tracing,
	})
	if err != nil {
		if syncer != nil {
			_ = syncer.Close()
		}
		return nil, err
	}

	maxRecv := cfg.MaxRecvMsgSize
	if maxRecv <= 0 {
		maxRecv = ingest.DefaultMaxCompressedBytes + 64*1024 // 1 MiB + framing headroom
	}

	rawLn, err := net.Listen("tcp", grpcAddr)
	if err != nil {
		if syncer != nil {
			_ = syncer.Close()
		}
		return nil, fmt.Errorf("listen gateway gRPC %s: %w", grpcAddr, err)
	}
	trackedLn := &controlsync.TrackedListener{Listener: rawLn, Registry: sessions}

	grpcSrv := grpc.NewServer(
		grpc.Creds(guard.TransportCredentials()),
		grpc.MaxRecvMsgSize(maxRecv),
		grpc.UnaryInterceptor(tracing.UnaryServerInterceptor()),
		grpc.StreamInterceptor(tracing.StreamServerInterceptor()),
	)
	sovereignv1.RegisterTelemetryIngressServiceServer(grpcSrv, ingestor)

	gw := &GatewayServer{
		region:       cfg.Region,
		gatewayID:    gwID,
		tlsGuard:     guard,
		sessions:     sessions,
		revocations:  revMirror,
		syncer:       syncer,
		quarantine:   quarantine,
		geoVerifier:  geoVerifier,
		policyEngine: polEngine,
		kms:          cfg.RegionalKMS,
		ingestor:     ingestor,
		envSink:      envSink,
		auditSink:    audSink,
		metrics:      metrics,
		tracing:      tracing,
		ownsTracing:  ownsTracing,
		grpcServer:   grpcSrv,
		grpcLn:       trackedLn,
	}

	if cfg.HealthListenAddr != "" {
		hLn, err := net.Listen("tcp", cfg.HealthListenAddr)
		if err != nil {
			_ = trackedLn.Close()
			if syncer != nil {
				_ = syncer.Close()
			}
			return nil, fmt.Errorf("listen health HTTP %s: %w", cfg.HealthListenAddr, err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", gw.handleHealthz)
		mux.HandleFunc("/readyz", gw.handleReadyz)
		mux.Handle("/metrics", metrics.Handler())
		gw.httpLn = hLn
		gw.httpServer = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 3 * time.Second,
		}
		go func() {
			_ = gw.httpServer.Serve(hLn)
		}()
	}

	if syncer != nil {
		syncer.Start(context.Background())
	}

	go func() {
		_ = grpcSrv.Serve(trackedLn)
	}()

	return gw, nil
}

// Addr returns the bound TLS 1.3 mTLS gRPC address of the gateway.
func (g *GatewayServer) Addr() string {
	return g.grpcLn.Addr().String()
}

// HealthAddr returns the bound HTTP /healthz & /readyz address, or empty if disabled.
func (g *GatewayServer) HealthAddr() string {
	if g.httpLn == nil {
		return ""
	}
	return g.httpLn.Addr().String()
}

// TLSGuard exposes the gateway's TLS 1.3 transport guard for atomic server cert rotation and metrics.
func (g *GatewayServer) TLSGuard() *tlsguard.Guard { return g.tlsGuard }

// Syncer exposes the Control Plane streaming syncer.
func (g *GatewayServer) Syncer() *controlsync.Syncer { return g.syncer }

// Sessions exposes the active streaming session registry.
func (g *GatewayServer) Sessions() *controlsync.SessionRegistry { return g.sessions }

// Quarantine exposes the Node Quarantine State Machine.
func (g *GatewayServer) Quarantine() *geoverify.QuarantineManager { return g.quarantine }

// PolicyEngine exposes the lock-free compiled geo-fence policy engine.
func (g *GatewayServer) PolicyEngine() *policy.Engine { return g.policyEngine }

// Metrics exposes the gateway's Prometheus metrics registry.
func (g *GatewayServer) Metrics() *observability.Metrics { return g.metrics }

// Tracing exposes the gateway's OpenTelemetry TracingProvider.
func (g *GatewayServer) Tracing() *observability.TracingProvider { return g.tracing }

// IsReady reports whether TLS credentials, Control Plane revocation baseline, and active policy bundle are ready.
func (g *GatewayServer) IsReady() bool {
	if g.closed.Load() {
		return false
	}
	if g.tlsGuard.ServerSerialHex() == "" {
		return false
	}
	if g.policyEngine.ActiveVersion() == 0 {
		return false
	}
	if g.syncer != nil && !g.syncer.IsRevocationSynced() {
		return false
	}
	return true
}

func (g *GatewayServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	if g.closed.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":     "alive",
		"region":     g.region,
		"gateway_id": g.gatewayID,
	})
}

func (g *GatewayServer) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if !g.IsReady() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":           "not_ready",
			"region":           g.region,
			"policy_version":   g.policyEngine.ActiveVersion(),
			"revocation_epoch": g.revocations.LatestEpoch(),
		})
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":           "ready",
		"region":           g.region,
		"gateway_id":       g.gatewayID,
		"policy_version":   g.policyEngine.ActiveVersion(),
		"revocation_epoch": g.revocations.LatestEpoch(),
	})
}

// Close gracefully terminates HTTP probes, severs active streams, stops the gRPC server, and closes sync streams.
func (g *GatewayServer) Close() error {
	var closeErr error
	g.closeOnce.Do(func() {
		g.closed.Store(true)
		if g.httpServer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = g.httpServer.Shutdown(ctx)
			cancel()
		}
		if g.sessions != nil {
			g.sessions.SeverAll("gateway shutting down")
		}
		if g.syncer != nil {
			closeErr = g.syncer.Close()
		}
		if g.grpcServer != nil {
			g.grpcServer.Stop()
		}
		if g.grpcLn != nil {
			_ = g.grpcLn.Close()
		}
		if g.ownsTracing && g.tracing != nil {
			_ = g.tracing.Shutdown(context.Background())
		}
	})
	return closeErr
}

// RegionCheck verifies region string validity before bootstrap.
func RegionCheck(reg string) error {
	if !region.IsValid(reg) {
		return fmt.Errorf("%w: %q", region.ErrInvalidRegion, reg)
	}
	return nil
}
