package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/controlsync"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/geoverify"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/tlsguard"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/observability"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Config wires all Zero-Trust enforcement dependencies into the Regional Telemetry Ingestor.
type Config struct {
	Region           string
	GatewayID        string
	PolicyEngine     *policy.Engine
	RegionalKMS      *kms.RegionalKMS
	Revocations      *controlsync.RevocationMirror
	Sessions         *controlsync.SessionRegistry
	GeoVerifier      *geoverify.Verifier
	Quarantine       *geoverify.QuarantineManager
	RateLimiter      *NodeRateLimiter
	DecompressLimits DecompressLimits
	EnvelopeSink     EnvelopeSink
	AuditSink        AuditSink
	Metrics          *observability.Metrics
	Tracing          *observability.TracingProvider
}

type nodeCursorState struct {
	lastAckedSeq uint64
	seenKeys     map[string]uint64
}

// Ingestor implements sovereignv1.TelemetryIngressServiceServer.
type Ingestor struct {
	sovereignv1.UnimplementedTelemetryIngressServiceServer

	region      string
	gatewayID   string
	policy      *policy.Engine
	kms         *kms.RegionalKMS
	revocations *controlsync.RevocationMirror
	sessions    *controlsync.SessionRegistry
	geoVerifier *geoverify.Verifier
	quarantine  *geoverify.QuarantineManager
	rateLimiter *NodeRateLimiter
	decompLim   DecompressLimits
	envSink     EnvelopeSink
	auditSink   AuditSink
	metrics     *observability.Metrics
	tracing     *observability.TracingProvider

	cursorMu sync.Mutex
	cursors  map[string]*nodeCursorState
}

// New constructs and validates a Regional Telemetry Ingestor.
func New(cfg Config) (*Ingestor, error) {
	if !region.IsValid(cfg.Region) {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, cfg.Region)
	}
	if cfg.PolicyEngine == nil {
		return nil, errors.New("Ingestor requires a non-nil PolicyEngine")
	}
	if cfg.RegionalKMS == nil {
		return nil, errors.New("Ingestor requires a non-nil RegionalKMS")
	}
	if cfg.RegionalKMS.Region() != cfg.Region {
		return nil, fmt.Errorf("RegionalKMS region %q != gateway region %q", cfg.RegionalKMS.Region(), cfg.Region)
	}
	rl := cfg.RateLimiter
	if rl == nil {
		rl = NewNodeRateLimiter(RateLimitConfig{})
	}
	gwID := cfg.GatewayID
	if gwID == "" {
		gwID = "gw-" + cfg.Region
	}
	return &Ingestor{
		region:      cfg.Region,
		gatewayID:   gwID,
		policy:      cfg.PolicyEngine,
		kms:         cfg.RegionalKMS,
		revocations: cfg.Revocations,
		sessions:    cfg.Sessions,
		geoVerifier: cfg.GeoVerifier,
		quarantine:  cfg.Quarantine,
		rateLimiter: rl,
		decompLim:   cfg.DecompressLimits.withDefaults(),
		envSink:     cfg.EnvelopeSink,
		auditSink:   cfg.AuditSink,
		metrics:     cfg.Metrics,
		tracing:     cfg.Tracing,
		cursors:     make(map[string]*nodeCursorState),
	}, nil
}

type recvResult struct {
	batch *sovereignv1.TelemetryBatch
	err   error
}

// StreamTelemetry handles long-lived bidirectional gRPC telemetry streams with cryptographic
// geo-claim verification, mid-stream revocation severing, bounded Zstd bomb defense, AIMD rate
// limiting, sub-millisecond policy evaluation, and RegionalKMS envelope encryption.
func (ing *Ingestor) StreamTelemetry(stream grpc.BidiStreamingServer[sovereignv1.TelemetryBatch, sovereignv1.TelemetryAck]) error {
	ctx := stream.Context()

	// 1. Verify TLS 1.3 Peer Identity & Regional Binding
	peerID, err := tlsguard.PeerIdentityFromContext(ctx, ing.region)
	if err != nil {
		return status.Errorf(codes.Unauthenticated, "mTLS identity verification failed: %v", err)
	}
	if err := ing.checkIdentityActive(peerID); err != nil {
		return err
	}

	// 2. Cryptographic Geo-Claim Token Verification (auto-quarantines on spoofing/replay/subnet/RTT violation)
	if ing.geoVerifier != nil {
		if _, err := ing.geoVerifier.VerifyStreamContext(ctx, peerID); err != nil {
			return status.Errorf(codes.PermissionDenied, "geo-claim verification failed: %v", err)
		}
	}

	// 3. Register Active Session & Eliminate Post-Handshake TOCTOU Revocation Race
	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	var sess *controlsync.ActiveSession
	if ing.sessions != nil {
		remoteAddrStr := ""
		if peerID.RemoteAddr != nil {
			remoteAddrStr = peerID.RemoteAddr.String()
		}
		var unregister func()
		sess, unregister = ing.sessions.Register(peerID.SPIFFE.NodeID, peerID.SPIFFE.Raw, peerID.SerialHex, remoteAddrStr, sessCancel)
		defer unregister()
	}

	// Re-check revocation/quarantine AFTER session registration so any concurrent delta either
	// severed sessCtx or is caught right here!
	if err := ing.checkIdentityActive(peerID); err != nil {
		return err
	}

	// Flush HTTP/2 response HEADERS immediately upon successful mTLS + Geo-Claim handshake
	// so bidirectional gRPC clients (including Rust Tonic make-before-break cutovers) confirm
	// stream readiness without waiting for the first batch ACK.
	if err := stream.SendHeader(metadata.MD{}); err != nil {
		return err
	}

	// 4. Dedicated non-blocking Recv goroutine so mid-stream revocation aborts idle streams in <1ms
	recvCh := make(chan recvResult, 1)
	go func() {
		for {
			b, rErr := stream.Recv()
			select {
			case recvCh <- recvResult{batch: b, err: rErr}:
			case <-sessCtx.Done():
				return
			}
			if rErr != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-sessCtx.Done():
			if sess != nil && sess.SeverReason() != "" {
				return status.Errorf(codes.PermissionDenied, "active stream severed: %s", sess.SeverReason())
			}
			if ctx.Err() != nil {
				return nil
			}
			return status.Error(codes.PermissionDenied, "active stream severed by revocation/quarantine engine")

		case item := <-recvCh:
			if item.err != nil {
				if errors.Is(item.err, io.EOF) {
					return nil
				}
				// Check if error was triggered by mid-stream severing
				if sess != nil && sess.SeverReason() != "" {
					return status.Errorf(codes.PermissionDenied, "active stream severed: %s", sess.SeverReason())
				}
				return item.err
			}

			ack, procErr := ing.processBatch(sessCtx, peerID, item.batch)
			if procErr != nil {
				return procErr
			}
			if err := stream.Send(ack); err != nil {
				if sess != nil && sess.SeverReason() != "" {
					return status.Errorf(codes.PermissionDenied, "active stream severed: %s", sess.SeverReason())
				}
				return err
			}
		}
	}
}

// IngestBatch handles single-shot unary telemetry batch ingestion under the same Zero-Trust pipeline.
func (ing *Ingestor) IngestBatch(ctx context.Context, batch *sovereignv1.TelemetryBatch) (*sovereignv1.TelemetryAck, error) {
	peerID, err := tlsguard.PeerIdentityFromContext(ctx, ing.region)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "mTLS identity verification failed: %v", err)
	}
	if err := ing.checkIdentityActive(peerID); err != nil {
		return nil, err
	}
	if ing.geoVerifier != nil {
		if _, err := ing.geoVerifier.VerifyStreamContext(ctx, peerID); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "geo-claim verification failed: %v", err)
		}
	}
	return ing.processBatch(ctx, peerID, batch)
}

func (ing *Ingestor) processBatch(ctx context.Context, peerID *tlsguard.PeerIdentity, batch *sovereignv1.TelemetryBatch) (*sovereignv1.TelemetryAck, error) {
	startProc := time.Now()
	if batch == nil {
		return nil, status.Error(codes.InvalidArgument, "nil TelemetryBatch")
	}

	if ing.tracing != nil {
		var span trace.Span
		ctx, span = ing.tracing.Tracer.Start(ctx, "gateway.ingest_batch",
			trace.WithAttributes(
				attribute.String("sovereign.region", ing.region),
				attribute.String("sovereign.batch_id", batch.GetBatchId()),
			),
		)
		defer span.End()
	}

	// 1. Live revocation & quarantine check per batch
	if err := ing.checkIdentityActive(peerID); err != nil {
		return nil, err
	}

	nodeID := peerID.SPIFFE.NodeID
	spiffeRaw := peerID.SPIFFE.Raw

	// 2. Enforce batch source_region & SPIFFE consistency against authenticated mTLS identity
	if batch.GetSourceRegion() != "" && batch.GetSourceRegion() != peerID.Region {
		reason := fmt.Sprintf("spoofed batch source_region %q != mTLS region %q", batch.GetSourceRegion(), peerID.Region)
		if ing.metrics != nil {
			ing.metrics.ExfiltrationBlocked.WithLabelValues(ing.region, "spoofed_source_region").Inc()
		}
		if ing.quarantine != nil {
			ing.quarantine.Quarantine(nodeID, spiffeRaw, peerID.Region, reason)
		}
		return nil, status.Error(codes.PermissionDenied, reason)
	}
	if batch.GetSpiffeId() != "" && batch.GetSpiffeId() != spiffeRaw {
		reason := fmt.Sprintf("spoofed batch spiffe_id %q != mTLS spiffe_id %q", batch.GetSpiffeId(), spiffeRaw)
		if ing.metrics != nil {
			ing.metrics.ExfiltrationBlocked.WithLabelValues(ing.region, "spoofed_spiffe_id").Inc()
		}
		if ing.quarantine != nil {
			ing.quarantine.Quarantine(nodeID, spiffeRaw, peerID.Region, reason)
		}
		return nil, status.Error(codes.PermissionDenied, reason)
	}

	// 3. Idempotency check BEFORE heavy decompression/encryption (handles WAL store-and-forward retries)
	if dupAck, isDup := ing.checkDuplicateBatch(nodeID, batch); isDup {
		return dupAck, nil
	}

	// 4. Streaming Bounded Zstd Decompression & Bomb Guard
	events, byteLen, err := DecodeBatchEvents(batch, ing.decompLim)
	if err != nil {
		if errors.Is(err, ErrDecompressionBomb) || errors.Is(err, ErrCompressedTooLarge) {
			if ing.metrics != nil {
				ing.metrics.ExfiltrationBlocked.WithLabelValues(ing.region, "decompression_bomb").Inc()
			}
			ing.recordAuditContext(ctx, &sovereignv1.AuditEntry{
				TimestampUnixMs: startProc.UnixMilli(),
				EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_EXFILTRATION_BLOCKED,
				ActorSpiffeId:   spiffeRaw,
				SubjectNodeId:   nodeID,
				SourceRegion:    peerID.Region,
				TargetRegion:    ing.region,
				Decision:        "REJECT_DECOMPRESSION_BOMB",
				Details:         err.Error(),
			})
			if ing.quarantine != nil {
				ing.quarantine.RecordProtocolAbuse(nodeID, spiffeRaw, peerID.Region, err.Error())
			}
			return nil, status.Errorf(codes.ResourceExhausted, "decompression bomb / oversized payload rejected: %v", err)
		}
		return nil, status.Errorf(codes.InvalidArgument, "decode telemetry batch: %v", err)
	}

	eventCount := len(events)
	if eventCount == 0 {
		eventCount = int(batch.GetEventCount())
	}

	// 5. Per-Node Token-Bucket Rate Limiter & Adaptive AIMD Backpressure
	rateDec := ing.rateLimiter.Evaluate(nodeID, eventCount, byteLen, startProc)
	if !rateDec.Allowed {
		prevAcked := ing.lastAckedSeq(nodeID)
		return &sovereignv1.TelemetryAck{
			BatchId:                    batch.GetBatchId(),
			AckedUpToSeqNo:             prevAcked,
			AcceptedCount:              0,
			RejectedCount:              uint32(eventCount),
			Backpressure:               rateDec.Backpressure,
			RecommendedBatchSize:       rateDec.RecommendedBatchSize,
			RecommendedFlushIntervalMs: rateDec.RecommendedFlushIntervalMs,
			GatewayProcTimeUs:          uint64(time.Since(startProc).Microseconds()),
			RejectionReason:            "RATE_LIMIT_EXCEEDED",
		}, nil
	}

	// 6. Zero-Allocation Sovereign Geo-Fence Policy Evaluation across batch target & events
	targetReg := batch.GetTargetRegion()
	if targetReg == "" {
		targetReg = ing.region
	}
	maxClass := batch.GetMaxClassification()
	if maxClass == sovereignv1.DataClassification_DATA_CLASSIFICATION_UNSPECIFIED {
		maxClass = sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC
	}
	for _, ev := range events {
		if ev.GetClassification() > maxClass {
			maxClass = ev.GetClassification()
		}
		if ev.GetDestinationRegion() != "" && ev.GetDestinationRegion() != ing.region {
			targetReg = ev.GetDestinationRegion()
		}
	}

	clientIP := extractHostIP(peerID.RemoteAddr)
	var totalPolicyNs uint64

	// Evaluate batch envelope jurisdiction
	batchDec := ing.policy.Evaluate(policy.EvalInput{
		SourceRegion:        peerID.Region,
		DestinationRegion:   targetReg,
		SPIFFEID:            spiffeRaw,
		TenantID:            batch.GetTenantId(),
		Classification:      maxClass,
		ClientIP:            clientIP,
		EvalTimestampUnixNs: startProc.UnixNano(),
	})
	totalPolicyNs += batchDec.EvalDurationNs
	if ing.metrics != nil {
		ing.metrics.PolicyEvalDurationSeconds.Observe(float64(batchDec.EvalDurationNs) / 1e9)
	}

	if err := ing.enforcePolicyDecision(ctx, peerID, targetReg, batchDec); err != nil {
		return nil, err
	}

	// Evaluate per-event overrides (e.g., sectoral egress tags or event-specific destination regions)
	for _, ev := range events {
		evDest := ev.GetDestinationRegion()
		if evDest == "" {
			evDest = targetReg
		}
		evClass := ev.GetClassification()
		if evClass == sovereignv1.DataClassification_DATA_CLASSIFICATION_UNSPECIFIED {
			evClass = maxClass
		}
		evTarget := ""
		if attrs := ev.GetAttributes(); len(attrs) > 0 {
			evTarget = attrs["egress_target"]
		}
		if evDest != targetReg || evTarget != "" {
			evDec := ing.policy.Evaluate(policy.EvalInput{
				SourceRegion:        peerID.Region,
				DestinationRegion:   evDest,
				SPIFFEID:            spiffeRaw,
				TenantID:            ev.GetTenantId(),
				Classification:      evClass,
				EgressTarget:        evTarget,
				ClientIP:            clientIP,
				EvalTimestampUnixNs: startProc.UnixNano(),
			})
			totalPolicyNs += evDec.EvalDurationNs
			if ing.metrics != nil {
				ing.metrics.PolicyEvalDurationSeconds.Observe(float64(evDec.EvalDurationNs) / 1e9)
			}
			if err := ing.enforcePolicyDecision(ctx, peerID, evDest, evDec); err != nil {
				return nil, err
			}
		}
	}

	// 7. Regional KMS Envelope Encryption (HKDF-SHA256 + Dual-Layer AAD AES-256-GCM)
	tenantID := batch.GetTenantId()
	if tenantID == "" {
		tenantID = "default-tenant"
	}
	serializedEvents, err := proto.Marshal(&sovereignv1.TelemetryBatch{Events: events})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "serialize validated events: %v", err)
	}

	firstSeq := batch.GetFirstSeqNo()
	lastSeq := batch.GetLastSeqNo()
	if lastSeq == 0 && len(events) > 0 {
		firstSeq = events[0].GetSequenceNo()
		lastSeq = events[len(events)-1].GetSequenceNo()
	}

	envelope, err := ing.kms.SealEnvelope(
		ing.region,
		tenantID,
		maxClass,
		firstSeq,
		lastSeq,
		uint32(len(events)),
		serializedEvents,
	)
	if err != nil {
		if errors.Is(err, kms.ErrKeyShredded) {
			return nil, status.Errorf(codes.FailedPrecondition, "tenant %q keys are crypto-shredded: %v", tenantID, err)
		}
		return nil, status.Errorf(codes.Internal, "regional KMS seal failed: %v", err)
	}

	if ing.envSink != nil {
		if err := ing.envSink.PublishEnvelope(ctx, envelope); err != nil {
			return nil, status.Errorf(codes.Unavailable, "telemetry sink publish failed: %v", err)
		}
	}

	if ing.metrics != nil {
		ing.metrics.TelemetryEventsIngested.WithLabelValues(ing.region, maxClass.String()).Add(float64(len(events)))
	}

	ackedSeq := ing.advanceCursor(nodeID, batch.GetIdempotencyKey(), lastSeq)

	return &sovereignv1.TelemetryAck{
		BatchId:                    batch.GetBatchId(),
		AckedUpToSeqNo:             ackedSeq,
		AcceptedCount:              uint32(len(events)),
		RejectedCount:              0,
		Backpressure:               rateDec.Backpressure,
		RecommendedBatchSize:       rateDec.RecommendedBatchSize,
		RecommendedFlushIntervalMs: rateDec.RecommendedFlushIntervalMs,
		GatewayProcTimeUs:          uint64(time.Since(startProc).Microseconds()),
		PolicyEvalTimeNs:           totalPolicyNs,
	}, nil
}

func (ing *Ingestor) enforcePolicyDecision(ctx context.Context, peerID *tlsguard.PeerIdentity, targetReg string, dec policy.EvalDecision) error {
	if dec.Effect == sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW {
		return nil
	}
	nodeID := peerID.SPIFFE.NodeID
	spiffeRaw := peerID.SPIFFE.Raw

	if ing.metrics != nil {
		reasonLabel := dec.MatchedRuleID
		if reasonLabel == "" {
			reasonLabel = "policy_deny"
		}
		ing.metrics.ExfiltrationBlocked.WithLabelValues(ing.region, reasonLabel).Inc()
	}

	ing.recordAuditContext(ctx, &sovereignv1.AuditEntry{
		TimestampUnixMs: time.Now().UTC().UnixMilli(),
		EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_EXFILTRATION_BLOCKED,
		ActorSpiffeId:   spiffeRaw,
		SubjectNodeId:   nodeID,
		SourceRegion:    peerID.Region,
		TargetRegion:    targetReg,
		Decision:        dec.Effect.String(),
		PolicyVersion:   dec.PolicyVersion,
		Details:         fmt.Sprintf("rule=%s reason=%s", dec.MatchedRuleID, dec.DenialReason),
	})

	if dec.Effect == sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE && ing.quarantine != nil {
		ing.quarantine.Quarantine(nodeID, spiffeRaw, peerID.Region,
			fmt.Sprintf("sovereign policy violation (%s -> %s): %s", peerID.Region, targetReg, dec.DenialReason))
	}

	return status.Errorf(codes.PermissionDenied, "sovereign geo-fence policy denied (%s): %s", dec.MatchedRuleID, dec.DenialReason)
}

func (ing *Ingestor) checkIdentityActive(peerID *tlsguard.PeerIdentity) error {
	if ing.revocations != nil {
		if revoked, reason := ing.revocations.IsRevoked(peerID.SerialHex, peerID.SPIFFE.Raw); revoked {
			return status.Errorf(codes.PermissionDenied, "certificate/identity revoked: %s", reason)
		}
	}
	if ing.quarantine != nil {
		if q, reason := ing.quarantine.IsQuarantined(peerID.SPIFFE.NodeID, peerID.SPIFFE.Raw); q {
			return status.Errorf(codes.PermissionDenied, "node quarantined: %s", reason)
		}
	}
	return nil
}

func (ing *Ingestor) checkDuplicateBatch(nodeID string, batch *sovereignv1.TelemetryBatch) (*sovereignv1.TelemetryAck, bool) {
	idempKey := batch.GetIdempotencyKey()
	if idempKey == "" {
		return nil, false
	}
	ing.cursorMu.Lock()
	defer ing.cursorMu.Unlock()
	st, ok := ing.cursors[nodeID]
	if !ok {
		return nil, false
	}
	if ackedSeq, seen := st.seenKeys[idempKey]; seen {
		return &sovereignv1.TelemetryAck{
			BatchId:                    batch.GetBatchId(),
			AckedUpToSeqNo:             ackedSeq,
			AcceptedCount:              batch.GetEventCount(),
			Backpressure:               sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_NORMAL,
			RecommendedBatchSize:       256,
			RecommendedFlushIntervalMs: 10,
		}, true
	}
	return nil, false
}

func (ing *Ingestor) lastAckedSeq(nodeID string) uint64 {
	ing.cursorMu.Lock()
	defer ing.cursorMu.Unlock()
	if st, ok := ing.cursors[nodeID]; ok {
		return st.lastAckedSeq
	}
	return 0
}

func (ing *Ingestor) advanceCursor(nodeID, idempKey string, lastSeq uint64) uint64 {
	ing.cursorMu.Lock()
	defer ing.cursorMu.Unlock()
	st, ok := ing.cursors[nodeID]
	if !ok {
		st = &nodeCursorState{seenKeys: make(map[string]uint64)}
		ing.cursors[nodeID] = st
	}
	if lastSeq > st.lastAckedSeq {
		st.lastAckedSeq = lastSeq
	}
	if idempKey != "" {
		if len(st.seenKeys) >= 4096 {
			st.seenKeys = make(map[string]uint64)
		}
		st.seenKeys[idempKey] = st.lastAckedSeq
	}
	return st.lastAckedSeq
}

func (ing *Ingestor) recordAuditContext(ctx context.Context, entry *sovereignv1.AuditEntry) {
	if ing.auditSink == nil || entry == nil {
		return
	}
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		if entry.Metadata == nil {
			entry.Metadata = make(map[string]string, 1)
		}
		entry.Metadata["trace_id"] = traceID
	}
	ing.auditSink.RecordAudit(entry)
}

func extractHostIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		return tcpAddr.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}
