package natsbus

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/observability"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/spine"
	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
)

const (
	DedupWindowDefault = 2 * time.Minute
	HeaderRegion       = "X-Sovereign-Region"
	HeaderTenantID     = "X-Sovereign-Tenant"
	HeaderEnvelopeID   = "X-Sovereign-Envelope-Id"
)

// RegionalSinkConfig configures a region-pinned NATS JetStream telemetry publisher.
type RegionalSinkConfig struct {
	Region      string
	Conn        *nats.Conn
	DedupWindow time.Duration
	MaxBytes    int64
	Tracing     *observability.TracingProvider
}

// NATSRegionalSink fulfills Gateway's ingest.EnvelopeSink interface, publishing KMS-encrypted
// telemetry envelopes strictly into a single regional NATS Account's JetStream stream.
type NATSRegionalSink struct {
	region          string
	streamName      string
	nc              *nats.Conn
	js              nats.JetStreamContext
	tracing         *observability.TracingProvider
	publishedCount  atomic.Uint64
	duplicatesCount atomic.Uint64
}

// NewNATSRegionalSink provisions the isolated regional JetStream stream and returns a hardened sink.
func NewNATSRegionalSink(cfg RegionalSinkConfig) (*NATSRegionalSink, error) {
	if !region.IsValid(cfg.Region) {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, cfg.Region)
	}
	if cfg.Conn == nil {
		return nil, errors.New("NATS connection is required")
	}

	js, err := cfg.Conn.JetStream()
	if err != nil {
		return nil, fmt.Errorf("init JetStream context for %s: %w", cfg.Region, err)
	}

	streamName, err := RegionStreamName(cfg.Region)
	if err != nil {
		return nil, err
	}
	dedup := cfg.DedupWindow
	if dedup <= 0 {
		dedup = DedupWindowDefault
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 128 * 1024 * 1024 // 128 MiB bounded stream storage
	}

	wildcardSubj := fmt.Sprintf("sovereign.%s.telemetry.>", cfg.Region)
	streamCfg := &nats.StreamConfig{
		Name:       streamName,
		Subjects:   []string{wildcardSubj},
		Storage:    nats.FileStorage,
		Retention:  nats.LimitsPolicy,
		Duplicates: dedup,
		MaxBytes:   maxBytes,
	}

	if _, err := js.StreamInfo(streamName); err != nil {
		if _, addErr := js.AddStream(streamCfg); addErr != nil {
			return nil, fmt.Errorf("create regional JetStream stream %s: %w", streamName, addErr)
		}
	}

	return &NATSRegionalSink{
		region:     cfg.Region,
		streamName: streamName,
		nc:         cfg.Conn,
		js:         js,
		tracing:    cfg.Tracing,
	}, nil
}

// StreamName returns the isolated regional JetStream stream name.
func (s *NATSRegionalSink) StreamName() string { return s.streamName }

// PublishedCount returns total non-duplicate envelopes acknowledged by JetStream.
func (s *NATSRegionalSink) PublishedCount() uint64 { return s.publishedCount.Load() }

// DuplicatesCount returns total duplicate envelopes caught by JetStream Nats-Msg-Id deduplication.
func (s *NATSRegionalSink) DuplicatesCount() uint64 { return s.duplicatesCount.Load() }

// PublishEnvelope enforces the regional boundary guard, attaches deterministic Nats-Msg-Id
// deduplication and W3C traceparent headers, and verifies the JetStream Broker PubAck.
func (s *NATSRegionalSink) PublishEnvelope(ctx context.Context, env *sovereignv1.EncryptedRegionalEnvelope) error {
	if env == nil {
		return errors.New("cannot publish nil EncryptedRegionalEnvelope")
	}

	// Runtime Sovereign Boundary Guard: reject any envelope whose region mismatches this sink's bound account
	if env.GetRegion() != s.region {
		return fmt.Errorf("%w: sink bound to %q rejected envelope from %q",
			ErrRegionalBoundaryViolation, s.region, env.GetRegion())
	}

	if s.tracing != nil {
		var span trace.Span
		ctx, span = s.tracing.Tracer.Start(ctx, "nats.jetstream.publish",
			trace.WithSpanKind(trace.SpanKindProducer),
			trace.WithAttributes(
				attribute.String("sovereign.region", s.region),
				attribute.String("sovereign.tenant_id", env.GetTenantId()),
			),
		)
		defer span.End()
	}

	subj, err := spine.RegionalSubject(s.region, ClassificationSlug(env.GetClassification()))
	if err != nil {
		return err
	}

	raw, err := proto.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal EncryptedRegionalEnvelope: %w", err)
	}

	// Deterministic deduplication key: (region, tenant_id, first_seq_no, last_seq_no) or explicit envelope_id
	dedupID := fmt.Sprintf("%s:%s:%d:%d", env.GetRegion(), env.GetTenantId(), env.GetFirstSeqNo(), env.GetLastSeqNo())
	if env.GetFirstSeqNo() == 0 && env.GetLastSeqNo() == 0 && env.GetEnvelopeId() != "" {
		dedupID = env.GetEnvelopeId()
	}

	msg := nats.NewMsg(subj)
	msg.Data = raw
	msg.Header.Set(nats.MsgIdHdr, dedupID)
	msg.Header.Set(HeaderRegion, s.region)
	msg.Header.Set(HeaderTenantID, env.GetTenantId())
	msg.Header.Set(HeaderEnvelopeID, env.GetEnvelopeId())

	if s.tracing != nil {
		traceCarrier := make(map[string]string, 2)
		s.tracing.InjectHeaders(ctx, traceCarrier)
		for k, v := range traceCarrier {
			msg.Header.Set(k, v)
		}
	}

	ack, err := s.js.PublishMsg(msg, nats.Context(ctx))
	if err != nil {
		return fmt.Errorf("JetStream publish to %s failed: %w", subj, err)
	}
	if ack == nil || ack.Stream != s.streamName {
		return fmt.Errorf("unexpected JetStream PubAck stream %v (expected %s)", ack, s.streamName)
	}

	if ack.Duplicate {
		s.duplicatesCount.Add(1)
	} else {
		s.publishedCount.Add(1)
	}
	return nil
}

// ClassificationSlug normalizes a DataClassification enum into a subject-safe token.
func ClassificationSlug(c sovereignv1.DataClassification) string {
	switch c {
	case sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT:
		return "sovereign_strict"
	case sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII:
		return "restricted_pii"
	case sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC:
		return "public"
	default:
		return "unspecified"
	}
}
