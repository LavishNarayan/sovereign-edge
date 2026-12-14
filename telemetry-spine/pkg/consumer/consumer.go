// Package consumer implements the regional NATS JetStream -> ClickHouse Batch Consumer,
// draining encrypted sovereign envelopes by batch size / flush interval while preserving
// W3C traceparent OpenTelemetry span lineage and at-least-once JetStream Ack durability.
package consumer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/clickhouse"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/natsbus"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/observability"
	"github.com/nats-io/nats.go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
)

// Config configures a RegionalBatchConsumer.
type Config struct {
	Region        string
	Conn          *nats.Conn
	Store         clickhouse.Store
	MaxBatchSize  int
	FlushInterval time.Duration
	Tracing       *observability.TracingProvider
}

// RegionalBatchConsumer pulls encrypted envelopes from a single region's NATS JetStream stream
// and commits batches into that region's ClickHouse columnar store.
type RegionalBatchConsumer struct {
	region        string
	streamName    string
	sub           *nats.Subscription
	store         clickhouse.Store
	maxBatchSize  int
	flushInterval time.Duration
	tracing       *observability.TracingProvider

	consumedEnvelopes atomic.Uint64
	consumedEvents    atomic.Uint64

	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// New creates a durable regional JetStream pull consumer bound strictly to cfg.Region.
func New(cfg Config) (*RegionalBatchConsumer, error) {
	if !region.IsValid(cfg.Region) {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, cfg.Region)
	}
	if cfg.Conn == nil {
		return nil, errors.New("consumer requires a regional NATS connection")
	}
	if cfg.Store == nil {
		return nil, errors.New("consumer requires a ClickHouse Store")
	}
	if cfg.Store.Region() != cfg.Region {
		return nil, fmt.Errorf("store region %q != consumer region %q", cfg.Store.Region(), cfg.Region)
	}

	js, err := cfg.Conn.JetStream()
	if err != nil {
		return nil, fmt.Errorf("consumer JetStream init: %w", err)
	}
	streamName, err := natsbus.RegionStreamName(cfg.Region)
	if err != nil {
		return nil, err
	}

	// Ensure stream exists before binding durable consumer
	subj := fmt.Sprintf("sovereign.%s.telemetry.>", cfg.Region)
	if _, err := js.StreamInfo(streamName); err != nil {
		_, _ = js.AddStream(&nats.StreamConfig{
			Name:       streamName,
			Subjects:   []string{subj},
			Storage:    nats.FileStorage,
			Duplicates: natsbus.DedupWindowDefault,
			MaxBytes:   128 * 1024 * 1024,
		})
	}

	durableName := "ch_batch_" + strings.ReplaceAll(cfg.Region, "-", "_")
	sub, err := js.PullSubscribe(subj, durableName, nats.BindStream(streamName))
	if err != nil {
		return nil, fmt.Errorf("JetStream PullSubscribe %s: %w", subj, err)
	}

	maxBatch := cfg.MaxBatchSize
	if maxBatch <= 0 {
		maxBatch = 64
	}
	flushInt := cfg.FlushInterval
	if flushInt <= 0 {
		flushInt = 25 * time.Millisecond
	}

	return &RegionalBatchConsumer{
		region:        cfg.Region,
		streamName:    streamName,
		sub:           sub,
		store:         cfg.Store,
		maxBatchSize:  maxBatch,
		flushInterval: flushInt,
		tracing:       cfg.Tracing,
	}, nil
}

// Start launches the background pull-and-batch-insert worker.
func (c *RegionalBatchConsumer) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	c.cancel = cancel
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.loop(ctx)
	}()
}

// ConsumedEnvelopes returns the total count of envelopes committed to ClickHouse.
func (c *RegionalBatchConsumer) ConsumedEnvelopes() uint64 {
	return c.consumedEnvelopes.Load()
}

// ConsumedEvents returns the total count of inner telemetry events committed to ClickHouse.
func (c *RegionalBatchConsumer) ConsumedEvents() uint64 {
	return c.consumedEvents.Load()
}

// Close stops the consumer loop and drains subscription state cleanly.
func (c *RegionalBatchConsumer) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		c.wg.Wait()
		if c.sub != nil {
			err = c.sub.Drain()
		}
	})
	return err
}

func (c *RegionalBatchConsumer) loop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		msgs, err := c.sub.Fetch(c.maxBatchSize, nats.MaxWait(c.flushInterval))
		if err != nil {
			if errors.Is(err, nats.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
				continue
			}
		}
		if len(msgs) == 0 {
			continue
		}
		c.processFetchedBatch(ctx, msgs)
	}
}

func (c *RegionalBatchConsumer) processFetchedBatch(ctx context.Context, msgs []*nats.Msg) {
	rows := make([]clickhouse.EnvelopeRow, 0, len(msgs))
	validMsgs := make([]*nats.Msg, 0, len(msgs))
	var batchEvents uint64
	var spanCtx context.Context = ctx

	for _, m := range msgs {
		var env sovereignv1.EncryptedRegionalEnvelope
		if err := proto.Unmarshal(m.Data, &env); err != nil {
			_ = m.Term()
			continue
		}
		if env.GetRegion() != c.region {
			// Hard regional boundary rejection inside consumer
			_ = m.Term()
			continue
		}

		// Extract W3C traceparent propagated through NATS headers
		var traceID string
		if c.tracing != nil && len(m.Header) > 0 {
			carrier := make(map[string]string, len(m.Header))
			for k, vals := range m.Header {
				if len(vals) > 0 {
					carrier[strings.ToLower(k)] = vals[0]
				}
			}
			msgCtx := c.tracing.ExtractHeaders(ctx, carrier)
			traceID = observability.TraceIDFromContext(msgCtx)
			if traceID != "" {
				spanCtx = msgCtx
			}
		}

		className := strings.TrimPrefix(env.GetClassification().String(), "DATA_CLASSIFICATION_")
		now := time.Now().UTC()

		rows = append(rows, clickhouse.EnvelopeRow{
			EnvelopeID:      env.GetEnvelopeId(),
			Region:          env.GetRegion(),
			TenantID:        env.GetTenantId(),
			DEKKeyID:        env.GetDekKeyId(),
			KeyEpoch:        env.GetKeyEpoch(),
			Classification:  className,
			FirstSeqNo:      env.GetFirstSeqNo(),
			LastSeqNo:       env.GetLastSeqNo(),
			EventCount:      env.GetEventCount(),
			CiphertextBytes: uint32(len(env.GetCiphertext())),
			WrappedDEK:      env.GetWrappedDek(),
			Ciphertext:      env.GetCiphertext(),
			GatewayID:       env.GetGatewayId(),
			TraceID:         traceID,
			SealedAt:        time.Unix(0, env.GetSealedAtUnixNs()).UTC(),
			IngestedAt:      now,
		})
		validMsgs = append(validMsgs, m)
		batchEvents += uint64(env.GetEventCount())
	}

	if len(rows) == 0 {
		return
	}

	var span trace.Span
	if c.tracing != nil {
		spanCtx, span = c.tracing.Tracer.Start(spanCtx, "clickhouse.batch_insert",
			trace.WithSpanKind(trace.SpanKindConsumer),
			trace.WithAttributes(
				attribute.String("sovereign.region", c.region),
				attribute.Int("sovereign.batch_envelopes", len(rows)),
			),
		)
		defer span.End()
	}

	if err := c.store.InsertEnvelopeBatch(spanCtx, rows); err != nil {
		for _, m := range validMsgs {
			_ = m.Nak()
		}
		return
	}

	for _, m := range validMsgs {
		_ = m.AckSync()
	}
	c.consumedEnvelopes.Add(uint64(len(rows)))
	c.consumedEvents.Add(batchEvents)
}
