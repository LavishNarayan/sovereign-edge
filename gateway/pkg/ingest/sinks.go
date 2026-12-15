package ingest

import (
	"context"
	"sync"
	"time"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/observability"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

// EnvelopeSink receives RegionalKMS-encrypted telemetry envelopes (backed by MemoryEnvelopeSink in
// Phase 3 unit/integration runs and NATS JetStream + ClickHouse in Phase 5).
type EnvelopeSink interface {
	PublishEnvelope(ctx context.Context, env *sovereignv1.EncryptedRegionalEnvelope) error
}

// AuditSink records structured security decisions (backed by MemoryAuditSink in Phase 3 and the
// RFC 6962 Merkle Transparency Audit Ledger in Phase 5).
type AuditSink interface {
	RecordAudit(entry *sovereignv1.AuditEntry)
}

// MemoryEnvelopeSink is a thread-safe in-memory EnvelopeSink for deterministic tests.
type MemoryEnvelopeSink struct {
	mu        sync.RWMutex
	envelopes []*sovereignv1.EncryptedRegionalEnvelope
	notifyCh  chan struct{}
}

// NewMemoryEnvelopeSink constructs a thread-safe in-memory EnvelopeSink.
func NewMemoryEnvelopeSink() *MemoryEnvelopeSink {
	return &MemoryEnvelopeSink{
		notifyCh: make(chan struct{}, 1),
	}
}

// PublishEnvelope clones and appends an encrypted envelope.
func (m *MemoryEnvelopeSink) PublishEnvelope(_ context.Context, env *sovereignv1.EncryptedRegionalEnvelope) error {
	if env == nil {
		return nil
	}
	cloned := proto.Clone(env).(*sovereignv1.EncryptedRegionalEnvelope)
	m.mu.Lock()
	m.envelopes = append(m.envelopes, cloned)
	m.mu.Unlock()

	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
	return nil
}

// Envelopes returns cloned copies of all published encrypted envelopes.
func (m *MemoryEnvelopeSink) Envelopes() []*sovereignv1.EncryptedRegionalEnvelope {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*sovereignv1.EncryptedRegionalEnvelope, len(m.envelopes))
	for i, e := range m.envelopes {
		out[i] = proto.Clone(e).(*sovereignv1.EncryptedRegionalEnvelope)
	}
	return out
}

// Count returns the total number of published envelopes.
func (m *MemoryEnvelopeSink) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.envelopes)
}

// MemoryAuditSink is a thread-safe in-memory AuditSink for verifying security events in tests.
type MemoryAuditSink struct {
	mu      sync.RWMutex
	entries []*sovereignv1.AuditEntry
}

// NewMemoryAuditSink constructs an initialized MemoryAuditSink.
func NewMemoryAuditSink() *MemoryAuditSink {
	return &MemoryAuditSink{}
}

// RecordAudit clones and stores a security AuditEntry.
func (a *MemoryAuditSink) RecordAudit(entry *sovereignv1.AuditEntry) {
	if entry == nil {
		return
	}
	cloned := proto.Clone(entry).(*sovereignv1.AuditEntry)
	a.mu.Lock()
	a.entries = append(a.entries, cloned)
	a.mu.Unlock()
}

// Entries returns cloned copies of all recorded security audit entries.
func (a *MemoryAuditSink) Entries() []*sovereignv1.AuditEntry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]*sovereignv1.AuditEntry, len(a.entries))
	for i, e := range a.entries {
		out[i] = proto.Clone(e).(*sovereignv1.AuditEntry)
	}
	return out
}

// GRPCAuditSink forwards structured security AuditEntry records to the Control Plane's
// AuditLedgerService (RFC 6962 Merkle Transparency Log) over gRPC via a non-blocking bounded
// delivery queue (so audit I/O never stalls hot-path revocation severing), draining cleanly on Close.
type GRPCAuditSink struct {
	conn      *grpc.ClientConn
	client    sovereignv1.AuditLedgerServiceClient
	mirror    AuditSink
	queue     chan *sovereignv1.AuditEntry
	mu        sync.RWMutex
	closed    bool
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// NewGRPCAuditSink dials the Control Plane AuditLedgerService endpoint and starts the background drain worker.
func NewGRPCAuditSink(controlPlaneAddr string, tracing *observability.TracingProvider, mirror AuditSink, extraDialOpts ...grpc.DialOption) (*GRPCAuditSink, error) {
	opts := make([]grpc.DialOption, 0, len(extraDialOpts)+2)
	if len(extraDialOpts) == 0 {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		opts = append(opts, extraDialOpts...)
	}
	if tracing != nil {
		opts = append(opts, grpc.WithUnaryInterceptor(tracing.UnaryClientInterceptor()))
	}
	cc, err := grpc.NewClient(controlPlaneAddr, opts...)
	if err != nil {
		return nil, err
	}
	s := &GRPCAuditSink{
		conn:   cc,
		client: sovereignv1.NewAuditLedgerServiceClient(cc),
		mirror: mirror,
		queue:  make(chan *sovereignv1.AuditEntry, 1024),
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for entry := range s.queue {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = s.client.AppendAuditEntry(ctx, &sovereignv1.AppendAuditEntryRequest{
				Entry: entry,
			})
			cancel()
		}
	}()
	return s, nil
}

// RecordAudit mirrors locally (if configured) and enqueues entry for durable Merkle Audit Ledger append.
func (g *GRPCAuditSink) RecordAudit(entry *sovereignv1.AuditEntry) {
	if g == nil || entry == nil {
		return
	}
	if g.mirror != nil {
		g.mirror.RecordAudit(entry)
	}
	cloned := proto.Clone(entry).(*sovereignv1.AuditEntry)
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		return
	}
	select {
	case g.queue <- cloned:
	default:
		// Queue saturated under extreme storm; drop async forward rather than stalling enforcement plane
	}
}

// Close flushes queued audit entries, stops the background worker, and closes the gRPC connection.
func (g *GRPCAuditSink) Close() error {
	if g == nil {
		return nil
	}
	var closeErr error
	g.closeOnce.Do(func() {
		g.mu.Lock()
		g.closed = true
		close(g.queue)
		g.mu.Unlock()
		g.wg.Wait()
		if g.conn != nil {
			closeErr = g.conn.Close()
		}
	})
	return closeErr
}
