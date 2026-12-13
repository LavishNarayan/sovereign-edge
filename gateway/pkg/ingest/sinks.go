package ingest

import (
	"context"
	"sync"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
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
