package revocation

import (
	"context"
	"io"
	"sort"
	"sync"
	"time"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/protobuf/proto"
)

// Hub coordinates monotonic revocation epochs, O(1) Bloom + exact lookups, and non-blocking
// fan-out to concurrent regional gateway gRPC stream subscribers.
type Hub struct {
	mu          sync.RWMutex
	latestEpoch uint64
	entries     []*sovereignv1.RevocationEntry
	bySerial    map[string]*sovereignv1.RevocationEntry
	bySPIFFE    map[string]*sovereignv1.RevocationEntry
	bloom       *BloomFilter
	nextSubID   uint64
	subs        map[uint64]*Subscription
	closed      bool
}

// Subscription represents a regional gateway cursor over the monotonic revocation log.
type Subscription struct {
	id          uint64
	hub         *Hub
	cursorEpoch uint64
	sentInitial bool
	wake        chan struct{}
}

// NewHub constructs an initialized Revocation Hub.
func NewHub() *Hub {
	return &Hub{
		bySerial: make(map[string]*sovereignv1.RevocationEntry),
		bySPIFFE: make(map[string]*sovereignv1.RevocationEntry),
		bloom:    NewBloomFilter(DefaultBloomBits, DefaultBloomHashes),
		subs:     make(map[uint64]*Subscription),
	}
}

// LatestEpoch returns the highest committed revocation epoch.
func (h *Hub) LatestEpoch() uint64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.latestEpoch
}

// ApplyEntries records newly committed Raft revocation entries and immediately wakes all gRPC stream subscribers.
func (h *Hub) ApplyEntries(newEntries []*sovereignv1.RevocationEntry) {
	if len(newEntries) == 0 {
		return
	}
	h.mu.Lock()
	for _, e := range newEntries {
		cloned := proto.Clone(e).(*sovereignv1.RevocationEntry)
		if cloned.Epoch > h.latestEpoch {
			h.latestEpoch = cloned.Epoch
		}
		h.entries = append(h.entries, cloned)
		if cloned.CertSerialHex != "" {
			h.bySerial[cloned.CertSerialHex] = cloned
			h.bloom.AddSerial(cloned.CertSerialHex)
		}
		if cloned.SpiffeId != "" {
			h.bySPIFFE[cloned.SpiffeId] = cloned
			h.bloom.AddSPIFFE(cloned.SpiffeId)
		}
	}
	h.broadcastWakeLocked()
	h.mu.Unlock()
}

// RestoreFromSnapshot atomically rebuilds the Hub index and Bloom filter after a Raft snapshot restore.
func (h *Hub) RestoreFromSnapshot(latestEpoch uint64, snapshotEntries []*sovereignv1.RevocationEntry) {
	h.mu.Lock()
	h.latestEpoch = latestEpoch
	h.entries = make([]*sovereignv1.RevocationEntry, 0, len(snapshotEntries))
	h.bySerial = make(map[string]*sovereignv1.RevocationEntry, len(snapshotEntries))
	h.bySPIFFE = make(map[string]*sovereignv1.RevocationEntry, len(snapshotEntries))

	// Auto-scale Bloom filter bit capacity if snapshot exceeds 1,000 entries (~16 bits/item)
	bitCount := DefaultBloomBits
	if needed := uint32(len(snapshotEntries) * 32); needed > bitCount {
		bitCount = needed
		if bitCount%8 != 0 {
			bitCount += 8 - (bitCount % 8)
		}
	}
	h.bloom = NewBloomFilter(bitCount, DefaultBloomHashes)

	for _, e := range snapshotEntries {
		cloned := proto.Clone(e).(*sovereignv1.RevocationEntry)
		if cloned.Epoch > h.latestEpoch {
			h.latestEpoch = cloned.Epoch
		}
		h.entries = append(h.entries, cloned)
		if cloned.CertSerialHex != "" {
			h.bySerial[cloned.CertSerialHex] = cloned
			h.bloom.AddSerial(cloned.CertSerialHex)
		}
		if cloned.SpiffeId != "" {
			h.bySPIFFE[cloned.SpiffeId] = cloned
			h.bloom.AddSPIFFE(cloned.SpiffeId)
		}
	}
	sort.Slice(h.entries, func(i, j int) bool {
		return h.entries[i].Epoch < h.entries[j].Epoch
	})
	h.broadcastWakeLocked()
	h.mu.Unlock()
}

// IsSerialRevoked performs a fast Bloom pre-check followed by an exact serial map check.
func (h *Hub) IsSerialRevoked(serialHex string) (bool, *sovereignv1.RevocationEntry) {
	if serialHex == "" {
		return false, nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.bloom.MightContainSerial(serialHex) {
		return false, nil
	}
	entry, ok := h.bySerial[serialHex]
	if !ok {
		return false, nil
	}
	return true, proto.Clone(entry).(*sovereignv1.RevocationEntry)
}

// IsSPIFFERevoked performs a fast Bloom pre-check followed by an exact SPIFFE ID map check.
func (h *Hub) IsSPIFFERevoked(spiffeID string) (bool, *sovereignv1.RevocationEntry) {
	if spiffeID == "" {
		return false, nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if !h.bloom.MightContainSPIFFE(spiffeID) {
		return false, nil
	}
	entry, ok := h.bySPIFFE[spiffeID]
	if !ok {
		return false, nil
	}
	return true, proto.Clone(entry).(*sovereignv1.RevocationEntry)
}

// Subscribe registers a live delta cursor starting strictly after fromEpoch.
// Always emits an initial synchronization delta immediately on first Next() call.
func (h *Hub) Subscribe(fromEpoch uint64) (*Subscription, func()) {
	h.mu.Lock()
	h.nextSubID++
	id := h.nextSubID
	sub := &Subscription{
		id:          id,
		hub:         h,
		cursorEpoch: fromEpoch,
		wake:        make(chan struct{}, 1),
	}
	if !h.closed {
		h.subs[id] = sub
		sub.wake <- struct{}{}
	}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		delete(h.subs, id)
		h.mu.Unlock()
	}
	return sub, cancel
}

// Close terminates all active subscriptions cleanly during node shutdown.
func (h *Hub) Close() {
	h.mu.Lock()
	h.closed = true
	h.broadcastWakeLocked()
	h.subs = make(map[uint64]*Subscription)
	h.mu.Unlock()
}

// Next blocks until either the initial synchronization frame or a new revocation epoch (> cursor) is ready.
func (s *Subscription) Next(ctx context.Context) (*sovereignv1.RevocationDelta, error) {
	for {
		if delta, ready, closed := s.tryCollectDelta(); closed {
			return nil, io.EOF
		} else if ready {
			return delta, nil
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.wake:
		}
	}
}

func (s *Subscription) tryCollectDelta() (*sovereignv1.RevocationDelta, bool, bool) {
	s.hub.mu.RLock()
	defer s.hub.mu.RUnlock()

	if s.hub.closed {
		return nil, false, true
	}

	if s.sentInitial && s.hub.latestEpoch <= s.cursorEpoch {
		return nil, false, false
	}

	// Binary search first entry with Epoch > s.cursorEpoch
	startIdx := sort.Search(len(s.hub.entries), func(i int) bool {
		return s.hub.entries[i].Epoch > s.cursorEpoch
	})

	var deltaEntries []*sovereignv1.RevocationEntry
	if startIdx < len(s.hub.entries) {
		deltaEntries = make([]*sovereignv1.RevocationEntry, 0, len(s.hub.entries)-startIdx)
		for _, e := range s.hub.entries[startIdx:] {
			deltaEntries = append(deltaEntries, proto.Clone(e).(*sovereignv1.RevocationEntry))
		}
	}

	latest := s.hub.latestEpoch
	bloomSnap := s.hub.bloom.ToProto()

	s.sentInitial = true
	if latest > s.cursorEpoch {
		s.cursorEpoch = latest
	}

	return &sovereignv1.RevocationDelta{
		LatestEpoch:       latest,
		Entries:           deltaEntries,
		BloomFilter:       bloomSnap,
		PublishedAtUnixMs: time.Now().UTC().UnixMilli(),
	}, true, false
}

func (h *Hub) broadcastWakeLocked() {
	for _, sub := range h.subs {
		select {
		case sub.wake <- struct{}{}:
		default:
		}
	}
}
