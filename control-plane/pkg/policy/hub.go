package policy

import (
	"context"
	"io"
	"sync"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/protobuf/proto"
)

// Hub fans out signed PolicyBundle updates to concurrent regional gateway gRPC subscribers.
type Hub struct {
	mu        sync.RWMutex
	latest    *sovereignv1.PolicyBundle
	nextSubID uint64
	subs      map[uint64]*Subscription
	closed    bool
}

// Subscription tracks a gateway's known policy bundle version cursor.
type Subscription struct {
	id           uint64
	hub          *Hub
	knownVersion uint64
	wake         chan struct{}
}

// NewHub constructs an initialized PolicyBundle streaming hub.
func NewHub() *Hub {
	return &Hub{
		subs: make(map[uint64]*Subscription),
	}
}

// Publish stores a newly committed signed PolicyBundle (if strictly newer) and wakes all subscribers.
func (h *Hub) Publish(bundle *sovereignv1.PolicyBundle) {
	if bundle == nil {
		return
	}
	h.mu.Lock()
	if h.latest == nil || bundle.Version > h.latest.Version {
		h.latest = proto.Clone(bundle).(*sovereignv1.PolicyBundle)
		h.broadcastWakeLocked()
	}
	h.mu.Unlock()
}

// Latest returns a cloned copy of the latest published PolicyBundle, or nil if none published.
func (h *Hub) Latest() *sovereignv1.PolicyBundle {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.latest == nil {
		return nil
	}
	return proto.Clone(h.latest).(*sovereignv1.PolicyBundle)
}

// Subscribe creates a live subscription emitting any PolicyBundle with Version > knownVersion.
func (h *Hub) Subscribe(knownVersion uint64) (*Subscription, func()) {
	h.mu.Lock()
	h.nextSubID++
	id := h.nextSubID
	sub := &Subscription{
		id:           id,
		hub:          h,
		knownVersion: knownVersion,
		wake:         make(chan struct{}, 1),
	}
	if !h.closed {
		h.subs[id] = sub
		if h.latest != nil && h.latest.Version > knownVersion {
			sub.wake <- struct{}{}
		}
	}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		delete(h.subs, id)
		h.mu.Unlock()
	}
	return sub, cancel
}

// Close terminates all active policy bundle subscriptions during server shutdown.
func (h *Hub) Close() {
	h.mu.Lock()
	h.closed = true
	h.broadcastWakeLocked()
	h.subs = make(map[uint64]*Subscription)
	h.mu.Unlock()
}

// Next blocks until a PolicyBundle with Version > sub.knownVersion is available or ctx expires.
func (s *Subscription) Next(ctx context.Context) (*sovereignv1.PolicyBundle, error) {
	for {
		if b, ready, closed := s.tryNext(); closed {
			return nil, io.EOF
		} else if ready {
			return b, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.wake:
		}
	}
}

func (s *Subscription) tryNext() (*sovereignv1.PolicyBundle, bool, bool) {
	s.hub.mu.RLock()
	defer s.hub.mu.RUnlock()

	if s.hub.closed {
		return nil, false, true
	}
	if s.hub.latest == nil || s.hub.latest.Version <= s.knownVersion {
		return nil, false, false
	}
	cloned := proto.Clone(s.hub.latest).(*sovereignv1.PolicyBundle)
	s.knownVersion = cloned.Version
	return cloned, true, false
}

func (h *Hub) broadcastWakeLocked() {
	for _, sub := range h.subs {
		select {
		case sub.wake <- struct{}{}:
		default:
		}
	}
}
