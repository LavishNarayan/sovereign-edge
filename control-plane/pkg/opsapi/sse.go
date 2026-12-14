package opsapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultSSEBufferCap       = 64
	defaultSSEHistoryRingSize = 256
	defaultSSEHeartbeat       = 10 * time.Second
)

type sseFrame struct {
	ID        uint64
	EventType SSEEventType
	JSONBytes []byte
}

// EventHub manages concurrent Server-Sent Events (SSE) subscribers with Last-Event-ID replay,
// non-blocking fanout, periodic heartbeats, and deterministic leak-free shutdown.
type EventHub struct {
	heartbeatInterval time.Duration

	mu          sync.RWMutex
	nextEventID uint64
	nextSubID   uint64
	subscribers map[uint64]chan sseFrame
	history     []sseFrame
	closed      bool

	activeClients atomic.Int64
	shutdownCh    chan struct{}
	closeOnce     sync.Once
}

// NewEventHub constructs a concurrency-safe SSE broadcast hub.
func NewEventHub(heartbeatInterval time.Duration) *EventHub {
	if heartbeatInterval <= 0 {
		heartbeatInterval = defaultSSEHeartbeat
	}
	return &EventHub{
		heartbeatInterval: heartbeatInterval,
		subscribers:       make(map[uint64]chan sseFrame),
		history:           make([]sseFrame, 0, defaultSSEHistoryRingSize),
		shutdownCh:        make(chan struct{}),
	}
}

// ActiveClients returns the current number of connected SSE HTTP streams.
func (h *EventHub) ActiveClients() int64 {
	return h.activeClients.Load()
}

// Publish serializes payload once, assigns a monotonic event ID, records it in the replay ring,
// and fans it out without blocking slow clients.
func (h *EventHub) Publish(eventType SSEEventType, payload any) uint64 {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0
	}
	h.nextEventID++
	id := h.nextEventID
	frame := sseFrame{
		ID:        id,
		EventType: eventType,
		JSONBytes: raw,
	}
	if len(h.history) >= defaultSSEHistoryRingSize {
		copy(h.history, h.history[1:])
		h.history[len(h.history)-1] = frame
	} else {
		h.history = append(h.history, frame)
	}
	for _, ch := range h.subscribers {
		select {
		case ch <- frame:
		default:
			// Drop oldest queued frame for slow consumer and push latest state
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- frame:
			default:
			}
		}
	}
	h.mu.Unlock()
	return id
}

// Close terminates all active SSE streams cleanly so HTTP handlers exit immediately.
func (h *EventHub) Close() {
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		for id := range h.subscribers {
			delete(h.subscribers, id)
		}
		h.mu.Unlock()
		close(h.shutdownCh)
	})
}

func (h *EventHub) subscribe(lastEventID uint64) (subID uint64, ch chan sseFrame, replay []sseFrame, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, nil, nil, false
	}
	h.nextSubID++
	subID = h.nextSubID
	ch = make(chan sseFrame, defaultSSEBufferCap)
	h.subscribers[subID] = ch

	if lastEventID > 0 {
		for _, f := range h.history {
			if f.ID > lastEventID {
				replay = append(replay, f)
			}
		}
	}
	return subID, ch, replay, true
}

func (h *EventHub) unsubscribe(subID uint64) {
	h.mu.Lock()
	delete(h.subscribers, subID)
	h.mu.Unlock()
}

// ServeStream upgrades an HTTP GET request into a long-lived W3C Server-Sent Events stream.
func (h *EventHub) ServeStream(w http.ResponseWriter, r *http.Request, initialTopologyFn func() any) {
	rc := http.NewResponseController(w)
	// Clear write deadline so server-level WriteTimeout never terminates long-lived SSE streams
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	var lastID uint64
	if rawLast := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawLast != "" {
		lastID, _ = strconv.ParseUint(rawLast, 10, 64)
	} else if qLast := strings.TrimSpace(r.URL.Query().Get("last_event_id")); qLast != "" {
		lastID, _ = strconv.ParseUint(qLast, 10, 64)
	}

	subID, ch, replay, ok := h.subscribe(lastID)
	if !ok {
		http.Error(w, "SSE hub closed", http.StatusServiceUnavailable)
		return
	}
	h.activeClients.Add(1)
	defer func() {
		h.unsubscribe(subID)
		h.activeClients.Add(-1)
	}()

	// Write initial stream retry directive + flush headers immediately
	if _, err := fmt.Fprintf(w, "retry: 2000\n: connected %d\n\n", time.Now().UTC().UnixMilli()); err != nil {
		return
	}
	if err := flushSSE(rc, w); err != nil {
		return
	}

	// Replay missed events if client reconnected with Last-Event-ID, otherwise push fresh topology snapshot
	if len(replay) > 0 {
		for _, f := range replay {
			if err := writeSSEFrame(w, rc, f); err != nil {
				return
			}
		}
	} else if initialTopologyFn != nil {
		if initPayload := initialTopologyFn(); initPayload != nil {
			if raw, err := json.Marshal(initPayload); err == nil {
				if err := writeSSEFrame(w, rc, sseFrame{
					ID:        lastID,
					EventType: SSETopologyUpdate,
					JSONBytes: raw,
				}); err != nil {
					return
				}
			}
		}
	}

	ticker := time.NewTicker(h.heartbeatInterval)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.shutdownCh:
			return
		case frame := <-ch:
			if err := writeSSEFrame(w, rc, frame); err != nil {
				return
			}
		case t := <-ticker.C:
			if _, err := fmt.Fprintf(w, ": ping %d\n\n", t.UTC().UnixMilli()); err != nil {
				return
			}
			if err := flushSSE(rc, w); err != nil {
				return
			}
		}
	}
}

func writeSSEFrame(w http.ResponseWriter, rc *http.ResponseController, f sseFrame) error {
	if f.ID > 0 {
		if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", f.ID, f.EventType, f.JSONBytes); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", f.EventType, f.JSONBytes); err != nil {
			return err
		}
	}
	return flushSSE(rc, w)
}

func flushSSE(rc *http.ResponseController, w http.ResponseWriter) error {
	if err := rc.Flush(); err == nil {
		return nil
	}
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	return nil
}
