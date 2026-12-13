package ingest

import (
	"sync"
	"time"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"golang.org/x/time/rate"
)

// RateLimitConfig configures per-node token-bucket rate limits and AIMD pacing recommendations.
type RateLimitConfig struct {
	EventsPerSec  float64
	BurstEvents   int
	BytesPerSec   float64
	BurstBytes    int
	BaseBatchSize uint32
	MinBatchSize  uint32
}

func (c RateLimitConfig) withDefaults() RateLimitConfig {
	if c.EventsPerSec <= 0 {
		c.EventsPerSec = 25_000
	}
	if c.BurstEvents <= 0 {
		c.BurstEvents = 5_000
	}
	if c.BytesPerSec <= 0 {
		c.BytesPerSec = 32 * 1024 * 1024 // 32 MiB/s per node
	}
	if c.BurstBytes <= 0 {
		c.BurstBytes = 8 * 1024 * 1024
	}
	if c.BaseBatchSize == 0 {
		c.BaseBatchSize = 256
	}
	if c.MinBatchSize == 0 {
		c.MinBatchSize = 16
	}
	return c
}

// RateDecision captures both admission and adaptive AIMD pacing signals for TelemetryAck.
type RateDecision struct {
	Allowed                    bool
	Backpressure               sovereignv1.BackpressureLevel
	RecommendedBatchSize       uint32
	RecommendedFlushIntervalMs uint32
}

type nodeBucket struct {
	eventLim *rate.Limiter
	byteLim  *rate.Limiter
}

// NodeRateLimiter enforces per-node event and byte token-bucket limits and computes backpressure feedback.
type NodeRateLimiter struct {
	cfg     RateLimitConfig
	mu      sync.Mutex
	buckets map[string]*nodeBucket
}

// NewNodeRateLimiter constructs a per-node token-bucket rate limiter.
func NewNodeRateLimiter(cfg RateLimitConfig) *NodeRateLimiter {
	return &NodeRateLimiter{
		cfg:     cfg.withDefaults(),
		buckets: make(map[string]*nodeBucket),
	}
}

// Evaluate consumes eventCount and byteCount tokens for nodeID if available and returns AIMD pacing directives.
func (l *NodeRateLimiter) Evaluate(nodeID string, eventCount, byteCount int, now time.Time) RateDecision {
	if eventCount <= 0 {
		eventCount = 1
	}
	if byteCount <= 0 {
		byteCount = 1
	}
	if now.IsZero() {
		now = time.Now()
	}

	b := l.getOrCreateBucket(nodeID)

	// Check token availability before consuming so partial consumption doesn't occur on rejection
	evTokens := b.eventLim.TokensAt(now)
	byTokens := b.byteLim.TokensAt(now)

	if float64(eventCount) > evTokens || float64(byteCount) > byTokens {
		return RateDecision{
			Allowed:                    false,
			Backpressure:               sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_SHED,
			RecommendedBatchSize:       l.cfg.MinBatchSize,
			RecommendedFlushIntervalMs: 500,
		}
	}

	_ = b.eventLim.AllowN(now, eventCount)
	_ = b.byteLim.AllowN(now, byteCount)

	remEvRatio := b.eventLim.TokensAt(now) / float64(l.cfg.BurstEvents)
	remByRatio := b.byteLim.TokensAt(now) / float64(l.cfg.BurstBytes)
	minRatio := remEvRatio
	if remByRatio < minRatio {
		minRatio = remByRatio
	}

	switch {
	case minRatio <= 0.25:
		rec := l.cfg.BaseBatchSize / 4
		if rec < l.cfg.MinBatchSize {
			rec = l.cfg.MinBatchSize
		}
		return RateDecision{
			Allowed:                    true,
			Backpressure:               sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_CONGESTED,
			RecommendedBatchSize:       rec,
			RecommendedFlushIntervalMs: 150,
		}
	case minRatio <= 0.60:
		rec := l.cfg.BaseBatchSize / 2
		if rec < l.cfg.MinBatchSize {
			rec = l.cfg.MinBatchSize
		}
		return RateDecision{
			Allowed:                    true,
			Backpressure:               sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_ELEVATED,
			RecommendedBatchSize:       rec,
			RecommendedFlushIntervalMs: 50,
		}
	default:
		return RateDecision{
			Allowed:                    true,
			Backpressure:               sovereignv1.BackpressureLevel_BACKPRESSURE_LEVEL_NORMAL,
			RecommendedBatchSize:       l.cfg.BaseBatchSize,
			RecommendedFlushIntervalMs: 10,
		}
	}
}

func (l *NodeRateLimiter) getOrCreateBucket(nodeID string) *nodeBucket {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.buckets[nodeID]; ok {
		return b
	}
	b := &nodeBucket{
		eventLim: rate.NewLimiter(rate.Limit(l.cfg.EventsPerSec), l.cfg.BurstEvents),
		byteLim:  rate.NewLimiter(rate.Limit(l.cfg.BytesPerSec), l.cfg.BurstBytes),
	}
	l.buckets[nodeID] = b
	return b
}
