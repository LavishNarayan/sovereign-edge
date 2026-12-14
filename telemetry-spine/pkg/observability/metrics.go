// Package observability provides Prometheus operational metrics (/metrics) and OpenTelemetry
// W3C traceparent distributed tracing across Edge -> Gateway -> Control Plane -> NATS -> ClickHouse -> Audit Ledger.
package observability

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics encapsulates an isolated Prometheus registry and the six canonical Sovereign Edge operational telemetry series.
type Metrics struct {
	Registry                  *prometheus.Registry
	PolicyEvalDurationSeconds prometheus.Histogram
	TelemetryEventsIngested   *prometheus.CounterVec
	ExfiltrationBlocked       *prometheus.CounterVec
	RevocationConvergenceMs   prometheus.Histogram
	MerkleTreeSize            prometheus.Gauge
	QuarantinedNodesTotal     *prometheus.CounterVec
}

// NewMetrics creates and registers all Sovereign Edge Prometheus metrics in a dedicated Registry.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		Registry: reg,
		PolicyEvalDurationSeconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "sovereign_policy_eval_duration_seconds",
			Help:    "Latency distribution of deterministic sovereign geo-fence policy evaluations in seconds.",
			Buckets: []float64{1e-7, 5e-7, 1e-6, 5e-6, 1e-5, 5e-5, 1e-4, 5e-4, 1e-3, 5e-3},
		}),
		TelemetryEventsIngested: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sovereign_telemetry_events_ingested_total",
			Help: "Total regional telemetry events accepted, KMS-sealed, and forwarded to the spine.",
		}, []string{"region", "classification"}),
		ExfiltrationBlocked: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sovereign_exfiltration_blocked_total",
			Help: "Total unauthorized cross-border exfiltration, bomb, or geo-spoofing attempts blocked.",
		}, []string{"region", "reason"}),
		RevocationConvergenceMs: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "sovereign_revocation_convergence_ms",
			Help:    "Observed certificate revocation convergence and stream severance latency in milliseconds.",
			Buckets: []float64{0.5, 1, 2.5, 5, 10, 25, 50, 100, 175, 250, 500},
		}),
		MerkleTreeSize: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sovereign_merkle_tree_size",
			Help: "Current number of committed leaves in the RFC 6962 SHA-256 Merkle Transparency Audit Ledger.",
		}),
		QuarantinedNodesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sovereign_quarantined_nodes_total",
			Help: "Cumulative edge nodes transitioned to QUARANTINED state per sovereign region.",
		}, []string{"region"}),
	}

	reg.MustRegister(
		m.PolicyEvalDurationSeconds,
		m.TelemetryEventsIngested,
		m.ExfiltrationBlocked,
		m.RevocationConvergenceMs,
		m.MerkleTreeSize,
		m.QuarantinedNodesTotal,
	)

	return m
}

// Handler returns an http.Handler serving standard Prometheus text exposition format on /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{
		EnableOpenMetrics: false,
	})
}
