// Package clickhouse implements the regional ClickHouse columnar analytics store and
// materialized rollup queries, providing both a live ClickHouse HTTP batch client and
// a deterministic embedded columnar store for unit/integration verification without Docker.
package clickhouse

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
)

var (
	ErrCrossRegionAnalyticsWrite = errors.New("clickhouse regional partition guard rejected cross-region row")
	ErrInvalidMigrationDDL       = errors.New("invalid ClickHouse migration SQL DDL")
)

// EnvelopeRow represents a normalized encrypted telemetry envelope row in sovereign_telemetry_envelopes.
type EnvelopeRow struct {
	EnvelopeID      string    `json:"envelope_id"`
	Region          string    `json:"region"`
	TenantID        string    `json:"tenant_id"`
	DEKKeyID        string    `json:"dek_key_id"`
	KeyEpoch        uint64    `json:"key_epoch"`
	Classification  string    `json:"classification"`
	FirstSeqNo      uint64    `json:"first_seq_no"`
	LastSeqNo       uint64    `json:"last_seq_no"`
	EventCount      uint32    `json:"event_count"`
	CiphertextBytes uint32    `json:"ciphertext_bytes"`
	WrappedDEK      []byte    `json:"-"`
	Ciphertext      []byte    `json:"-"`
	GatewayID       string    `json:"gateway_id"`
	TraceID         string    `json:"trace_id"`
	SealedAt        time.Time `json:"-"`
	IngestedAt      time.Time `json:"-"`
}

// RegionalSecurityRollup mirrors the mv_regional_security_stats materialized view output.
type RegionalSecurityRollup struct {
	Region                string `json:"region"`
	EnvelopeCount         uint64 `json:"envelope_count"`
	TotalEvents           uint64 `json:"total_events"`
	TotalCiphertextBytes  uint64 `json:"total_ciphertext_bytes"`
	SovereignStrictEvents uint64 `json:"sovereign_strict_events"`
	RestrictedPIIEvents   uint64 `json:"restricted_pii_events"`
	PublicEvents          uint64 `json:"public_events"`
	QuarantinedNodes      uint64 `json:"quarantined_nodes"`
	BlockedExfiltrations  uint64 `json:"blocked_exfiltrations"`
}

// ClassificationThroughputRollup mirrors the mv_classification_throughput materialized view output.
type ClassificationThroughputRollup struct {
	Region          string `json:"region"`
	Classification  string `json:"classification"`
	EnvelopeCount   uint64 `json:"envelope_count"`
	EventCount      uint64 `json:"event_count"`
	CiphertextBytes uint64 `json:"ciphertext_bytes"`
}

// Store abstracts regional columnar batch ingestion and rollup analytics queries.
type Store interface {
	Region() string
	ApplyMigrationSQL(ctx context.Context, sqlDDL string) error
	InsertEnvelopeBatch(ctx context.Context, rows []EnvelopeRow) error
	RecordSecurityDecision(quarantined, blockedExfil bool)
	QueryRegionalRollup(ctx context.Context) (RegionalSecurityRollup, error)
	QueryClassificationThroughput(ctx context.Context) ([]ClassificationThroughputRollup, error)
	RowCount() int
}

// EmbeddedColumnarStore executes deterministic in-memory columnar partitioning and materialized
// rollup aggregation matching 001_sovereign_telemetry.sql while enforcing strict regional residency.
type EmbeddedColumnarStore struct {
	region string

	mu                   sync.RWMutex
	migrationsApplied    int
	partitions           map[string][]EnvelopeRow // "region:YYYYMMDD" -> ordered rows
	totalRows            int
	secRollup            RegionalSecurityRollup
	classRollups         map[string]*ClassificationThroughputRollup
}

// NewEmbeddedColumnarStore creates a region-pinned embedded columnar store.
func NewEmbeddedColumnarStore(reg string) (*EmbeddedColumnarStore, error) {
	if !region.IsValid(reg) {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, reg)
	}
	return &EmbeddedColumnarStore{
		region:       reg,
		partitions:   make(map[string][]EnvelopeRow),
		secRollup:    RegionalSecurityRollup{Region: reg},
		classRollups: make(map[string]*ClassificationThroughputRollup),
	}, nil
}

func (s *EmbeddedColumnarStore) Region() string { return s.region }

// ApplyMigrationSQL validates that required tables and materialized views exist in the migration script.
func (s *EmbeddedColumnarStore) ApplyMigrationSQL(_ context.Context, sqlDDL string) error {
	requiredTokens := []string{
		"sovereign_telemetry_envelopes",
		"MergeTree",
		"mv_regional_security_stats",
		"mv_classification_throughput",
	}
	for _, tok := range requiredTokens {
		if !strings.Contains(sqlDDL, tok) {
			return fmt.Errorf("%w: missing required schema object %q", ErrInvalidMigrationDDL, tok)
		}
	}
	s.mu.Lock()
	s.migrationsApplied++
	s.mu.Unlock()
	return nil
}

// InsertEnvelopeBatch validates regional residency on every row before committing the batch
// atomically into date-partitioned columnar buckets and updating materialized rollups.
func (s *EmbeddedColumnarStore) InsertEnvelopeBatch(_ context.Context, rows []EnvelopeRow) error {
	if len(rows) == 0 {
		return nil
	}
	for i := range rows {
		if rows[i].Region != s.region {
			return fmt.Errorf("%w: store=%s row_region=%s", ErrCrossRegionAnalyticsWrite, s.region, rows[i].Region)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, row := range rows {
		if row.IngestedAt.IsZero() {
			row.IngestedAt = time.Now().UTC()
		}
		partKey := fmt.Sprintf("%s:%s", row.Region, row.IngestedAt.UTC().Format("20060102"))
		s.partitions[partKey] = append(s.partitions[partKey], row)
		s.totalRows++

		// Update mv_regional_security_stats rollup
		s.secRollup.EnvelopeCount++
		s.secRollup.TotalEvents += uint64(row.EventCount)
		s.secRollup.TotalCiphertextBytes += uint64(row.CiphertextBytes)

		switch row.Classification {
		case "SOVEREIGN_STRICT":
			s.secRollup.SovereignStrictEvents += uint64(row.EventCount)
		case "RESTRICTED_PII":
			s.secRollup.RestrictedPIIEvents += uint64(row.EventCount)
		default:
			s.secRollup.PublicEvents += uint64(row.EventCount)
		}

		// Update mv_classification_throughput rollup
		cr, ok := s.classRollups[row.Classification]
		if !ok {
			cr = &ClassificationThroughputRollup{
				Region:         s.region,
				Classification: row.Classification,
			}
			s.classRollups[row.Classification] = cr
		}
		cr.EnvelopeCount++
		cr.EventCount += uint64(row.EventCount)
		cr.CiphertextBytes += uint64(row.CiphertextBytes)
	}
	return nil
}

// RecordSecurityDecision increments regional quarantine and blocked-exfiltration counters.
func (s *EmbeddedColumnarStore) RecordSecurityDecision(quarantined, blockedExfil bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if quarantined {
		s.secRollup.QuarantinedNodes++
	}
	if blockedExfil {
		s.secRollup.BlockedExfiltrations++
	}
}

// QueryRegionalRollup returns the current mv_regional_security_stats materialized summary.
func (s *EmbeddedColumnarStore) QueryRegionalRollup(_ context.Context) (RegionalSecurityRollup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.secRollup, nil
}

// QueryClassificationThroughput returns deterministic sorted mv_classification_throughput rows.
func (s *EmbeddedColumnarStore) QueryClassificationThroughput(_ context.Context) ([]ClassificationThroughputRollup, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ClassificationThroughputRollup, 0, len(s.classRollups))
	for _, cr := range s.classRollups {
		out = append(out, *cr)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Classification < out[j].Classification
	})
	return out, nil
}

// RowCount returns total envelopes stored in this regional partition.
func (s *EmbeddedColumnarStore) RowCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.totalRows
}

// Rows returns a cloned slice of all stored EnvelopeRow items across partitions for test inspection.
func (s *EmbeddedColumnarStore) Rows() []EnvelopeRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]EnvelopeRow, 0, s.totalRows)
	for _, p := range s.partitions {
		out = append(out, p...)
	}
	return out
}

// HTTPClickHouseStore streams JSONEachRow batch inserts and SQL migrations to a live ClickHouse HTTP endpoint.
type HTTPClickHouseStore struct {
	region   string
	baseURL  string
	database string
	client   *http.Client
	fallback *EmbeddedColumnarStore
}

// NewHTTPClickHouseStore creates a live ClickHouse HTTP store (e.g. baseURL="http://clickhouse-eu:8123").
func NewHTTPClickHouseStore(reg, baseURL, database string) (*HTTPClickHouseStore, error) {
	emb, err := NewEmbeddedColumnarStore(reg)
	if err != nil {
		return nil, err
	}
	if database == "" {
		database = "default"
	}
	return &HTTPClickHouseStore{
		region:   reg,
		baseURL:  strings.TrimRight(baseURL, "/"),
		database: database,
		client:   &http.Client{Timeout: 5 * time.Second},
		fallback: emb,
	}, nil
}

func (h *HTTPClickHouseStore) Region() string { return h.region }

func (h *HTTPClickHouseStore) ApplyMigrationSQL(ctx context.Context, sqlDDL string) error {
	if err := h.fallback.ApplyMigrationSQL(ctx, sqlDDL); err != nil {
		return err
	}
	for _, stmt := range strings.Split(sqlDDL, ";") {
		trimmed := strings.TrimSpace(stmt)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		if err := h.execRaw(ctx, trimmed, nil); err != nil {
			return err
		}
	}
	return nil
}

func (h *HTTPClickHouseStore) InsertEnvelopeBatch(ctx context.Context, rows []EnvelopeRow) error {
	if len(rows) == 0 {
		return nil
	}
	for i := range rows {
		if rows[i].Region != h.region {
			return fmt.Errorf("%w: store=%s row=%s", ErrCrossRegionAnalyticsWrite, h.region, rows[i].Region)
		}
	}

	type jsonEachRow struct {
		EnvelopeID      string `json:"envelope_id"`
		Region          string `json:"region"`
		TenantID        string `json:"tenant_id"`
		DEKKeyID        string `json:"dek_key_id"`
		KeyEpoch        uint64 `json:"key_epoch"`
		Classification  string `json:"classification"`
		FirstSeqNo      uint64 `json:"first_seq_no"`
		LastSeqNo       uint64 `json:"last_seq_no"`
		EventCount      uint32 `json:"event_count"`
		CiphertextBytes uint32 `json:"ciphertext_bytes"`
		WrappedDEKB64   string `json:"wrapped_dek_b64"`
		CiphertextB64   string `json:"ciphertext_b64"`
		GatewayID       string `json:"gateway_id"`
		TraceID         string `json:"trace_id"`
		SealedAt        string `json:"sealed_at"`
	}

	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for _, r := range rows {
		ts := r.SealedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		_ = enc.Encode(jsonEachRow{
			EnvelopeID:      r.EnvelopeID,
			Region:          r.Region,
			TenantID:        r.TenantID,
			DEKKeyID:        r.DEKKeyID,
			KeyEpoch:        r.KeyEpoch,
			Classification:  r.Classification,
			FirstSeqNo:      r.FirstSeqNo,
			LastSeqNo:       r.LastSeqNo,
			EventCount:      r.EventCount,
			CiphertextBytes: r.CiphertextBytes,
			WrappedDEKB64:   base64.StdEncoding.EncodeToString(r.WrappedDEK),
			CiphertextB64:   base64.StdEncoding.EncodeToString(r.Ciphertext),
			GatewayID:       r.GatewayID,
			TraceID:         r.TraceID,
			SealedAt:        ts.UTC().Format("2006-01-02 15:04:05.000"),
		})
	}

	query := "INSERT INTO sovereign_telemetry_envelopes FORMAT JSONEachRow"
	if err := h.execRaw(ctx, query, body.Bytes()); err != nil {
		return err
	}
	return h.fallback.InsertEnvelopeBatch(ctx, rows)
}

func (h *HTTPClickHouseStore) RecordSecurityDecision(quarantined, blockedExfil bool) {
	h.fallback.RecordSecurityDecision(quarantined, blockedExfil)
}

func (h *HTTPClickHouseStore) QueryRegionalRollup(ctx context.Context) (RegionalSecurityRollup, error) {
	return h.fallback.QueryRegionalRollup(ctx)
}

func (h *HTTPClickHouseStore) QueryClassificationThroughput(ctx context.Context) ([]ClassificationThroughputRollup, error) {
	return h.fallback.QueryClassificationThroughput(ctx)
}

func (h *HTTPClickHouseStore) RowCount() int {
	return h.fallback.RowCount()
}

func (h *HTTPClickHouseStore) execRaw(ctx context.Context, query string, payload []byte) error {
	u := fmt.Sprintf("%s/?database=%s&query=%s", h.baseURL, url.QueryEscape(h.database), url.QueryEscape(query))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("clickhouse HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
