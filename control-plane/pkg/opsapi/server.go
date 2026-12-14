package opsapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
)

// ServerConfig configures the Control Plane Operations REST, SSE, and War-Room Console HTTP server.
type ServerConfig struct {
	ListenAddr string                // e.g., "127.0.0.1:8080" or "127.0.0.1:0"
	Stack      *LiveMultiRegionStack // Required live backend stack
	StaticDir  string                // Optional path to built web/dist directory
}

// Server serves the /api/v1/* REST & SSE endpoints and optionally hosts the compiled War-Room Console SPA.
type Server struct {
	stack     *LiveMultiRegionStack
	staticDir string
	httpSrv   *http.Server
	ln        net.Listener

	chaosMu   sync.Mutex
	closeOnce sync.Once
}

// NewServer constructs and starts the Control Plane Ops HTTP/SSE listener.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Stack == nil {
		return nil, errors.New("opsapi.Server requires a non-nil LiveMultiRegionStack")
	}
	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen opsapi HTTP %s: %w", addr, err)
	}

	s := &Server{
		stack:     cfg.Stack,
		staticDir: cfg.StaticDir,
		ln:        ln,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/api/v1/topology", s.handleTopology)
	mux.HandleFunc("/api/v1/metrics/snapshot", s.handleMetricsSnapshot)
	mux.HandleFunc("/api/v1/audit/sth", s.handleAuditSTH)
	mux.HandleFunc("/api/v1/audit/proof", s.handleAuditProof)
	mux.HandleFunc("/api/v1/events/stream", s.handleEventsStream)
	mux.HandleFunc("/api/v1/chaos/exfiltrate", s.handleChaosExfiltrate)
	mux.HandleFunc("/api/v1/chaos/revoke-storm", s.handleChaosRevokeStorm)
	mux.HandleFunc("/api/v1/chaos/partition", s.handleChaosPartition)
	mux.HandleFunc("/api/v1/chaos/tamper-audit", s.handleChaosTamperAudit)
	mux.HandleFunc("/", s.handleSPAOrNotFound)

	s.httpSrv = &http.Server{
		Handler:           withCORS(mux),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second, // Cleared per-connection on SSE via http.NewResponseController!
	}

	go func() {
		_ = s.httpSrv.Serve(ln)
	}()

	return s, nil
}

// Addr returns the bound TCP address (e.g. "127.0.0.1:8080").
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// URL returns the full base HTTP URL (e.g. "http://127.0.0.1:8080").
func (s *Server) URL() string {
	return "http://" + s.ln.Addr().String()
}

// Close closes active SSE connections and shuts down the HTTP server cleanly.
func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		if s.stack != nil && s.stack.EventHub() != nil {
			s.stack.EventHub().Close()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		closeErr = s.httpSrv.Shutdown(ctx)
		_ = s.ln.Close()
	})
	return closeErr
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "alive",
		"service":        "sovereign-ops-console",
		"sse_clients":    s.stack.EventHub().ActiveClients(),
		"static_enabled": s.staticDir != "",
	})
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.stack.TopologySnapshot())
}

func (s *Server) handleMetricsSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.stack.MetricsSnapshot())
}

func (s *Server) handleAuditSTH(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	limit := 40
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		if parsed, err := strconv.Atoi(rawLim); err == nil && parsed > 0 && parsed <= 200 {
			limit = parsed
		}
	}
	resp, err := s.stack.AuditSTHSnapshot(limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuditProof(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	rawIdx := strings.TrimSpace(r.URL.Query().Get("index"))
	if rawIdx == "" {
		writeJSONError(w, http.StatusBadRequest, "missing required query parameter 'index'")
		return
	}
	idx, err := strconv.ParseUint(rawIdx, 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid non-negative integer 'index'")
		return
	}
	var treeSize uint64
	if rawSz := strings.TrimSpace(r.URL.Query().Get("tree_size")); rawSz != "" {
		parsedSz, szErr := strconv.ParseUint(rawSz, 10, 64)
		if szErr != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid 'tree_size'")
			return
		}
		treeSize = parsedSz
	}

	proof, err := s.stack.AuditInclusionProof(idx, treeSize)
	if err != nil {
		if errors.Is(err, merkle.ErrInvalidTreeBounds) {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, proof)
}

func (s *Server) handleEventsStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.stack.EventHub().ServeStream(w, r, func() any {
		return s.stack.TopologySnapshot()
	})
}

func (s *Server) handleChaosExfiltrate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.chaosMu.Lock()
	defer s.chaosMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	res, err := s.stack.RunExfiltrationChaos(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleChaosRevokeStorm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		NodeCount int `json:"node_count"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	}

	s.chaosMu.Lock()
	defer s.chaosMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	res, err := s.stack.RunRevokeStormChaos(ctx, body.NodeCount)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleChaosPartition(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Region string `json:"region"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	}

	s.chaosMu.Lock()
	defer s.chaosMu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	res, err := s.stack.RunPartitionChaos(ctx, body.Region)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleChaosTamperAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		LeafIndex *uint64 `json:"leaf_index,omitempty"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	}

	s.chaosMu.Lock()
	defer s.chaosMu.Unlock()

	res, err := s.stack.RunAuditTamperChaos(body.LeafIndex)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSPAOrNotFound(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSONError(w, http.StatusNotFound, "unknown API endpoint: "+r.URL.Path)
		return
	}
	if s.staticDir == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"service": "sovereign-edge-ops-api",
			"message": "Static War-Room bundle directory not configured; API available under /api/v1/*",
		})
		return
	}

	cleanRel := strings.TrimPrefix(filepath.Clean(r.URL.Path), string(filepath.Separator))
	cleanRel = strings.TrimPrefix(cleanRel, "/")
	if cleanRel == "." || cleanRel == "" {
		cleanRel = "index.html"
	}

	absRoot, err := filepath.Abs(s.staticDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "invalid static root")
		return
	}
	candidate := filepath.Join(absRoot, cleanRel)
	// Prevent directory traversal outside staticDir
	if !strings.HasPrefix(candidate, absRoot) {
		writeJSONError(w, http.StatusForbidden, "forbidden path")
		return
	}

	if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
		http.ServeFile(w, r, candidate)
		return
	}

	// SPA fallback to index.html for client-side navigation
	indexFile := filepath.Join(absRoot, "index.html")
	if _, statErr := os.Stat(indexFile); statErr == nil {
		http.ServeFile(w, r, indexFile)
		return
	}
	writeJSONError(w, http.StatusNotFound, "web/dist/index.html not built yet; run 'npm run build' in web/")
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Last-Event-ID, Cache-Control")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"error": msg,
		"code":  code,
	})
}
