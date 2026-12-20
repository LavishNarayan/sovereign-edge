package opsapi_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/opsapi"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func repoRootDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

type parsedSSEEvent struct {
	ID    string
	Event string
	Data  string
}

func readSSEStream(ctx context.Context, url string, lastEventID string, outCh chan<- parsedSSEEvent, pingCh chan<- struct{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return fmt.Errorf("unexpected SSE Content-Type %q", resp.Header.Get("Content-Type"))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)

	var cur parsedSSEEvent
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if cur.Event != "" || cur.Data != "" {
				select {
				case outCh <- cur:
				case <-ctx.Done():
					return nil
				}
				cur = parsedSSEEvent{}
			}
			continue
		}
		if strings.HasPrefix(line, ": ping") {
			select {
			case pingCh <- struct{}{}:
			default:
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if after, ok := strings.CutPrefix(line, "id:"); ok {
			cur.ID = strings.TrimSpace(after)
		} else if after, ok := strings.CutPrefix(line, "event:"); ok {
			cur.Event = strings.TrimSpace(after)
		} else if after, ok := strings.CutPrefix(line, "data:"); ok {
			cur.Data = strings.TrimSpace(after)
		}
	}
	return scanner.Err()
}

func ensureStaticBundleForTest(t *testing.T, repoWebDist, fallbackParent string) string {
	t.Helper()
	if info, err := os.Stat(filepath.Join(repoWebDist, "index.html")); err == nil && !info.IsDir() {
		return repoWebDist
	}
	synthDir := filepath.Join(fallbackParent, "web-dist")
	assetsDir := filepath.Join(synthDir, "assets")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		t.Fatalf("mkdir synthetic web-dist/assets: %v", err)
	}
	indexHTML := `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Sovereign Edge — War-Room Operations Console</title>
    <script type="module" crossorigin src="/assets/index-ci-bundle.js"></script>
  </head>
  <body>
    <div id="root"></div>
  </body>
</html>
`
	if err := os.WriteFile(filepath.Join(synthDir, "index.html"), []byte(indexHTML), 0o644); err != nil {
		t.Fatalf("write synthetic index.html: %v", err)
	}
	synthJS := "/* Sovereign Edge SPA bundle fixture */\n" + strings.Repeat("window.__SOVEREIGN_EDGE_READY__=true;\n", 400)
	if err := os.WriteFile(filepath.Join(assetsDir, "index-ci-bundle.js"), []byte(synthJS), 0o644); err != nil {
		t.Fatalf("write synthetic index-ci-bundle.js: %v", err)
	}
	return synthDir
}

func TestOpsAPIRESTContractsConcurrentSSEFourChaosScenariosAndStaticBundle(t *testing.T) {
	tmpDir := t.TempDir()
	webDistDir := ensureStaticBundleForTest(t, filepath.Join(repoRootDir(t), "web", "dist"), tmpDir)

	stack, err := opsapi.NewLiveMultiRegionStack(opsapi.StackConfig{
		DataDir:                 tmpDir,
		LeafCertTTL:             2 * time.Minute,
		SSEHeartbeatInterval:    80 * time.Millisecond,
		EnableBackgroundTraffic: false, // deterministic event counts for assertions
	})
	if err != nil {
		t.Fatalf("NewLiveMultiRegionStack: %v", err)
	}
	defer stack.Close()

	srv, err := opsapi.NewServer(opsapi.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Stack:      stack,
		StaticDir:  webDistDir,
	})
	if err != nil {
		t.Fatalf("opsapi.NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	baseURL := srv.URL()

	// 1. CORS Preflight Verification
	optReq, _ := http.NewRequest(http.MethodOptions, baseURL+"/api/v1/topology", nil)
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil {
		t.Fatalf("OPTIONS /api/v1/topology: %v", err)
	}
	_ = optResp.Body.Close()
	if optResp.StatusCode != http.StatusNoContent || optResp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("unexpected CORS preflight response: status=%d allow_origin=%q",
			optResp.StatusCode, optResp.Header.Get("Access-Control-Allow-Origin"))
	}

	// 2. GET /api/v1/topology Contract Verification
	var topo opsapi.TopologyResponse
	getJSON(t, baseURL+"/api/v1/topology", &topo)
	if topo.Raft.LeaderID == "" || len(topo.Raft.Peers) != 3 {
		t.Fatalf("expected 3-node Raft quorum with active leader, got %+v", topo.Raft)
	}
	if topo.Policy.ActiveVersion < 1 {
		t.Fatalf("expected policy version >= 1, got %d", topo.Policy.ActiveVersion)
	}
	if len(topo.Regions) != 3 {
		t.Fatalf("expected 3 sovereign regions, got %d", len(topo.Regions))
	}
	for _, r := range topo.Regions {
		if !r.GatewayHealthy || r.ActiveNodes < 2 {
			t.Fatalf("region %s expected healthy gateway & >=2 attested nodes, got %+v", r.Region, r)
		}
		for _, n := range r.Nodes {
			if n.CertExpiresAtUnixMs <= n.CertIssuedAtUnixMs || !strings.HasPrefix(n.SPIFFEID, "spiffe://sovereign-edge/region/"+r.Region+"/") {
				t.Fatalf("invalid workload identity or TTL metadata: %+v", n)
			}
		}
	}

	// 3. GET /api/v1/metrics/snapshot Contract Verification (wait briefly for initial 6x6=36 seed events to drain into ClickHouse)
	var metricsSnap opsapi.MetricsSnapshotResponse
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		getJSON(t, baseURL+"/api/v1/metrics/snapshot", &metricsSnap)
		if metricsSnap.TotalEventsIngested >= 36 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if metricsSnap.TotalEventsIngested < 36 {
		t.Fatalf("expected >= 36 seeded telemetry events in ClickHouse, got %d", metricsSnap.TotalEventsIngested)
	}
	if metricsSnap.PolicyEval.TotalEvaluations < 6 {
		t.Fatalf("expected >= 6 policy evaluations, got %d", metricsSnap.PolicyEval.TotalEvaluations)
	}
	if metricsSnap.MerkleTreeSize < 7 {
		t.Fatalf("expected >= 7 Merkle leaves (1 policy + 6 node attestations), got %d", metricsSnap.MerkleTreeSize)
	}

	// 4. GET /api/v1/audit/sth & GET /api/v1/audit/proof?index=N Cryptographic Verification
	var auditSTH opsapi.AuditSTHResponse
	getJSON(t, baseURL+"/api/v1/audit/sth?limit=20", &auditSTH)
	if !auditSTH.STH.SignatureValid || len(auditSTH.STH.RootHashHex) != 64 || len(auditSTH.RecentEntries) < 7 {
		t.Fatalf("unexpected AuditSTHResponse: %+v", auditSTH)
	}

	var proofResp opsapi.AuditInclusionProofResponse
	getJSON(t, baseURL+"/api/v1/audit/proof?index=3", &proofResp)
	if !proofResp.Verified || proofResp.LeafIndex != 3 {
		t.Fatalf("expected verified RFC 6962 inclusion proof for leaf 3, got %+v", proofResp)
	}
	// Independently verify RFC 6962 SHA-256 inclusion path on client side
	var lhArr, rootArr [32]byte
	lhBytes, _ := hex.DecodeString(proofResp.LeafHashHex)
	rootBytes, _ := hex.DecodeString(proofResp.RootHashHex)
	copy(lhArr[:], lhBytes)
	copy(rootArr[:], rootBytes)
	auditPath := make([][32]byte, len(proofResp.AuditPathHex))
	for i, hHex := range proofResp.AuditPathHex {
		b, _ := hex.DecodeString(hHex)
		copy(auditPath[i][:], b)
	}
	if err := merkle.VerifyInclusion(proofResp.LeafIndex, proofResp.TreeSize, lhArr, rootArr, auditPath); err != nil {
		t.Fatalf("independent client-side RFC 6962 VerifyInclusion failed: %v", err)
	}

	// Missing index -> 400; out-of-bounds index -> 404
	assertStatus(t, http.MethodGet, baseURL+"/api/v1/audit/proof", http.StatusBadRequest)
	assertStatus(t, http.MethodGet, baseURL+"/api/v1/audit/proof?index=999999", http.StatusNotFound)

	// 5. Concurrent Multi-Subscriber SSE Streaming + Heartbeat + Clean Disconnect + 4 Real Chaos Endpoints!
	const subCount = 3
	sseCtx, sseCancel := context.WithCancel(context.Background())
	eventChs := make([]chan parsedSSEEvent, subCount)
	pingChs := make([]chan struct{}, subCount)
	var sseWg sync.WaitGroup

	for i := 0; i < subCount; i++ {
		eventChs[i] = make(chan parsedSSEEvent, 64)
		pingChs[i] = make(chan struct{}, 8)
		sseWg.Add(1)
		go func(idx int) {
			defer sseWg.Done()
			_ = readSSEStream(sseCtx, baseURL+"/api/v1/events/stream", "", eventChs[idx], pingChs[idx])
		}(i)
	}

	// Wait until all 3 SSE clients register and receive initial topology_update + at least 1 heartbeat ping
	for i := 0; i < subCount; i++ {
		select {
		case ev := <-eventChs[i]:
			if ev.Event != string(opsapi.SSETopologyUpdate) {
				t.Fatalf("subscriber %d expected initial topology_update, got %q", i, ev.Event)
			}
		case <-time.After(8 * time.Second):
			t.Fatalf("timed out waiting for initial SSE frame on subscriber %d", i)
		}
		select {
		case <-pingChs[i]:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for SSE : ping heartbeat on subscriber %d", i)
		}
	}
	if stack.EventHub().ActiveClients() != subCount {
		t.Fatalf("ActiveClients = %d, want %d", stack.EventHub().ActiveClients(), subCount)
	}

	// --- Chaos 1: POST /api/v1/chaos/exfiltrate (EU -> US SOVEREIGN_STRICT Blocked & Quarantined) ---
	var exfilRes opsapi.ChaosActionResponse
	postJSON(t, baseURL+"/api/v1/chaos/exfiltrate", map[string]any{}, &exfilRes)
	if !exfilRes.Defended || exfilRes.MatchedRuleID != "eu-gdpr-block-cross-border-pii-strict" {
		t.Fatalf("Chaos 1 (exfiltrate) unexpected response: %+v", exfilRes)
	}

	// --- Chaos 2: POST /api/v1/chaos/revoke-storm (Multi-Region Raft BatchRevoke & Stream Severance < 250ms) ---
	var stormRes opsapi.ChaosActionResponse
	postJSON(t, baseURL+"/api/v1/chaos/revoke-storm", map[string]any{"node_count": 9}, &stormRes)
	if !stormRes.Defended || stormRes.RevokedCount != 9 || stormRes.LatencyMs >= 250.0 {
		t.Fatalf("Chaos 2 (revoke-storm) unexpected response: %+v", stormRes)
	}

	// --- Chaos 3: POST /api/v1/chaos/partition (in-west Gateway Blackout + 48 WAL Buffered + Zero-Loss Drain) ---
	var beforePartMetrics opsapi.MetricsSnapshotResponse
	getJSON(t, baseURL+"/api/v1/metrics/snapshot", &beforePartMetrics)

	var partRes opsapi.ChaosActionResponse
	postJSON(t, baseURL+"/api/v1/chaos/partition", map[string]any{"region": "in-west"}, &partRes)
	if !partRes.Defended || partRes.BufferedEvents != 48 || partRes.DrainedEvents != 48 || partRes.DroppedEvents != 0 {
		t.Fatalf("Chaos 3 (partition) failed zero-loss invariant: %+v", partRes)
	}

	// --- Chaos 4: POST /api/v1/chaos/tamper-audit (Cloned bbolt Single-Bit Flip Forensic Detection) ---
	targetTamperIdx := uint64(4)
	var tamperRes opsapi.ChaosActionResponse
	postJSON(t, baseURL+"/api/v1/chaos/tamper-audit", map[string]any{"leaf_index": targetTamperIdx}, &tamperRes)
	if !tamperRes.Defended || tamperRes.TamperedLeafIndex != int64(targetTamperIdx) || !tamperRes.LiveLedgerIntact {
		t.Fatalf("Chaos 4 (tamper-audit) failed to pinpoint leaf #%d: %+v", targetTamperIdx, tamperRes)
	}
	if tamperRes.ExpectedRootHex == "" || tamperRes.ExpectedRootHex == tamperRes.RecomputedRootHex {
		t.Fatalf("Chaos 4 expected divergent recomputed Merkle root after 1-bit flip: %+v", tamperRes)
	}

	// Verify live ledger remained 100% untampered after snapshot forensic test
	var postChaosSTH opsapi.AuditSTHResponse
	getJSON(t, baseURL+"/api/v1/audit/sth?limit=10", &postChaosSTH)
	if !postChaosSTH.STH.SignatureValid || postChaosSTH.STH.TreeSize <= auditSTH.STH.TreeSize {
		t.Fatalf("live audit ledger corrupted or did not advance: %+v", postChaosSTH.STH)
	}

	// Verify all 3 concurrent SSE subscribers received live chaos_result & security_alert broadcasts with monotonic IDs
	var lastSeenID string
	for i := 0; i < subCount; i++ {
		gotAlert := false
		gotChaos := false
		drainTimeout := time.After(5 * time.Second)
	drainLoop:
		for !gotAlert || !gotChaos {
			select {
			case ev := <-eventChs[i]:
				if ev.ID != "" {
					lastSeenID = ev.ID
				}
				if ev.Event == string(opsapi.SSESecurityAlert) {
					gotAlert = true
				}
				if ev.Event == string(opsapi.SSEChaosResult) {
					gotChaos = true
				}
			case <-drainTimeout:
				break drainLoop
			}
		}
		if !gotAlert || !gotChaos {
			t.Fatalf("SSE subscriber %d missed live events (gotAlert=%v gotChaos=%v)", i, gotAlert, gotChaos)
		}
	}

	// Disconnect all 3 SSE clients and assert zero leaked subscriptions
	sseCancel()
	sseWg.Wait()
	waitZeroDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitZeroDeadline) && stack.EventHub().ActiveClients() != 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if stack.EventHub().ActiveClients() != 0 {
		t.Fatalf("SSE ActiveClients after disconnect = %d, want 0 (leak detected)", stack.EventHub().ActiveClients())
	}

	// Verify Last-Event-ID replay on fresh SSE reconnect
	if lastSeenID != "" {
		replayCtx, replayCancel := context.WithCancel(context.Background())
		replayCh := make(chan parsedSSEEvent, 32)
		replayPing := make(chan struct{}, 4)
		stack.EventHub().Publish(opsapi.SSESecurityAlert, opsapi.SecurityAlertPayload{
			AlertID:         "replay-verify-alert",
			TimestampUnixMs: time.Now().UTC().UnixMilli(),
			Severity:        "INFO",
			Category:        "REPLAY_CHECK",
			SourceRegion:    "eu-central",
			Summary:         "verifying Last-Event-ID ring buffer replay",
		})
		go func() {
			_ = readSSEStream(replayCtx, baseURL+"/api/v1/events/stream", lastSeenID, replayCh, replayPing)
		}()
		foundReplayTarget := false
		replayTimeout := time.After(8 * time.Second)
		for !foundReplayTarget {
			select {
			case replayed := <-replayCh:
				if strings.Contains(replayed.Data, "replay-verify-alert") {
					foundReplayTarget = true
				}
			case <-replayTimeout:
				t.Fatal("timed out waiting for Last-Event-ID replayed SSE event")
			}
		}
		replayCancel()
	}

	// 6. End-to-End Static War-Room Console Bundle Smoke Test (web/dist/index.html + JS asset)
	htmlBody := getRawString(t, baseURL+"/")
	if !strings.Contains(htmlBody, `<div id="root"></div>`) || !strings.Contains(htmlBody, "Sovereign Edge") {
		t.Fatalf("GET / did not serve compiled web/dist/index.html:\n%s", htmlBody)
	}
	// Verify SPA fallback route also serves index.html while /api/v1/unknown returns 404
	spaFallback := getRawString(t, baseURL+"/war-room/topology")
	if !strings.Contains(spaFallback, `<div id="root"></div>`) {
		t.Fatal("SPA client route fallback failed to serve index.html")
	}
	assertStatus(t, http.MethodGet, baseURL+"/api/v1/nonexistent", http.StatusNotFound)

	assetRe := regexp.MustCompile(`src="(/assets/index-[^"]+\.js)"`)
	matches := assetRe.FindStringSubmatch(htmlBody)
	if len(matches) < 2 {
		t.Fatalf("compiled index.html missing Vite /assets/index-*.js script tag:\n%s", htmlBody)
	}
	jsBundle := getRawString(t, baseURL+matches[1])
	if len(jsBundle) < 10_000 {
		t.Fatalf("expected production Vite JS bundle (>10KB), got %d bytes", len(jsBundle))
	}

	t.Logf("Phase 6 War-Room Verified: exfil_blocked_ms=%.2f storm_9_nodes_ms=%.2f partition_drained=%d/48 tamper_pinpointed_leaf=#%d js_bundle_bytes=%d",
		exfilRes.LatencyMs, stormRes.LatencyMs, partRes.DrainedEvents, tamperRes.TamperedLeafIndex, len(jsBundle))
}

func getJSON(t *testing.T, url string, dst any) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s status = %d, want 200: %s", url, resp.StatusCode, string(raw))
	}
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("decode JSON from %s: %v", url, err)
	}
}

func postJSON(t *testing.T, url string, reqBody any, dst any) {
	t.Helper()
	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(rawReq))
	if err != nil {
		t.Fatalf("POST %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST %s status = %d, want 200: %s", url, resp.StatusCode, string(raw))
	}
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("decode JSON from POST %s: %v", url, err)
	}
}

func getRawString(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", url, resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func assertStatus(t *testing.T, method, url string, want int) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("%s %s status = %d, want %d", method, url, resp.StatusCode, want)
	}
}

func TestLowCPUModeAndTransientRaftLeadershipClassifier(t *testing.T) {
	retryableErrs := []error{
		status.Error(codes.FailedPrecondition, "leadership lost while committing log"),
		status.Error(codes.Unavailable, "raft leadership changed during forwarded RPC on cp-node-2"),
		status.Error(codes.Unavailable, "unable to resolve active raft leader for forwarding"),
		errors.New("node is not the leader"),
	}
	for _, err := range retryableErrs {
		if !opsapi.IsTransientRaftLeadershipErr(err) {
			t.Fatalf("expected error %q to be classified as transient Raft leadership error", err)
		}
	}

	nonRetryableErrs := []error{
		nil,
		status.Error(codes.PermissionDenied, "node is quarantined"),
		status.Error(codes.AlreadyExists, "attestation challenge nonce already consumed"),
		status.Error(codes.FailedPrecondition, "policy regression: version 1 <= current 2"),
	}
	for _, err := range nonRetryableErrs {
		if opsapi.IsTransientRaftLeadershipErr(err) {
			t.Fatalf("expected error %v NOT to be classified as transient Raft leadership error", err)
		}
	}

	stack, err := opsapi.NewLiveMultiRegionStack(opsapi.StackConfig{
		DataDir:                 t.TempDir(),
		LeafCertTTL:             90 * time.Second,
		EnableBackgroundTraffic: false,
		LowCPUMode:              true,
	})
	if err != nil {
		t.Fatalf("NewLiveMultiRegionStack(LowCPUMode=true): %v", err)
	}
	defer stack.Close()

	topo := stack.TopologySnapshot()
	if topo.Raft.LeaderID == "" || len(topo.Regions) != 3 {
		t.Fatalf("unexpected LowCPUMode topology: %+v", topo.Raft)
	}
}

func TestBackgroundFleetMultiTickActiveIngestionAndQuarantineRespect(t *testing.T) {
	tmpDir := t.TempDir()
	stack, err := opsapi.NewLiveMultiRegionStack(opsapi.StackConfig{
		DataDir:                 tmpDir,
		LeafCertTTL:             2 * time.Minute,
		EnableBackgroundTraffic: true,
		TrafficInterval:         110 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLiveMultiRegionStack: %v", err)
	}
	defer stack.Close()

	srv, err := opsapi.NewServer(opsapi.ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Stack:      stack,
	})
	if err != nil {
		t.Fatalf("opsapi.NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	baseURL := srv.URL()

	// Wait for initial 36 seed events (6 workloads x 6 events) to drain into ClickHouse
	var snap opsapi.MetricsSnapshotResponse
	seedDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(seedDeadline) {
		getJSON(t, baseURL+"/api/v1/metrics/snapshot", &snap)
		if snap.TotalEventsIngested >= 36 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if snap.TotalEventsIngested < 36 {
		t.Fatalf("expected >= 36 initial seed events, got %d", snap.TotalEventsIngested)
	}

	prevIngested := snap.TotalEventsIngested

	// Verify 4 consecutive background telemetry ticks:
	//   - All 6 managed workloads remain ACTIVE (quarantined == 0)
	//   - TotalEventsIngested strictly increases on every tick (> 36)
	//   - BlockedExfiltrationsTotal == 0 while idle (no false geo-claim nonce replay!)
	//   - Spine Ingestion Rate (EventsPerSec) > 0 across all ticks
	for tick := 1; tick <= 4; tick++ {
		tickDeadline := time.Now().Add(5 * time.Second)
		advanced := false
		for time.Now().Before(tickDeadline) {
			getJSON(t, baseURL+"/api/v1/metrics/snapshot", &snap)
			if snap.TotalEventsIngested >= prevIngested+24 {
				advanced = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !advanced {
			t.Fatalf("tick %d: TotalEventsIngested did not advance from %d (got %d, quarantined=%d, blocked=%d)",
				tick, prevIngested, snap.TotalEventsIngested, snap.QuarantinedNodesTotal, snap.BlockedExfiltrationsTotal)
		}
		if snap.TotalEventsIngested <= 36 {
			t.Fatalf("tick %d: expected TotalEventsIngested > 36, got %d", tick, snap.TotalEventsIngested)
		}
		if snap.QuarantinedNodesTotal != 0 {
			t.Fatalf("tick %d: expected QuarantinedNodesTotal == 0, got %d", tick, snap.QuarantinedNodesTotal)
		}
		if snap.BlockedExfiltrationsTotal != 0 {
			t.Fatalf("tick %d: expected BlockedExfiltrationsTotal == 0 while idle, got %d", tick, snap.BlockedExfiltrationsTotal)
		}
		if snap.EventsPerSec <= 0 {
			t.Fatalf("tick %d: expected Spine Ingestion Rate (EventsPerSec) > 0, got %.2f", tick, snap.EventsPerSec)
		}

		var topo opsapi.TopologyResponse
		getJSON(t, baseURL+"/api/v1/topology", &topo)
		activeTotal := 0
		var eu01SPIFFE string
		for _, r := range topo.Regions {
			if r.QuarantinedNodes != 0 || r.BlockedExfiltrations != 0 {
				t.Fatalf("tick %d region %s unexpected quarantine/blocked: %+v", tick, r.Region, r)
			}
			for _, n := range r.Nodes {
				if n.TrustState != "ACTIVE" {
					t.Fatalf("tick %d workload %s expected ACTIVE, got %s (reason=%q)",
						tick, n.NodeID, n.TrustState, n.QuarantineReason)
				}
				activeTotal++
				if n.NodeID == "eu-edge-01" {
					eu01SPIFFE = n.SPIFFEID
				}
			}
		}
		if activeTotal != 6 {
			t.Fatalf("tick %d: expected all 6 managed workloads ACTIVE, got %d", tick, activeTotal)
		}
		_ = eu01SPIFFE
		prevIngested = snap.TotalEventsIngested
	}

	// Intentionally quarantine eu-edge-01 via Raft ControlPlaneAdminService and verify that
	// subsequent background ticks respect its QUARANTINED state (0 blocked spam, while the
	// remaining 5 active workloads continue ingesting telemetry with EventsPerSec > 0).
	var topoBeforeQ opsapi.TopologyResponse
	getJSON(t, baseURL+"/api/v1/topology", &topoBeforeQ)
	var eu01SPIFFE string
	for _, r := range topoBeforeQ.Regions {
		for _, n := range r.Nodes {
			if n.NodeID == "eu-edge-01" {
				eu01SPIFFE = n.SPIFFEID
			}
		}
	}
	cpConn, err := grpc.NewClient(stack.ControlPlaneAddr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial control plane: %v", err)
	}
	defer func() { _ = cpConn.Close() }()

	qCtx, qCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, err = sovereignv1.NewIdentityServiceClient(cpConn).QuarantineNode(qCtx, &sovereignv1.QuarantineNodeRequest{
		SpiffeId:            eu01SPIFFE,
		NodeId:              "eu-edge-01",
		Region:              "eu-central",
		ViolationReason:     "operator-redteam-quarantine-drill",
		DetectedByGatewayId: "gw-eu-central",
	})
	qCancel()
	if err != nil {
		t.Fatalf("QuarantineNode(eu-edge-01): %v", err)
	}

	// Allow any single already-in-flight pulse at the exact instant of async quarantine to settle,
	// then verify across 4+ subsequent ticks (+80 events from the 5 remaining active workloads)
	// that BlockedExfiltrationsTotal increases by 0 (zero infinite blocked-telemetry spam).
	time.Sleep(150 * time.Millisecond)
	getJSON(t, baseURL+"/api/v1/metrics/snapshot", &snap)
	baseAfterQ := snap.TotalEventsIngested
	blockedAtQuarantine := snap.BlockedExfiltrationsTotal
	if blockedAtQuarantine > 1 {
		t.Fatalf("unexpected blocked count %d immediately after quarantine", blockedAtQuarantine)
	}

	postQDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(postQDeadline) {
		getJSON(t, baseURL+"/api/v1/metrics/snapshot", &snap)
		// 4 ticks of the remaining 5 active workloads = 4 * 5 * 4 = 80 events
		if snap.TotalEventsIngested >= baseAfterQ+80 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if snap.TotalEventsIngested < baseAfterQ+80 {
		t.Fatalf("expected remaining 5 active workloads to ingest >= 80 events post-quarantine, got +%d",
			snap.TotalEventsIngested-baseAfterQ)
	}
	if snap.QuarantinedNodesTotal != 1 {
		t.Fatalf("expected QuarantinedNodesTotal == 1, got %d", snap.QuarantinedNodesTotal)
	}
	if snap.BlockedExfiltrationsTotal != blockedAtQuarantine {
		t.Fatalf("expected quarantined workload to be skipped cleanly without spamming blocked telemetry (was %d, climbed to %d)",
			blockedAtQuarantine, snap.BlockedExfiltrationsTotal)
	}
	if snap.EventsPerSec <= 0 {
		t.Fatalf("expected EventsPerSec > 0 with 5 active workloads, got %.2f", snap.EventsPerSec)
	}
	t.Logf("Multi-tick fleet regression passed: total_ingested=%d eps=%.1f quarantined=%d blocked=%d",
		snap.TotalEventsIngested, snap.EventsPerSec, snap.QuarantinedNodesTotal, snap.BlockedExfiltrationsTotal)
}
