package store_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/store"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

func repoRootDir(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", ".."))
}

func TestDurableLedgerPersistenceAndSingleBitForensicTamperCLI(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "sovereign-audit.bolt")

	// 1. Open durable bbolt Merkle Audit Ledger and append 11 realistic security audit events (indices 0..10)
	ledger, err := store.Open(store.Config{DBPath: dbPath})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	eventTypes := []sovereignv1.AuditEventType{
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_POLICY_PUBLISHED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_NODE_ATTESTED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_CERT_RENEWED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_EXFILTRATION_BLOCKED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_NODE_QUARANTINED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_EXFILTRATION_BLOCKED, // target index 5!
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_GEO_CLAIM_REJECTED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_MTLS_HANDSHAKE_REJECTED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_CERT_REVOKED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_TENANT_CRYPTO_SHREDDED,
		sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_NODE_ATTESTED,
	}

	for i, evType := range eventTypes {
		idx, _, sth, err := ledger.Append(&sovereignv1.AuditEntry{
			TimestampUnixMs: int64(1734134400000 + i*1000),
			EventType:       evType,
			ActorSpiffeId:   fmt.Sprintf("spiffe://sovereign-edge/region/eu-central/cluster/c1/node/node-%02d", i),
			SubjectNodeId:   fmt.Sprintf("node-%02d", i),
			SourceRegion:    "eu-central",
			TargetRegion:    "eu-central",
			Decision:        fmt.Sprintf("DECISION_%02d", i),
			PolicyVersion:   1,
			RevocationEpoch: uint64(i),
			Details:         fmt.Sprintf("forensic-audit-record-%02d", i),
			Metadata:        map[string]string{"seq": fmt.Sprintf("%d", i)},
		})
		if err != nil {
			_ = ledger.Close()
			t.Fatalf("Append(%d): %v", i, err)
		}
		if idx != uint64(i) {
			_ = ledger.Close()
			t.Fatalf("leaf index = %d, want %d", idx, i)
		}
		if err := merkle.VerifySTH(sth, ledger.PublicKey()); err != nil {
			_ = ledger.Close()
			t.Fatalf("VerifySTH(%d): %v", i, err)
		}
	}

	latestRootBeforeClose := bytes.Clone(ledger.LatestSTH().GetRootHash())
	if err := ledger.Close(); err != nil {
		t.Fatalf("ledger.Close: %v", err)
	}

	// 2. Reopen ledger from disk and confirm crash-safe root & tree size continuity
	reopened, err := store.Open(store.Config{DBPath: dbPath})
	if err != nil {
		t.Fatalf("reopen ledger: %v", err)
	}
	if reopened.TreeSize() != uint64(len(eventTypes)) {
		_ = reopened.Close()
		t.Fatalf("reopened TreeSize = %d, want %d", reopened.TreeSize(), len(eventTypes))
	}
	if !bytes.Equal(reopened.LatestSTH().GetRootHash(), latestRootBeforeClose) {
		_ = reopened.Close()
		t.Fatal("reopened STH root hash diverged after restart")
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("reopened.Close: %v", err)
	}

	// 3. Resolve or compile standalone `sovereign-audit` CLI binary
	cliBin := os.Getenv("SOVEREIGN_AUDIT_BIN")
	if cliBin == "" {
		binName := "sovereign-audit"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		cliBin = filepath.Join(tmpDir, binName)
		buildCmd := exec.Command("go", "build", "-o", cliBin, "./audit-ledger/cmd/sovereign-audit")
		buildCmd.Dir = repoRootDir(t)
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("compile sovereign-audit CLI failed: %v\n%s", err, string(out))
		}
	}

	// 4. Verify untampered audit log via subprocess CLI (--verify-log -> exit 0)
	cleanOut, err := exec.Command(cliBin, "--db", dbPath, "--verify-log").CombinedOutput()
	if err != nil {
		t.Fatalf("expected clean --verify-log exit 0, got %v:\n%s", err, string(cleanOut))
	}
	if !strings.Contains(string(cleanOut), "LOG_VERIFIED") {
		t.Fatalf("expected LOG_VERIFIED banner in clean output:\n%s", string(cleanOut))
	}

	// 5. Offline JSON Inclusion Proof export & verification (--export-inclusion / --verify-inclusion)
	incFile := filepath.Join(tmpDir, "inclusion-leaf-5.json")
	if out, err := exec.Command(cliBin, "--db", dbPath, "--export-inclusion", incFile, "--leaf-index", "5").CombinedOutput(); err != nil {
		t.Fatalf("--export-inclusion failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(cliBin, "--verify-inclusion", incFile).CombinedOutput(); err != nil {
		t.Fatalf("--verify-inclusion failed: %v\n%s", err, string(out))
	}

	// 6. Offline JSON Consistency Proof export & verification across non-power-of-2 boundary 3 -> 7
	consFile := filepath.Join(tmpDir, "consistency-3-to-7.json")
	if out, err := exec.Command(cliBin, "--db", dbPath, "--export-consistency", consFile, "--old-size", "3", "--new-size", "7").CombinedOutput(); err != nil {
		t.Fatalf("--export-consistency 3->7 failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(cliBin, "--verify-consistency", consFile).CombinedOutput(); err != nil {
		t.Fatalf("--verify-consistency 3->7 failed: %v\n%s", err, string(out))
	}

	// 7. Single-Bit Forensic Tamper Injection: flip 1 single bit in historical leaf 5 on disk!
	const targetTamperedLeaf = 5
	if out, err := exec.Command(cliBin, "--db", dbPath, "--simulate-tamper", "--leaf-index", "5", "--bit", "3").CombinedOutput(); err != nil {
		t.Fatalf("--simulate-tamper failed: %v\n%s", err, string(out))
	}

	// 8. Run `sovereign-audit --verify-log` subprocess -> MUST exit non-zero (exit code 2)
	// and pinpoint exact tampered_leaf_index == 5!
	tamperCmd := exec.Command(cliBin, "--db", dbPath, "--verify-log")
	var stdoutBuf, stderrBuf bytes.Buffer
	tamperCmd.Stdout = &stdoutBuf
	tamperCmd.Stderr = &stderrBuf
	tamperErr := tamperCmd.Run()
	if tamperErr == nil {
		t.Fatalf("CRITICAL: sovereign-audit --verify-log succeeded (exit 0) despite 1-bit disk tamper!\nstdout:\n%s", stdoutBuf.String())
	}

	var exitErr *exec.ExitError
	if !errors.As(tamperErr, &exitErr) || exitErr.ExitCode() == 0 {
		t.Fatalf("expected non-zero ExitError, got %v", tamperErr)
	}
	if exitErr.ExitCode() != 2 {
		t.Fatalf("expected forensic tamper exit code 2, got %d (stderr=%s)", exitErr.ExitCode(), stderrBuf.String())
	}

	var report store.VerificationReport
	if uErr := json.Unmarshal(stdoutBuf.Bytes(), &report); uErr != nil {
		t.Fatalf("parse CLI forensic JSON report: %v\nraw:\n%s", uErr, stdoutBuf.String())
	}
	if report.Valid {
		t.Fatal("expected report.Valid == false after single-bit tamper")
	}
	if !report.STHSignatureValid {
		t.Fatal("expected STH Ed25519 signature itself to remain valid while leaf data fails Merkle check")
	}
	if report.TamperedLeafIndex != targetTamperedLeaf {
		t.Fatalf("forensic localization pinpointed leaf %d, want exact tampered leaf %d (stderr=%s)",
			report.TamperedLeafIndex, targetTamperedLeaf, stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "tampered_leaf_index=5") {
		t.Fatalf("expected tampered_leaf_index=5 in stderr diagnostic, got: %s", stderrBuf.String())
	}

	t.Logf("Forensic single-bit tamper caught by sovereign-audit CLI: exit_code=%d tampered_leaf_index=%d expected_root=%s recomputed_root=%s",
		exitErr.ExitCode(), report.TamperedLeafIndex, report.ExpectedRootHex[:16], report.RecomputedRootHex[:16])
}

func BenchmarkBoltLedgerAppend(b *testing.B) {
	dbPath := filepath.Join(b.TempDir(), "bench-audit.bolt")
	ledger, err := store.Open(store.Config{DBPath: dbPath})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ledger.Close() }()

	entry := &sovereignv1.AuditEntry{
		EventType:     sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_EXFILTRATION_BLOCKED,
		ActorSpiffeId: "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-bench",
		SubjectNodeId: "eu-bench",
		SourceRegion:  "eu-central",
		TargetRegion:  "us-east",
		Decision:      "DENY_AND_QUARANTINE",
		PolicyVersion: 1,
		Details:       "rule=eu-gdpr-block-cross-border-pii-strict",
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := ledger.Append(entry); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}
