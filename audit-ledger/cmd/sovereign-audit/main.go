// Command sovereign-audit is the standalone offline RFC 6962 Merkle Transparency Verifier CLI.
// It independently audits persisted bbolt audit logs, verifies Ed25519 Signed Tree Heads,
// validates exported JSON Inclusion and Consistency proof bundles, and pinpoints single-bit
// historical tampering down to the exact zero-based leaf index.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/service"
	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/store"
)

func main() {
	dbPath := flag.String("db", "", "Path to persisted audit.bolt transparency ledger")
	verifyLog := flag.Bool("verify-log", false, "Recompute Merkle tree from raw leaves, verify STH signature, and pinpoint tampered leaves")
	verifyInc := flag.String("verify-inclusion", "", "Path to exported JSON Merkle inclusion proof bundle to verify offline")
	verifyCons := flag.String("verify-consistency", "", "Path to exported JSON Merkle consistency proof bundle to verify offline")
	exportInc := flag.String("export-inclusion", "", "Export JSON inclusion proof for --leaf-index from --db to file")
	exportCons := flag.String("export-consistency", "", "Export JSON consistency proof for --old-size..--new-size from --db to file")
	simTamper := flag.Bool("simulate-tamper", false, "Flip 1 single bit in stored leaf --leaf-index inside --db (forensic test mode)")
	leafIndex := flag.Uint64("leaf-index", 0, "Target 0-based leaf index for proof export or tamper simulation")
	treeSize := flag.Uint64("tree-size", 0, "Optional target tree size for inclusion proof (0 = latest)")
	oldSize := flag.Uint64("old-size", 0, "First tree size for consistency proof")
	newSize := flag.Uint64("new-size", 0, "Second tree size for consistency proof")
	bitPos := flag.Uint("bit", 0, "Bit position (0..7) to flip during --simulate-tamper")
	flag.Parse()

	if *simTamper {
		if *dbPath == "" {
			fatalf("--simulate-tamper requires --db <path>")
		}
		if err := store.SimulateSingleBitTamper(*dbPath, *leafIndex, *bitPos); err != nil {
			fatalf("simulate tamper failed: %v", err)
		}
		fmt.Printf("sovereign-audit TAMPER_INJECTED db=%s leaf_index=%d bit=%d\n", *dbPath, *leafIndex, *bitPos)
		return
	}

	if *exportInc != "" {
		if *dbPath == "" {
			fatalf("--export-inclusion requires --db <path>")
		}
		l, err := store.Open(store.Config{DBPath: *dbPath})
		if err != nil {
			fatalf("open ledger: %v", err)
		}
		resp, err := l.GetInclusionProof(*leafIndex, *treeSize)
		_ = l.Close()
		if err != nil {
			fatalf("generate inclusion proof: %v", err)
		}
		raw, err := service.MarshalInclusionBundle(resp)
		if err != nil {
			fatalf("marshal inclusion proof: %v", err)
		}
		if err := os.WriteFile(*exportInc, raw, 0o600); err != nil {
			fatalf("write inclusion proof: %v", err)
		}
		fmt.Printf("sovereign-audit INCLUSION_EXPORTED file=%s leaf_index=%d tree_size=%d\n",
			*exportInc, resp.GetLeafIndex(), resp.GetTreeSize())
		return
	}

	if *exportCons != "" {
		if *dbPath == "" {
			fatalf("--export-consistency requires --db <path>")
		}
		l, err := store.Open(store.Config{DBPath: *dbPath})
		if err != nil {
			fatalf("open ledger: %v", err)
		}
		resp, err := l.GetConsistencyProof(*oldSize, *newSize)
		_ = l.Close()
		if err != nil {
			fatalf("generate consistency proof: %v", err)
		}
		raw, err := service.MarshalConsistencyBundle(resp)
		if err != nil {
			fatalf("marshal consistency proof: %v", err)
		}
		if err := os.WriteFile(*exportCons, raw, 0o600); err != nil {
			fatalf("write consistency proof: %v", err)
		}
		fmt.Printf("sovereign-audit CONSISTENCY_EXPORTED file=%s first=%d second=%d\n",
			*exportCons, resp.GetFirstTreeSize(), resp.GetSecondTreeSize())
		return
	}

	if *verifyInc != "" {
		raw, err := os.ReadFile(*verifyInc)
		if err != nil {
			fatalf("read inclusion proof %s: %v", *verifyInc, err)
		}
		if err := service.VerifyInclusionBundle(raw); err != nil {
			fmt.Fprintf(os.Stderr, "sovereign-audit INCLUSION_INVALID: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("sovereign-audit INCLUSION_VERIFIED file=%s\n", *verifyInc)
		return
	}

	if *verifyCons != "" {
		raw, err := os.ReadFile(*verifyCons)
		if err != nil {
			fatalf("read consistency proof %s: %v", *verifyCons, err)
		}
		if err := service.VerifyConsistencyBundle(raw); err != nil {
			fmt.Fprintf(os.Stderr, "sovereign-audit CONSISTENCY_INVALID: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("sovereign-audit CONSISTENCY_VERIFIED file=%s\n", *verifyCons)
		return
	}

	if *verifyLog {
		if *dbPath == "" {
			fatalf("--verify-log requires --db <path>")
		}
		report, err := store.VerifyFile(*dbPath)
		if err != nil {
			fatalf("verify ledger file: %v", err)
		}
		outJSON, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(outJSON))
		if !report.Valid {
			fmt.Fprintf(os.Stderr, "sovereign-audit TAMPER_DETECTED tampered_leaf_index=%d reason=%s\n",
				report.TamperedLeafIndex, report.FailureDescription)
			os.Exit(2)
		}
		fmt.Printf("sovereign-audit LOG_VERIFIED tree_size=%d root=%s\n", report.TreeSize, report.ExpectedRootHex)
		return
	}

	emptyRoot := merkle.EmptyRootHash()
	fmt.Printf("sovereign-audit rfc6962 ready empty_root=%s\n", hex.EncodeToString(emptyRoot[:]))
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "sovereign-audit ERROR: "+format+"\n", args...)
	os.Exit(1)
}
