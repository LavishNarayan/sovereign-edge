package service_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/service"
	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/store"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

// FuzzMerkleProofsAndAuditLog fuzzes RFC 6962 Merkle Inclusion & Consistency verifiers,
// Ed25519 SignedTreeHead validation, canonical AuditEntry hashing, and offline JSON proof
// bundle parsers to guarantee 0 panics or unbounded allocations on untrusted inputs.
func FuzzMerkleProofsAndAuditLog(f *testing.F) {
	// Seed real valid & boundary proof bundles from a temporary ledger
	seedDir := f.TempDir()
	seedDB := filepath.Join(seedDir, "seed.bolt")
	ledger, err := store.Open(store.Config{DBPath: seedDB})
	if err != nil {
		f.Fatalf("open seed ledger: %v", err)
	}
	for i := 0; i < 7; i++ {
		_, _, _, err := ledger.Append(&sovereignv1.AuditEntry{
			EventType:     sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_EXFILTRATION_BLOCKED,
			ActorSpiffeId: "spiffe://sovereign-edge/region/eu-central/cluster/edge-eu-1/node/fuzz-seed",
			SourceRegion:  "eu-central",
			TargetRegion:  "us-east",
			Decision:      "DENY_AND_QUARANTINE",
			Details:       "seed-entry",
		})
		if err != nil {
			f.Fatalf("append seed: %v", err)
		}
	}
	incResp, err := ledger.GetInclusionProof(3, 7)
	if err != nil {
		f.Fatalf("seed inclusion proof: %v", err)
	}
	incJSON, _ := service.MarshalInclusionBundle(incResp)

	consResp, err := ledger.GetConsistencyProof(3, 7)
	if err != nil {
		f.Fatalf("seed consistency proof: %v", err)
	}
	consJSON, _ := service.MarshalConsistencyBundle(consResp)
	_ = ledger.Close()

	f.Add(uint64(3), uint64(7), incJSON)
	f.Add(uint64(4), uint64(7), consJSON)
	f.Add(uint64(0), uint64(0), []byte(`{"leaf_index":0,"tree_size":1}`))
	f.Add(uint64(6), uint64(7), []byte("corrupted-json-payload-\x00\xff"))

	seedKey := sha256.Sum256([]byte("fuzz-deterministic-ed25519-seed"))
	priv := ed25519.NewKeyFromSeed(seedKey[:])
	pub := priv.Public().(ed25519.PublicKey)

	f.Fuzz(func(t *testing.T, a uint64, b uint64, payload []byte) {
		// 1. Offline JSON inclusion & consistency bundle verifiers must never panic
		_ = service.VerifyInclusionBundle(payload)
		_ = service.VerifyConsistencyBundle(payload)

		// 2. Canonical AuditEntry serialization + leaf hashing
		entry := &sovereignv1.AuditEntry{
			EventId:       string(payload),
			SourceRegion:  "eu-central",
			TargetRegion:  "us-east",
			PolicyVersion: a,
			Details:       string(payload),
			Metadata:      map[string]string{"fuzz": string(payload)},
		}
		canon := store.CanonicalMarshalEntry(entry)
		lh := merkle.HashLeaf(canon)

		// 3. Slice chunking into 32-byte path elements for raw Merkle proof verification
		var path [][32]byte
		for off := 0; off+32 <= len(payload) && len(path) < 70; off += 32 {
			var node [32]byte
			copy(node[:], payload[off:off+32])
			path = append(path, node)
		}

		root := merkle.EmptyRootHash()
		if len(payload) >= 32 {
			copy(root[:], payload[:32])
		}

		_ = merkle.VerifyInclusion(a, b, lh, root, path)
		_ = merkle.VerifyConsistency(a, b, lh, root, path)

		// 4. SignedTreeHead signature verifier under fuzzed root/signature bytes
		sth := &sovereignv1.SignedTreeHead{
			TreeSize:            a,
			TimestampUnixMs:     int64(b),
			RootHash:            payload,
			SignerPubkeyEd25519: pub,
			SignatureEd25519:    payload,
		}
		_ = merkle.VerifySTH(sth, pub)
	})
}
