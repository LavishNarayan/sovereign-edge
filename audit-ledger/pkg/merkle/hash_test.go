package merkle_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/protobuf/proto"
)

func TestRFC6962DomainSeparatedHashingAndEmptyTree(t *testing.T) {
	t.Parallel()

	empty := merkle.EmptyRootHash()
	wantEmptyHex := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if hex.EncodeToString(empty[:]) != wantEmptyHex {
		t.Fatalf("empty tree root = %x, want SHA-256(\"\") = %s", empty, wantEmptyHex)
	}
	if got := merkle.ComputeRootFromLeafHashes(nil); got != empty {
		t.Fatalf("ComputeRootFromLeafHashes(nil) = %x, want %x", got, empty)
	}

	leafData := []byte("sovereign-audit-leaf-0")
	lh := merkle.HashLeaf(leafData)
	manualLeaf := sha256.Sum256(append([]byte{0x00}, leafData...))
	if lh != manualLeaf {
		t.Fatalf("HashLeaf mismatch: got %x != manual %x", lh, manualLeaf)
	}

	// Single-leaf tree root equals leaf hash directly
	if r1 := merkle.ComputeRootFromLeafHashes([][32]byte{lh}); r1 != lh {
		t.Fatalf("1-leaf tree root %x != leaf hash %x", r1, lh)
	}

	// Domain separation guarantee: HashLeaf(L || R) != HashChildren(L, R)
	var concat [64]byte
	copy(concat[:32], lh[:])
	copy(concat[32:], empty[:])
	if merkle.HashLeaf(concat[:]) == merkle.HashChildren(lh, empty) {
		t.Fatal("RFC 6962 0x00/0x01 domain separation violated: leaf hash collided with interior node hash")
	}

	// Manual RFC 6962 3-leaf non-power-of-2 tree check: MTH(D_3) = H(0x01 || H(0x01 || L0 || L1) || L2)
	l0 := merkle.HashLeaf([]byte("L0"))
	l1 := merkle.HashLeaf([]byte("L1"))
	l2 := merkle.HashLeaf([]byte("L2"))
	want3 := merkle.HashChildren(merkle.HashChildren(l0, l1), l2)
	got3 := merkle.ComputeRootFromLeafHashes([][32]byte{l0, l1, l2})
	if got3 != want3 {
		t.Fatalf("3-leaf non-power-of-2 root = %x, want %x", got3, want3)
	}
}

func TestExhaustiveMerkleInclusionAndConsistencyMatrix_1To64(t *testing.T) {
	t.Parallel()

	const maxLeaves = 64
	leaves := make([][32]byte, maxLeaves)
	for i := 0; i < maxLeaves; i++ {
		leaves[i] = merkle.HashLeaf([]byte(fmt.Sprintf("sovereign-audit-event-%03d", i)))
	}

	roots := make([][32]byte, maxLeaves+1)
	roots[0] = merkle.EmptyRootHash()
	for n := 1; n <= maxLeaves; n++ {
		roots[n] = merkle.ComputeRootFromLeafHashes(leaves[:n])
	}

	// 1. Exhaustive Inclusion Proof verification & forgery rejection across all n in 1..64 and idx in 0..n-1
	for n := uint64(1); n <= maxLeaves; n++ {
		root := roots[n]
		for idx := uint64(0); idx < n; idx++ {
			path, err := merkle.ProveInclusion(leaves, idx, n)
			if err != nil {
				t.Fatalf("ProveInclusion(idx=%d, n=%d) error: %v", idx, n, err)
			}
			if err := merkle.VerifyInclusion(idx, n, leaves[idx], root, path); err != nil {
				t.Fatalf("VerifyInclusion(idx=%d, n=%d) failed: %v", idx, n, err)
			}

			// Forged leaf hash (1-bit flip) must fail
			tamperedLeaf := leaves[idx]
			tamperedLeaf[15] ^= 0x01
			if err := merkle.VerifyInclusion(idx, n, tamperedLeaf, root, path); !errors.Is(err, merkle.ErrInvalidInclusionProof) {
				t.Fatalf("expected forged leaf rejection at (idx=%d, n=%d), got %v", idx, n, err)
			}

			// Forged audit path node (1-bit flip) must fail
			if len(path) > 0 {
				forgedPath := make([][32]byte, len(path))
				copy(forgedPath, path)
				forgedPath[len(forgedPath)/2][7] ^= 0x80
				if err := merkle.VerifyInclusion(idx, n, leaves[idx], root, forgedPath); !errors.Is(err, merkle.ErrInvalidInclusionProof) {
					t.Fatalf("expected forged audit path rejection at (idx=%d, n=%d), got %v", idx, n, err)
				}
				// Truncated path must fail
				if err := merkle.VerifyInclusion(idx, n, leaves[idx], root, path[:len(path)-1]); !errors.Is(err, merkle.ErrInvalidInclusionProof) {
					t.Fatalf("expected truncated path rejection at (idx=%d, n=%d), got %v", idx, n, err)
				}
			}

			// Extra trailing garbage hash must fail
			paddedPath := append(append([][32]byte(nil), path...), roots[0])
			if err := merkle.VerifyInclusion(idx, n, leaves[idx], root, paddedPath); !errors.Is(err, merkle.ErrInvalidInclusionProof) {
				t.Fatalf("expected extraneous trailing hash rejection at (idx=%d, n=%d), got %v", idx, n, err)
			}
		}

		// Out-of-bounds index must fail
		if _, err := merkle.ProveInclusion(leaves, n, n); !errors.Is(err, merkle.ErrInvalidTreeBounds) {
			t.Fatalf("expected ErrInvalidTreeBounds for idx==n (%d), got %v", n, err)
		}
	}

	// 2. Exhaustive Consistency Proof verification across ALL 2,145 pairs 0 <= m <= n <= 64
	// Explicitly covers power-of-2 and non-power-of-2 transitions including 3->7, 4->7, 6->7, 7->63, 32->64.
	notableBoundaries := map[[2]uint64]bool{
		{3, 7}:  false,
		{4, 7}:  false,
		{6, 7}:  false,
		{5, 13}: false,
		{32, 64}: false,
	}

	for n := uint64(0); n <= maxLeaves; n++ {
		for m := uint64(0); m <= n; m++ {
			cPath, err := merkle.ProveConsistency(leaves, m, n)
			if err != nil {
				t.Fatalf("ProveConsistency(m=%d, n=%d) error: %v", m, n, err)
			}
			if err := merkle.VerifyConsistency(m, n, roots[m], roots[n], cPath); err != nil {
				t.Fatalf("VerifyConsistency(m=%d, n=%d) failed: %v", m, n, err)
			}
			if _, tracked := notableBoundaries[[2]uint64{m, n}]; tracked {
				notableBoundaries[[2]uint64{m, n}] = true
			}

			// Bit-flip forgery in consistency path must fail whenever path is non-empty
			if len(cPath) > 0 {
				badPath := make([][32]byte, len(cPath))
				copy(badPath, cPath)
				badPath[0][3] ^= 0x04
				if err := merkle.VerifyConsistency(m, n, roots[m], roots[n], badPath); !errors.Is(err, merkle.ErrInvalidConsistencyProof) {
					t.Fatalf("expected forged consistency proof rejection for (%d -> %d), got %v", m, n, err)
				}
			}
		}
	}

	for pair, covered := range notableBoundaries {
		if !covered {
			t.Fatalf("notable non-power-of-2 consistency boundary %d->%d was not exercised", pair[0], pair[1])
		}
	}

	// 3. Split-View / History Rewrite Attack Detection:
	// Suppose auditor holds trusted STH at m=4, and malicious log operator rewrites historical leaf 2
	// before appending leaves 4..6 (new size n=7). Consistency proof MUST fail!
	rewrittenLeaves := make([][32]byte, 7)
	copy(rewrittenLeaves, leaves[:7])
	rewrittenLeaves[2][0] ^= 0x01 // 1-bit historical rewrite in leaf 2
	forkedRoot7 := merkle.ComputeRootFromLeafHashes(rewrittenLeaves)
	forkedProof, err := merkle.ProveConsistency(rewrittenLeaves, 4, 7)
	if err != nil {
		t.Fatalf("ProveConsistency on rewritten tree: %v", err)
	}
	if err := merkle.VerifyConsistency(4, 7, roots[4], forkedRoot7, forkedProof); !errors.Is(err, merkle.ErrInvalidConsistencyProof) {
		t.Fatalf("split-view / history rewrite attack (4 -> 7) was NOT rejected: %v", err)
	}
}

func TestSignedTreeHeadEd25519Verification(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)

	root := merkle.HashLeaf([]byte("sth-test-leaf"))
	sth := merkle.SignTreeHead(priv, 42, 1734134400000, root)

	if err := merkle.VerifySTH(sth, pub); err != nil {
		t.Fatalf("VerifySTH valid STH failed: %v", err)
	}
	if err := merkle.VerifySTH(sth, nil); err != nil {
		t.Fatalf("VerifySTH self-key failed: %v", err)
	}
	if err := merkle.VerifySTH(sth, otherPub); !errors.Is(err, merkle.ErrInvalidSTHSignature) {
		t.Fatalf("expected pinned pubkey mismatch rejection, got %v", err)
	}

	// Mutating tree_size invalidates STH signature
	tamperedSize := proto.Clone(sth).(*sovereignv1.SignedTreeHead)
	tamperedSize.TreeSize = 43
	if err := merkle.VerifySTH(tamperedSize, pub); !errors.Is(err, merkle.ErrInvalidSTHSignature) {
		t.Fatalf("expected tampered tree_size rejection, got %v", err)
	}

	// Mutating 1 bit in root_hash invalidates STH signature
	tamperedRoot := proto.Clone(sth).(*sovereignv1.SignedTreeHead)
	tamperedRoot.RootHash = bytes.Clone(sth.RootHash)
	tamperedRoot.RootHash[31] ^= 0x01
	if err := merkle.VerifySTH(tamperedRoot, pub); !errors.Is(err, merkle.ErrInvalidSTHSignature) {
		t.Fatalf("expected tampered root_hash rejection, got %v", err)
	}
}

func BenchmarkMerkleVerifyInclusion1024(b *testing.B) {
	const treeSize = 1024
	leaves := make([][32]byte, treeSize)
	for i := 0; i < treeSize; i++ {
		leaves[i] = merkle.HashLeaf([]byte(fmt.Sprintf("bench-leaf-%04d", i)))
	}
	root := merkle.ComputeRootFromLeafHashes(leaves)
	const targetIdx = 731
	path, err := merkle.ProveInclusion(leaves, targetIdx, treeSize)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := merkle.VerifyInclusion(targetIdx, treeSize, leaves[targetIdx], root, path); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMerkleVerifyConsistency600To1024(b *testing.B) {
	const treeSize = 1024
	const firstSize = 600
	leaves := make([][32]byte, treeSize)
	for i := 0; i < treeSize; i++ {
		leaves[i] = merkle.HashLeaf([]byte(fmt.Sprintf("bench-leaf-%04d", i)))
	}
	firstRoot := merkle.ComputeRootFromLeafHashes(leaves[:firstSize])
	secondRoot := merkle.ComputeRootFromLeafHashes(leaves)
	cPath, err := merkle.ProveConsistency(leaves, firstSize, treeSize)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := merkle.VerifyConsistency(firstSize, treeSize, firstRoot, secondRoot, cPath); err != nil {
			b.Fatal(err)
		}
	}
}
