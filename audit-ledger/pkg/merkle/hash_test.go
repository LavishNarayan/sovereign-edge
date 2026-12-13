package merkle_test

import (
	"testing"

	"github.com/sovereign-edge/sovereign-edge/audit-ledger/pkg/merkle"
)

func TestRFC6962DomainSeparation(t *testing.T) {
	t.Parallel()

	leafA := merkle.HashLeaf([]byte("audit-entry-a"))
	leafB := merkle.HashLeaf([]byte("audit-entry-b"))
	if leafA == leafB {
		t.Fatal("distinct leaves produced identical hashes")
	}

	var combined [64]byte
	copy(combined[:32], leafA[:])
	copy(combined[32:], leafB[:])

	// Second-preimage defense: HashLeaf(L||R) MUST NOT equal HashChildren(L, R).
	asLeaf := merkle.HashLeaf(combined[:])
	asInterior := merkle.HashChildren(leafA, leafB)
	if asLeaf == asInterior {
		t.Fatal("domain separation failure: leaf hash collided with interior node hash")
	}
}
