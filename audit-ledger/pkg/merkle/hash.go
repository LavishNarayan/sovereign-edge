// Package merkle implements RFC 6962 domain-separated SHA-256 Merkle hashing primitives.
package merkle

import "crypto/sha256"

const (
	LeafHashPrefix     byte = 0x00
	InteriorHashPrefix byte = 0x01
)

// EmptyRootHash returns the RFC 6962 empty tree root hash SHA-256("").
func EmptyRootHash() [32]byte {
	return sha256.Sum256(nil)
}

// HashLeaf computes SHA-256(0x00 || leafBytes) per RFC 6962 Section 2.1.
func HashLeaf(leafBytes []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{LeafHashPrefix})
	h.Write(leafBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// HashChildren computes SHA-256(0x01 || left || right) per RFC 6962 Section 2.1.
func HashChildren(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{InteriorHashPrefix})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
