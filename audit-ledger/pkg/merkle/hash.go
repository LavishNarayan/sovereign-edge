// Package merkle implements an RFC 6962 Section 2.1 Certificate-Transparency-style
// SHA-256 Merkle Hash Tree with domain-separated leaf/interior hashing, Ed25519 Signed
// Tree Heads (STH), logarithmic Inclusion Proofs, and Consistency Proofs.
package merkle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

const (
	LeafHashPrefix     byte   = 0x00
	InteriorHashPrefix byte   = 0x01
	STHDomainPrefix    string = "SOVEREIGN-STH-V1\x00"
)

var (
	ErrInvalidTreeBounds       = errors.New("invalid merkle tree index or size bounds")
	ErrInvalidInclusionProof   = errors.New("merkle inclusion proof verification failed")
	ErrInvalidConsistencyProof = errors.New("merkle consistency proof verification failed")
	ErrInvalidSTHSignature     = errors.New("signed tree head Ed25519 signature verification failed")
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
	var buf [1 + 32 + 32]byte
	buf[0] = InteriorHashPrefix
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
}

// largestPowerOfTwoLessThan returns the largest power of 2 strictly less than n (for n > 1).
// Satisfies k < n <= 2k per RFC 6962 Section 2.1.
func largestPowerOfTwoLessThan(n uint64) uint64 {
	return uint64(1) << (bits.Len64(n-1) - 1)
}

// ComputeRootFromLeafHashes computes MTH(D_n) over pre-hashed leaves L_0..L_{n-1}.
func ComputeRootFromLeafHashes(leafHashes [][32]byte) [32]byte {
	n := uint64(len(leafHashes))
	if n == 0 {
		return EmptyRootHash()
	}
	if n == 1 {
		return leafHashes[0]
	}
	k := largestPowerOfTwoLessThan(n)
	left := ComputeRootFromLeafHashes(leafHashes[:k])
	right := ComputeRootFromLeafHashes(leafHashes[k:])
	return HashChildren(left, right)
}

// ProveInclusion computes PATH(leafIndex, D_{treeSize}) per RFC 6962 Section 2.1.1.
func ProveInclusion(leafHashes [][32]byte, leafIndex, treeSize uint64) ([][32]byte, error) {
	if treeSize == 0 || treeSize > uint64(len(leafHashes)) || leafIndex >= treeSize {
		return nil, fmt.Errorf("%w: leafIndex=%d treeSize=%d total=%d",
			ErrInvalidTreeBounds, leafIndex, treeSize, len(leafHashes))
	}
	return buildInclusionPath(leafHashes[:treeSize], leafIndex), nil
}

func buildInclusionPath(sub [][32]byte, m uint64) [][32]byte {
	n := uint64(len(sub))
	if n <= 1 {
		return nil
	}
	k := largestPowerOfTwoLessThan(n)
	if m < k {
		path := buildInclusionPath(sub[:k], m)
		return append(path, ComputeRootFromLeafHashes(sub[k:]))
	}
	path := buildInclusionPath(sub[k:], m-k)
	return append(path, ComputeRootFromLeafHashes(sub[:k]))
}

// VerifyInclusion verifies an RFC 6962 Merkle Inclusion Proof against expectedRoot.
func VerifyInclusion(leafIndex, treeSize uint64, leafHash, expectedRoot [32]byte, auditPath [][32]byte) error {
	if treeSize == 0 || leafIndex >= treeSize {
		return fmt.Errorf("%w: invalid bounds leafIndex=%d treeSize=%d", ErrInvalidInclusionProof, leafIndex, treeSize)
	}
	if len(auditPath) > 64 {
		return fmt.Errorf("%w: proof length %d exceeds 64-bit tree depth", ErrInvalidInclusionProof, len(auditPath))
	}
	gotRoot, rem, err := evalInclusionRoot(leafIndex, treeSize, leafHash, auditPath)
	if err != nil {
		return err
	}
	if len(rem) != 0 {
		return fmt.Errorf("%w: %d extraneous trailing hashes in proof", ErrInvalidInclusionProof, len(rem))
	}
	if gotRoot != expectedRoot {
		return fmt.Errorf("%w: computed root %x != expected %x", ErrInvalidInclusionProof, gotRoot[:8], expectedRoot[:8])
	}
	return nil
}

func evalInclusionRoot(m, n uint64, leafHash [32]byte, path [][32]byte) ([32]byte, [][32]byte, error) {
	var zero [32]byte
	if n == 1 {
		if m != 0 {
			return zero, nil, ErrInvalidInclusionProof
		}
		return leafHash, path, nil
	}
	if len(path) == 0 {
		return zero, nil, fmt.Errorf("%w: truncated audit path", ErrInvalidInclusionProof)
	}
	topSibling := path[len(path)-1]
	subPath := path[:len(path)-1]

	k := largestPowerOfTwoLessThan(n)
	if m < k {
		left, rem, err := evalInclusionRoot(m, k, leafHash, subPath)
		if err != nil {
			return zero, nil, err
		}
		return HashChildren(left, topSibling), rem, nil
	}
	right, rem, err := evalInclusionRoot(m-k, n-k, leafHash, subPath)
	if err != nil {
		return zero, nil, err
	}
	return HashChildren(topSibling, right), rem, nil
}

// ProveConsistency computes PROOF(firstSize, D_{secondSize}) per RFC 6962 Section 2.1.2.
func ProveConsistency(leafHashes [][32]byte, firstSize, secondSize uint64) ([][32]byte, error) {
	if firstSize > secondSize || secondSize > uint64(len(leafHashes)) {
		return nil, fmt.Errorf("%w: first=%d second=%d total=%d",
			ErrInvalidTreeBounds, firstSize, secondSize, len(leafHashes))
	}
	if firstSize == 0 || firstSize == secondSize {
		return nil, nil
	}
	return buildSubproof(firstSize, leafHashes[:secondSize], true), nil
}

func buildSubproof(m uint64, sub [][32]byte, startFromOldRoot bool) [][32]byte {
	n := uint64(len(sub))
	if m == n {
		if startFromOldRoot {
			return nil
		}
		return [][32]byte{ComputeRootFromLeafHashes(sub)}
	}
	k := largestPowerOfTwoLessThan(n)
	if m <= k {
		path := buildSubproof(m, sub[:k], startFromOldRoot)
		return append(path, ComputeRootFromLeafHashes(sub[k:]))
	}
	path := buildSubproof(m-k, sub[k:], false)
	return append(path, ComputeRootFromLeafHashes(sub[:k]))
}

// VerifyConsistency cryptographically proves that the tree of secondSize (secondRoot) is a strict
// append-only extension of the historical tree of firstSize (firstRoot) per RFC 6962 Section 2.1.2.
func VerifyConsistency(firstSize, secondSize uint64, firstRoot, secondRoot [32]byte, consistencyPath [][32]byte) error {
	if firstSize > secondSize {
		return fmt.Errorf("%w: firstSize %d > secondSize %d", ErrInvalidConsistencyProof, firstSize, secondSize)
	}
	if len(consistencyPath) > 128 {
		return fmt.Errorf("%w: consistency proof length %d exceeds depth bound", ErrInvalidConsistencyProof, len(consistencyPath))
	}
	if firstSize == 0 {
		if firstRoot != EmptyRootHash() {
			return fmt.Errorf("%w: size-0 tree must have RFC 6962 empty root hash", ErrInvalidConsistencyProof)
		}
		if len(consistencyPath) != 0 {
			return fmt.Errorf("%w: size-0 consistency proof must be empty", ErrInvalidConsistencyProof)
		}
		if secondSize == 0 && secondRoot != EmptyRootHash() {
			return fmt.Errorf("%w: second size-0 root mismatch", ErrInvalidConsistencyProof)
		}
		return nil
	}
	if firstSize == secondSize {
		if len(consistencyPath) != 0 {
			return fmt.Errorf("%w: equal-size consistency proof must be empty", ErrInvalidConsistencyProof)
		}
		if firstRoot != secondRoot {
			return fmt.Errorf("%w: equal tree size %d has divergent roots (split-view detected)", ErrInvalidConsistencyProof, firstSize)
		}
		return nil
	}

	gotOld, gotNew, rem, err := evalConsistencySubproof(firstSize, secondSize, true, firstRoot, consistencyPath)
	if err != nil {
		return err
	}
	if len(rem) != 0 {
		return fmt.Errorf("%w: %d extraneous hashes in consistency proof", ErrInvalidConsistencyProof, len(rem))
	}
	if gotOld != firstRoot {
		return fmt.Errorf("%w: recomputed old root %x != trusted firstRoot %x", ErrInvalidConsistencyProof, gotOld[:8], firstRoot[:8])
	}
	if gotNew != secondRoot {
		return fmt.Errorf("%w: recomputed new root %x != secondRoot %x", ErrInvalidConsistencyProof, gotNew[:8], secondRoot[:8])
	}
	return nil
}

func evalConsistencySubproof(
	m, n uint64,
	startFromOldRoot bool,
	trustedFirstRoot [32]byte,
	path [][32]byte,
) (oldHash, newHash [32]byte, rem [][32]byte, err error) {
	var zero [32]byte
	if m == n {
		if startFromOldRoot {
			return trustedFirstRoot, trustedFirstRoot, path, nil
		}
		if len(path) == 0 {
			return zero, zero, nil, fmt.Errorf("%w: truncated subproof at exact subtree", ErrInvalidConsistencyProof)
		}
		h := path[len(path)-1]
		return h, h, path[:len(path)-1], nil
	}
	if len(path) == 0 {
		return zero, zero, nil, fmt.Errorf("%w: truncated consistency path", ErrInvalidConsistencyProof)
	}
	topSibling := path[len(path)-1]
	subPath := path[:len(path)-1]

	k := largestPowerOfTwoLessThan(n)
	if m <= k {
		subOld, subNew, rest, err := evalConsistencySubproof(m, k, startFromOldRoot, trustedFirstRoot, subPath)
		if err != nil {
			return zero, zero, nil, err
		}
		return subOld, HashChildren(subNew, topSibling), rest, nil
	}
	subOld, subNew, rest, err := evalConsistencySubproof(m-k, n-k, false, trustedFirstRoot, subPath)
	if err != nil {
		return zero, zero, nil, err
	}
	return HashChildren(topSibling, subOld), HashChildren(topSibling, subNew), rest, nil
}

// BuildSTHTranscript encodes the canonical Signed Tree Head byte transcript per docs/PROTOCOL.md Section 7.
func BuildSTHTranscript(treeSize uint64, timestampUnixMs int64, rootHash [32]byte) []byte {
	var buf [len(STHDomainPrefix) + 8 + 8 + 32]byte
	n := copy(buf[:], STHDomainPrefix)
	binary.BigEndian.PutUint64(buf[n:n+8], treeSize)
	binary.BigEndian.PutUint64(buf[n+8:n+16], uint64(timestampUnixMs))
	copy(buf[n+16:], rootHash[:])
	return buf[:]
}

// SignTreeHead produces an Ed25519-signed SignedTreeHead protobuf record.
func SignTreeHead(priv ed25519.PrivateKey, treeSize uint64, timestampUnixMs int64, rootHash [32]byte) *sovereignv1.SignedTreeHead {
	pub := priv.Public().(ed25519.PublicKey)
	transcript := BuildSTHTranscript(treeSize, timestampUnixMs, rootHash)
	sig := ed25519.Sign(priv, transcript)
	return &sovereignv1.SignedTreeHead{
		TreeSize:            treeSize,
		TimestampUnixMs:     timestampUnixMs,
		RootHash:            bytes.Clone(rootHash[:]),
		SignerPubkeyEd25519: bytes.Clone(pub),
		SignatureEd25519:    sig,
	}
}

// VerifySTH validates the Ed25519 signature and structure of a SignedTreeHead.
func VerifySTH(sth *sovereignv1.SignedTreeHead, trustedPub ed25519.PublicKey) error {
	if sth == nil {
		return fmt.Errorf("%w: nil STH", ErrInvalidSTHSignature)
	}
	if len(sth.GetRootHash()) != 32 {
		return fmt.Errorf("%w: invalid root_hash length %d", ErrInvalidSTHSignature, len(sth.GetRootHash()))
	}
	if len(sth.GetSignatureEd25519()) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length %d", ErrInvalidSTHSignature, len(sth.GetSignatureEd25519()))
	}
	pub := trustedPub
	if len(pub) == 0 {
		pub = ed25519.PublicKey(sth.GetSignerPubkeyEd25519())
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid public key length %d", ErrInvalidSTHSignature, len(pub))
	}
	if len(trustedPub) == ed25519.PublicKeySize && len(sth.GetSignerPubkeyEd25519()) > 0 && !bytes.Equal(trustedPub, sth.GetSignerPubkeyEd25519()) {
		return fmt.Errorf("%w: STH signer public key does not match pinned authority", ErrInvalidSTHSignature)
	}
	var root [32]byte
	copy(root[:], sth.GetRootHash())
	transcript := BuildSTHTranscript(sth.GetTreeSize(), sth.GetTimestampUnixMs(), root)
	if !ed25519.Verify(pub, transcript, sth.GetSignatureEd25519()) {
		return ErrInvalidSTHSignature
	}
	return nil
}

// SliceToBytes converts [][32]byte proof hashes into Protobuf [][]byte slices.
func SliceToBytes(hashes [][32]byte) [][]byte {
	out := make([][]byte, len(hashes))
	for i := range hashes {
		out[i] = bytes.Clone(hashes[i][:])
	}
	return out
}

// BytesToSlice validates and converts Protobuf [][]byte proof hashes into [][32]byte.
func BytesToSlice(raw [][]byte) ([][32]byte, error) {
	out := make([][32]byte, len(raw))
	for i, b := range raw {
		if len(b) != 32 {
			return nil, fmt.Errorf("invalid 32-byte sha256 hash at proof index %d (len=%d)", i, len(b))
		}
		copy(out[i][:], b)
	}
	return out, nil
}
