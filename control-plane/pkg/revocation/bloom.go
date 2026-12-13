// Package revocation implements the Sovereign Edge Real-Time Certificate Revocation Engine,
// combining Kirsch-Mitzenmacher double-hashing Bloom filters with monotonic epoch delta streams.
package revocation

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

const (
	DefaultBloomBits   uint32 = 16384 // 2 KiB bitset (<0.02% FPR at 1,000 revoked identities)
	DefaultBloomHashes uint32 = 7
)

var ErrInvalidBloomSnapshot = errors.New("invalid bloom filter snapshot")

// BloomFilter implements a lock-free-cloneable Kirsch-Mitzenmacher SHA-256 double-hashing Bloom filter.
// Thread safety across concurrent writers/readers is coordinated by the owning Hub.
type BloomFilter struct {
	bitCount  uint32
	hashCount uint32
	bits      []byte
	itemCount uint32
}

// NewBloomFilter allocates a BloomFilter rounded up to a byte-aligned bit count.
func NewBloomFilter(bitCount, hashCount uint32) *BloomFilter {
	if bitCount < 64 {
		bitCount = DefaultBloomBits
	}
	if bitCount%8 != 0 {
		bitCount += 8 - (bitCount % 8)
	}
	if hashCount == 0 || hashCount > 32 {
		hashCount = DefaultBloomHashes
	}
	return &BloomFilter{
		bitCount:  bitCount,
		hashCount: hashCount,
		bits:      make([]byte, bitCount/8),
	}
}

// BloomFilterFromProto reconstructs and validates a BloomFilter from a wire snapshot.
func BloomFilterFromProto(snap *sovereignv1.BloomFilterSnapshot) (*BloomFilter, error) {
	if snap == nil {
		return nil, fmt.Errorf("%w: nil snapshot", ErrInvalidBloomSnapshot)
	}
	if snap.BitCount < 64 || snap.BitCount%8 != 0 {
		return nil, fmt.Errorf("%w: invalid bit_count %d", ErrInvalidBloomSnapshot, snap.BitCount)
	}
	if snap.HashCount == 0 || snap.HashCount > 32 {
		return nil, fmt.Errorf("%w: invalid hash_count %d", ErrInvalidBloomSnapshot, snap.HashCount)
	}
	if uint32(len(snap.Bits)) != snap.BitCount/8 {
		return nil, fmt.Errorf("%w: byte slice length %d != expected %d", ErrInvalidBloomSnapshot, len(snap.Bits), snap.BitCount/8)
	}
	return &BloomFilter{
		bitCount:  snap.BitCount,
		hashCount: snap.HashCount,
		bits:      bytes.Clone(snap.Bits),
		itemCount: snap.ItemCount,
	}, nil
}

// Add inserts an arbitrary string key into the Bloom filter.
func (b *BloomFilter) Add(key string) {
	h1, h2 := hashPair(key)
	m := uint64(b.bitCount)
	for i := uint32(0); i < b.hashCount; i++ {
		idx := (h1 + uint64(i)*h2) % m
		b.bits[idx/8] |= byte(1 << (idx % 8))
	}
	b.itemCount++
}

// AddSerial inserts a certificate serial number with domain separation.
func (b *BloomFilter) AddSerial(serialHex string) {
	if serialHex != "" {
		b.Add("serial:" + serialHex)
	}
}

// AddSPIFFE inserts a workload SPIFFE ID with domain separation.
func (b *BloomFilter) AddSPIFFE(spiffeID string) {
	if spiffeID != "" {
		b.Add("spiffe:" + spiffeID)
	}
}

// MightContain reports whether key may be in the set (0% false negatives).
func (b *BloomFilter) MightContain(key string) bool {
	h1, h2 := hashPair(key)
	m := uint64(b.bitCount)
	for i := uint32(0); i < b.hashCount; i++ {
		idx := (h1 + uint64(i)*h2) % m
		if (b.bits[idx/8] & byte(1<<(idx%8))) == 0 {
			return false
		}
	}
	return true
}

// MightContainSerial reports whether serialHex may be revoked.
func (b *BloomFilter) MightContainSerial(serialHex string) bool {
	if serialHex == "" {
		return false
	}
	return b.MightContain("serial:" + serialHex)
}

// MightContainSPIFFE reports whether spiffeID may be revoked.
func (b *BloomFilter) MightContainSPIFFE(spiffeID string) bool {
	if spiffeID == "" {
		return false
	}
	return b.MightContain("spiffe:" + spiffeID)
}

// ItemCount returns the number of inserted domain keys.
func (b *BloomFilter) ItemCount() uint32 {
	return b.itemCount
}

// ToProto produces an immutable wire snapshot of the Bloom filter state.
func (b *BloomFilter) ToProto() *sovereignv1.BloomFilterSnapshot {
	return &sovereignv1.BloomFilterSnapshot{
		BitCount:  b.bitCount,
		HashCount: b.hashCount,
		Bits:      bytes.Clone(b.bits),
		ItemCount: b.itemCount,
	}
}

func hashPair(key string) (uint64, uint64) {
	sum := sha256.Sum256([]byte(key))
	h1 := binary.BigEndian.Uint64(sum[0:8])
	// Force h2 odd so gcd(h2, m) == 1 for power-of-two bit arrays.
	h2 := binary.BigEndian.Uint64(sum[8:16]) | 1
	return h1, h2
}
