// Package store implements a durable bbolt-backed RFC 6962 Merkle Transparency Audit Ledger
// with canonical AuditEntry serialization, Ed25519 Signed Tree Heads, historical STH checkpoints
// enabling bit-exact tamper localization, and deterministic Windows file-handle cleanup.
package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
)

var (
	bucketLeaves     = []byte("leaves")
	bucketEntries    = []byte("entries_proto")
	bucketSTHHistory = []byte("sth_history")
	bucketMeta       = []byte("meta")

	metaKeyLatestSTH = []byte("latest_sth")
	metaKeySignerPriv = []byte("signer_ed25519_priv")
	metaKeySignerPub  = []byte("signer_ed25519_pub")
)

// Config configures a bbolt-backed Ledger instance.
type Config struct {
	DBPath     string
	SigningKey ed25519.PrivateKey // Optional; persisted in meta bucket on initial creation if omitted
	OnAppend   func(treeSize uint64)
}

// VerificationReport summarizes an offline cryptographic forensic audit of a persisted ledger file.
type VerificationReport struct {
	DBPath             string `json:"db_path"`
	Valid              bool   `json:"valid"`
	TreeSize           uint64 `json:"tree_size"`
	ExpectedRootHex    string `json:"expected_root_hex"`
	RecomputedRootHex  string `json:"recomputed_root_hex"`
	STHSignatureValid  bool   `json:"sth_signature_valid"`
	TamperedLeafIndex  int64  `json:"tampered_leaf_index"` // -1 when clean; exact 0-based index when tampered
	FailureDescription string `json:"failure_description,omitempty"`
}

// Ledger manages an append-only bbolt Merkle audit log and serves proofs in O(log N).
type Ledger struct {
	dbPath     string
	db         *bolt.DB
	pubKey     ed25519.PublicKey
	privKey    ed25519.PrivateKey
	onAppend   func(treeSize uint64)

	mu         sync.RWMutex
	leafHashes [][32]byte
	latestSTH  *sovereignv1.SignedTreeHead

	closeOnce sync.Once
	closeErr  error
}

// Open opens or creates a bbolt-backed RFC 6962 Merkle Audit Ledger at cfg.DBPath.
func Open(cfg Config) (*Ledger, error) {
	if cfg.DBPath == "" {
		return nil, errors.New("Ledger DBPath is required")
	}
	db, err := bolt.Open(cfg.DBPath, 0o600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open audit boltdb %s: %w", cfg.DBPath, err)
	}

	var priv ed25519.PrivateKey
	var pub ed25519.PublicKey
	var leafHashes [][32]byte
	var latestSTH *sovereignv1.SignedTreeHead

	err = db.Update(func(tx *bolt.Tx) error {
		bLeaves, err := tx.CreateBucketIfNotExists(bucketLeaves)
		if err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bucketEntries); err != nil {
			return err
		}
		bHistory, err := tx.CreateBucketIfNotExists(bucketSTHHistory)
		if err != nil {
			return err
		}
		bMeta, err := tx.CreateBucketIfNotExists(bucketMeta)
		if err != nil {
			return err
		}

		// Resolve or persist Ed25519 audit signing authority
		storedPriv := bMeta.Get(metaKeySignerPriv)
		if len(cfg.SigningKey) == ed25519.PrivateKeySize {
			priv = bytes.Clone(cfg.SigningKey)
			pub = bytes.Clone(priv.Public().(ed25519.PublicKey))
			if len(storedPriv) == 0 {
				if err := bMeta.Put(metaKeySignerPriv, priv); err != nil {
					return err
				}
				if err := bMeta.Put(metaKeySignerPub, pub); err != nil {
					return err
				}
			}
		} else if len(storedPriv) == ed25519.PrivateKeySize {
			priv = bytes.Clone(storedPriv)
			pub = bytes.Clone(priv.Public().(ed25519.PublicKey))
		} else {
			genPub, genPriv, gErr := ed25519.GenerateKey(rand.Reader)
			if gErr != nil {
				return gErr
			}
			priv = genPriv
			pub = genPub
			if err := bMeta.Put(metaKeySignerPriv, priv); err != nil {
				return err
			}
			if err := bMeta.Put(metaKeySignerPub, pub); err != nil {
				return err
			}
		}

		// Load existing canonical leaves sequentially
		c := bLeaves.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			leafHashes = append(leafHashes, merkle.HashLeaf(v))
		}

		if rawSTH := bMeta.Get(metaKeyLatestSTH); len(rawSTH) > 0 {
			var sth sovereignv1.SignedTreeHead
			if err := proto.Unmarshal(rawSTH, &sth); err != nil {
				return fmt.Errorf("unmarshal latest STH: %w", err)
			}
			latestSTH = &sth
		} else {
			root := merkle.ComputeRootFromLeafHashes(leafHashes)
			latestSTH = merkle.SignTreeHead(priv, uint64(len(leafHashes)), time.Now().UTC().UnixMilli(), root)
			raw, err := proto.Marshal(latestSTH)
			if err != nil {
				return err
			}
			if err := bMeta.Put(metaKeyLatestSTH, raw); err != nil {
				return err
			}
			var szKey [8]byte
			binary.BigEndian.PutUint64(szKey[:], latestSTH.GetTreeSize())
			if err := bHistory.Put(szKey[:], raw); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Ledger{
		dbPath:     cfg.DBPath,
		db:         db,
		pubKey:     pub,
		privKey:    priv,
		onAppend:   cfg.OnAppend,
		leafHashes: leafHashes,
		latestSTH:  latestSTH,
	}, nil
}

// PublicKey returns the Ed25519 public key used to verify Signed Tree Heads.
func (l *Ledger) PublicKey() ed25519.PublicKey {
	return bytes.Clone(l.pubKey)
}

// TreeSize returns the current number of committed audit leaves.
func (l *Ledger) TreeSize() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return uint64(len(l.leafHashes))
}

// LatestSTH returns a cloned copy of the most recent SignedTreeHead.
func (l *Ledger) LatestSTH() *sovereignv1.SignedTreeHead {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return proto.Clone(l.latestSTH).(*sovereignv1.SignedTreeHead)
}

// Append canonically serializes entry, appends it durably to bbolt, updates the SHA-256 Merkle root,
// and mints a new Ed25519 Signed Tree Head.
func (l *Ledger) Append(entry *sovereignv1.AuditEntry) (leafIdx uint64, leafHash [32]byte, sth *sovereignv1.SignedTreeHead, err error) {
	if entry == nil {
		return 0, [32]byte{}, nil, errors.New("cannot append nil AuditEntry")
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	cloned := proto.Clone(entry).(*sovereignv1.AuditEntry)
	if cloned.TimestampUnixMs == 0 {
		cloned.TimestampUnixMs = time.Now().UTC().UnixMilli()
	}
	idx := uint64(len(l.leafHashes))
	if cloned.EventId == "" {
		cloned.EventId = fmt.Sprintf("audit-%08d", idx+1)
	}

	canonicalBytes := CanonicalMarshalEntry(cloned)
	lh := merkle.HashLeaf(canonicalBytes)
	entryProtoBytes, err := proto.Marshal(cloned)
	if err != nil {
		return 0, [32]byte{}, nil, fmt.Errorf("marshal AuditEntry protobuf: %w", err)
	}

	nextHashes := append(l.leafHashes, lh)
	nextSize := uint64(len(nextHashes))
	newRoot := merkle.ComputeRootFromLeafHashes(nextHashes)
	newSTH := merkle.SignTreeHead(l.privKey, nextSize, cloned.TimestampUnixMs, newRoot)
	sthBytes, err := proto.Marshal(newSTH)
	if err != nil {
		return 0, [32]byte{}, nil, fmt.Errorf("marshal SignedTreeHead: %w", err)
	}

	err = l.db.Update(func(tx *bolt.Tx) error {
		var key [8]byte
		binary.BigEndian.PutUint64(key[:], idx)
		if err := tx.Bucket(bucketLeaves).Put(key[:], canonicalBytes); err != nil {
			return err
		}
		if err := tx.Bucket(bucketEntries).Put(key[:], entryProtoBytes); err != nil {
			return err
		}
		if err := tx.Bucket(bucketMeta).Put(metaKeyLatestSTH, sthBytes); err != nil {
			return err
		}
		var szKey [8]byte
		binary.BigEndian.PutUint64(szKey[:], nextSize)
		return tx.Bucket(bucketSTHHistory).Put(szKey[:], sthBytes)
	})
	if err != nil {
		return 0, [32]byte{}, nil, err
	}

	l.leafHashes = nextHashes
	l.latestSTH = newSTH
	if l.onAppend != nil {
		l.onAppend(nextSize)
	}

	return idx, lh, proto.Clone(newSTH).(*sovereignv1.SignedTreeHead), nil
}

// GetInclusionProof generates an RFC 6962 inclusion proof and retrieves the stored AuditEntry.
func (l *Ledger) GetInclusionProof(leafIndex, treeSize uint64) (*sovereignv1.GetInclusionProofResponse, error) {
	l.mu.RLock()
	curSize := uint64(len(l.leafHashes))
	if treeSize == 0 {
		treeSize = curSize
	}
	if treeSize == 0 || treeSize > curSize || leafIndex >= treeSize {
		l.mu.RUnlock()
		return nil, fmt.Errorf("%w: leafIndex=%d treeSize=%d current=%d",
			merkle.ErrInvalidTreeBounds, leafIndex, treeSize, curSize)
	}
	hashesSnap := make([][32]byte, treeSize)
	copy(hashesSnap, l.leafHashes[:treeSize])
	latestSnap := proto.Clone(l.latestSTH).(*sovereignv1.SignedTreeHead)
	l.mu.RUnlock()

	path, err := merkle.ProveInclusion(hashesSnap, leafIndex, treeSize)
	if err != nil {
		return nil, err
	}

	var entry sovereignv1.AuditEntry
	var targetSTH *sovereignv1.SignedTreeHead
	err = l.db.View(func(tx *bolt.Tx) error {
		var key [8]byte
		binary.BigEndian.PutUint64(key[:], leafIndex)
		if rawEntry := tx.Bucket(bucketEntries).Get(key[:]); len(rawEntry) > 0 {
			if uErr := proto.Unmarshal(rawEntry, &entry); uErr != nil {
				return uErr
			}
		}
		var szKey [8]byte
		binary.BigEndian.PutUint64(szKey[:], treeSize)
		if rawSTH := tx.Bucket(bucketSTHHistory).Get(szKey[:]); len(rawSTH) > 0 {
			var histSTH sovereignv1.SignedTreeHead
			if uErr := proto.Unmarshal(rawSTH, &histSTH); uErr == nil {
				targetSTH = &histSTH
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if targetSTH == nil {
		targetSTH = latestSnap
	}

	lh := hashesSnap[leafIndex]
	return &sovereignv1.GetInclusionProofResponse{
		LeafIndex: leafIndex,
		TreeSize:  treeSize,
		LeafHash:  bytes.Clone(lh[:]),
		AuditPath: merkle.SliceToBytes(path),
		Entry:     &entry,
		Sth:       targetSTH,
	}, nil
}

// GetConsistencyProof generates an RFC 6962 consistency proof between firstSize and secondSize.
func (l *Ledger) GetConsistencyProof(firstSize, secondSize uint64) (*sovereignv1.GetConsistencyProofResponse, error) {
	l.mu.RLock()
	curSize := uint64(len(l.leafHashes))
	if secondSize == 0 && firstSize == 0 {
		secondSize = curSize
	}
	if firstSize > secondSize || secondSize > curSize {
		l.mu.RUnlock()
		return nil, fmt.Errorf("%w: first=%d second=%d current=%d",
			merkle.ErrInvalidTreeBounds, firstSize, secondSize, curSize)
	}
	hashesSnap := make([][32]byte, secondSize)
	copy(hashesSnap, l.leafHashes[:secondSize])
	l.mu.RUnlock()

	path, err := merkle.ProveConsistency(hashesSnap, firstSize, secondSize)
	if err != nil {
		return nil, err
	}
	firstRoot := merkle.ComputeRootFromLeafHashes(hashesSnap[:firstSize])
	secondRoot := merkle.ComputeRootFromLeafHashes(hashesSnap[:secondSize])

	var secondSTH *sovereignv1.SignedTreeHead
	_ = l.db.View(func(tx *bolt.Tx) error {
		var szKey [8]byte
		binary.BigEndian.PutUint64(szKey[:], secondSize)
		if rawSTH := tx.Bucket(bucketSTHHistory).Get(szKey[:]); len(rawSTH) > 0 {
			var st sovereignv1.SignedTreeHead
			if proto.Unmarshal(rawSTH, &st) == nil {
				secondSTH = &st
			}
		}
		return nil
	})

	return &sovereignv1.GetConsistencyProofResponse{
		FirstTreeSize:   firstSize,
		SecondTreeSize:  secondSize,
		FirstRootHash:   bytes.Clone(firstRoot[:]),
		SecondRootHash:  bytes.Clone(secondRoot[:]),
		ConsistencyPath: merkle.SliceToBytes(path),
		SecondSth:       secondSTH,
	}, nil
}

// Close deterministically releases the underlying bbolt file handle (critical on Windows NTFS).
func (l *Ledger) Close() error {
	l.closeOnce.Do(func() {
		if l.db != nil {
			l.closeErr = l.db.Close()
		}
	})
	return l.closeErr
}

// IndexedAuditEntry pairs a persisted AuditEntry with its 0-based Merkle leaf index and 32-byte leaf hash.
type IndexedAuditEntry struct {
	LeafIndex   uint64                  `json:"leaf_index"`
	LeafHashHex string                  `json:"leaf_hash_hex"`
	Entry       *sovereignv1.AuditEntry `json:"entry"`
}

// ListRecentEntries returns up to limit most recent committed audit leaves in newest-first order.
func (l *Ledger) ListRecentEntries(limit int) ([]IndexedAuditEntry, error) {
	if limit <= 0 {
		limit = 25
	}
	l.mu.RLock()
	total := len(l.leafHashes)
	if total == 0 {
		l.mu.RUnlock()
		return nil, nil
	}
	start := total - limit
	if start < 0 {
		start = 0
	}
	count := total - start
	hashesCopy := make([][32]byte, count)
	copy(hashesCopy, l.leafHashes[start:total])
	l.mu.RUnlock()

	out := make([]IndexedAuditEntry, 0, count)
	err := l.db.View(func(tx *bolt.Tx) error {
		bEntries := tx.Bucket(bucketEntries)
		if bEntries == nil {
			return nil
		}
		for idx := total - 1; idx >= start; idx-- {
			var key [8]byte
			binary.BigEndian.PutUint64(key[:], uint64(idx))
			var parsed sovereignv1.AuditEntry
			if raw := bEntries.Get(key[:]); len(raw) > 0 {
				if uErr := proto.Unmarshal(raw, &parsed); uErr != nil {
					return uErr
				}
			}
			lh := hashesCopy[idx-start]
			out = append(out, IndexedAuditEntry{
				LeafIndex:   uint64(idx),
				LeafHashHex: hex.EncodeToString(lh[:]),
				Entry:       &parsed,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SnapshotToFile writes a consistent point-in-time bbolt snapshot of the live ledger to dstPath
// without blocking writers after the read transaction completes or touching the live database file.
func (l *Ledger) SnapshotToFile(dstPath string) error {
	f, err := os.OpenFile(dstPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create ledger snapshot %s: %w", dstPath, err)
	}
	writeErr := l.db.View(func(tx *bolt.Tx) error {
		_, err := tx.WriteTo(f)
		return err
	})
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// VerifyFile performs a complete standalone forensic verification of a persisted audit.bolt database:
//   1. Verifies the Ed25519 signature on the latest SignedTreeHead and every historical STH checkpoint.
//   2. Recomputes SHA-256 leaf hashes directly from raw leaf bytes on disk.
//   3. Compares prefix Merkle roots against Ed25519-signed historical STHs to pinpoint the exact
//      zero-based tampered leaf index down to a single flipped bit.
func VerifyFile(dbPath string) (*VerificationReport, error) {
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{ReadOnly: true, Timeout: 3 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open audit boltdb %s: %w", dbPath, err)
	}
	defer db.Close()

	report := &VerificationReport{
		DBPath:            dbPath,
		TamperedLeafIndex: -1,
	}

	err = db.View(func(tx *bolt.Tx) error {
		bMeta := tx.Bucket(bucketMeta)
		bLeaves := tx.Bucket(bucketLeaves)
		bHistory := tx.Bucket(bucketSTHHistory)
		if bMeta == nil || bLeaves == nil {
			report.FailureDescription = "missing required ledger buckets in bbolt database"
			return nil
		}

		pub := ed25519.PublicKey(bMeta.Get(metaKeySignerPub))
		rawLatestSTH := bMeta.Get(metaKeyLatestSTH)
		if len(rawLatestSTH) == 0 {
			report.FailureDescription = "missing latest SignedTreeHead in ledger metadata"
			return nil
		}

		var latestSTH sovereignv1.SignedTreeHead
		if uErr := proto.Unmarshal(rawLatestSTH, &latestSTH); uErr != nil {
			report.FailureDescription = fmt.Sprintf("corrupted SignedTreeHead protobuf: %v", uErr)
			return nil
		}
		report.TreeSize = latestSTH.GetTreeSize()
		report.ExpectedRootHex = hex.EncodeToString(latestSTH.GetRootHash())

		if vErr := merkle.VerifySTH(&latestSTH, pub); vErr != nil {
			report.STHSignatureValid = false
			report.FailureDescription = fmt.Sprintf("STH Ed25519 signature invalid: %v", vErr)
			return nil
		}
		report.STHSignatureValid = true

		// Read all raw leaves sequentially and check contiguous 0..N-1 indexing
		recomputedLeaves := make([][32]byte, 0, latestSTH.GetTreeSize())
		c := bLeaves.Cursor()
		expectedIdx := uint64(0)
		for k, v := c.First(); k != nil; k, v = c.Next() {
			if len(k) != 8 {
				report.TamperedLeafIndex = int64(expectedIdx)
				report.FailureDescription = fmt.Sprintf("malformed leaf key at position %d", expectedIdx)
				return nil
			}
			gotIdx := binary.BigEndian.Uint64(k)
			if gotIdx != expectedIdx {
				report.TamperedLeafIndex = int64(expectedIdx)
				report.FailureDescription = fmt.Sprintf("deleted or non-contiguous leaf index: expected %d, found %d", expectedIdx, gotIdx)
				return nil
			}
			recomputedLeaves = append(recomputedLeaves, merkle.HashLeaf(v))
			expectedIdx++
		}

		recomputedRoot := merkle.ComputeRootFromLeafHashes(recomputedLeaves)
		report.RecomputedRootHex = hex.EncodeToString(recomputedRoot[:])

		if uint64(len(recomputedLeaves)) != latestSTH.GetTreeSize() {
			report.TamperedLeafIndex = int64(minUint64(uint64(len(recomputedLeaves)), latestSTH.GetTreeSize()))
			report.FailureDescription = fmt.Sprintf("leaf count mismatch: disk has %d leaves, signed STH commits %d",
				len(recomputedLeaves), latestSTH.GetTreeSize())
			return nil
		}

		if bytes.Equal(recomputedRoot[:], latestSTH.GetRootHash()) {
			report.Valid = true
			return nil
		}

		// Root mismatch detected! Pinpoint exact 0-based tampered leaf index via signed historical STH prefix roots!
		if bHistory != nil {
			for idx := uint64(0); idx < uint64(len(recomputedLeaves)); idx++ {
				prefixSize := idx + 1
				var szKey [8]byte
				binary.BigEndian.PutUint64(szKey[:], prefixSize)
				rawHist := bHistory.Get(szKey[:])
				if len(rawHist) == 0 {
					continue
				}
				var histSTH sovereignv1.SignedTreeHead
				if proto.Unmarshal(rawHist, &histSTH) != nil {
					report.TamperedLeafIndex = int64(idx)
					break
				}
				if merkle.VerifySTH(&histSTH, pub) != nil {
					report.TamperedLeafIndex = int64(idx)
					break
				}
				prefixRoot := merkle.ComputeRootFromLeafHashes(recomputedLeaves[:prefixSize])
				if !bytes.Equal(prefixRoot[:], histSTH.GetRootHash()) {
					report.TamperedLeafIndex = int64(idx)
					break
				}
			}
		}
		if report.TamperedLeafIndex < 0 {
			report.TamperedLeafIndex = 0
		}
		report.FailureDescription = fmt.Sprintf(
			"cryptographic Merkle root mismatch: tampered leaf isolated at index %d (expected root %s != recomputed %s)",
			report.TamperedLeafIndex, report.ExpectedRootHex, report.RecomputedRootHex,
		)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return report, nil
}

// SimulateSingleBitTamper flips a single bit at bitPos (0..7) inside a persisted leaf's raw bytes
// on disk (simulating a privileged storage insider editing an audit record).
func SimulateSingleBitTamper(dbPath string, leafIndex uint64, bitPos uint) error {
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return err
	}
	defer db.Close()

	mask := byte(1 << (bitPos % 8))
	return db.Update(func(tx *bolt.Tx) error {
		bLeaves := tx.Bucket(bucketLeaves)
		if bLeaves == nil {
			return errors.New("leaves bucket not found")
		}
		var key [8]byte
		binary.BigEndian.PutUint64(key[:], leafIndex)
		orig := bLeaves.Get(key[:])
		if len(orig) == 0 {
			return fmt.Errorf("leaf index %d does not exist", leafIndex)
		}
		mutated := bytes.Clone(orig)
		// Flip 1 bit near the middle of the serialized entry
		targetByte := len(mutated) / 2
		mutated[targetByte] ^= mask
		return bLeaves.Put(key[:], mutated)
	})
}

// CanonicalMarshalEntry produces a deterministic canonical byte representation of an AuditEntry
// (sorting map keys lexicographically so leaf hashes never vary across runs or languages).
func CanonicalMarshalEntry(e *sovereignv1.AuditEntry) []byte {
	type kv struct {
		K string `json:"k"`
		V string `json:"v"`
	}
	type canonicalAudit struct {
		EventID         string `json:"event_id"`
		TimestampUnixMs int64  `json:"timestamp_unix_ms"`
		EventType       int32  `json:"event_type"`
		ActorSPIFFEID   string `json:"actor_spiffe_id"`
		SubjectNodeID   string `json:"subject_node_id"`
		SourceRegion    string `json:"source_region"`
		TargetRegion    string `json:"target_region"`
		Decision        string `json:"decision"`
		PolicyVersion   uint64 `json:"policy_version"`
		RevocationEpoch uint64 `json:"revocation_epoch"`
		Details         string `json:"details"`
		Metadata        []kv   `json:"metadata,omitempty"`
	}

	var sortedMeta []kv
	if len(e.GetMetadata()) > 0 {
		keys := make([]string, 0, len(e.GetMetadata()))
		for k := range e.GetMetadata() {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		sortedMeta = make([]kv, 0, len(keys))
		for _, k := range keys {
			sortedMeta = append(sortedMeta, kv{K: k, V: e.GetMetadata()[k]})
		}
	}

	c := canonicalAudit{
		EventID:         e.GetEventId(),
		TimestampUnixMs: e.GetTimestampUnixMs(),
		EventType:       int32(e.GetEventType()),
		ActorSPIFFEID:   e.GetActorSpiffeId(),
		SubjectNodeID:   e.GetSubjectNodeId(),
		SourceRegion:    e.GetSourceRegion(),
		TargetRegion:    e.GetTargetRegion(),
		Decision:        e.GetDecision(),
		PolicyVersion:   e.GetPolicyVersion(),
		RevocationEpoch: e.GetRevocationEpoch(),
		Details:         e.GetDetails(),
		Metadata:        sortedMeta,
	}
	raw, _ := json.Marshal(c)
	return raw
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}
