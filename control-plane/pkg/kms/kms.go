// Package kms implements the Sovereign Edge Regional Key Management & Crypto-Shredding Service:
//   - Strict per-region Master KEK isolation (an instance holds ONLY its single region's KEK material)
//   - HKDF-SHA256 one-time wrapping subkey derivation with fresh 16-byte CSPRNG salts per DEK wrap
//   - Dual-layer canonical EncryptionContext AAD binding (region, tenant_id, classification, key_version)
//     at BOTH the KMS DEK-wrapping layer and the local payload AES-256-GCM encryption layer
//   - Automatic DEK usage-threshold rotation and zero-re-encryption KEK rotation (RewrapDEK)
//   - Cryptographic tenant key shredding via in-memory key zeroization (clear) + Raft tombstones
package kms

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"golang.org/x/crypto/hkdf"
	"google.golang.org/protobuf/proto"
)

const (
	AES256KeySize          = 32
	GCMNonceSize           = 12
	HKDFSaltSize           = 16
	GCMTagSize             = 16
	DefaultMaxDEKUses      = 100_000
	wrappedDEKMagic        = "SWDK"
	// 4B magic + 8B KEK version + 16B HKDF salt + 12B GCM nonce + 32B DEK + 16B GCM tag = 88 bytes
	wrappedDEKWireLen      = 4 + 8 + HKDFSaltSize + GCMNonceSize + AES256KeySize + GCMTagSize

	wrapAADDomainPrefix    = "SOVEREIGN-KMS-WRAP-AAD-V1\x00"
	payloadAADDomainPrefix = "SOVEREIGN-KMS-DATA-AAD-V1\x00"
	hkdfInfoDomainPrefix   = "SOVEREIGN-KMS-HKDF-WRAP-V1\x00"
)

var (
	ErrCrossRegionKeyAccess         = errors.New("cross-region KMS operation denied: envelope/request region mismatches KMS boundary")
	ErrKeyShredded                  = errors.New("tenant cryptographic keys have been permanently crypto-shredded")
	ErrEnvelopeAuthenticationFailed = errors.New("AES-256-GCM authentication or AAD context verification failed")
	ErrMalformedWrappedDEK          = errors.New("malformed wrapped DEK wire structure")
	ErrUnknownKEKVersion            = errors.New("unknown or retired regional KEK version")
	ErrInvalidInput                 = errors.New("invalid KMS input parameters")
)

// EncryptionContext defines the canonical authenticated attributes bound as AAD at both layers.
type EncryptionContext struct {
	Region         string
	TenantID       string
	Classification sovereignv1.DataClassification
	KeyVersion     uint64
}

// ShredTombstone records irreversible destruction of a tenant's regional encryption keys.
type ShredTombstone struct {
	Region            string `json:"region"`
	TenantID          string `json:"tenant_id"`
	Reason            string `json:"reason"`
	RequestedBy       string `json:"requested_by"`
	DestroyedDEKCount uint32 `json:"destroyed_dek_count"`
	ShreddedAtUnixMs  int64  `json:"shredded_at_unix_ms"`
	TombstoneHashHex  string `json:"tombstone_hash_hex"`
}

// Config configures an isolated single-region Sovereign KMS instance.
type Config struct {
	Region               string
	InitialKEK           []byte // Optional 32-byte seed for deterministic cluster replica sync; CSPRNG if empty
	MaxEncryptionsPerDEK uint64
	GatewayID            string
}

type dekSlot struct {
	tenantID       string
	classification sovereignv1.DataClassification
}

type activeDEK struct {
	dekID        string
	keyEpoch     uint64
	kekVersion   uint64
	rawKey       []byte // 32-byte AES-256 key, explicitly zeroized via clear() on rotation or shred
	wrappedBytes []byte
	wrapNonce    []byte
	usageCount   uint64
}

// RegionalKMS enforces per-region Master KEK isolation, HKDF-AES-256-GCM envelope encryption,
// zero-re-encryption KEK rotation, and irreversible tenant crypto-shredding.
type RegionalKMS struct {
	region               string
	gatewayID            string
	maxEncryptionsPerDEK uint64

	mu               sync.Mutex
	activeKEKVersion uint64
	keks             map[uint64][]byte        // kekVersion -> 32B Master KEK (strictly local to k.region)
	tenantSecrets    map[string][]byte        // tenantID -> 32B HKDF tenant secret (zeroized on ShredTenant)
	tenantKeyEpochs  map[dekSlot]uint64       // monotonic DEK epoch counter per (tenant, classification)
	tenantTotalDEKs  map[string]uint32        // total DEKs ever minted for tenantID (for destruction accounting)
	activeDEKs       map[dekSlot]*activeDEK   // hot cached DEKs
	shredded         map[string]ShredTombstone // tenantID -> irreversible tombstone
}

// NewRegionalKMS initializes an isolated KMS confined strictly to a single sovereign region.
func NewRegionalKMS(cfg Config) (*RegionalKMS, error) {
	if !region.IsValid(cfg.Region) {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, cfg.Region)
	}
	kek := make([]byte, AES256KeySize)
	if len(cfg.InitialKEK) > 0 {
		if len(cfg.InitialKEK) != AES256KeySize {
			return nil, fmt.Errorf("%w: InitialKEK must be %d bytes", ErrInvalidInput, AES256KeySize)
		}
		copy(kek, cfg.InitialKEK)
	} else {
		if _, err := rand.Read(kek); err != nil {
			return nil, fmt.Errorf("generate regional KEK: %w", err)
		}
	}

	maxUses := cfg.MaxEncryptionsPerDEK
	if maxUses == 0 {
		maxUses = DefaultMaxDEKUses
	}
	gwID := cfg.GatewayID
	if gwID == "" {
		gwID = "kms-" + cfg.Region
	}

	return &RegionalKMS{
		region:               cfg.Region,
		gatewayID:            gwID,
		maxEncryptionsPerDEK: maxUses,
		activeKEKVersion:     1,
		keks:                 map[uint64][]byte{1: kek},
		tenantSecrets:        make(map[string][]byte),
		tenantKeyEpochs:      make(map[dekSlot]uint64),
		tenantTotalDEKs:      make(map[string]uint32),
		activeDEKs:           make(map[dekSlot]*activeDEK),
		shredded:             make(map[string]ShredTombstone),
	}, nil
}

// Region returns the immutable sovereign jurisdiction pinned to this KMS instance.
func (k *RegionalKMS) Region() string { return k.region }

// ActiveKEKVersion returns the current Master KEK version used for wrapping new or rewrapped DEKs.
func (k *RegionalKMS) ActiveKEKVersion() uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.activeKEKVersion
}

// SealEnvelope encrypts plaintext for (reqRegion, tenantID, classification) using a rotating
// AES-256-GCM DEK wrapped under an HKDF-SHA256 subkey derived from this region's active KEK,
// binding canonical EncryptionContext AAD at both the DEK-wrapping and payload layers.
func (k *RegionalKMS) SealEnvelope(
	reqRegion, tenantID string,
	classification sovereignv1.DataClassification,
	firstSeqNo, lastSeqNo uint64,
	eventCount uint32,
	plaintext []byte,
) (*sovereignv1.EncryptedRegionalEnvelope, error) {
	if reqRegion != k.region {
		return nil, fmt.Errorf("%w: kms=%s request=%s", ErrCrossRegionKeyAccess, k.region, reqRegion)
	}
	if tenantID == "" || classification == sovereignv1.DataClassification_DATA_CLASSIFICATION_UNSPECIFIED {
		return nil, fmt.Errorf("%w: tenant_id and concrete classification are required", ErrInvalidInput)
	}

	// Acquire or rotate the tenant's active DEK under lock, cloning key material so payload encryption runs lock-free
	dekCopy, wrappedCopy, wrapNonceCopy, dekID, keyEpoch, err := k.checkoutDEK(tenantID, classification)
	if err != nil {
		return nil, err
	}
	defer clear(dekCopy)

	payloadAAD := BuildCanonicalAAD(payloadAADDomainPrefix, EncryptionContext{
		Region:         k.region,
		TenantID:       tenantID,
		Classification: classification,
		KeyVersion:     keyEpoch,
	}, dekID)

	dataNonce := make([]byte, GCMNonceSize)
	if _, err := rand.Read(dataNonce); err != nil {
		return nil, fmt.Errorf("generate payload GCM nonce: %w", err)
	}

	block, err := aes.NewCipher(dekCopy)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, dataNonce, plaintext, payloadAAD)

	envIDBytes := make([]byte, 8)
	_, _ = rand.Read(envIDBytes)

	return &sovereignv1.EncryptedRegionalEnvelope{
		EnvelopeId:     fmt.Sprintf("env-%s-%s", k.region, hex.EncodeToString(envIDBytes)),
		Region:         k.region,
		TenantId:       tenantID,
		DekKeyId:       dekID,
		KeyEpoch:       keyEpoch,
		Classification: classification,
		FirstSeqNo:     firstSeqNo,
		LastSeqNo:      lastSeqNo,
		EventCount:     eventCount,
		WrappedDek:     wrappedCopy,
		DekNonce:       wrapNonceCopy,
		Ciphertext:     ciphertext,
		DataNonce:      dataNonce,
		Aad:            payloadAAD,
		SealedAtUnixNs: time.Now().UTC().UnixNano(),
		GatewayId:      k.gatewayID,
	}, nil
}

// OpenEnvelope verifies regional isolation, checks crypto-shredding tombstones, unwraps the
// HKDF-AES-256-GCM wrapped DEK using expectedTenantID & expectedClassification as Layer-1 AAD,
// and decrypts the payload using recomputed canonical Layer-2 AAD.
func (k *RegionalKMS) OpenEnvelope(
	env *sovereignv1.EncryptedRegionalEnvelope,
	expectedTenantID string,
	expectedClassification sovereignv1.DataClassification,
) ([]byte, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrInvalidInput)
	}
	if env.GetRegion() != k.region {
		return nil, fmt.Errorf("%w: kms=%s envelope=%s", ErrCrossRegionKeyAccess, k.region, env.GetRegion())
	}
	if expectedTenantID == "" {
		return nil, fmt.Errorf("%w: expectedTenantID is required", ErrInvalidInput)
	}
	if len(env.GetDataNonce()) != GCMNonceSize {
		return nil, fmt.Errorf("%w: invalid payload nonce size", ErrEnvelopeAuthenticationFailed)
	}

	// Unwrap DEK via Layer-1 HKDF + canonical wrap AAD bound to caller's expectedTenantID & expectedClassification
	rawDEK, _, err := k.unwrapDEK(
		env.GetWrappedDek(),
		expectedTenantID,
		expectedClassification,
		env.GetKeyEpoch(),
		env.GetDekKeyId(),
	)
	if err != nil {
		return nil, err
	}
	defer clear(rawDEK)

	// Recompute Layer-2 canonical payload AAD from trusted context (never trust wire env.Aad blindly)
	expectedPayloadAAD := BuildCanonicalAAD(payloadAADDomainPrefix, EncryptionContext{
		Region:         k.region,
		TenantID:       expectedTenantID,
		Classification: expectedClassification,
		KeyVersion:     env.GetKeyEpoch(),
	}, env.GetDekKeyId())

	if len(env.GetAad()) > 0 && !bytes.Equal(env.GetAad(), expectedPayloadAAD) {
		return nil, fmt.Errorf("%w: wire AAD mismatch against canonical encryption context", ErrEnvelopeAuthenticationFailed)
	}

	block, err := aes.NewCipher(rawDEK)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, env.GetDataNonce(), env.GetCiphertext(), expectedPayloadAAD)
	if err != nil {
		return nil, fmt.Errorf("%w: payload decryption failed: %v", ErrEnvelopeAuthenticationFailed, err)
	}
	return plaintext, nil
}

// RotateKEK generates a fresh 256-bit Regional Master KEK at version N+1 and invalidates cached
// hot DEK wrappers so subsequent encryptions automatically wrap under the new KEK version.
func (k *RegionalKMS) RotateKEK() (uint64, error) {
	newKEK := make([]byte, AES256KeySize)
	if _, err := rand.Read(newKEK); err != nil {
		return 0, fmt.Errorf("generate rotated regional KEK: %w", err)
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	k.activeKEKVersion++
	ver := k.activeKEKVersion
	k.keks[ver] = newKEK

	// Zeroize and clear cached active DEKs so future SealEnvelope calls mint under the new KEK version
	for slot, dek := range k.activeDEKs {
		clear(dek.rawKey)
		delete(k.activeDEKs, slot)
	}
	return ver, nil
}

// PurgeRetiredKEK cryptographically zeroizes and removes a historical KEK version after all
// historical envelopes have been migrated via RewrapDEK.
func (k *RegionalKMS) PurgeRetiredKEK(kekVersion uint64) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	if kekVersion == k.activeKEKVersion {
		return errors.New("cannot purge currently active KEK version")
	}
	old, ok := k.keks[kekVersion]
	if !ok {
		return ErrUnknownKEKVersion
	}
	clear(old)
	delete(k.keks, kekVersion)
	return nil
}

// RewrapDEK migrates an envelope's wrapped DEK from an older regional KEK version to the active
// regional KEK version using a fresh 16-byte HKDF salt and 12-byte GCM nonce WITHOUT decrypting
// or re-encrypting the stored payload ciphertext.
func (k *RegionalKMS) RewrapDEK(env *sovereignv1.EncryptedRegionalEnvelope) (*sovereignv1.EncryptedRegionalEnvelope, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrInvalidInput)
	}
	if env.GetRegion() != k.region {
		return nil, fmt.Errorf("%w: kms=%s envelope=%s", ErrCrossRegionKeyAccess, k.region, env.GetRegion())
	}

	rawDEK, _, err := k.unwrapDEK(
		env.GetWrappedDek(),
		env.GetTenantId(),
		env.GetClassification(),
		env.GetKeyEpoch(),
		env.GetDekKeyId(),
	)
	if err != nil {
		return nil, err
	}
	defer clear(rawDEK)

	k.mu.Lock()
	if _, shredded := k.shredded[env.GetTenantId()]; shredded {
		k.mu.Unlock()
		return nil, ErrKeyShredded
	}
	targetKEKVer := k.activeKEKVersion
	kek := k.keks[targetKEKVer]
	tSecret, ok := k.tenantSecrets[env.GetTenantId()]
	if !ok {
		k.mu.Unlock()
		return nil, ErrKeyShredded
	}
	newWrapped, newWrapNonce, err := wrapDEKInternal(
		k.region,
		kek,
		tSecret,
		targetKEKVer,
		rawDEK,
		env.GetTenantId(),
		env.GetClassification(),
		env.GetKeyEpoch(),
		env.GetDekKeyId(),
	)
	k.mu.Unlock()
	if err != nil {
		return nil, err
	}

	rewrapped := proto.Clone(env).(*sovereignv1.EncryptedRegionalEnvelope)
	rewrapped.WrappedDek = newWrapped
	rewrapped.DekNonce = newWrapNonce
	return rewrapped, nil
}

// ExtractWrappedKEKVersion inspects the 88-byte wrapped DEK header and returns its KEK version.
func ExtractWrappedKEKVersion(wrappedDEK []byte) (uint64, error) {
	if len(wrappedDEK) != wrappedDEKWireLen || string(wrappedDEK[0:4]) != wrappedDEKMagic {
		return 0, ErrMalformedWrappedDEK
	}
	return binary.BigEndian.Uint64(wrappedDEK[4:12]), nil
}

// ShredTenant irreversibly destroys all cryptographic key material for tenantID inside this region,
// zeroizing raw DEKs and the tenant's 256-bit HKDF derivation secret in memory via clear(), and
// recording an immutable ShredTombstone.
func (k *RegionalKMS) ShredTenant(tenantID, reason, requestedBy string, now time.Time) (ShredTombstone, error) {
	if tenantID == "" {
		return ShredTombstone{}, fmt.Errorf("%w: tenant_id must not be empty", ErrInvalidInput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	if existing, already := k.shredded[tenantID]; already {
		return existing, nil
	}

	// 1. Cryptographically zeroize the tenant's 256-bit HKDF key-derivation secret
	if secret, ok := k.tenantSecrets[tenantID]; ok {
		clear(secret)
		delete(k.tenantSecrets, tenantID)
	}

	// 2. Cryptographically zeroize all cached raw DEKs across every classification slot for tenantID
	destroyedActive := uint32(0)
	for slot, dek := range k.activeDEKs {
		if slot.tenantID == tenantID {
			clear(dek.rawKey)
			clear(dek.wrappedBytes)
			delete(k.activeDEKs, slot)
			destroyedActive++
		}
	}
	for slot := range k.tenantKeyEpochs {
		if slot.tenantID == tenantID {
			delete(k.tenantKeyEpochs, slot)
		}
	}

	destroyedTotal := k.tenantTotalDEKs[tenantID]
	if destroyedActive > destroyedTotal {
		destroyedTotal = destroyedActive
	}
	if destroyedTotal == 0 {
		destroyedTotal = 1 // Tombstone pre-shreds future & external historical envelopes even after cold restart
	}
	delete(k.tenantTotalDEKs, tenantID)

	shredMs := now.UnixMilli()
	h := sha256.New()
	h.Write([]byte("SOVEREIGN-SHRED-TOMBSTONE-V1\x00"))
	h.Write([]byte(k.region))
	h.Write([]byte{0})
	h.Write([]byte(tenantID))
	h.Write([]byte{0})
	var b8 [8]byte
	binary.BigEndian.PutUint64(b8[:], uint64(shredMs))
	h.Write(b8[:])
	tombHash := hex.EncodeToString(h.Sum(nil))

	tomb := ShredTombstone{
		Region:            k.region,
		TenantID:          tenantID,
		Reason:            reason,
		RequestedBy:       requestedBy,
		DestroyedDEKCount: destroyedTotal,
		ShreddedAtUnixMs:  shredMs,
		TombstoneHashHex:  tombHash,
	}
	k.shredded[tenantID] = tomb
	return tomb, nil
}

// ApplyReplicatedTombstone enforces a Raft-replicated crypto-shredding tombstone across cluster replicas,
// ensuring local key zeroization even if the ShredTenantKeys RPC originally executed on another Raft node.
func (k *RegionalKMS) ApplyReplicatedTombstone(tomb ShredTombstone) {
	if tomb.Region != k.region || tomb.TenantID == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()

	if secret, ok := k.tenantSecrets[tomb.TenantID]; ok {
		clear(secret)
		delete(k.tenantSecrets, tomb.TenantID)
	}
	for slot, dek := range k.activeDEKs {
		if slot.tenantID == tomb.TenantID {
			clear(dek.rawKey)
			clear(dek.wrappedBytes)
			delete(k.activeDEKs, slot)
		}
	}
	delete(k.tenantTotalDEKs, tomb.TenantID)
	k.shredded[tomb.TenantID] = tomb
}

// IsTenantShredded reports whether tenantID has been crypto-shredded in this region.
func (k *RegionalKMS) IsTenantShredded(tenantID string) (bool, ShredTombstone) {
	k.mu.Lock()
	defer k.mu.Unlock()
	t, ok := k.shredded[tenantID]
	return ok, t
}

// Close zeroizes all in-memory KEKs, tenant derivation secrets, and cached DEKs on shutdown.
func (k *RegionalKMS) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for ver, kek := range k.keks {
		clear(kek)
		delete(k.keks, ver)
	}
	for id, sec := range k.tenantSecrets {
		clear(sec)
		delete(k.tenantSecrets, id)
	}
	for slot, dek := range k.activeDEKs {
		clear(dek.rawKey)
		delete(k.activeDEKs, slot)
	}
}

func (k *RegionalKMS) checkoutDEK(tenantID string, classification sovereignv1.DataClassification) (
	rawKeyCopy, wrappedCopy, wrapNonceCopy []byte,
	dekID string,
	keyEpoch uint64,
	err error,
) {
	k.mu.Lock()
	defer k.mu.Unlock()

	if _, shredded := k.shredded[tenantID]; shredded {
		return nil, nil, nil, "", 0, ErrKeyShredded
	}

	tSecret, ok := k.tenantSecrets[tenantID]
	if !ok {
		tSecret = make([]byte, AES256KeySize)
		if _, err := rand.Read(tSecret); err != nil {
			return nil, nil, nil, "", 0, fmt.Errorf("generate tenant secret: %w", err)
		}
		k.tenantSecrets[tenantID] = tSecret
	}

	slot := dekSlot{tenantID: tenantID, classification: classification}
	cur, exists := k.activeDEKs[slot]
	if exists && cur.usageCount < k.maxEncryptionsPerDEK && cur.kekVersion == k.activeKEKVersion {
		cur.usageCount++
		rawKeyCopy = bytes.Clone(cur.rawKey)
		wrappedCopy = bytes.Clone(cur.wrappedBytes)
		wrapNonceCopy = bytes.Clone(cur.wrapNonce)
		return rawKeyCopy, wrappedCopy, wrapNonceCopy, cur.dekID, cur.keyEpoch, nil
	}

	if exists {
		clear(cur.rawKey)
		delete(k.activeDEKs, slot)
	}

	// Mint a fresh 256-bit DEK
	newRawDEK := make([]byte, AES256KeySize)
	if _, err := rand.Read(newRawDEK); err != nil {
		return nil, nil, nil, "", 0, fmt.Errorf("generate AES-256 DEK: %w", err)
	}

	k.tenantKeyEpochs[slot]++
	epoch := k.tenantKeyEpochs[slot]
	k.tenantTotalDEKs[tenantID]++

	idRand := make([]byte, 6)
	_, _ = rand.Read(idRand)
	newDEKID := fmt.Sprintf("dek-%s-%s-e%d-%s", k.region, tenantID, epoch, hex.EncodeToString(idRand))

	kek := k.keks[k.activeKEKVersion]
	wrapped, wrapNonce, err := wrapDEKInternal(
		k.region,
		kek,
		tSecret,
		k.activeKEKVersion,
		newRawDEK,
		tenantID,
		classification,
		epoch,
		newDEKID,
	)
	if err != nil {
		clear(newRawDEK)
		return nil, nil, nil, "", 0, err
	}

	entry := &activeDEK{
		dekID:        newDEKID,
		keyEpoch:     epoch,
		kekVersion:   k.activeKEKVersion,
		rawKey:       newRawDEK,
		wrappedBytes: wrapped,
		wrapNonce:    wrapNonce,
		usageCount:   1,
	}
	k.activeDEKs[slot] = entry

	return bytes.Clone(entry.rawKey), bytes.Clone(entry.wrappedBytes), bytes.Clone(entry.wrapNonce), entry.dekID, entry.keyEpoch, nil
}

func (k *RegionalKMS) unwrapDEK(
	wrappedDEK []byte,
	expectedTenantID string,
	expectedClassification sovereignv1.DataClassification,
	dekEpoch uint64,
	dekID string,
) ([]byte, uint64, error) {
	if len(wrappedDEK) != wrappedDEKWireLen || string(wrappedDEK[0:4]) != wrappedDEKMagic {
		return nil, 0, ErrMalformedWrappedDEK
	}
	kekVersion := binary.BigEndian.Uint64(wrappedDEK[4:12])
	salt := wrappedDEK[12 : 12+HKDFSaltSize]
	wrapNonce := wrappedDEK[12+HKDFSaltSize : 12+HKDFSaltSize+GCMNonceSize]
	sealedDEK := wrappedDEK[12+HKDFSaltSize+GCMNonceSize:]

	k.mu.Lock()
	if _, shredded := k.shredded[expectedTenantID]; shredded {
		k.mu.Unlock()
		return nil, 0, ErrKeyShredded
	}
	kek, kekOK := k.keks[kekVersion]
	if !kekOK {
		k.mu.Unlock()
		return nil, 0, fmt.Errorf("%w: v%d", ErrUnknownKEKVersion, kekVersion)
	}
	tSecret, secretOK := k.tenantSecrets[expectedTenantID]
	if !secretOK {
		// Tenant either never existed in this region or its derivation key was absent/destroyed
		k.mu.Unlock()
		return nil, 0, fmt.Errorf("%w: missing tenant key context for %q", ErrEnvelopeAuthenticationFailed, expectedTenantID)
	}
	kekCopy := bytes.Clone(kek)
	secCopy := bytes.Clone(tSecret)
	k.mu.Unlock()

	defer clear(kekCopy)
	defer clear(secCopy)

	subkey, err := deriveWrappingSubkey(kekCopy, secCopy, salt, k.region, expectedTenantID, kekVersion)
	if err != nil {
		return nil, 0, err
	}
	defer clear(subkey)

	wrapAAD := BuildCanonicalAAD(wrapAADDomainPrefix, EncryptionContext{
		Region:         k.region,
		TenantID:       expectedTenantID,
		Classification: expectedClassification,
		KeyVersion:     kekVersion,
	}, fmt.Sprintf("%s:e%d", dekID, dekEpoch))

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, err
	}

	rawDEK, err := gcm.Open(nil, wrapNonce, sealedDEK, wrapAAD)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: DEK unwrap failed: %v", ErrEnvelopeAuthenticationFailed, err)
	}
	return rawDEK, kekVersion, nil
}

func wrapDEKInternal(
	reg string,
	kek, tenantSecret []byte,
	kekVersion uint64,
	rawDEK []byte,
	tenantID string,
	classification sovereignv1.DataClassification,
	dekEpoch uint64,
	dekID string,
) (wrappedOut, wrapNonce []byte, err error) {
	salt := make([]byte, HKDFSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, fmt.Errorf("generate HKDF 16B salt: %w", err)
	}
	wrapNonce = make([]byte, GCMNonceSize)
	if _, err := rand.Read(wrapNonce); err != nil {
		return nil, nil, fmt.Errorf("generate wrap 12B nonce: %w", err)
	}

	subkey, err := deriveWrappingSubkey(kek, tenantSecret, salt, reg, tenantID, kekVersion)
	if err != nil {
		return nil, nil, err
	}
	defer clear(subkey)

	wrapAAD := BuildCanonicalAAD(wrapAADDomainPrefix, EncryptionContext{
		Region:         reg,
		TenantID:       tenantID,
		Classification: classification,
		KeyVersion:     kekVersion,
	}, fmt.Sprintf("%s:e%d", dekID, dekEpoch))

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}

	sealedDEK := gcm.Seal(nil, wrapNonce, rawDEK, wrapAAD)

	out := make([]byte, 0, wrappedDEKWireLen)
	out = append(out, wrappedDEKMagic...)
	var v8 [8]byte
	binary.BigEndian.PutUint64(v8[:], kekVersion)
	out = append(out, v8[:]...)
	out = append(out, salt...)
	out = append(out, wrapNonce...)
	out = append(out, sealedDEK...)
	return out, wrapNonce, nil
}

func deriveWrappingSubkey(kek, tenantSecret, salt []byte, reg, tenantID string, kekVersion uint64) ([]byte, error) {
	ikm := make([]byte, len(kek)+len(tenantSecret))
	copy(ikm[0:len(kek)], kek)
	copy(ikm[len(kek):], tenantSecret)
	defer clear(ikm)

	var info bytes.Buffer
	info.WriteString(hkdfInfoDomainPrefix)
	writeLenPrefixed(&info, reg)
	writeLenPrefixed(&info, tenantID)
	var v8 [8]byte
	binary.BigEndian.PutUint64(v8[:], kekVersion)
	info.Write(v8[:])

	reader := hkdf.New(sha256.New, ikm, salt, info.Bytes())
	subkey := make([]byte, AES256KeySize)
	if _, err := io.ReadFull(reader, subkey); err != nil {
		clear(subkey)
		return nil, fmt.Errorf("derive HKDF-SHA256 subkey: %w", err)
	}
	return subkey, nil
}

// BuildCanonicalAAD produces a length-prefixed canonical byte slice binding (region, tenant_id,
// classification, key_version, binding_id) so delimiter-injection or cross-tenant AAD collisions are impossible.
func BuildCanonicalAAD(domainPrefix string, ctx EncryptionContext, bindingID string) []byte {
	var buf bytes.Buffer
	buf.Grow(len(domainPrefix) + 28 + len(ctx.Region) + len(ctx.TenantID) + len(bindingID))
	buf.WriteString(domainPrefix)
	writeLenPrefixed(&buf, ctx.Region)
	writeLenPrefixed(&buf, ctx.TenantID)

	var b12 [12]byte
	binary.BigEndian.PutUint32(b12[0:4], uint32(ctx.Classification))
	binary.BigEndian.PutUint64(b12[4:12], ctx.KeyVersion)
	buf.Write(b12[:])

	writeLenPrefixed(&buf, bindingID)
	return buf.Bytes()
}

func writeLenPrefixed(buf *bytes.Buffer, s string) {
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], uint32(len(s)))
	buf.Write(b4[:])
	buf.WriteString(s)
}
