package kms_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/kms"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/protobuf/proto"
)

func TestRegionalKMSIsolationDualLayerAADAndTamperDefense(t *testing.T) {
	t.Parallel()

	kmsEU, err := kms.NewRegionalKMS(kms.Config{Region: region.EUCentral, MaxEncryptionsPerDEK: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer kmsEU.Close()

	kmsIN, err := kms.NewRegionalKMS(kms.Config{Region: region.INWest})
	if err != nil {
		t.Fatal(err)
	}
	defer kmsIN.Close()

	kmsUS, err := kms.NewRegionalKMS(kms.Config{Region: region.USEast})
	if err != nil {
		t.Fatal(err)
	}
	defer kmsUS.Close()

	// Seed tenant-beta in EU so both tenant-alpha and tenant-beta have live derivation contexts
	_, err = kmsEU.SealEnvelope(region.EUCentral, "tenant-beta", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT, 1, 1, 1, []byte("beta-seed"))
	if err != nil {
		t.Fatal(err)
	}

	secretPayload := []byte(`{"iban":"DE89370400440532013000","amount_eur":250000}`)
	euEnv, err := kmsEU.SealEnvelope(
		region.EUCentral,
		"tenant-alpha",
		sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		10, 15, 6,
		secretPayload,
	)
	if err != nil {
		t.Fatalf("SealEnvelope EU failed: %v", err)
	}

	// 1. Valid same-region, same-tenant, same-classification decryption succeeds
	opened, err := kmsEU.OpenEnvelope(euEnv, "tenant-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT)
	if err != nil {
		t.Fatalf("OpenEnvelope EU failed: %v", err)
	}
	if !bytes.Equal(opened, secretPayload) {
		t.Fatalf("decrypted payload mismatch: got %q", opened)
	}

	// 2. Cross-Region KMS Isolation: US and IN KMS instances MUST reject EU envelopes
	for _, foreignKMS := range []*kms.RegionalKMS{kmsUS, kmsIN} {
		if _, err := foreignKMS.OpenEnvelope(euEnv, "tenant-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrCrossRegionKeyAccess) {
			t.Fatalf("expected ErrCrossRegionKeyAccess on %s KMS, got: %v", foreignKMS.Region(), err)
		}

		// Even if an attacker rewrites the wire Region field to spoof the foreign KMS boundary,
		// foreign KEK + HKDF + dual-layer AAD cryptographically rejects the unwrap!
		spoofedEnv := proto.Clone(euEnv).(*sovereignv1.EncryptedRegionalEnvelope)
		spoofedEnv.Region = foreignKMS.Region()
		_, _ = foreignKMS.SealEnvelope(foreignKMS.Region(), "tenant-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT, 1, 1, 1, []byte("foreign-seed"))
		if _, err := foreignKMS.OpenEnvelope(spoofedEnv, "tenant-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrEnvelopeAuthenticationFailed) {
			t.Fatalf("expected cryptographic ErrEnvelopeAuthenticationFailed on spoofed region envelope in %s, got: %v", foreignKMS.Region(), err)
		}
	}

	// 3. Cross-Tenant AAD Row-Swap Defense: tenant-beta cannot decrypt tenant-alpha's ciphertext
	if _, err := kmsEU.OpenEnvelope(euEnv, "tenant-beta", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrEnvelopeAuthenticationFailed) {
		t.Fatalf("expected ErrEnvelopeAuthenticationFailed on cross-tenant swap, got: %v", err)
	}

	// 4. Cross-Classification Downgrade Defense: claiming PUBLIC on SOVEREIGN_STRICT ciphertext fails AAD
	if _, err := kmsEU.OpenEnvelope(euEnv, "tenant-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC); !errors.Is(err, kms.ErrEnvelopeAuthenticationFailed) {
		t.Fatalf("expected ErrEnvelopeAuthenticationFailed on classification downgrade, got: %v", err)
	}

	// 5. Single-Bit Tampering on Ciphertext, GCM Tag, HKDF Salt, and Wrapped DEK
	tamperCipher := proto.Clone(euEnv).(*sovereignv1.EncryptedRegionalEnvelope)
	tamperCipher.Ciphertext[0] ^= 0x01
	if _, err := kmsEU.OpenEnvelope(tamperCipher, "tenant-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrEnvelopeAuthenticationFailed) {
		t.Fatalf("expected ciphertext bit-flip rejection, got: %v", err)
	}

	tamperTag := proto.Clone(euEnv).(*sovereignv1.EncryptedRegionalEnvelope)
	tamperTag.Ciphertext[len(tamperTag.Ciphertext)-1] ^= 0x80
	if _, err := kmsEU.OpenEnvelope(tamperTag, "tenant-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrEnvelopeAuthenticationFailed) {
		t.Fatalf("expected GCM tag bit-flip rejection, got: %v", err)
	}

	tamperSalt := proto.Clone(euEnv).(*sovereignv1.EncryptedRegionalEnvelope)
	tamperSalt.WrappedDek[15] ^= 0x02 // Inside 16-byte HKDF salt
	if _, err := kmsEU.OpenEnvelope(tamperSalt, "tenant-alpha", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrEnvelopeAuthenticationFailed) {
		t.Fatalf("expected HKDF salt tamper rejection, got: %v", err)
	}
}

func TestDEKRotationZeroReEncryptionRewrapDEKAndCryptoShredding(t *testing.T) {
	t.Parallel()

	kmsIN, err := kms.NewRegionalKMS(kms.Config{
		Region:               region.INWest,
		MaxEncryptionsPerDEK: 2, // Rotate DEK every 2 encryptions
	})
	if err != nil {
		t.Fatal(err)
	}
	defer kmsIN.Close()

	// 1. Verify automatic DEK threshold rotation across 5 encryptions (epochs 1, 1 -> 2, 2 -> 3)
	envelopes := make([]*sovereignv1.EncryptedRegionalEnvelope, 5)
	for i := 0; i < 5; i++ {
		env, err := kmsIN.SealEnvelope(
			region.INWest,
			"tenant-rbi",
			sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			uint64(i+1), uint64(i+1), 1,
			[]byte("upi-txn-payload"),
		)
		if err != nil {
			t.Fatalf("SealEnvelope #%d: %v", i, err)
		}
		envelopes[i] = env
	}
	if envelopes[0].GetKeyEpoch() != 1 || envelopes[2].GetKeyEpoch() != 2 || envelopes[4].GetKeyEpoch() != 3 {
		t.Fatalf("unexpected DEK rotation epochs: [%d, %d, %d]",
			envelopes[0].GetKeyEpoch(), envelopes[2].GetKeyEpoch(), envelopes[4].GetKeyEpoch())
	}

	// 2. Zero-Re-Encryption KEK Rotation (RotateKEK -> RewrapDEK -> PurgeRetiredKEK)
	origCiphertext := bytes.Clone(envelopes[0].GetCiphertext())
	origDataNonce := bytes.Clone(envelopes[0].GetDataNonce())

	kekVerBefore, err := kms.ExtractWrappedKEKVersion(envelopes[0].GetWrappedDek())
	if err != nil || kekVerBefore != 1 {
		t.Fatalf("expected initial KEK v1, got %d (%v)", kekVerBefore, err)
	}

	newVer, err := kmsIN.RotateKEK()
	if err != nil || newVer != 2 {
		t.Fatalf("RotateKEK failed: ver=%d err=%v", newVer, err)
	}

	rewrapped, err := kmsIN.RewrapDEK(envelopes[0])
	if err != nil {
		t.Fatalf("RewrapDEK failed: %v", err)
	}
	kekVerAfter, err := kms.ExtractWrappedKEKVersion(rewrapped.GetWrappedDek())
	if err != nil || kekVerAfter != 2 {
		t.Fatalf("expected rewrapped KEK v2, got %d (%v)", kekVerAfter, err)
	}

	// Prove payload Ciphertext and DataNonce were NEVER decrypted/re-encrypted
	if !bytes.Equal(rewrapped.GetCiphertext(), origCiphertext) || !bytes.Equal(rewrapped.GetDataNonce(), origDataNonce) {
		t.Fatal("RewrapDEK mutated payload ciphertext or data nonce (violated zero-re-encryption invariant)")
	}

	// Purge retired KEK v1 completely: un-migrated envelope must fail, while rewrapped envelope decrypts under KEK v2!
	if err := kmsIN.PurgeRetiredKEK(1); err != nil {
		t.Fatalf("PurgeRetiredKEK(1) failed: %v", err)
	}
	if _, err := kmsIN.OpenEnvelope(envelopes[0], "tenant-rbi", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrUnknownKEKVersion) {
		t.Fatalf("expected un-migrated envelope under purged KEK v1 to fail with ErrUnknownKEKVersion, got: %v", err)
	}
	decryptedMigrated, err := kmsIN.OpenEnvelope(rewrapped, "tenant-rbi", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT)
	if err != nil || string(decryptedMigrated) != "upi-txn-payload" {
		t.Fatalf("rewrapped envelope failed to open under KEK v2 after v1 purge: %v", err)
	}

	// 3. Irreversible Crypto-Shredding Proof
	survivorEnv, err := kmsIN.SealEnvelope(
		region.INWest,
		"tenant-survivor",
		sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
		1, 1, 1,
		[]byte("survivor-data"),
	)
	if err != nil {
		t.Fatal(err)
	}

	tomb, err := kmsIN.ShredTenant("tenant-rbi", "DPDP Erasure Mandate", "compliance-officer", time.Now().UTC())
	if err != nil {
		t.Fatalf("ShredTenant failed: %v", err)
	}
	if tomb.DestroyedDEKCount < 3 || tomb.TombstoneHashHex == "" {
		t.Fatalf("unexpected shred tombstone: %+v", tomb)
	}

	// Every historical envelope (including the KEK-v2 rewrapped one) and any new encryption for tenant-rbi MUST fail permanently with ErrKeyShredded
	if _, err := kmsIN.OpenEnvelope(rewrapped, "tenant-rbi", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrKeyShredded) {
		t.Fatalf("expected ErrKeyShredded on historical rewrapped envelope, got: %v", err)
	}
	for i := 1; i < len(envelopes); i++ {
		if _, err := kmsIN.OpenEnvelope(envelopes[i], "tenant-rbi", sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT); !errors.Is(err, kms.ErrKeyShredded) {
			t.Fatalf("expected ErrKeyShredded on historical envelope #%d, got: %v", i, err)
		}
	}
	if _, err := kmsIN.RewrapDEK(rewrapped); !errors.Is(err, kms.ErrKeyShredded) {
		t.Fatalf("expected ErrKeyShredded on RewrapDEK, got: %v", err)
	}
	if _, err := kmsIN.SealEnvelope(region.INWest, "tenant-rbi", sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC, 99, 99, 1, []byte("new")); !errors.Is(err, kms.ErrKeyShredded) {
		t.Fatalf("expected ErrKeyShredded on post-shred SealEnvelope, got: %v", err)
	}

	// Unrelated tenant in the same region remains 100% operational
	survPlain, err := kmsIN.OpenEnvelope(survivorEnv, "tenant-survivor", sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII)
	if err != nil || string(survPlain) != "survivor-data" {
		t.Fatalf("survivor tenant affected by unrelated crypto-shredding: %v", err)
	}
}

func BenchmarkRegionalKMSSealEnvelope4KiB(b *testing.B) {
	regKMS, err := kms.NewRegionalKMS(kms.Config{
		Region:              region.EUCentral,
		GatewayID:           "gw-eu-bench",
		MaxEncryptionsPerDEK: 1_000_000,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer regKMS.Close()

	payload := bytes.Repeat([]byte("SOVEREIGN_STRICT_4KIB_TELEMETRY_"), 128) // 4096 bytes
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		seq := uint64(i + 1)
		if _, err := regKMS.SealEnvelope(
			region.EUCentral,
			"tenant-bench-eu",
			sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			seq, seq, 16,
			payload,
		); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRegionalKMSOpenEnvelope4KiB(b *testing.B) {
	regKMS, err := kms.NewRegionalKMS(kms.Config{
		Region:            region.EUCentral,
		GatewayID:         "gw-eu-bench",
		MaxEncryptionsPerDEK: 1_000_000,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer regKMS.Close()

	payload := bytes.Repeat([]byte("SOVEREIGN_STRICT_4KIB_TELEMETRY_"), 128) // 4096 bytes
	env, err := regKMS.SealEnvelope(
		region.EUCentral,
		"tenant-bench-eu",
		sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		1, 16, 16,
		payload,
	)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		if _, err := regKMS.OpenEnvelope(
			env,
			"tenant-bench-eu",
			sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
		); err != nil {
			b.Fatal(err)
		}
	}
}
