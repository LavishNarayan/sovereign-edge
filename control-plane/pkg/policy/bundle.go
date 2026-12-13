// Package policy implements the Sovereign Edge Deterministic Geo-Fence Policy-as-Code Engine:
//   - Canonical serialization, SHA-256 content digesting, and Ed25519 bundle signing/verification
//   - Lock-free atomic hot-reloading (atomic.Pointer) with strict monotonic version enforcement
//   - Zero-allocation pre-compiled fast-path evaluation (<1ms p99; ~300ns typical) across
//     GDPR (eu-central), India DPDP Sec 16 + RBI sectoral localization (in-west), and US FedRAMP (us-east)
package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

const (
	BundleCanonicalDomain = "SOVEREIGN-POLICY-BUNDLE-V1\x00"
	BundleSigDomain       = "SOVEREIGN-POLICY-SIG-V1\x00"
)

// Deterministic policy decision & denial reason codes logged to the Merkle Audit Ledger.
const (
	ReasonAllowedRuleMatch              = "REASON_ALLOWED_RULE_MATCH"
	ReasonDefaultDenyNoMatch            = "REASON_DEFAULT_DENY_NO_MATCH"
	ReasonInvalidRegionOrClass          = "REASON_INVALID_REGION_OR_CLASSIFICATION"
	ReasonSPIFFERegionSpoof             = "REASON_SPIFFE_REGION_SPOOF"
	ReasonGDPRCrossBorderProhibited     = "REASON_GDPR_CROSS_BORDER_PROHIBITED"
	ReasonDPDPRBISectoralLocalization   = "REASON_DPDP_RBI_SECTORAL_LOCALIZATION"
	ReasonDPDPSec16NegativeList         = "REASON_DPDP_SEC16_NEGATIVE_LIST"
	ReasonDPDPSovereignStrictLocalized  = "REASON_DPDP_SOVEREIGN_STRICT_LOCALIZATION"
	ReasonFedRAMPBoundaryIsolation      = "REASON_FEDRAMP_BOUNDARY_ISOLATION"
	ReasonExplicitRuleDeny              = "REASON_EXPLICIT_RULE_DENY"
)

// Known sectoral & negative-list identifiers for India DPDP Act Section 16 / RBI localization.
const (
	SectorPaymentRBI     = "SECTOR_PAYMENT_RBI"
	SectorHealthIndia    = "SECTOR_HEALTH_IN"
	MatchedRuleDefault   = "DEFAULT_DENY"
	MatchedRuleGuardrail = "REGIME_GUARDRAIL"
)

var (
	ErrNilPolicyBundle        = errors.New("policy bundle is nil")
	ErrInvalidPolicyVersion   = errors.New("policy bundle version must be >= 1")
	ErrPolicyVersionRollback  = errors.New("policy bundle version rollback or duplicate rejected")
	ErrBundleDigestMismatch   = errors.New("policy bundle SHA-256 digest mismatch")
	ErrInvalidBundleSignature = errors.New("policy bundle Ed25519 signature verification failed")
	ErrInvalidRuleDefinition  = errors.New("invalid jurisdiction rule definition")
)

// Signer holds the Control Plane Ed25519 keypair used to sign immutable compiled policy bundles.
type Signer struct {
	PublicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
}

// NewSigner generates a fresh Ed25519 policy bundle signing authority.
func NewSigner() (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate policy Ed25519 key: %w", err)
	}
	return &Signer{PublicKey: pub, privateKey: priv}, nil
}

// NewSignerFromKey constructs a Signer from an existing Ed25519 private key.
func NewSignerFromKey(priv ed25519.PrivateKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key size")
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &Signer{
		PublicKey:  bytes.Clone(pub),
		privateKey: bytes.Clone(priv),
	}, nil
}

// BuildAndSignBundle constructs an immutable PolicyBundle, computes its canonical SHA-256 digest,
// and attaches an Ed25519 Control Plane signature.
func (s *Signer) BuildAndSignBundle(version uint64, bundleID string, compiledAtUnixNs int64, rules []*sovereignv1.JurisdictionRule) (*sovereignv1.PolicyBundle, error) {
	if version == 0 {
		return nil, ErrInvalidPolicyVersion
	}
	if bundleID == "" {
		bundleID = fmt.Sprintf("bundle-v%d", version)
	}
	bundle := &sovereignv1.PolicyBundle{
		Version:             version,
		BundleId:            bundleID,
		CompiledAtUnixNs:    compiledAtUnixNs,
		Rules:               rules,
		SignerPubkeyEd25519: bytes.Clone(s.PublicKey),
	}

	digest, err := ComputeCanonicalDigest(bundle)
	if err != nil {
		return nil, err
	}
	bundle.Sha256Digest = digest[:]

	sigTranscript := buildSignatureTranscript(version, digest[:])
	bundle.SignatureEd25519 = ed25519.Sign(s.privateKey, sigTranscript)
	return bundle, nil
}

// VerifyBundle cryptographically validates the SHA-256 canonical digest and Ed25519 signature
// of a PolicyBundle against trustedPubKey.
func VerifyBundle(bundle *sovereignv1.PolicyBundle, trustedPubKey ed25519.PublicKey) error {
	if bundle == nil {
		return ErrNilPolicyBundle
	}
	if bundle.Version == 0 {
		return ErrInvalidPolicyVersion
	}
	if len(trustedPubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid trusted public key size", ErrInvalidBundleSignature)
	}
	if len(bundle.Sha256Digest) != sha256.Size {
		return fmt.Errorf("%w: invalid sha256_digest length %d", ErrBundleDigestMismatch, len(bundle.Sha256Digest))
	}
	if len(bundle.SignatureEd25519) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length %d", ErrInvalidBundleSignature, len(bundle.SignatureEd25519))
	}
	if len(bundle.SignerPubkeyEd25519) > 0 && !bytes.Equal(bundle.SignerPubkeyEd25519, trustedPubKey) {
		return fmt.Errorf("%w: bundle signer public key does not match pinned authority", ErrInvalidBundleSignature)
	}

	expectedDigest, err := ComputeCanonicalDigest(bundle)
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedDigest[:], bundle.Sha256Digest) {
		return ErrBundleDigestMismatch
	}

	sigTranscript := buildSignatureTranscript(bundle.Version, expectedDigest[:])
	if !ed25519.Verify(trustedPubKey, sigTranscript, bundle.SignatureEd25519) {
		return ErrInvalidBundleSignature
	}
	return nil
}

// ComputeCanonicalDigest computes a deterministic length-prefixed SHA-256 digest over all
// semantic fields of a PolicyBundle.
func ComputeCanonicalDigest(bundle *sovereignv1.PolicyBundle) ([32]byte, error) {
	var zero [32]byte
	if bundle == nil {
		return zero, ErrNilPolicyBundle
	}
	if len(bundle.Rules) > 10_000 {
		return zero, fmt.Errorf("%w: rule count %d exceeds limit", ErrInvalidRuleDefinition, len(bundle.Rules))
	}

	h := sha256.New()
	h.Write([]byte(BundleCanonicalDomain))

	var b8 [8]byte
	binary.BigEndian.PutUint64(b8[:], bundle.Version)
	h.Write(b8[:])
	writeHashStr(h, bundle.BundleId)
	binary.BigEndian.PutUint64(b8[:], uint64(bundle.CompiledAtUnixNs))
	h.Write(b8[:])

	binary.BigEndian.PutUint32(b8[:4], uint32(len(bundle.Rules)))
	h.Write(b8[:4])

	for _, r := range bundle.Rules {
		if r == nil {
			return zero, fmt.Errorf("%w: nil rule entry", ErrInvalidRuleDefinition)
		}
		writeHashStr(h, r.RuleId)
		writeHashStr(h, r.SourceRegion)
		writeHashStr(h, r.DestinationRegion)

		binary.BigEndian.PutUint32(b8[:4], uint32(len(r.Classifications)))
		h.Write(b8[:4])
		for _, c := range r.Classifications {
			binary.BigEndian.PutUint32(b8[:4], uint32(c))
			h.Write(b8[:4])
		}

		binary.BigEndian.PutUint32(b8[:4], uint32(r.Regime))
		h.Write(b8[:4])

		binary.BigEndian.PutUint32(b8[:4], uint32(len(r.AllowedEgressTargets)))
		h.Write(b8[:4])
		for _, t := range r.AllowedEgressTargets {
			writeHashStr(h, t)
		}

		binary.BigEndian.PutUint32(b8[:4], uint32(len(r.AllowedCidrs)))
		h.Write(b8[:4])
		for _, c := range r.AllowedCidrs {
			writeHashStr(h, c)
		}

		if r.ActiveWindow == nil {
			h.Write([]byte{0x00})
		} else {
			h.Write([]byte{0x01})
			binary.BigEndian.PutUint32(b8[:4], r.ActiveWindow.StartHourUtc)
			h.Write(b8[:4])
			binary.BigEndian.PutUint32(b8[:4], r.ActiveWindow.EndHourUtc)
			h.Write(b8[:4])
			binary.BigEndian.PutUint32(b8[:4], r.ActiveWindow.DaysOfWeekMask)
			h.Write(b8[:4])
		}

		binary.BigEndian.PutUint32(b8[:4], uint32(r.Effect))
		h.Write(b8[:4])
		binary.BigEndian.PutUint32(b8[:4], uint32(r.Priority))
		h.Write(b8[:4])
		writeHashStr(h, r.Rationale)
	}

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func buildSignatureTranscript(version uint64, digest []byte) []byte {
	var buf [len(BundleSigDomain) + 8 + sha256.Size]byte
	n := copy(buf[:], BundleSigDomain)
	binary.BigEndian.PutUint64(buf[n:n+8], version)
	copy(buf[n+8:], digest)
	return buf[:]
}

func writeHashStr(w interface{ Write([]byte) (int, error) }, s string) {
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], uint32(len(s)))
	_, _ = w.Write(b4[:])
	_, _ = w.Write([]byte(s))
}

// DefaultSovereignRules returns the production baseline geo-fencing rule set covering
// GDPR (eu-central), India DPDP Sec 16 + RBI sectoral localization (in-west), and FedRAMP (us-east).
func DefaultSovereignRules() []*sovereignv1.JurisdictionRule {
	return []*sovereignv1.JurisdictionRule{
		// --- EU-CENTRAL (GDPR) ---
		{
			RuleId:            "gdpr-eu-local-sovereign-allow",
			SourceRegion:      "eu-central",
			DestinationRegion: "eu-central",
			Classifications: []sovereignv1.DataClassification{
				sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			},
			Regime:   sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
			Effect:   sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			Priority: 100,
			Rationale: "GDPR Art. 44-49 intra-EU sovereign processing permitted",
		},
		{
			RuleId:            "gdpr-eu-public-cross-border-allow",
			SourceRegion:      "eu-central",
			DestinationRegion: "*",
			Classifications: []sovereignv1.DataClassification{
				sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
			},
			Regime:   sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_GDPR,
			Effect:   sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			Priority: 50,
			Rationale: "Non-PII PUBLIC operational metrics permitted cross-region",
		},

		// --- IN-WEST (INDIA DPDP ACT 2023 + RBI SECTORAL OVERRIDE) ---
		{
			RuleId:            "dpdp-in-rbi-payment-cross-border-block",
			SourceRegion:      "in-west",
			DestinationRegion: "!in-west",
			Classifications: []sovereignv1.DataClassification{
				sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			},
			AllowedEgressTargets: []string{SectorPaymentRBI, SectorHealthIndia},
			Regime:               sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			Effect:               sovereignv1.PolicyEffect_POLICY_EFFECT_DENY_AND_QUARANTINE,
			Priority:             200,
			Rationale:            "RBI Payment System Data Localization & sectoral mandate overrides DPDP general transfer",
		},
		{
			RuleId:            "dpdp-in-local-all-allow",
			SourceRegion:      "in-west",
			DestinationRegion: "in-west",
			Classifications: []sovereignv1.DataClassification{
				sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			},
			Regime:    sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			Effect:    sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			Priority:  100,
			Rationale: "DPDP domestic processing inside in-west sovereign boundary permitted",
		},
		{
			RuleId:            "dpdp-in-sec16-non-negative-list-pii-allow",
			SourceRegion:      "in-west",
			DestinationRegion: "eu-central",
			Classifications: []sovereignv1.DataClassification{
				sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
			},
			Regime:    sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			Effect:    sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			Priority:  80,
			Rationale: "DPDP Sec 16 cross-border transfer of general RESTRICTED_PII permitted to non-negative-list jurisdiction when not sectorally localized",
		},
		{
			RuleId:            "dpdp-in-public-cross-border-allow",
			SourceRegion:      "in-west",
			DestinationRegion: "*",
			Classifications: []sovereignv1.DataClassification{
				sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
			},
			Regime:    sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_INDIA_DPDP,
			Effect:    sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			Priority:  50,
			Rationale: "Non-sectoral PUBLIC telemetry permitted cross-border",
		},

		// --- US-EAST (FEDRAMP-STYLE SOVEREIGN ISOLATION) ---
		{
			RuleId:            "fedramp-us-local-all-allow",
			SourceRegion:      "us-east",
			DestinationRegion: "us-east",
			Classifications: []sovereignv1.DataClassification{
				sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
				sovereignv1.DataClassification_DATA_CLASSIFICATION_SOVEREIGN_STRICT,
			},
			Regime:    sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_US_FEDRAMP,
			Effect:    sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			Priority:  100,
			Rationale: "FedRAMP High enclave processing within us-east permitted",
		},
		{
			RuleId:            "fedramp-us-public-cross-border-allow",
			SourceRegion:      "us-east",
			DestinationRegion: "*",
			Classifications: []sovereignv1.DataClassification{
				sovereignv1.DataClassification_DATA_CLASSIFICATION_PUBLIC,
			},
			Regime:    sovereignv1.ComplianceRegime_COMPLIANCE_REGIME_US_FEDRAMP,
			Effect:    sovereignv1.PolicyEffect_POLICY_EFFECT_ALLOW,
			Priority:  50,
			Rationale: "FedRAMP non-sensitive PUBLIC telemetry permitted cross-region",
		},
	}
}
