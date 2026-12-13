// Package attest implements cryptographic Ed25519 challenge-response node attestation
// with length-prefixed canonical transcript signing and nonce validation per docs/PROTOCOL.md.
package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

const (
	AttestTranscriptPrefix = "SOVEREIGN-ATTEST-V1\x00"
	NonceSize              = 32
	DefaultChallengeTTL    = 60 * time.Second
)

var (
	ErrInvalidChallengeInput  = errors.New("invalid attestation challenge request")
	ErrInvalidAttestation     = errors.New("invalid attestation proof")
	ErrQuoteSignatureMismatch = errors.New("ed25519 hardware quote signature verification failed")
)

// NewChallengeNonce generates a 256-bit CSPRNG challenge ID and 32-byte single-use nonce.
func NewChallengeNonce() (challengeID string, nonce []byte, err error) {
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", nil, fmt.Errorf("generate challenge id: %w", err)
	}
	nonce = make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", nil, fmt.Errorf("generate challenge nonce: %w", err)
	}
	return "chal-" + hex.EncodeToString(idBytes), nonce, nil
}

// ValidateChallengeRequest checks node_id, region, cluster_id, and Ed25519 hardware public key format.
func ValidateChallengeRequest(req *sovereignv1.RequestChallengeRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil request", ErrInvalidChallengeInput)
	}
	if _, err := region.FormatSPIFFEID(req.GetRegion(), req.GetClusterId(), req.GetNodeId()); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidChallengeInput, err)
	}
	if len(req.GetHardwarePubkeyEd25519()) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: hardware Ed25519 public key must be %d bytes, got %d",
			ErrInvalidChallengeInput, ed25519.PublicKeySize, len(req.GetHardwarePubkeyEd25519()))
	}
	return nil
}

// BuildTranscript builds the canonical domain-separated transcript bytes:
// "SOVEREIGN-ATTEST-V1\x00" || BE_U32(len(node_id)) || node_id || BE_U32(len(region)) || region
// || BE_U32(len(cluster_id)) || cluster_id || nonce(32B) || SHA256(csr_der)(32B)
func BuildTranscript(nodeID, reg, clusterID string, nonce, csrDER []byte) ([]byte, error) {
	if _, err := region.FormatSPIFFEID(reg, clusterID, nodeID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttestation, err)
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("%w: nonce must be %d bytes, got %d", ErrInvalidAttestation, NonceSize, len(nonce))
	}
	if len(csrDER) == 0 || len(csrDER) > 16*1024 {
		return nil, fmt.Errorf("%w: invalid CSR DER length %d", ErrInvalidAttestation, len(csrDER))
	}

	csrHash := sha256.Sum256(csrDER)

	var buf bytes.Buffer
	buf.Grow(len(AttestTranscriptPrefix) + 12 + len(nodeID) + len(reg) + len(clusterID) + NonceSize + 32)
	buf.WriteString(AttestTranscriptPrefix)
	writeLenPrefixed(&buf, nodeID)
	writeLenPrefixed(&buf, reg)
	writeLenPrefixed(&buf, clusterID)
	buf.Write(nonce)
	buf.Write(csrHash[:])
	return buf.Bytes(), nil
}

// SignTranscript signs the canonical attestation transcript with an Ed25519 hardware private key.
func SignTranscript(hwPriv ed25519.PrivateKey, nodeID, reg, clusterID string, nonce, csrDER []byte) ([]byte, error) {
	if len(hwPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key length", ErrInvalidAttestation)
	}
	transcript, err := BuildTranscript(nodeID, reg, clusterID, nonce, csrDER)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(hwPriv, transcript), nil
}

// VerifyAttestationProof validates the attestation request structure, verifies the P-256 PKCS#10 CSR
// proof-of-possession signature, and verifies the Ed25519 hardware quote signature over the canonical transcript.
func VerifyAttestationProof(req *sovereignv1.AttestNodeRequest) (*x509.CertificateRequest, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: nil request", ErrInvalidAttestation)
	}
	if req.GetChallengeId() == "" || len(req.GetChallengeId()) > 128 {
		return nil, fmt.Errorf("%w: invalid challenge_id", ErrInvalidAttestation)
	}
	if len(req.GetHardwarePubkeyEd25519()) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid hardware public key size %d", ErrInvalidAttestation, len(req.GetHardwarePubkeyEd25519()))
	}
	if len(req.GetQuoteSignatureEd25519()) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid Ed25519 quote signature size %d", ErrInvalidAttestation, len(req.GetQuoteSignatureEd25519()))
	}

	transcript, err := BuildTranscript(
		req.GetNodeId(),
		req.GetRegion(),
		req.GetClusterId(),
		req.GetNonce(),
		req.GetCsrDer(),
	)
	if err != nil {
		return nil, err
	}

	if !ed25519.Verify(ed25519.PublicKey(req.GetHardwarePubkeyEd25519()), transcript, req.GetQuoteSignatureEd25519()) {
		return nil, ErrQuoteSignatureMismatch
	}

	csr, err := pki.ValidateP256CSR(req.GetCsrDer())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttestation, err)
	}
	return csr, nil
}

func writeLenPrefixed(buf *bytes.Buffer, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	buf.Write(lenBuf[:])
	buf.WriteString(s)
}
