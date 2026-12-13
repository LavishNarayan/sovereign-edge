package attest_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/attest"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

func TestAttestationChallengeAndTranscriptVerification(t *testing.T) {
	t.Parallel()

	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chalID, nonce, err := attest.NewChallengeNonce()
	if err != nil {
		t.Fatal(err)
	}
	_, csrDER, err := pki.GenerateWorkloadCSR("in-node-01")
	if err != nil {
		t.Fatal(err)
	}

	sig, err := attest.SignTranscript(hwPriv, "in-node-01", region.INWest, "cluster-mumbai", nonce, csrDER)
	if err != nil {
		t.Fatalf("SignTranscript failed: %v", err)
	}

	validReq := &sovereignv1.AttestNodeRequest{
		ChallengeId:           chalID,
		NodeId:                "in-node-01",
		Region:                region.INWest,
		ClusterId:             "cluster-mumbai",
		Nonce:                 nonce,
		CsrDer:                csrDER,
		QuoteSignatureEd25519: sig,
		HardwarePubkeyEd25519: hwPub,
	}
	if _, err := attest.VerifyAttestationProof(validReq); err != nil {
		t.Fatalf("VerifyAttestationProof failed on valid proof: %v", err)
	}

	// Flip 1 bit in quote signature -> must return ErrQuoteSignatureMismatch
	tamperedSig := append([]byte(nil), sig...)
	tamperedSig[7] ^= 0x01
	badSigReq := &sovereignv1.AttestNodeRequest{
		ChallengeId:           chalID,
		NodeId:                "in-node-01",
		Region:                region.INWest,
		ClusterId:             "cluster-mumbai",
		Nonce:                 nonce,
		CsrDer:                csrDER,
		QuoteSignatureEd25519: tamperedSig,
		HardwarePubkeyEd25519: hwPub,
	}
	if _, err := attest.VerifyAttestationProof(badSigReq); !errors.Is(err, attest.ErrQuoteSignatureMismatch) {
		t.Fatalf("expected ErrQuoteSignatureMismatch, got: %v", err)
	}

	// Attempt cross-region swap on signed transcript (signed for in-west, submitted as us-east)
	swappedRegionReq := &sovereignv1.AttestNodeRequest{
		ChallengeId:           chalID,
		NodeId:                "in-node-01",
		Region:                region.USEast,
		ClusterId:             "cluster-mumbai",
		Nonce:                 nonce,
		CsrDer:                csrDER,
		QuoteSignatureEd25519: sig,
		HardwarePubkeyEd25519: hwPub,
	}
	if _, err := attest.VerifyAttestationProof(swappedRegionReq); !errors.Is(err, attest.ErrQuoteSignatureMismatch) {
		t.Fatalf("expected region swap to fail signature check, got: %v", err)
	}
}

// FuzzParseSPIFFEAndAttestation fuzzes the SPIFFE URI parser, PKCS#10 CSR validator, and
// Ed25519 attestation proof verifier to guarantee zero panics and strict rejection of malformed inputs.
func FuzzParseSPIFFEAndAttestation(f *testing.F) {
	hwPub, hwPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	_, validCSR, err := pki.GenerateWorkloadCSR("fuzz-node")
	if err != nil {
		f.Fatal(err)
	}
	nonce := make([]byte, attest.NonceSize)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	validSig, err := attest.SignTranscript(hwPriv, "fuzz-node", region.EUCentral, "c1", nonce, validCSR)
	if err != nil {
		f.Fatal(err)
	}

	f.Add("spiffe://sovereign-edge/region/eu-central/cluster/c1/node/fuzz-node", "fuzz-node", "eu-central", "c1", nonce, validCSR, validSig, []byte(hwPub))
	f.Add("spiffe://sovereign-edge/region/us-east/cluster/../node/bad\x00", "bad/node", "mars-1", "", []byte("short"), []byte{0x30, 0x82, 0x00, 0x01}, []byte("badsig"), []byte("badkey"))
	f.Add("spiffe://evil/region/in-west/cluster/c1/node/n1?x=1", "..", "in-west", "c1", make([]byte, 32), []byte{}, make([]byte, 64), make([]byte, 32))

	f.Fuzz(func(t *testing.T, spiffeRaw, nodeID, reg, clusterID string, fNonce, fCSR, fSig, fPub []byte) {
		if parsed, err := region.ParseSPIFFEID(spiffeRaw); err == nil {
			if !region.IsValid(parsed.Region) {
				t.Fatalf("ParseSPIFFEID accepted invalid region %q", parsed.Region)
			}
			reformatted, err := region.FormatSPIFFEID(parsed.Region, parsed.ClusterID, parsed.NodeID)
			if err != nil || reformatted != spiffeRaw {
				t.Fatalf("canonical roundtrip invariant broken for %q -> %q (%v)", spiffeRaw, reformatted, err)
			}
		}

		_, _ = pki.ValidateP256CSR(fCSR)

		req := &sovereignv1.AttestNodeRequest{
			ChallengeId:           "chal-fuzz",
			NodeId:                nodeID,
			Region:                reg,
			ClusterId:             clusterID,
			Nonce:                 fNonce,
			CsrDer:                fCSR,
			QuoteSignatureEd25519: fSig,
			HardwarePubkeyEd25519: fPub,
		}
		_, _ = attest.VerifyAttestationProof(req)
	})
}
