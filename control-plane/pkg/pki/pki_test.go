package pki_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
)

func TestHierarchicalSPIFFEPKIAndRegionalIsolation(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{
		Now:            baseNow,
		DefaultLeafTTL: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("BootstrapHierarchy failed: %v", err)
	}

	// 1. Verify Root CA is ECDSA P-384 and Intermediate CAs are ECDSA P-256
	rootPub, ok := auth.RootCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || rootPub.Curve != elliptic.P384() {
		t.Fatalf("expected ECDSA P-384 Root CA, got %T", auth.RootCert.PublicKey)
	}
	if !auth.RootCert.IsCA || auth.RootCert.MaxPathLen != 1 {
		t.Fatalf("unexpected Root CA constraints: isCA=%v maxPathLen=%d", auth.RootCert.IsCA, auth.RootCert.MaxPathLen)
	}

	for _, reg := range region.SupportedRegions() {
		ica, exists := auth.Intermediates[reg]
		if !exists {
			t.Fatalf("missing Intermediate CA for region %s", reg)
		}
		icaPub, ok := ica.Cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || icaPub.Curve != elliptic.P256() {
			t.Fatalf("expected ECDSA P-256 Intermediate CA for %s", reg)
		}
		if !ica.Cert.IsCA || !ica.Cert.MaxPathLenZero || ica.Cert.MaxPathLen != 0 {
			t.Fatalf("expected pathLen=0 on Intermediate CA %s", reg)
		}
	}

	// 2. Issue valid EU leaf certificate and verify inside eu-central
	_, euCSR, err := pki.GenerateWorkloadCSR("eu-node-01")
	if err != nil {
		t.Fatalf("GenerateWorkloadCSR: %v", err)
	}
	euBundle, err := auth.IssueWorkloadCertificate(
		region.EUCentral, "cluster-eu", "eu-node-01",
		euCSR, 2*time.Second, "10.10.0.0/16", 64512, baseNow,
	)
	if err != nil {
		t.Fatalf("IssueWorkloadCertificate: %v", err)
	}

	verified, err := auth.VerifyRegionalLeaf(euBundle.LeafPEM, region.EUCentral, baseNow.Add(1*time.Second))
	if err != nil {
		t.Fatalf("expected valid eu-central chain verification, got error: %v", err)
	}
	if verified.SPIFFE.Raw != "spiffe://sovereign-edge/region/eu-central/cluster/cluster-eu/node/eu-node-01" {
		t.Fatalf("unexpected verified SPIFFE ID: %s", verified.SPIFFE.Raw)
	}

	// Verify signed GeoClaimToken and tamper rejection
	if err := auth.VerifyGeoClaimToken(euBundle.GeoClaimToken, euBundle.SPIFFEID, region.EUCentral, baseNow.Add(1*time.Second)); err != nil {
		t.Fatalf("VerifyGeoClaimToken failed: %v", err)
	}
	if err := auth.VerifyGeoClaimToken(euBundle.GeoClaimToken, euBundle.SPIFFEID, region.USEast, baseNow.Add(1*time.Second)); err == nil {
		t.Fatal("expected GeoClaimToken verification to fail for mismatched region")
	}

	// 3. Cross-Region Rejection: EU leaf MUST fail verification on us-east and in-west
	for _, wrongReg := range []string{region.USEast, region.INWest} {
		if _, err := auth.VerifyRegionalLeaf(euBundle.LeafPEM, wrongReg, baseNow.Add(1*time.Second)); !errors.Is(err, pki.ErrCrossRegionCertificate) {
			t.Fatalf("expected ErrCrossRegionCertificate when presenting EU leaf to %s, got: %v", wrongReg, err)
		}
	}

	// 4. Expired & Not-Yet-Valid Rejection
	if _, err := auth.VerifyRegionalLeaf(euBundle.LeafPEM, region.EUCentral, baseNow.Add(3*time.Second)); err == nil {
		t.Fatal("expected expired leaf certificate to fail verification")
	}
	if _, err := auth.VerifyRegionalLeaf(euBundle.LeafPEM, region.EUCentral, baseNow.Add(-1*time.Minute)); err == nil {
		t.Fatal("expected not-yet-valid leaf certificate to fail verification")
	}

	// 5. Forged Cross-Region SAN Signed by Compromised EU Intermediate CA -> Rejected Everywhere
	euICA := auth.Intermediates[region.EUCentral]
	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forgedURL, _ := url.Parse("spiffe://sovereign-edge/region/us-east/cluster/c1/node/rogue-01")
	forgedDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(999999),
		Subject:      pkix.Name{CommonName: "rogue-01"},
		NotBefore:    baseNow,
		NotAfter:     baseNow.Add(5 * time.Minute),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{forgedURL},
	}, euICA.Cert, &leafPriv.PublicKey, euICA.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	forgedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: forgedDER})

	if _, err := auth.VerifyRegionalLeaf(forgedPEM, region.USEast, baseNow); err == nil {
		t.Fatal("expected forged US SAN signed by EU ICA to be rejected by US verifier")
	}
	if _, err := auth.VerifyRegionalLeaf(forgedPEM, region.EUCentral, baseNow); err == nil {
		t.Fatal("expected forged US SAN signed by EU ICA to be rejected by EU verifier")
	}

	// 6. Wrong CSR curve (P-384 workload CSR instead of P-256) must be rejected
	wrongCurveKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "bad-curve"},
	}, wrongCurveKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.ValidateP256CSR(wrongCSR); err == nil {
		t.Fatal("expected non-P256 CSR to be rejected")
	}
}
