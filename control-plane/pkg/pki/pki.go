// Package pki implements the Sovereign Edge Hierarchical Zero-Trust SPIFFE PKI:
//   - Offline-style ECDSA P-384 Root CA (private key sealable/droppable post-bootstrap)
//   - Region-Scoped ECDSA P-256 Intermediate CAs (eu-central, in-west, us-east) with X.509 URI & OID constraints
//   - Short-lived ECDSA P-256 workload leaf certificates carrying canonical SPIFFE URI SANs
//   - Ed25519 Geo-Claim Authority signing & verification
package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

const (
	DefaultRootTTL         = 10 * 365 * 24 * time.Hour
	DefaultIntermediateTTL = 365 * 24 * time.Hour
	DefaultLeafTTL         = 5 * time.Minute
	GeoPayloadDomainPrefix = "SOVEREIGN-GEO-V1\x00"
)

// OIDRegionalJurisdiction encodes the immutable sovereign region inside Intermediate and Leaf X.509 certificates.
var OIDRegionalJurisdiction = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 59999, 1, 1}

var (
	ErrCrossRegionCertificate = errors.New("certificate chain violates regional jurisdiction boundary")
	ErrInvalidLeafCSR         = errors.New("invalid workload PKCS#10 CSR")
	ErrInvalidGeoClaim        = errors.New("invalid cryptographic geo-claim token")
)

// RegionalCA holds a single region-constrained ECDSA P-256 Intermediate CA.
type RegionalCA struct {
	Region     string
	Cert       *x509.Certificate
	CertDER    []byte
	CertPEM    []byte
	PrivateKey *ecdsa.PrivateKey
}

// Authority represents the online Control Plane signing authority.
// The offline ECDSA P-384 Root CA private key is intentionally omitted from Authority
// after bootstrapping regional intermediates so online compromise cannot mint new regional CAs.
type Authority struct {
	RootCert       *x509.Certificate
	RootPEM        []byte
	Intermediates  map[string]*RegionalCA
	GeoVerifyKey   ed25519.PublicKey
	geoSigningKey  ed25519.PrivateKey
	defaultLeafTTL time.Duration
}

// BootstrapOptions configures initial PKI hierarchy generation.
type BootstrapOptions struct {
	Now            time.Time
	RootTTL        time.Duration
	IntermediateTTL time.Duration
	DefaultLeafTTL time.Duration
}

// IssuedCertBundle encapsulates a freshly signed workload certificate and its regional trust chain.
type IssuedCertBundle struct {
	SPIFFEID          string
	Region            string
	SerialHex         string
	LeafCert          *x509.Certificate
	LeafPEM           []byte
	IntermediatePEM   []byte
	RootPEM           []byte
	NotBefore         time.Time
	NotAfter          time.Time
	GeoClaimToken     *sovereignv1.GeoClaimToken
}

// VerifiedWorkloadIdentity contains cryptographically verified peer identity attributes.
type VerifiedWorkloadIdentity struct {
	SPIFFE         *region.ParsedSPIFFEID
	SerialHex      string
	IssuingRegion  string
	NotBefore      time.Time
	NotAfter       time.Time
}

// BootstrapHierarchy generates a real offline-style ECDSA P-384 Root CA, signs three
// region-constrained ECDSA P-256 Intermediate CAs (eu-central, in-west, us-east), and returns
// an online Authority whose Root CA private key is discarded from memory.
func BootstrapHierarchy(opts BootstrapOptions) (*Authority, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rootTTL := opts.RootTTL
	if rootTTL <= 0 {
		rootTTL = DefaultRootTTL
	}
	icaTTL := opts.IntermediateTTL
	if icaTTL <= 0 {
		icaTTL = DefaultIntermediateTTL
	}
	leafTTL := opts.DefaultLeafTTL
	if leafTTL <= 0 {
		leafTTL = DefaultLeafTTL
	}

	// 1. Generate Offline-Style ECDSA P-384 Root CA
	rootPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-384 root key: %w", err)
	}
	rootSerial, _, err := newSerialNumber()
	if err != nil {
		return nil, err
	}
	rootSKI, err := computeSubjectKeyID(&rootPriv.PublicKey)
	if err != nil {
		return nil, err
	}

	rootTmpl := &x509.Certificate{
		SerialNumber: rootSerial,
		Subject: pkix.Name{
			CommonName:   "Sovereign Edge Offline Root CA",
			Organization: []string{"Sovereign Edge Zero-Trust Authority"},
		},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(rootTTL),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SubjectKeyId:          rootSKI,
		AuthorityKeyId:        rootSKI,
	}

	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootPriv.PublicKey, rootPriv)
	if err != nil {
		return nil, fmt.Errorf("create root certificate: %w", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, fmt.Errorf("parse root certificate: %w", err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	// 2. Sign Region-Scoped ECDSA P-256 Intermediate CAs
	intermediates := make(map[string]*RegionalCA, len(region.SupportedRegions()))
	for _, reg := range region.SupportedRegions() {
		icaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate P-256 intermediate key for %s: %w", reg, err)
		}
		icaSerial, _, err := newSerialNumber()
		if err != nil {
			return nil, err
		}
		icaSKI, err := computeSubjectKeyID(&icaPriv.PublicKey)
		if err != nil {
			return nil, err
		}
		caURIString, err := region.FormatIntermediateCASPIFFEID(reg)
		if err != nil {
			return nil, err
		}
		caURI, err := url.Parse(caURIString)
		if err != nil {
			return nil, err
		}
		regionExt, err := buildRegionExtension(reg)
		if err != nil {
			return nil, err
		}

		icaTmpl := &x509.Certificate{
			SerialNumber: icaSerial,
			Subject: pkix.Name{
				CommonName:         fmt.Sprintf("Sovereign Edge Regional Intermediate CA (%s)", reg),
				Organization:       []string{"Sovereign Edge Zero-Trust Authority"},
				OrganizationalUnit: []string{reg},
			},
			NotBefore:             now.Add(-1 * time.Minute),
			NotAfter:              now.Add(icaTTL),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            0,
			MaxPathLenZero:        true,
			SubjectKeyId:          icaSKI,
			AuthorityKeyId:        rootSKI,
			URIs:                  []*url.URL{caURI},
			// Regional URI namespace isolation is enforced via CA SPIFFE URI SANs, OIDRegionalJurisdiction,
			// and per-region ClientCAs pinning so both Go crypto/x509 and Rust rustls-webpki validate chains natively.
			ExtraExtensions:       []pkix.Extension{regionExt},
		}

		icaDER, err := x509.CreateCertificate(rand.Reader, icaTmpl, rootCert, &icaPriv.PublicKey, rootPriv)
		if err != nil {
			return nil, fmt.Errorf("sign regional intermediate CA %s: %w", reg, err)
		}
		icaCert, err := x509.ParseCertificate(icaDER)
		if err != nil {
			return nil, fmt.Errorf("parse regional intermediate CA %s: %w", reg, err)
		}
		intermediates[reg] = &RegionalCA{
			Region:     reg,
			Cert:       icaCert,
			CertDER:    icaDER,
			CertPEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: icaDER}),
			PrivateKey: icaPriv,
		}
	}

	// Best-effort zeroing of the offline Root CA private scalar D before returning online Authority
	if rootPriv.D != nil {
		rootPriv.D.SetInt64(0)
	}

	// 3. Generate Ed25519 Geo-Claim Authority keypair
	geoPub, geoPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate geo-claim Ed25519 key: %w", err)
	}

	return &Authority{
		RootCert:       rootCert,
		RootPEM:        rootPEM,
		Intermediates:  intermediates,
		GeoVerifyKey:   geoPub,
		geoSigningKey:  geoPriv,
		defaultLeafTTL: leafTTL,
	}, nil
}

// DefaultLeafTTL returns the configured workload certificate lifetime.
func (a *Authority) DefaultLeafTTL() time.Duration {
	return a.defaultLeafTTL
}

// RegionalIntermediatePEM returns the PEM-encoded Intermediate CA certificate for a sovereign region.
func (a *Authority) RegionalIntermediatePEM(reg string) ([]byte, error) {
	ica, ok := a.Intermediates[reg]
	if !ok {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, reg)
	}
	return bytes.Clone(ica.CertPEM), nil
}

// IssueWorkloadCertificate validates a PKCS#10 ECDSA P-256 CSR and signs a short-lived workload leaf
// certificate chained strictly to the target region's Intermediate CA, paired with a signed Geo-Claim token.
func (a *Authority) IssueWorkloadCertificate(
	reg, clusterID, nodeID string,
	csrDER []byte,
	ttl time.Duration,
	allowedCIDR string,
	asn uint32,
	now time.Time,
) (*IssuedCertBundle, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ttl <= 0 {
		ttl = a.defaultLeafTTL
	}
	ica, ok := a.Intermediates[reg]
	if !ok {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, reg)
	}

	spiffeStr, err := region.FormatSPIFFEID(reg, clusterID, nodeID)
	if err != nil {
		return nil, err
	}
	spiffeURL, err := url.Parse(spiffeStr)
	if err != nil {
		return nil, err
	}

	csr, err := ValidateP256CSR(csrDER)
	if err != nil {
		return nil, err
	}
	leafPub := csr.PublicKey.(*ecdsa.PublicKey)

	serial, serialHex, err := newSerialNumber()
	if err != nil {
		return nil, err
	}
	leafSKI, err := computeSubjectKeyID(leafPub)
	if err != nil {
		return nil, err
	}
	regionExt, err := buildRegionExtension(reg)
	if err != nil {
		return nil, err
	}

	notBefore := now
	if ttl >= 30*time.Second {
		notBefore = now.Add(-2 * time.Second)
	}
	notAfter := now.Add(ttl)

	leafTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         nodeID,
			Organization:       []string{"Sovereign Edge Workload"},
			OrganizationalUnit: []string{reg, clusterID},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          leafSKI,
		AuthorityKeyId:        ica.Cert.SubjectKeyId,
		URIs:                  []*url.URL{spiffeURL},
		ExtraExtensions:       []pkix.Extension{regionExt},
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ica.Cert, leafPub, ica.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf certificate: %w", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("parse signed leaf certificate: %w", err)
	}

	if allowedCIDR == "" {
		allowedCIDR = "0.0.0.0/0"
	}
	geoToken, err := a.SignGeoClaimToken(spiffeStr, reg, allowedCIDR, asn, 75_000, notBefore, notAfter)
	if err != nil {
		return nil, err
	}

	return &IssuedCertBundle{
		SPIFFEID:        spiffeStr,
		Region:          reg,
		SerialHex:       serialHex,
		LeafCert:        leafCert,
		LeafPEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		IntermediatePEM: bytes.Clone(ica.CertPEM),
		RootPEM:         bytes.Clone(a.RootPEM),
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		GeoClaimToken:   geoToken,
	}, nil
}

// ValidateP256CSR parses a DER-encoded PKCS#10 CSR, verifies proof-of-possession signature, and enforces ECDSA P-256.
func ValidateP256CSR(csrDER []byte) (*x509.CertificateRequest, error) {
	if len(csrDER) == 0 || len(csrDER) > 16*1024 {
		return nil, fmt.Errorf("%w: invalid DER size %d", ErrInvalidLeafCSR, len(csrDER))
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("%w: parse ASN.1: %v", ErrInvalidLeafCSR, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: signature check failed: %v", ErrInvalidLeafCSR, err)
	}
	ecPub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: public key must be ECDSA P-256", ErrInvalidLeafCSR)
	}
	return csr, nil
}

// GenerateWorkloadCSR creates an ephemeral ECDSA P-256 keypair and signed PKCS#10 CSR DER bytes.
func GenerateWorkloadCSR(commonName string) (*ecdsa.PrivateKey, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, priv)
	if err != nil {
		return nil, nil, err
	}
	return priv, csrDER, nil
}

// IssueGatewayServerCertificate mints an ECDSA P-256 TLS 1.3 server certificate & PEM private key for a
// regional Boundary Gateway, chained strictly to reg's Intermediate CA with SANs for SPIFFE, DNS, and loopback IPs.
func (a *Authority) IssueGatewayServerCertificate(
	reg, gatewayID string,
	dnsNames []string,
	ipAddrs []net.IP,
	ttl time.Duration,
	now time.Time,
) (certChainPEM, keyPEM []byte, serialHex string, err error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ttl <= 0 {
		ttl = a.defaultLeafTTL
	}
	ica, ok := a.Intermediates[reg]
	if !ok {
		return nil, nil, "", fmt.Errorf("%w: %q", region.ErrInvalidRegion, reg)
	}
	spiffeStr, err := region.FormatSPIFFEID(reg, "gateway", gatewayID)
	if err != nil {
		return nil, nil, "", err
	}
	spiffeURL, err := url.Parse(spiffeStr)
	if err != nil {
		return nil, nil, "", err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	serial, sHex, err := newSerialNumber()
	if err != nil {
		return nil, nil, "", err
	}
	ski, err := computeSubjectKeyID(&priv.PublicKey)
	if err != nil {
		return nil, nil, "", err
	}
	regionExt, err := buildRegionExtension(reg)
	if err != nil {
		return nil, nil, "", err
	}

	if len(dnsNames) == 0 {
		dnsNames = []string{"localhost", "gateway-" + reg, "gateway." + reg + ".sovereign.internal"}
	}
	if len(ipAddrs) == 0 {
		ipAddrs = []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback}
	}

	notBefore := now.Add(-2 * time.Second)
	if ttl < 30*time.Second {
		notBefore = now
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         gatewayID,
			Organization:       []string{"Sovereign Edge Boundary Gateway"},
			OrganizationalUnit: []string{reg, "gateway"},
		},
		NotBefore:             notBefore,
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ica.Cert.SubjectKeyId,
		URIs:                  []*url.URL{spiffeURL},
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
		ExtraExtensions:       []pkix.Extension{regionExt},
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, ica.Cert, &priv.PublicKey, ica.PrivateKey)
	if err != nil {
		return nil, nil, "", fmt.Errorf("sign gateway server cert: %w", err)
	}
	pkcs8Key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", err
	}

	var chainBuf bytes.Buffer
	_ = pem.Encode(&chainBuf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	_ = pem.Encode(&chainBuf, &pem.Block{Type: "CERTIFICATE", Bytes: ica.CertDER})

	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Key})
	return chainBuf.Bytes(), keyPEM, sHex, nil
}

// VerifyRegionalLeaf cryptographically verifies a leaf certificate strictly against expectedRegion's
// Intermediate CA and the Root CA, enforcing X.509 time bounds, P-256 curve, regional OID constraint,
// Intermediate CA URI scope, and canonical SPIFFE URI SAN match.
func (a *Authority) VerifyRegionalLeaf(leafPEM []byte, expectedRegion string, verifyTime time.Time) (*VerifiedWorkloadIdentity, error) {
	if !region.IsValid(expectedRegion) {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, expectedRegion)
	}
	if verifyTime.IsZero() {
		verifyTime = time.Now().UTC()
	}

	block, _ := pem.Decode(leafPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid PEM certificate block")
	}
	leafCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse leaf X.509: %w", err)
	}
	return a.VerifyRegionalLeafCert(leafCert, expectedRegion, verifyTime)
}

// VerifyRegionalLeafCert verifies a parsed *x509.Certificate strictly against expectedRegion's Intermediate CA.
func (a *Authority) VerifyRegionalLeafCert(leafCert *x509.Certificate, expectedRegion string, verifyTime time.Time) (*VerifiedWorkloadIdentity, error) {
	ica, ok := a.Intermediates[expectedRegion]
	if !ok {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, expectedRegion)
	}
	if verifyTime.IsZero() {
		verifyTime = time.Now().UTC()
	}
	if leafCert.IsCA {
		return nil, errors.New("workload certificate must not be a CA")
	}
	ecPub, ok := leafCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, errors.New("workload certificate must use ECDSA P-256")
	}

	rootPool := x509.NewCertPool()
	rootPool.AddCert(a.RootCert)

	// Anchor Intermediates pool STRICTLY to expectedRegion's Intermediate CA
	icaPool := x509.NewCertPool()
	icaPool.AddCert(ica.Cert)

	chains, err := leafCert.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: icaPool,
		CurrentTime:   verifyTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: x509 chain verification for region %s failed: %v", ErrCrossRegionCertificate, expectedRegion, err)
	}
	if len(chains) == 0 || len(chains[0]) < 3 {
		return nil, fmt.Errorf("%w: incomplete verified chain", ErrCrossRegionCertificate)
	}

	issuingICA := chains[0][1]
	if len(issuingICA.URIs) != 1 {
		return nil, fmt.Errorf("%w: issuing intermediate missing canonical CA SPIFFE URI", ErrCrossRegionCertificate)
	}
	icaRegion, err := region.ParseIntermediateCASPIFFEID(issuingICA.URIs[0].String())
	if err != nil || icaRegion != expectedRegion {
		return nil, fmt.Errorf("%w: issuing intermediate region %q != expected %q", ErrCrossRegionCertificate, icaRegion, expectedRegion)
	}

	extRegion, err := extractRegionExtension(leafCert)
	if err != nil || extRegion != expectedRegion {
		return nil, fmt.Errorf("%w: leaf regional OID extension %q != expected %q", ErrCrossRegionCertificate, extRegion, expectedRegion)
	}

	if len(leafCert.URIs) != 1 {
		return nil, fmt.Errorf("leaf certificate must carry exactly 1 SPIFFE URI SAN, got %d", len(leafCert.URIs))
	}
	parsedSPIFFE, err := region.ParseSPIFFEID(leafCert.URIs[0].String())
	if err != nil {
		return nil, err
	}
	if parsedSPIFFE.Region != expectedRegion {
		return nil, fmt.Errorf("%w: SPIFFE URI region %q != gateway region %q", ErrCrossRegionCertificate, parsedSPIFFE.Region, expectedRegion)
	}

	return &VerifiedWorkloadIdentity{
		SPIFFE:        parsedSPIFFE,
		SerialHex:     FormatSerialHex(leafCert.SerialNumber),
		IssuingRegion: expectedRegion,
		NotBefore:     leafCert.NotBefore,
		NotAfter:      leafCert.NotAfter,
	}, nil
}

// SignGeoClaimToken constructs and Ed25519-signs a cryptographic Geo-Claim token per docs/PROTOCOL.md Section 3.
func (a *Authority) SignGeoClaimToken(
	spiffeID, reg, allowedCIDR string,
	asn uint32,
	maxRTTMicros uint64,
	issuedAt, expiresAt time.Time,
) (*sovereignv1.GeoClaimToken, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	tok := &sovereignv1.GeoClaimToken{
		SpiffeId:        spiffeID,
		Region:          reg,
		AllowedCidr:     allowedCIDR,
		Asn:             asn,
		MaxRttUs:        maxRTTMicros,
		IssuedAtUnixMs:  issuedAt.UnixMilli(),
		ExpiresAtUnixMs: expiresAt.UnixMilli(),
		TokenNonce:      nonce,
	}
	payload, err := BuildGeoClaimTranscript(tok)
	if err != nil {
		return nil, err
	}
	tok.SignatureEd25519 = ed25519.Sign(a.geoSigningKey, payload)
	return tok, nil
}

// VerifyGeoClaimToken validates the Ed25519 signature and expiration of a GeoClaimToken.
func (a *Authority) VerifyGeoClaimToken(tok *sovereignv1.GeoClaimToken, expectedSPIFFEID, expectedRegion string, now time.Time) error {
	if tok == nil {
		return fmt.Errorf("%w: nil token", ErrInvalidGeoClaim)
	}
	if len(tok.SignatureEd25519) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length", ErrInvalidGeoClaim)
	}
	payload, err := BuildGeoClaimTranscript(tok)
	if err != nil {
		return err
	}
	if !ed25519.Verify(a.GeoVerifyKey, payload, tok.SignatureEd25519) {
		return fmt.Errorf("%w: Ed25519 signature verification failed", ErrInvalidGeoClaim)
	}
	if tok.SpiffeId != expectedSPIFFEID {
		return fmt.Errorf("%w: spiffe_id mismatch (%q != %q)", ErrInvalidGeoClaim, tok.SpiffeId, expectedSPIFFEID)
	}
	if tok.Region != expectedRegion {
		return fmt.Errorf("%w: region mismatch (%q != %q)", ErrInvalidGeoClaim, tok.Region, expectedRegion)
	}
	nowMs := now.UnixMilli()
	if nowMs > tok.ExpiresAtUnixMs {
		return fmt.Errorf("%w: token expired", ErrInvalidGeoClaim)
	}
	return nil
}

// BuildGeoClaimTranscript builds the canonical length-prefixed byte transcript for GeoClaimToken signing.
func BuildGeoClaimTranscript(tok *sovereignv1.GeoClaimToken) ([]byte, error) {
	if tok == nil || len(tok.TokenNonce) != 16 {
		return nil, fmt.Errorf("%w: token nonce must be 16 bytes", ErrInvalidGeoClaim)
	}
	var buf bytes.Buffer
	buf.WriteString(GeoPayloadDomainPrefix)
	writeLenPrefixed(&buf, tok.SpiffeId)
	writeLenPrefixed(&buf, tok.Region)
	writeLenPrefixed(&buf, tok.AllowedCidr)

	var numBuf [8]byte
	binary.BigEndian.PutUint32(numBuf[:4], tok.Asn)
	buf.Write(numBuf[:4])
	binary.BigEndian.PutUint64(numBuf[:], tok.MaxRttUs)
	buf.Write(numBuf[:])
	binary.BigEndian.PutUint64(numBuf[:], uint64(tok.IssuedAtUnixMs))
	buf.Write(numBuf[:])
	binary.BigEndian.PutUint64(numBuf[:], uint64(tok.ExpiresAtUnixMs))
	buf.Write(numBuf[:])
	buf.Write(tok.TokenNonce)
	return buf.Bytes(), nil
}

// FormatSerialHex formats a positive X.509 serial number into a canonical 32-char lowercase hex string.
func FormatSerialHex(serial *big.Int) string {
	if serial == nil {
		return ""
	}
	b := serial.Bytes()
	if len(b) < 16 {
		padded := make([]byte, 16)
		copy(padded[16-len(b):], b)
		b = padded
	}
	return hex.EncodeToString(b)
}

func newSerialNumber() (*big.Int, string, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, "", fmt.Errorf("generate CSPRNG serial: %w", err)
	}
	n.Add(n, big.NewInt(1))
	return n, FormatSerialHex(n), nil
}

func computeSubjectKeyID(pub any) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

func buildRegionExtension(reg string) (pkix.Extension, error) {
	val, err := asn1.MarshalWithParams(reg, "utf8")
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{
		Id:       OIDRegionalJurisdiction,
		Critical: false,
		Value:    val,
	}, nil
}

func extractRegionExtension(cert *x509.Certificate) (string, error) {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(OIDRegionalJurisdiction) {
			var reg string
			rest, err := asn1.Unmarshal(ext.Value, &reg)
			if err != nil || len(rest) != 0 {
				return "", errors.New("malformed regional OID extension")
			}
			return reg, nil
		}
	}
	return "", errors.New("missing regional OID extension")
}

func writeLenPrefixed(buf *bytes.Buffer, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	buf.Write(lenBuf[:])
	buf.WriteString(s)
}
