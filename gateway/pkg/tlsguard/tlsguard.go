// Package tlsguard enforces strict TLS 1.3 mutual authentication on Regional Boundary Gateways:
//   - Hard TLS 1.3 minimum/maximum version (rejecting TLS <= 1.2 and plaintext downgrades)
//   - Client trust anchored strictly to THIS gateway's Region-Scoped Intermediate CA
//   - Custom VerifyConnection enforcing canonical SPIFFE URI SAN, regional X.509 OID match,
//     ECDSA P-256 workload keys, and real-time revocation / quarantine handshake rejection
//   - Lock-free atomic.Pointer server certificate hot-rotation via GetCertificate
package tlsguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

var (
	ErrTLSVersionViolation    = errors.New("TLS protocol version below TLS 1.3 rejected")
	ErrMissingPeerCertificate = errors.New("mTLS client certificate required")
	ErrCrossRegionHandshake   = errors.New("peer certificate does not chain to this gateway's regional Intermediate CA")
	ErrIdentityRevoked        = errors.New("peer certificate or SPIFFE identity is revoked")
	ErrIdentityQuarantined    = errors.New("peer node identity is quarantined")
)

// AccessChecker provides lock-free revocation and quarantine queries during TLS 1.3 handshakes.
type AccessChecker interface {
	IsRevoked(serialHex, spiffeID string) (bool, string)
	IsQuarantined(nodeID, spiffeID string) (bool, string)
}

// PeerIdentity captures the cryptographically verified workload attributes extracted from mTLS.
type PeerIdentity struct {
	SPIFFE     *region.ParsedSPIFFEID
	SerialHex  string
	Region     string
	RemoteAddr net.Addr
	NotAfter   time.Time
}

// Config configures a regional TLS 1.3 mTLS Guard.
type Config struct {
	Region                  string
	GatewayID               string
	RootCAPEM               []byte
	RegionalIntermediatePEM []byte
	ServerCertPEM           []byte
	ServerKeyPEM            []byte
	AccessChecker           AccessChecker
	OnHandshakeRejected     func(entry *sovereignv1.AuditEntry)
}

// Guard manages strict TLS 1.3 mTLS handshake verification and zero-downtime certificate rotation.
type Guard struct {
	region              string
	gatewayID           string
	rootCert            *x509.Certificate
	regionalICA         *x509.Certificate
	rootPool            *x509.CertPool
	regionalICAPool     *x509.CertPool
	serverCert          atomic.Pointer[tls.Certificate]
	accessChecker       AccessChecker
	onHandshakeRejected func(entry *sovereignv1.AuditEntry)

	rejectedHandshakes atomic.Uint64
}

// New constructs and validates a regional TLS 1.3 Guard.
func New(cfg Config) (*Guard, error) {
	if !region.IsValid(cfg.Region) {
		return nil, fmt.Errorf("%w: %q", region.ErrInvalidRegion, cfg.Region)
	}
	rootCert, err := parseSinglePEMCert(cfg.RootCAPEM)
	if err != nil {
		return nil, fmt.Errorf("parse root CA PEM: %w", err)
	}
	icaCert, err := parseSinglePEMCert(cfg.RegionalIntermediatePEM)
	if err != nil {
		return nil, fmt.Errorf("parse regional intermediate CA PEM: %w", err)
	}

	// Verify the provided Regional Intermediate CA belongs strictly to cfg.Region and chains to Root CA
	if len(icaCert.URIs) != 1 {
		return nil, errors.New("regional intermediate CA missing canonical SPIFFE URI")
	}
	icaReg, err := region.ParseIntermediateCASPIFFEID(icaCert.URIs[0].String())
	if err != nil || icaReg != cfg.Region {
		return nil, fmt.Errorf("intermediate CA region %q != gateway region %q", icaReg, cfg.Region)
	}
	rootPool := x509.NewCertPool()
	rootPool.AddCert(rootCert)
	if _, err := icaCert.Verify(x509.VerifyOptions{Roots: rootPool}); err != nil {
		return nil, fmt.Errorf("regional intermediate CA does not chain to root CA: %w", err)
	}

	// Pin ClientCAs strictly to THIS region's Intermediate CA (excluding other regions & raw Root CA)
	icaPool := x509.NewCertPool()
	icaPool.AddCert(icaCert)

	gwID := cfg.GatewayID
	if gwID == "" {
		gwID = "gw-" + cfg.Region
	}

	g := &Guard{
		region:              cfg.Region,
		gatewayID:           gwID,
		rootCert:            rootCert,
		regionalICA:         icaCert,
		rootPool:            rootPool,
		regionalICAPool:     icaPool,
		accessChecker:       cfg.AccessChecker,
		onHandshakeRejected: cfg.OnHandshakeRejected,
	}

	if err := g.RotateServerCertificate(cfg.ServerCertPEM, cfg.ServerKeyPEM); err != nil {
		return nil, fmt.Errorf("load initial gateway server certificate: %w", err)
	}
	return g, nil
}

// RotateServerCertificate validates a new server certificate against this gateway's Regional Intermediate CA
// and swaps it atomically via atomic.Pointer with zero downtime.
func (g *Guard) RotateServerCertificate(certPEM, keyPEM []byte) error {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse X509 keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return errors.New("empty server certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse server leaf certificate: %w", err)
	}
	pair.Leaf = leaf

	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         g.rootPool,
		Intermediates: g.regionalICAPool,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("server certificate does not chain to %s intermediate CA: %w", g.region, err)
	}

	extReg, err := extractRegionOID(leaf)
	if err != nil || extReg != g.region {
		return fmt.Errorf("server certificate regional OID %q != gateway region %q", extReg, g.region)
	}

	g.serverCert.Store(&pair)
	return nil
}

// ServerSerialHex returns the currently active gateway server certificate serial in hex.
func (g *Guard) ServerSerialHex() string {
	cur := g.serverCert.Load()
	if cur == nil || cur.Leaf == nil {
		return ""
	}
	return pki.FormatSerialHex(cur.Leaf.SerialNumber)
}

// RejectedHandshakes returns the total count of rejected peer VerifyConnection attempts.
func (g *Guard) RejectedHandshakes() uint64 {
	return g.rejectedHandshakes.Load()
}

// ServerTLSConfig returns a hardened TLS 1.3-only mutual TLS configuration for gRPC/HTTPS servers.
func (g *Guard) ServerTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  g.regionalICAPool,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := g.serverCert.Load()
			if cert == nil {
				return nil, errors.New("gateway server certificate not loaded")
			}
			return cert, nil
		},
		VerifyConnection: g.verifyPeerConnection,
	}
}

// TransportCredentials wraps ServerTLSConfig as gRPC TransportCredentials.
func (g *Guard) TransportCredentials() credentials.TransportCredentials {
	return credentials.NewTLS(g.ServerTLSConfig())
}

func (g *Guard) verifyPeerConnection(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 {
		g.recordRejection("", "", "TLS protocol downgrade rejected")
		return ErrTLSVersionViolation
	}
	if len(cs.PeerCertificates) == 0 {
		g.recordRejection("", "", "missing peer X.509 certificate")
		return ErrMissingPeerCertificate
	}

	leaf := cs.PeerCertificates[0]
	serialHex := pki.FormatSerialHex(leaf.SerialNumber)

	var rawSPIFFE string
	if len(leaf.URIs) > 0 {
		rawSPIFFE = leaf.URIs[0].String()
	}

	if leaf.IsCA {
		g.recordRejection(rawSPIFFE, "", "CA certificate prohibited as workload client leaf")
		return fmt.Errorf("%w: client cert must not be a CA", ErrCrossRegionHandshake)
	}
	ecPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		g.recordRejection(rawSPIFFE, "", "non-P256 workload certificate rejected")
		return fmt.Errorf("%w: workload leaf must use ECDSA P-256", ErrCrossRegionHandshake)
	}

	// Strictly verify chain Leaf -> THIS Gateway's Regional Intermediate CA -> Root CA
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         g.rootPool,
		Intermediates: g.regionalICAPool,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil || len(chains) == 0 || len(chains[0]) < 3 {
		g.recordRejection(rawSPIFFE, "", fmt.Sprintf("cross-region or untrusted CA chain: %v", err))
		return fmt.Errorf("%w: %v", ErrCrossRegionHandshake, err)
	}

	// Confirm the immediate issuer in the verified chain is byte-for-byte THIS gateway's Regional Intermediate CA
	if !chains[0][1].Equal(g.regionalICA) {
		g.recordRejection(rawSPIFFE, "", "issuing intermediate CA mismatch")
		return ErrCrossRegionHandshake
	}

	// Enforce regional jurisdiction OID match
	extReg, err := extractRegionOID(leaf)
	if err != nil || extReg != g.region {
		g.recordRejection(rawSPIFFE, "", fmt.Sprintf("regional X.509 OID %q != %q", extReg, g.region))
		return fmt.Errorf("%w: regional OID %q != %q", ErrCrossRegionHandshake, extReg, g.region)
	}

	// Enforce single canonical SPIFFE URI SAN bound to g.region
	if len(leaf.URIs) != 1 {
		g.recordRejection(rawSPIFFE, "", "invalid URI SAN count")
		return fmt.Errorf("%w: expected 1 SPIFFE URI SAN, got %d", ErrCrossRegionHandshake, len(leaf.URIs))
	}
	parsedSPIFFE, err := region.ParseSPIFFEID(leaf.URIs[0].String())
	if err != nil {
		g.recordRejection(rawSPIFFE, "", err.Error())
		return err
	}
	if parsedSPIFFE.Region != g.region {
		g.recordRejection(parsedSPIFFE.Raw, parsedSPIFFE.NodeID, fmt.Sprintf("SPIFFE region %q != %q", parsedSPIFFE.Region, g.region))
		return fmt.Errorf("%w: SPIFFE region %q != gateway region %q", ErrCrossRegionHandshake, parsedSPIFFE.Region, g.region)
	}

	// Enforce real-time revocation & quarantine rejection during handshake
	if g.accessChecker != nil {
		if revoked, reason := g.accessChecker.IsRevoked(serialHex, parsedSPIFFE.Raw); revoked {
			g.recordRejection(parsedSPIFFE.Raw, parsedSPIFFE.NodeID, "revoked: "+reason)
			return fmt.Errorf("%w: %s", ErrIdentityRevoked, reason)
		}
		if quarantined, reason := g.accessChecker.IsQuarantined(parsedSPIFFE.NodeID, parsedSPIFFE.Raw); quarantined {
			g.recordRejection(parsedSPIFFE.Raw, parsedSPIFFE.NodeID, "quarantined: "+reason)
			return fmt.Errorf("%w: %s", ErrIdentityQuarantined, reason)
		}
	}

	return nil
}

func (g *Guard) recordRejection(spiffeID, nodeID, details string) {
	g.rejectedHandshakes.Add(1)
	if g.onHandshakeRejected != nil {
		g.onHandshakeRejected(&sovereignv1.AuditEntry{
			TimestampUnixMs: time.Now().UTC().UnixMilli(),
			EventType:       sovereignv1.AuditEventType_AUDIT_EVENT_TYPE_MTLS_HANDSHAKE_REJECTED,
			ActorSpiffeId:   spiffeID,
			SubjectNodeId:   nodeID,
			TargetRegion:    g.region,
			Decision:        "REJECT_TLS_HANDSHAKE",
			Details:         details,
		})
	}
}

// PeerIdentityFromContext extracts the verified TLS 1.3 workload identity from an incoming gRPC context.
func PeerIdentityFromContext(ctx context.Context, expectedRegion string) (*PeerIdentity, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return nil, ErrMissingPeerCertificate
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, ErrMissingPeerCertificate
	}
	if tlsInfo.State.Version != tls.VersionTLS13 {
		return nil, ErrTLSVersionViolation
	}
	if len(tlsInfo.State.PeerCertificates) == 0 {
		return nil, ErrMissingPeerCertificate
	}
	leaf := tlsInfo.State.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		return nil, ErrCrossRegionHandshake
	}
	parsed, err := region.ParseSPIFFEID(leaf.URIs[0].String())
	if err != nil {
		return nil, err
	}
	if expectedRegion != "" && parsed.Region != expectedRegion {
		return nil, ErrCrossRegionHandshake
	}
	return &PeerIdentity{
		SPIFFE:     parsed,
		SerialHex:  pki.FormatSerialHex(leaf.SerialNumber),
		Region:     parsed.Region,
		RemoteAddr: p.Addr,
		NotAfter:   leaf.NotAfter,
	}, nil
}

func parseSinglePEMCert(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("missing PEM CERTIFICATE block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func extractRegionOID(cert *x509.Certificate) (string, error) {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(pki.OIDRegionalJurisdiction) {
			var reg string
			rest, err := asn1.Unmarshal(ext.Value, &reg)
			if err != nil || len(rest) != 0 {
				return "", errors.New("malformed regional OID ASN.1 value")
			}
			return reg, nil
		}
	}
	return "", errors.New("missing regional X.509 OID extension")
}
