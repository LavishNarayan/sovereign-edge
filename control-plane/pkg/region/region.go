// Package region defines canonical sovereign jurisdiction identifiers and SPIFFE URI parsing invariants.
package region

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	EUCentral = "eu-central"
	INWest    = "in-west"
	USEast    = "us-east"

	TrustDomain       = "sovereign-edge"
	MaxIdentifierSize = 128
)

var (
	ErrInvalidRegion   = errors.New("invalid sovereign region")
	ErrInvalidSPIFFEID = errors.New("invalid SPIFFE URI")
)

// ParsedSPIFFEID represents a validated Sovereign Edge workload SPIFFE identity.
type ParsedSPIFFEID struct {
	Raw         string
	TrustDomain string
	Region      string
	ClusterID   string
	NodeID      string
}

// SupportedRegions returns the immutable ordered list of sovereign regions.
func SupportedRegions() []string {
	return []string{EUCentral, INWest, USEast}
}

// IsValid reports whether r is a recognized sovereign jurisdiction.
func IsValid(r string) bool {
	switch r {
	case EUCentral, INWest, USEast:
		return true
	default:
		return false
	}
}

func isValidSegment(s string) bool {
	if len(s) == 0 || len(s) > MaxIdentifierSize {
		return false
	}
	if s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isAllowedPunct := c == '-' || c == '_' || c == '.'
		if !isAlphaNum && !isAllowedPunct {
			return false
		}
	}
	return true
}

// FormatSPIFFEID builds a canonical workload SPIFFE URI for a validated region, cluster, and node.
func FormatSPIFFEID(reg, clusterID, nodeID string) (string, error) {
	if !IsValid(reg) {
		return "", fmt.Errorf("%w: %q", ErrInvalidRegion, reg)
	}
	if !isValidSegment(clusterID) {
		return "", fmt.Errorf("%w: invalid cluster_id %q", ErrInvalidSPIFFEID, clusterID)
	}
	if !isValidSegment(nodeID) {
		return "", fmt.Errorf("%w: invalid node_id %q", ErrInvalidSPIFFEID, nodeID)
	}
	return fmt.Sprintf("spiffe://%s/region/%s/cluster/%s/node/%s", TrustDomain, reg, clusterID, nodeID), nil
}

// FormatIntermediateCASPIFFEID builds the canonical SPIFFE URI for a region-scoped Intermediate CA.
func FormatIntermediateCASPIFFEID(reg string) (string, error) {
	if !IsValid(reg) {
		return "", fmt.Errorf("%w: %q", ErrInvalidRegion, reg)
	}
	return fmt.Sprintf("spiffe://%s/ca/region/%s", TrustDomain, reg), nil
}

// ParseSPIFFEID strictly parses and validates a workload SPIFFE URI of the form:
// spiffe://sovereign-edge/region/<region>/cluster/<cluster>/node/<id>
func ParseSPIFFEID(raw string) (*ParsedSPIFFEID, error) {
	if len(raw) == 0 || len(raw) > 512 {
		return nil, fmt.Errorf("%w: invalid length %d", ErrInvalidSPIFFEID, len(raw))
	}
	if strings.ContainsAny(raw, " \t\r\n?#\x00") {
		return nil, fmt.Errorf("%w: contains forbidden characters", ErrInvalidSPIFFEID)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSPIFFEID, err)
	}
	if u.Scheme != "spiffe" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: malformed scheme or query components", ErrInvalidSPIFFEID)
	}
	if u.Host != TrustDomain {
		return nil, fmt.Errorf("%w: unexpected trust domain %q", ErrInvalidSPIFFEID, u.Host)
	}
	if u.RawPath != "" && u.RawPath != u.Path {
		return nil, fmt.Errorf("%w: percent-encoded path segments are prohibited", ErrInvalidSPIFFEID)
	}

	// Expected exact path: /region/<region>/cluster/<cluster>/node/<id>
	if !strings.HasPrefix(u.Path, "/") {
		return nil, fmt.Errorf("%w: missing leading slash", ErrInvalidSPIFFEID)
	}
	parts := strings.Split(u.Path[1:], "/")
	if len(parts) != 6 || parts[0] != "region" || parts[2] != "cluster" || parts[4] != "node" {
		return nil, fmt.Errorf("%w: path must match /region/<region>/cluster/<cluster>/node/<id>", ErrInvalidSPIFFEID)
	}

	reg, clusterID, nodeID := parts[1], parts[3], parts[5]
	if !IsValid(reg) {
		return nil, fmt.Errorf("%w: unknown region %q", ErrInvalidRegion, reg)
	}
	if !isValidSegment(clusterID) {
		return nil, fmt.Errorf("%w: invalid cluster segment %q", ErrInvalidSPIFFEID, clusterID)
	}
	if !isValidSegment(nodeID) {
		return nil, fmt.Errorf("%w: invalid node segment %q", ErrInvalidSPIFFEID, nodeID)
	}

	canonical := fmt.Sprintf("spiffe://%s/region/%s/cluster/%s/node/%s", TrustDomain, reg, clusterID, nodeID)
	if raw != canonical {
		return nil, fmt.Errorf("%w: non-canonical URI representation", ErrInvalidSPIFFEID)
	}

	return &ParsedSPIFFEID{
		Raw:         canonical,
		TrustDomain: TrustDomain,
		Region:      reg,
		ClusterID:   clusterID,
		NodeID:      nodeID,
	}, nil
}

// ParseIntermediateCASPIFFEID strictly validates spiffe://sovereign-edge/ca/region/<region> and returns the region.
func ParseIntermediateCASPIFFEID(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 256 || strings.ContainsAny(raw, " \t\r\n?#\x00") {
		return "", fmt.Errorf("%w: invalid CA SPIFFE URI", ErrInvalidSPIFFEID)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "spiffe" || u.Host != TrustDomain || u.User != nil {
		return "", fmt.Errorf("%w: invalid CA trust domain", ErrInvalidSPIFFEID)
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 3 || parts[0] != "ca" || parts[1] != "region" {
		return "", fmt.Errorf("%w: invalid CA path %q", ErrInvalidSPIFFEID, u.Path)
	}
	if !IsValid(parts[2]) {
		return "", fmt.Errorf("%w: %q", ErrInvalidRegion, parts[2])
	}
	canonical, _ := FormatIntermediateCASPIFFEID(parts[2])
	if raw != canonical {
		return "", fmt.Errorf("%w: non-canonical CA URI", ErrInvalidSPIFFEID)
	}
	return parts[2], nil
}
