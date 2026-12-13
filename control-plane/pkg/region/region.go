// Package region defines canonical sovereign jurisdiction identifiers and SPIFFE URI formatting invariants.
package region

import (
	"fmt"
	"strings"
)

const (
	EUCentral = "eu-central"
	INWest    = "in-west"
	USEast    = "us-east"

	TrustDomain = "sovereign-edge"
)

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

// FormatSPIFFEID builds a canonical workload SPIFFE URI for a validated region, cluster, and node.
func FormatSPIFFEID(reg, clusterID, nodeID string) (string, error) {
	if !IsValid(reg) {
		return "", fmt.Errorf("invalid sovereign region %q", reg)
	}
	if strings.TrimSpace(clusterID) == "" || strings.Contains(clusterID, "/") {
		return "", fmt.Errorf("invalid cluster_id %q", clusterID)
	}
	if strings.TrimSpace(nodeID) == "" || strings.Contains(nodeID, "/") {
		return "", fmt.Errorf("invalid node_id %q", nodeID)
	}
	return fmt.Sprintf("spiffe://%s/region/%s/cluster/%s/node/%s", TrustDomain, reg, clusterID, nodeID), nil
}
