// Package boundary enforces regional gateway configuration invariants.
package boundary

import (
	"crypto/tls"
	"fmt"

	"github.com/sovereign-edge/sovereign-edge/control-plane/pkg/region"
)

const DefaultMaxDecompressedPayloadBytes = 4 * 1024 * 1024 // 4 MiB bomb guard

// Config captures immutable regional gateway parameters.
type Config struct {
	Region                      string
	MinTLSVersion               uint16
	MaxDecompressedPayloadBytes int
}

// NewConfig validates and constructs a regional boundary gateway configuration.
func NewConfig(reg string) (*Config, error) {
	if !region.IsValid(reg) {
		return nil, fmt.Errorf("unsupported gateway region %q", reg)
	}
	return &Config{
		Region:                      reg,
		MinTLSVersion:               tls.VersionTLS13,
		MaxDecompressedPayloadBytes: DefaultMaxDecompressedPayloadBytes,
	}, nil
}
