// Package spine defines regional NATS JetStream subject isolation naming invariants.
package spine

import (
	"fmt"

	"github.com/sovereign-edge/sovereign-edge/control-plane/pkg/region"
)

// RegionalSubject formats the strictly isolated JetStream subject for a region and classification.
func RegionalSubject(reg, classification string) (string, error) {
	if !region.IsValid(reg) {
		return "", fmt.Errorf("invalid telemetry spine region %q", reg)
	}
	if classification == "" {
		return "", fmt.Errorf("classification must not be empty")
	}
	return fmt.Sprintf("sovereign.%s.telemetry.%s", reg, classification), nil
}
