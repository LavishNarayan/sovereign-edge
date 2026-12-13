package boundary_test

import (
	"crypto/tls"
	"testing"

	"github.com/sovereign-edge/sovereign-edge/gateway/pkg/boundary"
)

func TestBoundaryConfigEnforcesTLS13AndValidRegion(t *testing.T) {
	t.Parallel()

	cfg, err := boundary.NewConfig("in-west")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MinTLSVersion != tls.VersionTLS13 {
		t.Fatalf("got min TLS %x, want TLS 1.3 (%x)", cfg.MinTLSVersion, tls.VersionTLS13)
	}

	if _, err := boundary.NewConfig("mars-1"); err == nil {
		t.Fatal("expected invalid region rejection")
	}
}
