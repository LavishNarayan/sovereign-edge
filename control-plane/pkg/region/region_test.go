package region_test

import (
	"testing"

	"github.com/sovereign-edge/sovereign-edge/control-plane/pkg/region"
)

func TestRegionValidationAndSPIFFEFormatting(t *testing.T) {
	t.Parallel()

	for _, r := range region.SupportedRegions() {
		if !region.IsValid(r) {
			t.Fatalf("expected region %q to be valid", r)
		}
	}
	if region.IsValid("eu-west-fake") {
		t.Fatal("expected unknown region to be rejected")
	}

	id, err := region.FormatSPIFFEID(region.EUCentral, "cluster-a", "node-01")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "spiffe://sovereign-edge/region/eu-central/cluster/cluster-a/node/node-01"
	if id != want {
		t.Fatalf("got %q, want %q", id, want)
	}

	if _, err := region.FormatSPIFFEID("invalid", "c1", "n1"); err == nil {
		t.Fatal("expected error for invalid region")
	}
	if _, err := region.FormatSPIFFEID(region.INWest, "c1/bad", "n1"); err == nil {
		t.Fatal("expected error for slash injection in cluster ID")
	}
}
