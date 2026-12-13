package region_test

import (
	"testing"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
)

func TestRegionValidationAndSPIFFEParsing(t *testing.T) {
	t.Parallel()

	for _, r := range region.SupportedRegions() {
		if !region.IsValid(r) {
			t.Fatalf("expected region %q to be valid", r)
		}
		caID, err := region.FormatIntermediateCASPIFFEID(r)
		if err != nil {
			t.Fatalf("format CA SPIFFE ID: %v", err)
		}
		parsedReg, err := region.ParseIntermediateCASPIFFEID(caID)
		if err != nil || parsedReg != r {
			t.Fatalf("parse CA SPIFFE ID %q: got (%q, %v)", caID, parsedReg, err)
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

	parsed, err := region.ParseSPIFFEID(id)
	if err != nil {
		t.Fatalf("ParseSPIFFEID failed: %v", err)
	}
	if parsed.Region != region.EUCentral || parsed.ClusterID != "cluster-a" || parsed.NodeID != "node-01" {
		t.Fatalf("unexpected parsed fields: %+v", parsed)
	}

	malicious := []string{
		"",
		"https://sovereign-edge/region/eu-central/cluster/c1/node/n1",
		"spiffe://evil-domain/region/eu-central/cluster/c1/node/n1",
		"spiffe://sovereign-edge/region/ap-south/cluster/c1/node/n1",
		"spiffe://sovereign-edge/region/eu-central/cluster/../node/n1",
		"spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n1?admin=1",
		"spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n1#frag",
		"spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n1/extra",
		"spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n1%2f..",
		"spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n1\x00",
	}
	for _, bad := range malicious {
		if _, err := region.ParseSPIFFEID(bad); err == nil {
			t.Fatalf("expected adversarial SPIFFE URI %q to be rejected", bad)
		}
	}
}
