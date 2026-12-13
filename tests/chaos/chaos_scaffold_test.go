package chaos_test

import (
	"testing"

	"github.com/sovereign-edge/sovereign-edge/control-plane/pkg/region"
	sovereignv1 "github.com/sovereign-edge/sovereign-edge/proto/gen/go/sovereign/v1"
)

func TestChaosSuiteScaffoldReady(t *testing.T) {
	t.Parallel()

	regions := region.SupportedRegions()
	if len(regions) != 3 {
		t.Fatalf("expected 3 sovereign regions, got %d", len(regions))
	}
	req := &sovereignv1.TriggerChaosScenarioRequest{
		ScenarioId:   "scenario-01-cross-region-exfiltration",
		SourceRegion: region.EUCentral,
		TargetRegion: region.USEast,
	}
	if req.GetSourceRegion() == req.GetTargetRegion() {
		t.Fatal("cross-region scenario must span distinct jurisdictions")
	}
}
