package spine_test

import (
	"testing"

	"github.com/sovereign-edge/sovereign-edge/telemetry-spine/pkg/spine"
)

func TestRegionalSubjectFormatting(t *testing.T) {
	t.Parallel()

	subj, err := spine.RegionalSubject("eu-central", "sovereign_strict")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if subj != "sovereign.eu-central.telemetry.sovereign_strict" {
		t.Fatalf("unexpected subject: %s", subj)
	}
	if _, err := spine.RegionalSubject("unknown", "public"); err == nil {
		t.Fatal("expected invalid region error")
	}
}
