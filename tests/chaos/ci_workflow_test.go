package chaos_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestGitHubActionsCIWorkflowAndDocumentationArtifacts(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)

	// 1. Parse & validate .github/workflows/ci.yml schema, least-privilege permissions, and Node 24 actions
	ciPath := filepath.Join(root, ".github", "workflows", "ci.yml")
	ciRaw, err := os.ReadFile(ciPath)
	if err != nil {
		t.Fatalf("missing .github/workflows/ci.yml: %v", err)
	}
	ciText := string(ciRaw)

	// Strictly forbid deprecated Node 20 @v4 action pins for checkout/setup-go/setup-node
	for _, deprecated := range []string{
		"actions/checkout@v4",
		"actions/setup-go@v4",
		"actions/setup-go@v5",
		"actions/setup-node@v4",
	} {
		if strings.Contains(ciText, deprecated) {
			t.Fatalf("CI workflow uses deprecated Node-20 action %q; must use Node-24 compatible @v7", deprecated)
		}
	}

	var workflow struct {
		Name        string            `yaml:"name"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			Name   string `yaml:"name"`
			RunsOn string `yaml:"runs-on"`
			Steps  []struct {
				Name string         `yaml:"name"`
				Uses string         `yaml:"uses"`
				With map[string]any `yaml:"with"`
				Run  string         `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(ciRaw, &workflow); err != nil {
		t.Fatalf("parse .github/workflows/ci.yml YAML: %v", err)
	}

	if workflow.Permissions["contents"] != "read" {
		t.Fatalf("CI workflow must enforce least-privilege permissions.contents: read, got %v", workflow.Permissions)
	}

	requiredJobs := []string{
		"go-test-race",
		"go-fuzz-smoke",
		"rust-edge-agent",
		"web-console",
		"chaos-and-manifests",
		"docker-build-check",
	}
	for _, j := range requiredJobs {
		job, ok := workflow.Jobs[j]
		if !ok {
			t.Fatalf("CI workflow missing required parallel job %q", j)
		}
		if len(job.Steps) < 3 {
			t.Fatalf("CI job %q has too few steps (%d)", j, len(job.Steps))
		}
	}

	// Verify Node 24 is explicitly configured in web-console job
	foundNode24 := false
	for _, st := range workflow.Jobs["web-console"].Steps {
		if strings.HasPrefix(st.Uses, "actions/setup-node@v7") {
			if st.With["node-version"] == "24" {
				foundNode24 = true
			}
		}
	}
	if !foundNode24 {
		t.Fatal("web-console CI job must configure actions/setup-node@v7 with node-version: '24'")
	}

	// 2. Verify LICENSE, README.md, BENCHMARKS.md, and architecture docs/ADRs exist
	for _, doc := range []string{
		"LICENSE",
		"README.md",
		"docs/PROJECT_DESCRIPTION.md",
		"docs/ARCHITECTURE.md",
		"docs/THREAT_MODEL.md",
		"docs/PROTOCOL.md",
		"docs/BENCHMARKS.md",
		"docs/adr/0001-polyglot-go-rust.md",
		"docs/adr/0002-raft-control-plane.md",
		"docs/adr/0003-spiffe-regional-pki.md",
		"docs/adr/0004-wal-backpressure.md",
		"docs/adr/0005-merkle-transparency-log.md",
	} {
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(doc)))
		if err != nil || info.Size() < 300 {
			t.Fatalf("required repository deliverable %s missing or stubbed (err=%v)", doc, err)
		}
	}
}
