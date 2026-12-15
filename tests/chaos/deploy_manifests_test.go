package chaos_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestProductionDockerComposeGrafanaAndPrometheusConfigs(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)

	// 1. Validate all 4 multi-stage non-root Dockerfiles exist and enforce non-root USER
	dockerfiles := []string{
		"deploy/docker/Dockerfile.control-plane",
		"deploy/docker/Dockerfile.gateway",
		"deploy/docker/Dockerfile.edge-agent",
		"deploy/docker/Dockerfile.console",
	}
	for _, df := range dockerfiles {
		raw, err := os.ReadFile(filepath.Join(root, df))
		if err != nil {
			t.Fatalf("missing Dockerfile %s: %v", df, err)
		}
		text := string(raw)
		if !strings.Contains(text, "USER 65532:65532") && !strings.Contains(text, "nonroot") {
			t.Fatalf("Dockerfile %s must run as non-root user", df)
		}
	}

	// 2. Parse & validate deploy/docker-compose.yml multi-region networks, mounts, and RAM caps
	composePath := filepath.Join(root, "deploy", "docker-compose.yml")
	composeRaw, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	var composeDoc struct {
		Networks map[string]struct {
			Driver   string `yaml:"driver"`
			Internal bool   `yaml:"internal"`
		} `yaml:"networks"`
		Services map[string]struct {
			Networks []string `yaml:"networks"`
			Volumes  []string `yaml:"volumes"`
			Deploy   struct {
				Resources struct {
					Limits struct {
						CPUs   string `yaml:"cpus"`
						Memory string `yaml:"memory"`
					} `yaml:"limits"`
				} `yaml:"resources"`
			} `yaml:"deploy"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(composeRaw, &composeDoc); err != nil {
		t.Fatalf("parse docker-compose.yml YAML: %v", err)
	}

	for _, reqNet := range []string{"net-ctrl", "net-eu", "net-in", "net-us"} {
		n, ok := composeDoc.Networks[reqNet]
		if !ok {
			t.Fatalf("docker-compose.yml missing isolated network %q", reqNet)
		}
		if reqNet != "net-ctrl" && !n.Internal {
			t.Fatalf("regional Docker bridge network %q must enforce internal: true", reqNet)
		}
	}

	requiredServices := []string{
		"control-plane-1", "control-plane-2", "control-plane-3",
		"gateway-eu", "gateway-in", "gateway-us",
		"nats-sovereign", "clickhouse", "edge-agent-eu",
		"console", "prometheus", "grafana",
	}
	for _, svcName := range requiredServices {
		svc, ok := composeDoc.Services[svcName]
		if !ok {
			t.Fatalf("docker-compose.yml missing required service %q", svcName)
		}
		if svc.Deploy.Resources.Limits.Memory == "" || svc.Deploy.Resources.Limits.CPUs == "" {
			t.Fatalf("service %q missing explicit deploy.resources.limits CPU/RAM caps", svcName)
		}
		// Verify all relative bind-mounted host files exist under deploy/
		for _, vol := range svc.Volumes {
			parts := strings.Split(vol, ":")
			if len(parts) >= 2 && strings.HasPrefix(parts[0], "./") {
				hostPath := filepath.Join(root, "deploy", filepath.FromSlash(strings.TrimPrefix(parts[0], "./")))
				if _, err := os.Stat(hostPath); err != nil {
					t.Fatalf("service %q bind mount host path does not exist: %s (%v)", svcName, hostPath, err)
				}
			}
		}
	}

	// Verify regional gateways never attach to another region's isolated Docker network
	gwForbidden := map[string][]string{
		"gateway-eu": {"net-in", "net-us"},
		"gateway-in": {"net-eu", "net-us"},
		"gateway-us": {"net-eu", "net-in"},
	}
	for gwName, forbiddenNets := range gwForbidden {
		for _, attached := range composeDoc.Services[gwName].Networks {
			for _, bad := range forbiddenNets {
				if attached == bad {
					t.Fatalf("CRITICAL: %s attached to foreign regional network %s!", gwName, bad)
				}
			}
		}
	}

	// 3. Validate Prometheus YAML & Grafana Dashboard JSON
	promRaw, err := os.ReadFile(filepath.Join(root, "deploy", "prometheus", "prometheus.yml"))
	if err != nil {
		t.Fatalf("read prometheus.yml: %v", err)
	}
	var promDoc map[string]any
	if err := yaml.Unmarshal(promRaw, &promDoc); err != nil {
		t.Fatalf("parse prometheus.yml: %v", err)
	}

	dashRaw, err := os.ReadFile(filepath.Join(root, "deploy", "grafana", "dashboards", "sovereign-edge-overview.json"))
	if err != nil {
		t.Fatalf("read Grafana dashboard JSON: %v", err)
	}
	var dashDoc struct {
		UID    string           `json:"uid"`
		Title  string           `json:"title"`
		Panels []map[string]any `json:"panels"`
	}
	if err := json.Unmarshal(dashRaw, &dashDoc); err != nil {
		t.Fatalf("invalid Grafana dashboard JSON: %v", err)
	}
	if dashDoc.UID == "" || len(dashDoc.Panels) < 6 {
		t.Fatalf("Grafana dashboard expected >= 6 operational panels, got %d", len(dashDoc.Panels))
	}
}

func TestKubernetesRestrictedPSSAndRegionalNetworkPolicies(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)

	k8sFiles := []string{
		"deploy/k8s/base/kustomization.yaml",
		"deploy/k8s/base/namespaces.yaml",
		"deploy/k8s/base/control-plane.yaml",
		"deploy/k8s/base/regional-gateways.yaml",
		"deploy/k8s/base/edge-agents.yaml",
		"deploy/k8s/base/network-policies.yaml",
		"deploy/k8s/overlays/prod/kustomization.yaml",
		"deploy/k8s/overlays/prod/gateway-hpa-patch.yaml",
	}

	type secContext struct {
		RunAsNonRoot             *bool `yaml:"runAsNonRoot"`
		AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
		ReadOnlyRootFilesystem   *bool `yaml:"readOnlyRootFilesystem"`
		Capabilities             struct {
			Drop []string `yaml:"drop"`
		} `yaml:"capabilities"`
		SeccompProfile struct {
			Type string `yaml:"type"`
		} `yaml:"seccompProfile"`
	}

	type containerSpec struct {
		Name            string     `yaml:"name"`
		Image           string     `yaml:"image"`
		SecurityContext secContext `yaml:"securityContext"`
		Resources       struct {
			Requests map[string]string `yaml:"requests"`
			Limits   map[string]string `yaml:"limits"`
		} `yaml:"resources"`
		LivenessProbe  map[string]any `yaml:"livenessProbe"`
		ReadinessProbe map[string]any `yaml:"readinessProbe"`
	}

	type k8sObject struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Metadata   struct {
			Name      string            `yaml:"name"`
			Namespace string            `yaml:"namespace"`
			Labels    map[string]string `yaml:"labels"`
		} `yaml:"metadata"`
		Spec struct {
			PolicyTypes []string `yaml:"policyTypes"`
			Ingress     []struct {
				From []struct {
					NamespaceSelector struct {
						MatchLabels map[string]string `yaml:"matchLabels"`
					} `yaml:"namespaceSelector"`
				} `yaml:"from"`
			} `yaml:"ingress"`
			Egress []struct {
				To []struct {
					NamespaceSelector struct {
						MatchLabels map[string]string `yaml:"matchLabels"`
					} `yaml:"namespaceSelector"`
				} `yaml:"to"`
			} `yaml:"egress"`
			Template struct {
				Spec struct {
					SecurityContext secContext      `yaml:"securityContext"`
					Containers      []containerSpec `yaml:"containers"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}

	restrictedNamespaces := make(map[string]bool)
	defaultDenyNamespaces := make(map[string]bool)
	regionalAllowPolicies := make(map[string]string) // namespace -> allowed jurisdiction
	hpaNamespaces := make(map[string]bool)
	workloadCount := 0

	for _, relPath := range k8sFiles {
		raw, err := os.ReadFile(filepath.Join(root, relPath))
		if err != nil {
			t.Fatalf("read K8s manifest %s: %v", relPath, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var obj k8sObject
			err := dec.Decode(&obj)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("YAML decode failed in %s: %v", relPath, err)
			}
			if obj.Kind == "" {
				continue
			}

			switch obj.Kind {
			case "Namespace":
				if obj.Metadata.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
					t.Fatalf("Namespace %s missing pod-security.kubernetes.io/enforce: restricted", obj.Metadata.Name)
				}
				restrictedNamespaces[obj.Metadata.Name] = true

			case "Deployment", "StatefulSet", "DaemonSet":
				workloadCount++
				podSec := obj.Spec.Template.Spec.SecurityContext
				if podSec.RunAsNonRoot == nil || !*podSec.RunAsNonRoot || podSec.SeccompProfile.Type != "RuntimeDefault" {
					t.Fatalf("%s/%s pod securityContext violates Restricted PSS", obj.Kind, obj.Metadata.Name)
				}
				if len(obj.Spec.Template.Spec.Containers) == 0 {
					t.Fatalf("%s/%s has 0 containers", obj.Kind, obj.Metadata.Name)
				}
				for _, c := range obj.Spec.Template.Spec.Containers {
					cs := c.SecurityContext
					if cs.RunAsNonRoot == nil || !*cs.RunAsNonRoot {
						t.Fatalf("%s/%s container %s missing runAsNonRoot: true", obj.Kind, obj.Metadata.Name, c.Name)
					}
					if cs.AllowPrivilegeEscalation == nil || *cs.AllowPrivilegeEscalation {
						t.Fatalf("%s/%s container %s must set allowPrivilegeEscalation: false", obj.Kind, obj.Metadata.Name, c.Name)
					}
					if cs.ReadOnlyRootFilesystem == nil || !*cs.ReadOnlyRootFilesystem {
						t.Fatalf("%s/%s container %s must set readOnlyRootFilesystem: true", obj.Kind, obj.Metadata.Name, c.Name)
					}
					if len(cs.Capabilities.Drop) == 0 || cs.Capabilities.Drop[0] != "ALL" {
						t.Fatalf("%s/%s container %s must drop ALL capabilities", obj.Kind, obj.Metadata.Name, c.Name)
					}
					if len(c.Resources.Requests) == 0 || len(c.Resources.Limits) == 0 {
						t.Fatalf("%s/%s container %s missing CPU/memory resource requests or limits", obj.Kind, obj.Metadata.Name, c.Name)
					}
					if obj.Kind != "DaemonSet" && (len(c.LivenessProbe) == 0 || len(c.ReadinessProbe) == 0) {
						t.Fatalf("%s/%s container %s missing /healthz or /readyz probes", obj.Kind, obj.Metadata.Name, c.Name)
					}
				}

			case "HorizontalPodAutoscaler":
				hpaNamespaces[obj.Metadata.Namespace] = true

			case "NetworkPolicy":
				if obj.Metadata.Name == "default-deny-all" {
					if len(obj.Spec.PolicyTypes) != 2 || len(obj.Spec.Ingress) != 0 || len(obj.Spec.Egress) != 0 {
						t.Fatalf("default-deny-all in %s is not a strict Ingress+Egress zero-rule policy", obj.Metadata.Namespace)
					}
					defaultDenyNamespaces[obj.Metadata.Namespace] = true
				} else if strings.HasPrefix(obj.Metadata.Name, "allow-") && obj.Metadata.Namespace != "sovereign-control" {
					// Ensure regional NetworkPolicy never allows peer regional jurisdictions!
					expectedJurisdiction := map[string]string{
						"sovereign-eu": "eu-central",
						"sovereign-in": "in-west",
						"sovereign-us": "us-east",
					}[obj.Metadata.Namespace]
					for _, ing := range obj.Spec.Ingress {
						for _, peer := range ing.From {
							if j := peer.NamespaceSelector.MatchLabels["sovereign.io/jurisdiction"]; j != "" && j != expectedJurisdiction {
								t.Fatalf("NetworkPolicy %s/%s leaks cross-region ingress from %s!", obj.Metadata.Namespace, obj.Metadata.Name, j)
							}
						}
					}
					for _, eg := range obj.Spec.Egress {
						for _, peer := range eg.To {
							if j := peer.NamespaceSelector.MatchLabels["sovereign.io/jurisdiction"]; j != "" && j != expectedJurisdiction {
								t.Fatalf("NetworkPolicy %s/%s leaks cross-region egress to %s!", obj.Metadata.Namespace, obj.Metadata.Name, j)
							}
						}
					}
					regionalAllowPolicies[obj.Metadata.Namespace] = expectedJurisdiction
				}
			}
		}
	}

	for _, ns := range []string{"sovereign-control", "sovereign-eu", "sovereign-in", "sovereign-us"} {
		if !restrictedNamespaces[ns] {
			t.Fatalf("missing Restricted PSS namespace %s", ns)
		}
		if !defaultDenyNamespaces[ns] {
			t.Fatalf("namespace %s missing default-deny-all NetworkPolicy", ns)
		}
	}
	for _, regNS := range []string{"sovereign-eu", "sovereign-in", "sovereign-us"} {
		if regionalAllowPolicies[regNS] == "" {
			t.Fatalf("regional namespace %s missing isolated allow NetworkPolicy", regNS)
		}
		if !hpaNamespaces[regNS] {
			t.Fatalf("regional namespace %s missing gateway HorizontalPodAutoscaler", regNS)
		}
	}
	if workloadCount < 8 {
		t.Fatalf("expected >= 8 K8s workloads (control-plane, console, 3 gateways, 3 edge daemonsets), got %d", workloadCount)
	}
}
