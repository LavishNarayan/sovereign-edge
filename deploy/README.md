# Sovereign Edge — Deployment & Multi-Region Topology (`deploy/`)

This directory houses multi-region deployment and observability manifests:
- `deploy/docker-compose.yml`: Isolated regional bridge networks (`net-eu`, `net-in`, `net-us`, `net-ctrl`) with explicit workstation CPU/RAM limits.
- `deploy/k8s/`: Per-region Kubernetes namespaces, default-deny L3/L4 `NetworkPolicy` isolation, `PodSecurity` restricted profiles, `HPA`, and Kustomize overlays.
- `deploy/observability/`: OpenTelemetry Collector, Prometheus scrape configurations, and pre-provisioned Grafana dashboards.
