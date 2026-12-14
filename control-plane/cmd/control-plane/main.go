package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/raftcluster"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/server"
)

func main() {
	nodeID := flag.String("node-id", envOrDefault("SOVEREIGN_CONTROL_NODE_ID", "cp-node-1"), "Raft server ID")
	raftAddr := flag.String("raft-addr", envOrDefault("SOVEREIGN_RAFT_ADDR", "127.0.0.1:17000"), "Raft TCP bind address")
	grpcAddr := flag.String("grpc-addr", envOrDefault("SOVEREIGN_GRPC_ADDR", "127.0.0.1:18000"), "gRPC bind address")
	metricsAddr := flag.String("metrics-addr", envOrDefault("SOVEREIGN_METRICS_ADDR", ""), "Optional HTTP /metrics & /healthz bind address")
	dataDir := flag.String("data-dir", envOrDefault("SOVEREIGN_DATA_DIR", ""), "BoltDB and snapshot directory")
	auditDB := flag.String("audit-db", envOrDefault("SOVEREIGN_AUDIT_DB", ""), "Optional bbolt path for RFC 6962 Merkle Transparency Ledger")
	bootstrap := flag.Bool("bootstrap", true, "Bootstrap single-node Raft quorum when starting standalone")
	dryRun := flag.Bool("check-config", false, "Validate PKI bootstrap and exit immediately")
	flag.Parse()

	authority, err := pki.BootstrapHierarchy(pki.BootstrapOptions{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "bootstrap PKI hierarchy failed: %v\n", err)
		os.Exit(1)
	}
	if *dryRun {
		fmt.Printf("sovereign-control-plane config OK node=%s regions=%v root_curve=P-384 ica_curve=P-256\n",
			*nodeID, region.SupportedRegions())
		return
	}

	dir := *dataDir
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "sovereign-control-plane-"+*nodeID)
	}

	rNode, err := raftcluster.NewNode(raftcluster.NodeConfig{
		NodeID:       *nodeID,
		DataDir:      dir,
		RaftBindAddr: *raftAddr,
		GRPCAddr:     *grpcAddr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "start raft node failed: %v\n", err)
		os.Exit(1)
	}

	auditPath := *auditDB
	if auditPath == "" {
		auditPath = filepath.Join(dir, "audit-merkle.bolt")
	}

	srv, err := server.New(server.Config{
		RaftNode:          rNode,
		PKI:               authority,
		AuditDBPath:       auditPath,
		MetricsListenAddr: *metricsAddr,
		ListenAddr:        *grpcAddr,
		ForwardToLeader:   true,
	})
	if err != nil {
		_ = rNode.Close()
		fmt.Fprintf(os.Stderr, "start gRPC control plane failed: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()

	if *bootstrap {
		peer := raftcluster.PeerConfig{
			NodeID:   *nodeID,
			RaftAddr: rNode.RaftAddr(),
			GRPCAddr: srv.Addr(),
		}
		if err := rNode.BootstrapCluster([]raftcluster.PeerConfig{peer}); err != nil {
			fmt.Fprintf(os.Stderr, "bootstrap cluster failed: %v\n", err)
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = rNode.WaitForLeader(ctx)
		cancel()
	}

	fmt.Printf("sovereign-control-plane listening node=%s raft=%s grpc=%s regions=%v\n",
		*nodeID, rNode.RaftAddr(), srv.Addr(), region.SupportedRegions())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
