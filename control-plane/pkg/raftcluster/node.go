package raftcluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/policy"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/revocation"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"
)

// PeerConfig describes a Raft voter's consensus and gRPC endpoints.
type PeerConfig struct {
	NodeID   string
	RaftAddr string
	GRPCAddr string
}

// NodeConfig configures an embedded Raft Control Plane node.
type NodeConfig struct {
	NodeID            string
	DataDir           string
	RaftBindAddr      string // Supports "127.0.0.1:0" for race-free OS-assigned ephemeral test ports
	GRPCAddr          string
	FastTestTimeouts  bool
	LowCPUTimeouts    bool // Tuned for heavily CFS-throttled environments (e.g., Render Free 0.1 vCPU)
	SnapshotInterval  time.Duration
	SnapshotThreshold uint64
	ApplyTimeout      time.Duration
	LogOutput         io.Writer
}

// IsLowCPUEnv reports whether RENDER or SOVEREIGN_LOW_CPU environment flags are active.
func IsLowCPUEnv() bool {
	for _, key := range []string{"RENDER", "SOVEREIGN_LOW_CPU"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
		case "true", "1", "yes":
			return true
		}
	}
	return false
}

// Node encapsulates a live embedded Raft consensus instance backed by BoltDB and file snapshots.
type Node struct {
	id          string
	raftAddr    string
	grpcAddr    string
	raft        *raft.Raft
	fsm         *FSM
	hub         *revocation.Hub
	policyHub   *policy.Hub
	boltStore   *raftboltdb.BoltStore
	transport   *raft.NetworkTransport
	streamLayer *tcpStreamLayer
	applyTimout time.Duration

	peersMu sync.RWMutex
	peers   map[string]PeerConfig

	closeOnce sync.Once
	closeErr  error
}

// NewNode initializes BoltDB log/stable stores, file snapshot storage, TCP transport, and the Raft engine.
func NewNode(cfg NodeConfig) (*Node, error) {
	if cfg.NodeID == "" {
		return nil, errors.New("raft NodeID must not be empty")
	}
	if cfg.DataDir == "" {
		return nil, errors.New("raft DataDir must not be empty")
	}
	if cfg.RaftBindAddr == "" {
		cfg.RaftBindAddr = "127.0.0.1:0"
	}
	lowCPU := cfg.LowCPUTimeouts || IsLowCPUEnv()
	if cfg.ApplyTimeout <= 0 {
		if lowCPU {
			cfg.ApplyTimeout = 20 * time.Second
		} else {
			cfg.ApplyTimeout = 5 * time.Second
		}
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir raft data dir: %w", err)
	}

	logOut := cfg.LogOutput
	if logOut == nil {
		logOut = io.Discard
	}
	logger := hclog.New(&hclog.LoggerOptions{
		Name:   "raft-" + cfg.NodeID,
		Level:  hclog.Warn,
		Output: logOut,
	})

	raftCfg := raft.DefaultConfig()
	raftCfg.LocalID = raft.ServerID(cfg.NodeID)
	raftCfg.Logger = logger

	transportTimeout := 5 * time.Second
	if lowCPU {
		// Tolerate Linux CFS 10ms/100ms quota pauses on 0.1 vCPU hosts (e.g., Render Free Tier)
		raftCfg.HeartbeatTimeout = 2500 * time.Millisecond
		raftCfg.ElectionTimeout = 2500 * time.Millisecond
		raftCfg.LeaderLeaseTimeout = 2000 * time.Millisecond
		raftCfg.CommitTimeout = 250 * time.Millisecond
		transportTimeout = 15 * time.Second
	} else if cfg.FastTestTimeouts {
		raftCfg.HeartbeatTimeout = 160 * time.Millisecond
		raftCfg.ElectionTimeout = 160 * time.Millisecond
		raftCfg.LeaderLeaseTimeout = 80 * time.Millisecond
		raftCfg.CommitTimeout = 10 * time.Millisecond
	}
	if cfg.SnapshotInterval > 0 {
		raftCfg.SnapshotInterval = cfg.SnapshotInterval
	}
	if cfg.SnapshotThreshold > 0 {
		raftCfg.SnapshotThreshold = cfg.SnapshotThreshold
	}

	sl, err := newTCPStreamLayer(cfg.RaftBindAddr)
	if err != nil {
		return nil, fmt.Errorf("bind raft tcp listener %s: %w", cfg.RaftBindAddr, err)
	}
	transport := raft.NewNetworkTransport(sl, 3, transportTimeout, logOut)

	snapStore, err := raft.NewFileSnapshotStoreWithLogger(cfg.DataDir, 2, logger)
	if err != nil {
		_ = transport.Close()
		return nil, fmt.Errorf("create file snapshot store: %w", err)
	}

	boltPath := filepath.Join(cfg.DataDir, "raft.bolt")
	boltStore, err := raftboltdb.NewBoltStore(boltPath)
	if err != nil {
		_ = transport.Close()
		return nil, fmt.Errorf("open boltdb store %s: %w", boltPath, err)
	}

	hub := revocation.NewHub()
	pHub := policy.NewHub()
	fsm := NewFSM(hub)
	fsm.SetPolicyHub(pHub)

	r, err := raft.NewRaft(raftCfg, fsm, boltStore, boltStore, snapStore, transport)
	if err != nil {
		_ = transport.Close()
		_ = boltStore.Close()
		return nil, fmt.Errorf("start hashicorp/raft: %w", err)
	}

	return &Node{
		id:          cfg.NodeID,
		raftAddr:    sl.Addr().String(),
		grpcAddr:    cfg.GRPCAddr,
		raft:        r,
		fsm:         fsm,
		hub:         hub,
		policyHub:   pHub,
		boltStore:   boltStore,
		transport:   transport,
		streamLayer: sl,
		applyTimout: cfg.ApplyTimeout,
		peers:       make(map[string]PeerConfig),
	}, nil
}

// NodeID returns this Raft voter's server ID.
func (n *Node) NodeID() string { return n.id }

// RaftAddr returns the bound TCP address used for Raft RPCs.
func (n *Node) RaftAddr() string { return n.raftAddr }

// GRPCAddr returns the external gRPC endpoint registered for this node.
func (n *Node) GRPCAddr() string {
	n.peersMu.RLock()
	defer n.peersMu.RUnlock()
	if p, ok := n.peers[n.id]; ok && p.GRPCAddr != "" {
		return p.GRPCAddr
	}
	return n.grpcAddr
}

// SetGRPCAddr updates the node's bound gRPC address once its net.Listener starts.
func (n *Node) SetGRPCAddr(addr string) {
	n.peersMu.Lock()
	defer n.peersMu.Unlock()
	n.grpcAddr = addr
	if p, ok := n.peers[n.id]; ok {
		p.GRPCAddr = addr
		n.peers[n.id] = p
	}
}

// RegisterPeers records the cluster roster mapping Raft server IDs to Raft and gRPC addresses.
func (n *Node) RegisterPeers(peers []PeerConfig) {
	n.peersMu.Lock()
	defer n.peersMu.Unlock()
	for _, p := range peers {
		n.peers[p.NodeID] = p
	}
}

// PeerGRPCAddr resolves the gRPC endpoint for a peer Raft server ID.
func (n *Node) PeerGRPCAddr(nodeID string) (string, bool) {
	n.peersMu.RLock()
	defer n.peersMu.RUnlock()
	p, ok := n.peers[nodeID]
	if !ok || p.GRPCAddr == "" {
		return "", false
	}
	return p.GRPCAddr, true
}

// Peers returns a snapshot of the registered cluster peers.
func (n *Node) Peers() []PeerConfig {
	n.peersMu.RLock()
	defer n.peersMu.RUnlock()
	out := make([]PeerConfig, 0, len(n.peers))
	for _, p := range n.peers {
		out = append(out, p)
	}
	return out
}

// FSM returns the underlying replicated state machine.
func (n *Node) FSM() *FSM { return n.fsm }

// RevocationHub returns the node's real-time revocation hub updated on every Raft log apply.
func (n *Node) RevocationHub() *revocation.Hub { return n.hub }

// PolicyHub returns the node's real-time policy bundle hub updated on every Raft policy commit.
func (n *Node) PolicyHub() *policy.Hub { return n.policyHub }

// Raft exposes the underlying hashicorp/raft engine for metrics, snapshots, and leadership checks.
func (n *Node) Raft() *raft.Raft { return n.raft }

// IsLeader reports whether this node currently holds Raft leadership.
func (n *Node) IsLeader() bool {
	return n.raft.State() == raft.Leader
}

// LeaderInfo returns the currently observed Raft leader ID, Raft address, and gRPC address.
func (n *Node) LeaderInfo() (leaderID, leaderRaftAddr, leaderGRPCAddr string) {
	addr, id := n.raft.LeaderWithID()
	leaderID = string(id)
	leaderRaftAddr = string(addr)
	if leaderID == "" && leaderRaftAddr != "" {
		n.peersMu.RLock()
		for _, p := range n.peers {
			if p.RaftAddr == leaderRaftAddr {
				leaderID = p.NodeID
				break
			}
		}
		n.peersMu.RUnlock()
	}
	if leaderID != "" {
		if gAddr, ok := n.PeerGRPCAddr(leaderID); ok {
			leaderGRPCAddr = gAddr
		}
	}
	return leaderID, leaderRaftAddr, leaderGRPCAddr
}

// BootstrapCluster initializes Raft quorum configuration across the initial voters.
func (n *Node) BootstrapCluster(peers []PeerConfig) error {
	n.RegisterPeers(peers)
	servers := make([]raft.Server, 0, len(peers))
	for _, p := range peers {
		servers = append(servers, raft.Server{
			Suffrage: raft.Voter,
			ID:       raft.ServerID(p.NodeID),
			Address:  raft.ServerAddress(p.RaftAddr),
		})
	}
	fut := n.raft.BootstrapCluster(raft.Configuration{Servers: servers})
	if err := fut.Error(); err != nil && !errors.Is(err, raft.ErrCantBootstrap) {
		return fmt.Errorf("bootstrap raft cluster: %w", err)
	}
	return nil
}

// WaitForLeader blocks until a Raft leader is elected or ctx expires.
func (n *Node) WaitForLeader(ctx context.Context) (string, error) {
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		leaderID, leaderAddr, _ := n.LeaderInfo()
		if leaderID != "" || leaderAddr != "" {
			if leaderID != "" {
				return leaderID, nil
			}
			return leaderAddr, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("timed out waiting for raft leader: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// ApplyCommand serializes cmd and commits it through the Raft replicated log on the active leader.
func (n *Node) ApplyCommand(cmd Command) (*ApplyResult, error) {
	if cmd.AppliedAtUnixMs == 0 {
		cmd.AppliedAtUnixMs = time.Now().UTC().UnixMilli()
	}
	raw, err := json.Marshal(&cmd)
	if err != nil {
		return nil, fmt.Errorf("marshal raft command: %w", err)
	}
	fut := n.raft.Apply(raw, n.applyTimout)
	if err := fut.Error(); err != nil {
		return nil, err
	}
	res, ok := fut.Response().(*ApplyResult)
	if !ok || res == nil {
		return nil, errors.New("unexpected nil response from raft FSM")
	}
	if res.Err != nil {
		return res, res.Err
	}
	return res, nil
}

// TakeSnapshot triggers an immediate Raft snapshot and log compaction cycle.
func (n *Node) TakeSnapshot() error {
	return n.raft.Snapshot().Error()
}

// VerifyLinearizableRead confirms via a quorum heartbeat barrier that this node is still the active Raft leader.
func (n *Node) VerifyLinearizableRead() error {
	return n.raft.VerifyLeader().Error()
}

// Close shuts down Raft goroutines, closes TCP transport sockets, and closes BoltDB file handles
// in strict dependency order so Windows temp directories clean up with zero file-lock errors.
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		var errs []error
		if n.hub != nil {
			n.hub.Close()
		}
		if n.policyHub != nil {
			n.policyHub.Close()
		}
		if n.raft != nil {
			if err := n.raft.Shutdown().Error(); err != nil {
				errs = append(errs, fmt.Errorf("raft shutdown: %w", err))
			}
		}
		if n.transport != nil {
			if err := n.transport.Close(); err != nil {
				errs = append(errs, fmt.Errorf("raft transport close: %w", err))
			}
		}
		if n.boltStore != nil {
			if err := n.boltStore.Close(); err != nil {
				errs = append(errs, fmt.Errorf("boltdb close: %w", err))
			}
		}
		n.closeErr = errors.Join(errs...)
	})
	return n.closeErr
}

// tcpStreamLayer wraps an already-bound *net.TCPListener so ephemeral "127.0.0.1:0" ports
// advertise their real OS-assigned TCP address without port-probing race conditions.
type tcpStreamLayer struct {
	listener *net.TCPListener
}

func newTCPStreamLayer(bindAddr string) (*tcpStreamLayer, error) {
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("expected *net.TCPListener for %s", bindAddr)
	}
	return &tcpStreamLayer{listener: tcpLn}, nil
}

func (t *tcpStreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("tcp", string(address), timeout)
}

func (t *tcpStreamLayer) Accept() (net.Conn, error) {
	return t.listener.Accept()
}

func (t *tcpStreamLayer) Close() error {
	return t.listener.Close()
}

func (t *tcpStreamLayer) Addr() net.Addr {
	return t.listener.Addr()
}
