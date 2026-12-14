// Package service implements the AuditLedgerService gRPC server and JSON proof bundle codecs
// for offline verification by external auditors and the sovereign-audit CLI.
package service

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/merkle"
	"github.com/LavishNarayan/sovereign-edge/audit-ledger/pkg/store"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/LavishNarayan/sovereign-edge/telemetry-spine/pkg/observability"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// AuditServer implements sovereignv1.AuditLedgerServiceServer over a durable bbolt Ledger.
type AuditServer struct {
	sovereignv1.UnimplementedAuditLedgerServiceServer
	ledger   *store.Ledger
	onAppend func(treeSize uint64)
}

// NewAuditServer wraps a store.Ledger as a gRPC service handler.
func NewAuditServer(ledger *store.Ledger) *AuditServer {
	return &AuditServer{ledger: ledger}
}

// SetOnAppend registers an optional observer invoked with the updated tree size after each append.
func (s *AuditServer) SetOnAppend(fn func(treeSize uint64)) {
	s.onAppend = fn
}

// Ledger exposes the underlying durable Merkle ledger.
func (s *AuditServer) Ledger() *store.Ledger { return s.ledger }

// AppendAuditEntry commits a security AuditEntry into the append-only Merkle tree and returns its STH.
func (s *AuditServer) AppendAuditEntry(ctx context.Context, req *sovereignv1.AppendAuditEntryRequest) (*sovereignv1.AppendAuditEntryResponse, error) {
	if req == nil || req.GetEntry() == nil {
		return nil, status.Error(codes.InvalidArgument, "AuditEntry is required")
	}
	entry := proto.Clone(req.GetEntry()).(*sovereignv1.AuditEntry)
	if traceID := observability.TraceIDFromContext(ctx); traceID != "" {
		if entry.Metadata == nil {
			entry.Metadata = make(map[string]string, 1)
		}
		if entry.Metadata["trace_id"] == "" {
			entry.Metadata["trace_id"] = traceID
		}
	}
	idx, lh, sth, err := s.ledger.Append(entry)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "append audit leaf: %v", err)
	}
	if s.onAppend != nil && sth != nil {
		s.onAppend(sth.GetTreeSize())
	}
	return &sovereignv1.AppendAuditEntryResponse{
		LeafIndex: idx,
		LeafHash:  bytes.Clone(lh[:]),
		Sth:       sth,
	}, nil
}

// GetSignedTreeHead returns the latest Ed25519 SignedTreeHead.
func (s *AuditServer) GetSignedTreeHead(_ context.Context, _ *sovereignv1.GetSignedTreeHeadRequest) (*sovereignv1.GetSignedTreeHeadResponse, error) {
	return &sovereignv1.GetSignedTreeHeadResponse{
		Sth: s.ledger.LatestSTH(),
	}, nil
}

// GetInclusionProof generates an O(log N) RFC 6962 inclusion proof for leaf_index.
func (s *AuditServer) GetInclusionProof(_ context.Context, req *sovereignv1.GetInclusionProofRequest) (*sovereignv1.GetInclusionProofResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	resp, err := s.ledger.GetInclusionProof(req.GetLeafIndex(), req.GetTreeSize())
	if err != nil {
		if errors.Is(err, merkle.ErrInvalidTreeBounds) {
			return nil, status.Error(codes.OutOfRange, err.Error())
		}
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return resp, nil
}

// GetConsistencyProof generates an O(log N) RFC 6962 consistency proof between two historical tree sizes.
func (s *AuditServer) GetConsistencyProof(_ context.Context, req *sovereignv1.GetConsistencyProofRequest) (*sovereignv1.GetConsistencyProofResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	resp, err := s.ledger.GetConsistencyProof(req.GetFirstTreeSize(), req.GetSecondTreeSize())
	if err != nil {
		if errors.Is(err, merkle.ErrInvalidTreeBounds) {
			return nil, status.Error(codes.OutOfRange, err.Error())
		}
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return resp, nil
}

// JSONSTH encodes a SignedTreeHead in human-inspectable hex JSON for CLI proof files.
type JSONSTH struct {
	TreeSize            uint64 `json:"tree_size"`
	TimestampUnixMs     int64  `json:"timestamp_unix_ms"`
	RootHashHex         string `json:"root_hash_hex"`
	SignerPubkeyEd25519 string `json:"signer_pubkey_ed25519_hex"`
	SignatureEd25519    string `json:"signature_ed25519_hex"`
}

// ExportedInclusionBundle is a self-contained JSON inclusion proof bundle verifiable offline.
type ExportedInclusionBundle struct {
	LeafIndex    uint64   `json:"leaf_index"`
	TreeSize     uint64   `json:"tree_size"`
	LeafHashHex  string   `json:"leaf_hash_hex"`
	AuditPathHex []string `json:"audit_path_hex"`
	STH          JSONSTH  `json:"sth"`
}

// ExportedConsistencyBundle is a self-contained JSON consistency proof bundle verifiable offline.
type ExportedConsistencyBundle struct {
	FirstTreeSize      uint64   `json:"first_tree_size"`
	SecondTreeSize     uint64   `json:"second_tree_size"`
	FirstRootHashHex   string   `json:"first_root_hash_hex"`
	SecondRootHashHex  string   `json:"second_root_hash_hex"`
	ConsistencyPathHex []string `json:"consistency_path_hex"`
	SecondSTH          *JSONSTH `json:"second_sth,omitempty"`
}

// MarshalInclusionBundle serializes a GetInclusionProofResponse into JSON bytes.
func MarshalInclusionBundle(resp *sovereignv1.GetInclusionProofResponse) ([]byte, error) {
	pathHex := make([]string, len(resp.GetAuditPath()))
	for i, p := range resp.GetAuditPath() {
		pathHex[i] = hex.EncodeToString(p)
	}
	b := ExportedInclusionBundle{
		LeafIndex:    resp.GetLeafIndex(),
		TreeSize:     resp.GetTreeSize(),
		LeafHashHex:  hex.EncodeToString(resp.GetLeafHash()),
		AuditPathHex: pathHex,
		STH:          sthToJSON(resp.GetSth()),
	}
	return json.MarshalIndent(b, "", "  ")
}

// VerifyInclusionBundle offline-verifies an exported JSON inclusion proof bundle (including STH Ed25519 signature).
func VerifyInclusionBundle(rawJSON []byte) error {
	var b ExportedInclusionBundle
	if err := json.Unmarshal(rawJSON, &b); err != nil {
		return fmt.Errorf("parse inclusion JSON: %w", err)
	}
	sth, err := sthFromJSON(b.STH)
	if err != nil {
		return err
	}
	if err := merkle.VerifySTH(sth, nil); err != nil {
		return err
	}
	if sth.GetTreeSize() != b.TreeSize {
		return fmt.Errorf("STH tree_size %d != proof tree_size %d", sth.GetTreeSize(), b.TreeSize)
	}
	lh, err := decodeHex32(b.LeafHashHex)
	if err != nil {
		return fmt.Errorf("decode leaf_hash_hex: %w", err)
	}
	var root [32]byte
	copy(root[:], sth.GetRootHash())

	path := make([][32]byte, len(b.AuditPathHex))
	for i, hStr := range b.AuditPathHex {
		h, dErr := decodeHex32(hStr)
		if dErr != nil {
			return fmt.Errorf("decode audit_path_hex[%d]: %w", i, dErr)
		}
		path[i] = h
	}
	return merkle.VerifyInclusion(b.LeafIndex, b.TreeSize, lh, root, path)
}

// MarshalConsistencyBundle serializes a GetConsistencyProofResponse into JSON bytes.
func MarshalConsistencyBundle(resp *sovereignv1.GetConsistencyProofResponse) ([]byte, error) {
	pathHex := make([]string, len(resp.GetConsistencyPath()))
	for i, p := range resp.GetConsistencyPath() {
		pathHex[i] = hex.EncodeToString(p)
	}
	var secondSTH *JSONSTH
	if resp.GetSecondSth() != nil {
		st := sthToJSON(resp.GetSecondSth())
		secondSTH = &st
	}
	b := ExportedConsistencyBundle{
		FirstTreeSize:      resp.GetFirstTreeSize(),
		SecondTreeSize:     resp.GetSecondTreeSize(),
		FirstRootHashHex:   hex.EncodeToString(resp.GetFirstRootHash()),
		SecondRootHashHex:  hex.EncodeToString(resp.GetSecondRootHash()),
		ConsistencyPathHex: pathHex,
		SecondSTH:          secondSTH,
	}
	return json.MarshalIndent(b, "", "  ")
}

// VerifyConsistencyBundle offline-verifies an exported JSON consistency proof bundle.
func VerifyConsistencyBundle(rawJSON []byte) error {
	var b ExportedConsistencyBundle
	if err := json.Unmarshal(rawJSON, &b); err != nil {
		return fmt.Errorf("parse consistency JSON: %w", err)
	}
	firstRoot, err := decodeHex32(b.FirstRootHashHex)
	if err != nil {
		return fmt.Errorf("decode first_root_hash_hex: %w", err)
	}
	secondRoot, err := decodeHex32(b.SecondRootHashHex)
	if err != nil {
		return fmt.Errorf("decode second_root_hash_hex: %w", err)
	}
	if b.SecondSTH != nil {
		sth, sErr := sthFromJSON(*b.SecondSTH)
		if sErr != nil {
			return sErr
		}
		if err := merkle.VerifySTH(sth, nil); err != nil {
			return err
		}
		if !bytes.Equal(sth.GetRootHash(), secondRoot[:]) {
			return errors.New("second_sth root hash does not match second_root_hash_hex")
		}
	}
	path := make([][32]byte, len(b.ConsistencyPathHex))
	for i, hStr := range b.ConsistencyPathHex {
		h, dErr := decodeHex32(hStr)
		if dErr != nil {
			return fmt.Errorf("decode consistency_path_hex[%d]: %w", i, dErr)
		}
		path[i] = h
	}
	return merkle.VerifyConsistency(b.FirstTreeSize, b.SecondTreeSize, firstRoot, secondRoot, path)
}

func sthToJSON(sth *sovereignv1.SignedTreeHead) JSONSTH {
	if sth == nil {
		return JSONSTH{}
	}
	return JSONSTH{
		TreeSize:            sth.GetTreeSize(),
		TimestampUnixMs:     sth.GetTimestampUnixMs(),
		RootHashHex:         hex.EncodeToString(sth.GetRootHash()),
		SignerPubkeyEd25519: hex.EncodeToString(sth.GetSignerPubkeyEd25519()),
		SignatureEd25519:    hex.EncodeToString(sth.GetSignatureEd25519()),
	}
}

func sthFromJSON(j JSONSTH) (*sovereignv1.SignedTreeHead, error) {
	root, err := hex.DecodeString(j.RootHashHex)
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(j.SignerPubkeyEd25519)
	if err != nil {
		return nil, err
	}
	sig, err := hex.DecodeString(j.SignatureEd25519)
	if err != nil {
		return nil, err
	}
	return &sovereignv1.SignedTreeHead{
		TreeSize:            j.TreeSize,
		TimestampUnixMs:     j.TimestampUnixMs,
		RootHash:            root,
		SignerPubkeyEd25519: pub,
		SignatureEd25519:    sig,
	}, nil
}

func decodeHex32(s string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(s)
	if err != nil {
		return out, err
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}
