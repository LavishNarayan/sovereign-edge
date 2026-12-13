package revocation_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/revocation"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
)

func TestKirschMitzenmacherBloomFilterAccuracy(t *testing.T) {
	t.Parallel()

	bf := revocation.NewBloomFilter(16384, 7)
	const inserted = 250
	for i := 0; i < inserted; i++ {
		bf.AddSerial(fmt.Sprintf("%032x", i+1))
		bf.AddSPIFFE(fmt.Sprintf("spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n-%d", i+1))
	}

	// Zero false negatives invariant
	for i := 0; i < inserted; i++ {
		s := fmt.Sprintf("%032x", i+1)
		id := fmt.Sprintf("spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n-%d", i+1)
		if !bf.MightContainSerial(s) {
			t.Fatalf("false negative on serial %s", s)
		}
		if !bf.MightContainSPIFFE(id) {
			t.Fatalf("false negative on SPIFFE ID %s", id)
		}
	}

	// Empirical false positive check (< 1%)
	falsePositives := 0
	const probes = 10_000
	for i := 0; i < probes; i++ {
		if bf.MightContainSerial(fmt.Sprintf("unrevoked-%032x", i+100_000)) {
			falsePositives++
		}
	}
	fpr := float64(falsePositives) / float64(probes)
	if fpr > 0.01 {
		t.Fatalf("Bloom filter false positive rate too high: %.4f (%d/%d)", fpr, falsePositives, probes)
	}

	// Wire roundtrip via Protobuf snapshot
	reconstructed, err := revocation.BloomFilterFromProto(bf.ToProto())
	if err != nil {
		t.Fatalf("BloomFilterFromProto failed: %v", err)
	}
	if !reconstructed.MightContainSerial(fmt.Sprintf("%032x", 42)) {
		t.Fatal("reconstructed Bloom filter lost inserted serial")
	}
}

func TestRevocationHubStreamingAndSnapshotRestore(t *testing.T) {
	t.Parallel()

	hub := revocation.NewHub()
	defer hub.Close()

	sub, cancel := hub.Subscribe(0)
	defer cancel()

	ctx, ctxCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer ctxCancel()

	// Initial sync frame at epoch 0
	initDelta, err := sub.Next(ctx)
	if err != nil {
		t.Fatalf("initial Next() failed: %v", err)
	}
	if initDelta.LatestEpoch != 0 || len(initDelta.Entries) != 0 {
		t.Fatalf("unexpected initial delta: %+v", initDelta)
	}

	hub.ApplyEntries([]*sovereignv1.RevocationEntry{
		{
			Epoch:         1,
			CertSerialHex: "000000000000000000000000000000aa",
			SpiffeId:      "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-1",
			NodeId:        "eu-1",
			Region:        "eu-central",
			Reason:        sovereignv1.RevocationReason_REVOCATION_REASON_KEY_COMPROMISE,
		},
	})

	delta1, err := sub.Next(ctx)
	if err != nil {
		t.Fatalf("Next() delta 1 failed: %v", err)
	}
	if delta1.LatestEpoch != 1 || len(delta1.Entries) != 1 {
		t.Fatalf("unexpected delta 1: %+v", delta1)
	}

	revoked, entry := hub.IsSerialRevoked("000000000000000000000000000000aa")
	if !revoked || entry.Epoch != 1 {
		t.Fatalf("expected serial to be revoked at epoch 1")
	}

	// Simulate Raft snapshot restore jumping directly to epoch 5
	hub.RestoreFromSnapshot(5, []*sovereignv1.RevocationEntry{
		{
			Epoch:         5,
			CertSerialHex: "000000000000000000000000000000ff",
			SpiffeId:      "spiffe://sovereign-edge/region/us-east/cluster/c1/node/us-5",
			NodeId:        "us-5",
			Region:        "us-east",
			Reason:        sovereignv1.RevocationReason_REVOCATION_REASON_ADMIN_STORM,
		},
	})

	delta5, err := sub.Next(ctx)
	if err != nil {
		t.Fatalf("Next() after snapshot restore failed: %v", err)
	}
	if delta5.LatestEpoch != 5 {
		t.Fatalf("expected epoch 5 after restore, got %d", delta5.LatestEpoch)
	}
	if ok, _ := hub.IsSPIFFERevoked("spiffe://sovereign-edge/region/us-east/cluster/c1/node/us-5"); !ok {
		t.Fatal("expected restored SPIFFE ID to be marked revoked")
	}
}

func BenchmarkBloomAndExactRevocationCheck(b *testing.B) {
	hub := revocation.NewHub()
	defer hub.Close()

	entries := make([]*sovereignv1.RevocationEntry, 100)
	for i := 0; i < 100; i++ {
		entries[i] = &sovereignv1.RevocationEntry{
			Epoch:         uint64(i + 1),
			CertSerialHex: fmt.Sprintf("%032x", i+1),
			SpiffeId:      fmt.Sprintf("spiffe://sovereign-edge/region/eu-central/cluster/c1/node/n-%d", i+1),
		}
	}
	hub.ApplyEntries(entries)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = hub.IsSerialRevoked("ffffffffffffffffffffffffffffffff")
	}
}
