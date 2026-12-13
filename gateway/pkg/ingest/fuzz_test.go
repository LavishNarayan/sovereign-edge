package ingest_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/pki"
	"github.com/LavishNarayan/sovereign-edge/control-plane/pkg/region"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/geoverify"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/ingest"
	"github.com/LavishNarayan/sovereign-edge/gateway/pkg/tlsguard"
	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/klauspost/compress/zstd"
)

func TestBoundedZstdDecompressionBombAndCRC32CDefense(t *testing.T) {
	t.Parallel()

	// 1. Valid Zstd batch roundtrip
	evts := []*sovereignv1.TelemetryEvent{
		{
			EventId:        "evt-1",
			SequenceNo:     1,
			SourceRegion:   region.EUCentral,
			Classification: sovereignv1.DataClassification_DATA_CLASSIFICATION_RESTRICTED_PII,
			Payload:        []byte("iban=DE89370400440532013000"),
		},
	}
	comp, uncompLen, crc, err := ingest.CompressBatchEvents(evts)
	if err != nil {
		t.Fatalf("CompressBatchEvents: %v", err)
	}

	validBatch := &sovereignv1.TelemetryBatch{
		BatchId:             "b-1",
		Codec:               sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
		CompressedEvents:    comp,
		UncompressedByteLen: uncompLen,
		Crc32C:              crc,
	}
	decoded, _, err := ingest.DecodeBatchEvents(validBatch, ingest.DecompressLimits{})
	if err != nil || len(decoded) != 1 || decoded[0].GetEventId() != "evt-1" {
		t.Fatalf("DecodeBatchEvents valid failed: err=%v len=%d", err, len(decoded))
	}

	// 2. CRC32C single-bit corruption rejected prior to decompression
	corruptBatch := &sovereignv1.TelemetryBatch{
		BatchId:             "b-corrupt",
		Codec:               sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
		CompressedEvents:    comp,
		UncompressedByteLen: uncompLen,
		Crc32C:              crc ^ 0x00000100,
	}
	if _, _, err := ingest.DecodeBatchEvents(corruptBatch, ingest.DecompressLimits{}); !errors.Is(err, ingest.ErrCRC32CMismatch) {
		t.Fatalf("expected ErrCRC32CMismatch, got: %v", err)
	}

	// 3. 64 MiB Zstd decompression bomb (lying UncompressedByteLen=1024) rejected immediately
	var bombBuf bytes.Buffer
	enc, err := zstd.NewWriter(&bombBuf, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	zeroChunk := make([]byte, 1024*1024)
	for i := 0; i < 64; i++ {
		if _, err := enc.Write(zeroChunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	bombBytes := bombBuf.Bytes()
	t.Logf("Crafted 64 MiB Zstd bomb compressed down to %d bytes (%.0fx ratio)", len(bombBytes), float64(64*1024*1024)/float64(len(bombBytes)))

	_, err = ingest.DecompressBoundedZstd(bombBytes, 1024, ingest.DecompressLimits{
		MaxCompressedBytes:   1024 * 1024,
		MaxDecompressedBytes: 4 * 1024 * 1024,
		MaxWindowBytes:       4 * 1024 * 1024,
		MaxExpansionRatio:    32,
	})
	if !errors.Is(err, ingest.ErrDecompressionBomb) {
		t.Fatalf("expected ErrDecompressionBomb on 64 MiB Zstd bomb, got: %v", err)
	}
}

// FuzzGatewayGeoClaimAndZstdFrame fuzzes GeoClaimToken base64/protobuf parsing, Ed25519 verification,
// and streaming bounded Zstd frame decoding to guarantee 0 panics and bounded heap allocations.
func FuzzGatewayGeoClaimAndZstdFrame(f *testing.F) {
	auth, err := pki.BootstrapHierarchy(pki.BootstrapOptions{})
	if err != nil {
		f.Fatal(err)
	}
	spiffeRaw := "spiffe://sovereign-edge/region/eu-central/cluster/c1/node/eu-fuzz"
	parsedSPIFFE, err := region.ParseSPIFFEID(spiffeRaw)
	if err != nil {
		f.Fatal(err)
	}

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	validTok, err := auth.SignGeoClaimToken(spiffeRaw, region.EUCentral, "127.0.0.0/8", 64500, 50_000, now, now.Add(5*time.Minute))
	if err != nil {
		f.Fatal(err)
	}
	validHeader, err := geoverify.EncodeGeoClaimHeader(validTok)
	if err != nil {
		f.Fatal(err)
	}

	comp, _, _, err := ingest.CompressBatchEvents([]*sovereignv1.TelemetryEvent{
		{EventId: "fuzz-evt", SequenceNo: 1, Payload: []byte("hello")},
	})
	if err != nil {
		f.Fatal(err)
	}

	// Small Zstd bomb seed (2 MiB zeros)
	var miniBomb bytes.Buffer
	zw, _ := zstd.NewWriter(&miniBomb, zstd.WithEncoderConcurrency(1))
	_, _ = zw.Write(make([]byte, 2*1024*1024))
	_ = zw.Close()

	_, pubKey, _ := ed25519.GenerateKey(rand.Reader)
	_ = pubKey

	verifier, err := geoverify.NewVerifier(geoverify.VerifierConfig{
		GatewayRegion: region.EUCentral,
		GeoVerifyKey:  auth.GeoVerifyKey,
		MaxNonceCache: 1024,
		Clock:         func() time.Time { return now },
	})
	if err != nil {
		f.Fatal(err)
	}

	peerID := &tlsguard.PeerIdentity{
		SPIFFE:     parsedSPIFFE,
		SerialHex:  "00000000000000000000000000000001",
		Region:     region.EUCentral,
		RemoteAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 55000},
		NotAfter:   now.Add(5 * time.Minute),
	}

	tightLimits := ingest.DecompressLimits{
		MaxCompressedBytes:     64 * 1024,
		MaxDecompressedBytes:   128 * 1024,
		MaxWindowBytes:         128 * 1024,
		MaxExpansionRatio:      16,
		MinRatioAllowanceBytes: 8 * 1024,
	}

	f.Add(validHeader, comp, uint32(128), uint64(1000))
	f.Add("not-valid-base64!!!", miniBomb.Bytes(), uint32(99999999), uint64(999999))
	f.Add("", []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00}, uint32(0), uint64(0))

	f.Fuzz(func(t *testing.T, geoHeader string, zstdPayload []byte, claimedLen uint32, rttUs uint64) {
		if tok, err := geoverify.DecodeGeoClaimHeader(geoHeader); err == nil {
			_ = verifier.VerifyToken(tok, peerID, rttUs)
		}

		if len(zstdPayload) <= 64*1024 {
			batch := &sovereignv1.TelemetryBatch{
				BatchId:             "fuzz",
				Codec:               sovereignv1.CompressionCodec_COMPRESSION_CODEC_ZSTD,
				CompressedEvents:    zstdPayload,
				UncompressedByteLen: claimedLen,
			}
			_, _, _ = ingest.DecodeBatchEvents(batch, tightLimits)
		}
	})
}
