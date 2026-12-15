// Package ingest implements the Hardened Bidirectional gRPC Telemetry Ingestor for Regional Gateways:
//   - Streaming bounded Zstd decompression bomb defense (io.LimitReader + strict window/memory/ratio caps)
//   - Per-node token-bucket rate limiting with AIMD backpressure signaling
//   - Zero-allocation Geo-Fence policy evaluation + automatic quarantine on cross-border exfiltration
//   - Regional KMS HKDF-AES-256-GCM dual-layer AAD envelope sealing into pluggable regional sinks
package ingest

import (
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	sovereignv1 "github.com/LavishNarayan/sovereign-edge/proto/gen/go/sovereign/v1"
	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/proto"
)

const (
	DefaultMaxCompressedBytes     = 1 * 1024 * 1024 // 1 MiB max wire frame
	DefaultMaxDecompressedBytes   = 4 * 1024 * 1024 // 4 MiB max decompressed payload
	DefaultMaxZstdWindowBytes     = 4 * 1024 * 1024 // 4 MiB max Zstd sliding window
	DefaultMaxExpansionRatio      = 32              // Reject >32x expansion ratio above allowance floor
	DefaultMinRatioAllowanceBytes = 64 * 1024       // 64 KiB floor so small legitimate batches pass cleanly
)

var (
	castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

	ErrDecompressionBomb   = errors.New("zstd payload exceeded bounded decompression memory or expansion-ratio limit")
	ErrCompressedTooLarge  = errors.New("compressed payload exceeds maximum frame limit")
	ErrCRC32CMismatch      = errors.New("telemetry batch CRC32C checksum mismatch")
	ErrMalformedZstdStream = errors.New("malformed zstd stream or inner protobuf batch")
)

// DecompressLimits defines hard memory, window, and expansion-ratio ceilings for untrusted Zstd frames.
type DecompressLimits struct {
	MaxCompressedBytes     int
	MaxDecompressedBytes   int
	MaxWindowBytes         int
	MaxExpansionRatio      int
	MinRatioAllowanceBytes int
}

func (l DecompressLimits) withDefaults() DecompressLimits {
	if l.MaxCompressedBytes <= 0 {
		l.MaxCompressedBytes = DefaultMaxCompressedBytes
	}
	if l.MaxDecompressedBytes <= 0 {
		l.MaxDecompressedBytes = DefaultMaxDecompressedBytes
	}
	if l.MaxWindowBytes <= 0 {
		l.MaxWindowBytes = DefaultMaxZstdWindowBytes
	}
	if l.MaxExpansionRatio <= 0 {
		l.MaxExpansionRatio = DefaultMaxExpansionRatio
	}
	if l.MinRatioAllowanceBytes <= 0 {
		l.MinRatioAllowanceBytes = DefaultMinRatioAllowanceBytes
	}
	return l
}

// ComputeCRC32C returns the Castagnoli CRC32C checksum of data.
func ComputeCRC32C(data []byte) uint32 {
	return crc32.Checksum(data, castagnoliTable)
}

// DecompressBoundedZstd performs streaming bounded Zstd decompression using io.LimitReader,
// WithDecoderMaxMemory, WithDecoderMaxWindow, WithDecoderLowmem, and an expansion-ratio ceiling.
// Unbounded DecodeAll is strictly prohibited.
func DecompressBoundedZstd(compressed []byte, claimedUncompressed uint32, limits DecompressLimits) ([]byte, error) {
	lim := limits.withDefaults()

	if len(compressed) == 0 {
		return nil, fmt.Errorf("%w: empty compressed payload", ErrMalformedZstdStream)
	}
	if len(compressed) > lim.MaxCompressedBytes {
		return nil, fmt.Errorf("%w: %d > %d bytes", ErrCompressedTooLarge, len(compressed), lim.MaxCompressedBytes)
	}
	if claimedUncompressed > uint32(lim.MaxDecompressedBytes) {
		return nil, fmt.Errorf("%w: claimed uncompressed %d > cap %d",
			ErrDecompressionBomb, claimedUncompressed, lim.MaxDecompressedBytes)
	}

	// Effective output byte ceiling = min(MaxDecompressedBytes, max(MinRatioAllowanceBytes, len(compressed)*MaxExpansionRatio))
	ratioCap := len(compressed) * lim.MaxExpansionRatio
	if ratioCap < lim.MinRatioAllowanceBytes {
		ratioCap = lim.MinRatioAllowanceBytes
	}
	effectiveCap := lim.MaxDecompressedBytes
	if ratioCap < effectiveCap {
		effectiveCap = ratioCap
	}

	dec, err := zstd.NewReader(
		bytes.NewReader(compressed),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(uint64(lim.MaxDecompressedBytes)),
		zstd.WithDecoderMaxWindow(uint64(lim.MaxWindowBytes)),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: init bounded decoder: %v", ErrMalformedZstdStream, err)
	}
	defer dec.Close()

	// Read incrementally in 16 KiB chunks up to effectiveCap + 1 byte (never trusting claimedUncompressed for pre-alloc)
	limited := io.LimitReader(dec, int64(effectiveCap)+1)
	var out bytes.Buffer
	var chunk [16 * 1024]byte

	for {
		n, rErr := limited.Read(chunk[:])
		if n > 0 {
			out.Write(chunk[:n])
			if out.Len() > effectiveCap {
				return nil, fmt.Errorf("%w: output exceeded %d bytes (compressed=%d bytes)",
					ErrDecompressionBomb, effectiveCap, len(compressed))
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			// Window-size or max-memory violations inside klauspost/zstd surface here as stream errors;
			// classify oversized window errors under ErrDecompressionBomb for consistent ResourceExhausted handling.
			if errors.Is(rErr, zstd.ErrWindowSizeExceeded) {
				return nil, fmt.Errorf("%w: %v", ErrDecompressionBomb, rErr)
			}
			return nil, fmt.Errorf("%w: %v", ErrMalformedZstdStream, rErr)
		}
	}

	return out.Bytes(), nil
}

// DecodeBatchEvents extracts TelemetryEvents from a TelemetryBatch, verifying CRC32C and applying
// bounded Zstd decompression when Codec == COMPRESSION_CODEC_ZSTD.
func DecodeBatchEvents(batch *sovereignv1.TelemetryBatch, limits DecompressLimits) ([]*sovereignv1.TelemetryEvent, int, error) {
	if batch == nil {
		return nil, 0, errors.New("nil telemetry batch")
	}

	if batch.GetCodec() == sovereignv1.CompressionCodec_COMPRESSION_CODEC_NONE && len(batch.GetCompressedEvents()) == 0 {
		rawSize := proto.Size(batch)
		lim := limits.withDefaults()
		if rawSize > lim.MaxDecompressedBytes {
			return nil, 0, fmt.Errorf("%w: uncompressed batch %d > %d", ErrDecompressionBomb, rawSize, lim.MaxDecompressedBytes)
		}
		return batch.GetEvents(), rawSize, nil
	}

	comp := batch.GetCompressedEvents()
	if batch.GetCrc32C() != 0 {
		actualCRC := ComputeCRC32C(comp)
		if actualCRC != batch.GetCrc32C() {
			return nil, 0, fmt.Errorf("%w: got 0x%08x != expected 0x%08x", ErrCRC32CMismatch, actualCRC, batch.GetCrc32C())
		}
	}

	decompressed, err := DecompressBoundedZstd(comp, batch.GetUncompressedByteLen(), limits)
	if err != nil {
		return nil, 0, err
	}

	// Primary canonical encoding: inner TelemetryBatch containing repeated TelemetryEvent (field 13)
	var innerBatch sovereignv1.TelemetryBatch
	if err := proto.Unmarshal(decompressed, &innerBatch); err == nil && len(innerBatch.GetEvents()) > 0 {
		return innerBatch.GetEvents(), len(decompressed), nil
	}

	// Fallback single-event encoding (compatible with single-event prost payloads)
	var singleEvt sovereignv1.TelemetryEvent
	if err := proto.Unmarshal(decompressed, &singleEvt); err == nil && singleEvt.GetEventId() != "" {
		return []*sovereignv1.TelemetryEvent{&singleEvt}, len(decompressed), nil
	}

	return nil, 0, fmt.Errorf("%w: decompressed payload contained no valid TelemetryEvent records", ErrMalformedZstdStream)
}

// CompressBatchEvents serializes events into canonical inner Protobuf wire format, compresses
// with Zstd, and computes the Castagnoli CRC32C frame checksum.
func CompressBatchEvents(events []*sovereignv1.TelemetryEvent) (compressed []byte, uncompressedLen uint32, crc32cSum uint32, err error) {
	raw, err := proto.Marshal(&sovereignv1.TelemetryBatch{Events: events})
	if err != nil {
		return nil, 0, 0, err
	}
	var buf bytes.Buffer
	enc, err := zstd.NewWriter(
		&buf,
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(1),
		zstd.WithWindowSize(1*1024*1024),
	)
	if err != nil {
		return nil, 0, 0, err
	}
	if _, err := enc.Write(raw); err != nil {
		_ = enc.Close()
		return nil, 0, 0, err
	}
	if err := enc.Close(); err != nil {
		return nil, 0, 0, err
	}
	comp := buf.Bytes()
	return comp, uint32(len(raw)), ComputeCRC32C(comp), nil
}
