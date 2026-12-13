use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message;
use tracing::{info, warn};

use crate::error::AgentError;
use crate::proto::sovereign::v1::{
    CompressionCodec, DataClassification, TelemetryBatch, TelemetryEvent,
};
use crate::WAL_FRAME_MAGIC;

pub const WAL_HEADER_LEN: usize = 32;
pub const WAL_FORMAT_VERSION: u8 = 1;
pub const WAL_FLAG_ZSTD: u8 = 0x01;
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 4 * 1024 * 1024; // 4 MiB cap matching docs/PROTOCOL.md
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB per segment
pub const DEFAULT_MAX_DISK_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB total WAL disk quota

/// Configuration for the crash-safe segmented disk Write-Ahead Log.
#[derive(Debug, Clone)]
pub struct WalConfig {
    pub dir: PathBuf,
    pub max_segment_bytes: u64,
    pub max_disk_bytes: u64,
    pub zstd_level: i32,
}

impl WalConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            zstd_level: 3,
        }
    }
}

/// Recovery telemetry reported when opening an existing WAL directory after restart or `SIGKILL`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalRecoveryStats {
    pub segments_scanned: usize,
    pub valid_frames_recovered: usize,
    pub unacked_events_recovered: usize,
    pub truncated_corrupt_tail_frames: usize,
    pub compacted_acked_segments: usize,
    pub acked_seq_no: u64,
    pub last_seq_no: u64,
}

#[derive(Debug, Clone)]
struct FrameIndex {
    offset: u64,
    frame_len: u64,
    first_seq_no: u64,
    last_seq_no: u64,
    event_count: u16,
    max_classification: i32,
}

#[derive(Debug)]
struct SegmentMeta {
    base_seq_no: u64,
    path: PathBuf,
    byte_len: u64,
    max_seq_no: u64,
    frames: Vec<FrameIndex>,
}

struct ActiveWriter {
    base_seq_no: u64,
    file: File,
}

/// Ready-to-send batch drained from unacknowledged WAL segments.
#[derive(Debug, Clone)]
pub struct DrainedWalBatch {
    pub first_seq_no: u64,
    pub last_seq_no: u64,
    pub event_count: u32,
    pub max_classification: i32,
    pub compressed_events: Vec<u8>,
    pub uncompressed_byte_len: u32,
    pub crc32c: u32,
}

/// Bounded, segmented disk Write-Ahead Log with 32-byte CRC32C framing, Zstd compression,
/// explicit `sync_data()` durability, torn-tail truncation recovery, and Windows handle safety.
pub struct SegmentedWal {
    cfg: WalConfig,
    segments: VecDeque<SegmentMeta>,
    active_writer: Option<ActiveWriter>,
    total_disk_bytes: u64,
    acked_seq_no: u64,
    last_seq_no: u64,
    recovery_stats: WalRecoveryStats,
}

impl SegmentedWal {
    /// Opens or creates a segmented WAL directory, verifying CRC32C across all frames,
    /// truncating torn/corrupt tail writes from mid-write crashes, and compacting acknowledged segments.
    pub fn open(cfg: WalConfig) -> Result<Self, AgentError> {
        fs::create_dir_all(&cfg.dir)?;

        let acked_seq_no = read_cursor_file(&cfg.dir)?;
        let mut segment_files = list_sorted_segment_files(&cfg.dir)?;

        let mut stats = WalRecoveryStats {
            segments_scanned: segment_files.len(),
            acked_seq_no,
            last_seq_no: acked_seq_no,
            ..Default::default()
        };

        let mut segments = VecDeque::new();
        let mut total_disk_bytes = 0u64;
        let mut running_last_seq = acked_seq_no;

        for (base_seq, path) in segment_files.drain(..) {
            let (seg_meta, valid_frames, unacked_evts, truncated_tails) =
                recover_single_segment(base_seq, &path, acked_seq_no, running_last_seq)?;

            stats.valid_frames_recovered += valid_frames;
            stats.unacked_events_recovered += unacked_evts;
            stats.truncated_corrupt_tail_frames += truncated_tails;

            if seg_meta.max_seq_no > running_last_seq {
                running_last_seq = seg_meta.max_seq_no;
            }

            // Compact segments that are empty or completely acknowledged
            if seg_meta.frames.is_empty() || seg_meta.max_seq_no <= acked_seq_no {
                let _ = fs::remove_file(&seg_meta.path);
                stats.compacted_acked_segments += 1;
            } else {
                total_disk_bytes += seg_meta.byte_len;
                segments.push_back(seg_meta);
            }
        }

        stats.last_seq_no = running_last_seq;

        info!(
            dir = %cfg.dir.display(),
            acked_seq = stats.acked_seq_no,
            last_seq = stats.last_seq_no,
            unacked_events = stats.unacked_events_recovered,
            truncated_tails = stats.truncated_corrupt_tail_frames,
            "WAL recovery scan complete"
        );

        Ok(Self {
            cfg,
            segments,
            active_writer: None,
            total_disk_bytes,
            acked_seq_no,
            last_seq_no: running_last_seq,
            recovery_stats: stats,
        })
    }

    pub fn recovery_stats(&self) -> WalRecoveryStats {
        self.recovery_stats
    }

    pub fn acked_seq_no(&self) -> u64 {
        self.acked_seq_no
    }

    pub fn last_seq_no(&self) -> u64 {
        self.last_seq_no
    }

    pub fn next_seq_no(&self) -> u64 {
        self.last_seq_no + 1
    }

    pub fn total_disk_bytes(&self) -> u64 {
        self.total_disk_bytes
    }

    pub fn buffered_events(&self) -> u64 {
        self.last_seq_no.saturating_sub(self.acked_seq_no)
    }

    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Assigns monotonic `sequence_no` values (if zero) and durably persists `events` as a
    /// Zstd-compressed, CRC32C-checksummmed 32-byte header frame synced to disk (`sync_data()`).
    pub fn append_events(&mut self, events: &mut [TelemetryEvent]) -> Result<(u64, u64), AgentError> {
        if events.is_empty() {
            return Err(AgentError::Wal("cannot append empty event slice".to_string()));
        }
        if events.len() > u16::MAX as usize {
            return Err(AgentError::Wal(format!(
                "single WAL frame event count {} exceeds u16::MAX",
                events.len()
            )));
        }

        let first_seq = self.last_seq_no + 1;
        let mut cursor_seq = self.last_seq_no;
        let mut max_class = DataClassification::Public as i32;

        for ev in events.iter_mut() {
            cursor_seq += 1;
            if ev.sequence_no == 0 {
                ev.sequence_no = cursor_seq;
            } else if ev.sequence_no != cursor_seq {
                return Err(AgentError::Wal(format!(
                    "non-monotonic event sequence_no {} != expected {}",
                    ev.sequence_no, cursor_seq
                )));
            }
            if ev.classification > max_class {
                max_class = ev.classification;
            }
        }
        let last_seq = cursor_seq;

        let inner_proto = TelemetryBatch {
            events: events.to_vec(),
            ..Default::default()
        }
        .encode_to_vec();

        let compressed = zstd::encode_all(inner_proto.as_slice(), self.cfg.zstd_level)?;
        if compressed.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(AgentError::Wal(format!(
                "compressed WAL frame {} bytes exceeds 4 MiB limit",
                compressed.len()
            )));
        }

        let frame_bytes = encode_wal_frame(
            last_seq,
            unix_now_ns(),
            max_class,
            events.len() as u16,
            &compressed,
        );
        let incoming_len = frame_bytes.len() as u64;

        if self.total_disk_bytes + incoming_len > self.cfg.max_disk_bytes {
            return Err(AgentError::WalDiskBudgetExceeded {
                current_bytes: self.total_disk_bytes,
                incoming_bytes: incoming_len,
                max_bytes: self.cfg.max_disk_bytes,
            });
        }

        self.ensure_writable_segment(first_seq, incoming_len)?;

        let writer = self
            .active_writer
            .as_mut()
            .expect("active_writer initialized by ensure_writable_segment");
        writer.file.write_all(&frame_bytes)?;
        writer.file.sync_data()?;

        let seg = self
            .segments
            .back_mut()
            .expect("tail segment initialized by ensure_writable_segment");
        let frame_offset = seg.byte_len;
        seg.byte_len += incoming_len;
        seg.max_seq_no = last_seq;
        seg.frames.push(FrameIndex {
            offset: frame_offset,
            frame_len: incoming_len,
            first_seq_no: first_seq,
            last_seq_no: last_seq,
            event_count: events.len() as u16,
            max_classification: max_class,
        });

        self.total_disk_bytes += incoming_len;
        self.last_seq_no = last_seq;

        Ok((first_seq, last_seq))
    }

    /// Reads the next unacknowledged batch strictly starting at `acked_seq_no + 1`, bounded to
    /// at most `max_events` events (reacting dynamically to AIMD batch window sizing).
    pub fn drain_next_batch(
        &mut self,
        max_events: usize,
    ) -> Result<Option<DrainedWalBatch>, AgentError> {
        if self.acked_seq_no >= self.last_seq_no {
            return Ok(None);
        }
        let target_first_seq = self.acked_seq_no + 1;
        let cap_events = max_events.max(1);

        // Fast-path: if the very next unacknowledged frame begins exactly at target_first_seq
        // and fits within cap_events, stream its pre-compressed Zstd payload directly from disk!
        for seg in &self.segments {
            if seg.max_seq_no < target_first_seq {
                continue;
            }
            for frame in &seg.frames {
                if frame.last_seq_no < target_first_seq {
                    continue;
                }
                if frame.first_seq_no == target_first_seq
                    && (frame.event_count as usize) <= cap_events
                {
                    let payload = read_verified_frame_payload(&seg.path, frame)?;
                    let inner = TelemetryBatch::decode(
                        zstd::decode_all(payload.as_slice())?.as_slice(),
                    )?;
                    let uncomp_len = inner.encode_to_vec().len() as u32;
                    let crc = crc32c::crc32c(&payload);
                    return Ok(Some(DrainedWalBatch {
                        first_seq_no: frame.first_seq_no,
                        last_seq_no: frame.last_seq_no,
                        event_count: frame.event_count as u32,
                        max_classification: frame.max_classification,
                        compressed_events: payload,
                        uncompressed_byte_len: uncomp_len,
                        crc32c: crc,
                    }));
                }
                break;
            }
            break;
        }

        // General path: coalesce or slice across frames to match current AIMD window size
        let mut collected: Vec<TelemetryEvent> = Vec::with_capacity(cap_events.min(512));
        let mut max_class = DataClassification::Public as i32;

        'outer: for seg in &self.segments {
            if seg.max_seq_no < target_first_seq {
                continue;
            }
            for frame in &seg.frames {
                if frame.last_seq_no < target_first_seq {
                    continue;
                }
                let payload = read_verified_frame_payload(&seg.path, frame)?;
                let decompressed = zstd::decode_all(payload.as_slice())?;
                let inner = TelemetryBatch::decode(decompressed.as_slice())?;
                for ev in inner.events {
                    if ev.sequence_no < target_first_seq {
                        continue;
                    }
                    if ev.classification > max_class {
                        max_class = ev.classification;
                    }
                    collected.push(ev);
                    if collected.len() >= cap_events {
                        break 'outer;
                    }
                }
            }
        }

        if collected.is_empty() {
            return Ok(None);
        }

        let first_seq = collected.first().expect("non-empty").sequence_no;
        let last_seq = collected.last().expect("non-empty").sequence_no;
        let count = collected.len() as u32;
        let raw_inner = TelemetryBatch {
            events: collected,
            ..Default::default()
        }
        .encode_to_vec();
        let compressed = zstd::encode_all(raw_inner.as_slice(), self.cfg.zstd_level)?;
        let crc = crc32c::crc32c(&compressed);

        Ok(Some(DrainedWalBatch {
            first_seq_no: first_seq,
            last_seq_no: last_seq,
            event_count: count,
            max_classification: max_class,
            compressed_events: compressed,
            uncompressed_byte_len: raw_inner.len() as u32,
            crc32c: crc,
        }))
    }

    /// Advances the persisted ack watermark (`wal.cursor`) monotonically and unlinks all segments
    /// whose frames are completely acknowledged (`max_seq_no <= acked_up_to`).
    pub fn commit_ack(&mut self, acked_up_to: u64) -> Result<usize, AgentError> {
        let clamped = acked_up_to.min(self.last_seq_no);
        if clamped <= self.acked_seq_no {
            return Ok(0);
        }

        write_cursor_file(&self.cfg.dir, clamped)?;
        self.acked_seq_no = clamped;

        let mut removed_segments = 0usize;
        while let Some(front) = self.segments.front() {
            if front.max_seq_no <= self.acked_seq_no {
                // If the oldest segment happens to be the currently open tail writer, drop its File handle FIRST
                // so Windows NTFS allows deterministic unlinking!
                if let Some(active) = &self.active_writer {
                    if active.base_seq_no == front.base_seq_no {
                        self.active_writer = None;
                    }
                }
                let seg = self.segments.pop_front().expect("checked front");
                self.total_disk_bytes = self.total_disk_bytes.saturating_sub(seg.byte_len);
                fs::remove_file(&seg.path)?;
                removed_segments += 1;
            } else {
                break;
            }
        }

        Ok(removed_segments)
    }

    /// Explicitly flushes and releases all open OS file handles (critical for Windows temp dir cleanup).
    pub fn close(&mut self) -> Result<(), AgentError> {
        if let Some(writer) = self.active_writer.take() {
            writer.file.sync_data()?;
        }
        Ok(())
    }

    /// Builds a wire `TelemetryBatch` envelope ready for Tonic `StreamTelemetry` transmission.
    pub fn to_proto_batch(
        drained: DrainedWalBatch,
        node_id: &str,
        spiffe_id: &str,
        source_region: &str,
        target_region: &str,
        tenant_id: &str,
    ) -> TelemetryBatch {
        let idempotency_key = format!(
            "{node_id}:{}:{}",
            drained.first_seq_no, drained.last_seq_no
        );
        let batch_id = format!("batch-{node_id}-{}-{}", drained.first_seq_no, drained.last_seq_no);
        TelemetryBatch {
            batch_id,
            node_id: node_id.to_string(),
            spiffe_id: spiffe_id.to_string(),
            source_region: source_region.to_string(),
            target_region: target_region.to_string(),
            tenant_id: tenant_id.to_string(),
            first_seq_no: drained.first_seq_no,
            last_seq_no: drained.last_seq_no,
            event_count: drained.event_count,
            max_classification: drained.max_classification,
            codec: CompressionCodec::Zstd as i32,
            compressed_events: drained.compressed_events,
            events: Vec::new(),
            uncompressed_byte_len: drained.uncompressed_byte_len,
            crc32c: drained.crc32c,
            sent_at_unix_ns: unix_now_ns() as i64,
            idempotency_key,
        }
    }

    fn ensure_writable_segment(
        &mut self,
        next_first_seq: u64,
        incoming_bytes: u64,
    ) -> Result<(), AgentError> {
        let need_roll = match self.segments.back() {
            None => true,
            Some(tail) => {
                tail.byte_len > 0 && (tail.byte_len + incoming_bytes > self.cfg.max_segment_bytes)
            }
        };

        if need_roll {
            if let Some(old) = self.active_writer.take() {
                old.file.sync_data()?;
            }
            let path = segment_path(&self.cfg.dir, next_first_seq);
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .read(true)
                .truncate(true)
                .open(&path)?;

            self.segments.push_back(SegmentMeta {
                base_seq_no: next_first_seq,
                path,
                byte_len: 0,
                max_seq_no: next_first_seq.saturating_sub(1),
                frames: Vec::new(),
            });
            self.active_writer = Some(ActiveWriter {
                base_seq_no: next_first_seq,
                file,
            });
            return Ok(());
        }

        // Reopen existing tail segment for appending if we just booted from recovery
        if self.active_writer.is_none() {
            let tail = self.segments.back().expect("checked non-empty");
            let mut file = OpenOptions::new().write(true).read(true).open(&tail.path)?;
            file.seek(SeekFrom::End(0))?;
            self.active_writer = Some(ActiveWriter {
                base_seq_no: tail.base_seq_no,
                file,
            });
        }
        Ok(())
    }
}

impl Drop for SegmentedWal {
    fn drop(&mut self) {
        self.active_writer = None;
    }
}

fn encode_wal_frame(
    last_seq_no: u64,
    timestamp_ns: u64,
    max_classification: i32,
    event_count: u16,
    compressed_payload: &[u8],
) -> Vec<u8> {
    let class_bits: u8 = match max_classification {
        x if x == DataClassification::SovereignStrict as i32 => 0b10,
        x if x == DataClassification::RestrictedPii as i32 => 0b01,
        _ => 0b00,
    };
    let flags: u8 = WAL_FLAG_ZSTD | (class_bits << 1);
    let payload_len = compressed_payload.len() as u32;

    let mut frame = Vec::with_capacity(WAL_HEADER_LEN + compressed_payload.len());
    frame.extend_from_slice(&WAL_FRAME_MAGIC.to_le_bytes()); // Bytes 0..4
    frame.extend_from_slice(&0u32.to_le_bytes()); // Bytes 4..8 placeholder for CRC32C
    frame.extend_from_slice(&last_seq_no.to_le_bytes()); // Bytes 8..16
    frame.extend_from_slice(&timestamp_ns.to_le_bytes()); // Bytes 16..24
    frame.push(flags); // Byte 24
    frame.push(WAL_FORMAT_VERSION); // Byte 25
    frame.extend_from_slice(&event_count.to_le_bytes()); // Bytes 26..28
    frame.extend_from_slice(&payload_len.to_le_bytes()); // Bytes 28..32
    frame.extend_from_slice(compressed_payload); // Bytes 32..32+N

    let crc = crc32c::crc32c(&frame[8..]);
    frame[4..8].copy_from_slice(&crc.to_le_bytes());
    frame
}

fn recover_single_segment(
    base_seq: u64,
    path: &Path,
    acked_seq_no: u64,
    prev_max_seq: u64,
) -> Result<(SegmentMeta, usize, usize, usize), AgentError> {
    let raw_bytes = fs::read(path)?;
    let total_len = raw_bytes.len();
    let mut offset = 0usize;
    let mut valid_frames = 0usize;
    let mut unacked_events = 0usize;
    let mut truncated_tails = 0usize;
    let mut max_seq = prev_max_seq;
    let mut frames = Vec::new();

    while offset < total_len {
        if total_len - offset < WAL_HEADER_LEN {
            warn!(
                segment = %path.display(),
                valid_offset = offset,
                trailing_bytes = total_len - offset,
                "truncating torn WAL frame header at tail"
            );
            truncate_file_at(path, offset as u64)?;
            truncated_tails += 1;
            break;
        }

        let hdr = &raw_bytes[offset..offset + WAL_HEADER_LEN];
        let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let expected_crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let last_seq = u64::from_le_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]);
        let flags = hdr[24];
        let version = hdr[25];
        let event_count = u16::from_le_bytes([hdr[26], hdr[27]]);
        let payload_len = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]) as usize;

        if magic != WAL_FRAME_MAGIC
            || version != WAL_FORMAT_VERSION
            || (flags & WAL_FLAG_ZSTD) == 0
            || event_count == 0
            || payload_len == 0
            || payload_len > MAX_FRAME_PAYLOAD_BYTES
            || offset + WAL_HEADER_LEN + payload_len > total_len
        {
            warn!(
                segment = %path.display(),
                valid_offset = offset,
                "truncating torn or malformed WAL frame at tail"
            );
            truncate_file_at(path, offset as u64)?;
            truncated_tails += 1;
            break;
        }

        let frame_end = offset + WAL_HEADER_LEN + payload_len;
        let actual_crc = crc32c::crc32c(&raw_bytes[offset + 8..frame_end]);
        if actual_crc != expected_crc {
            warn!(
                segment = %path.display(),
                valid_offset = offset,
                expected_crc = format_args!("0x{expected_crc:08x}"),
                actual_crc = format_args!("0x{actual_crc:08x}"),
                "CRC32C mismatch in WAL frame; truncating corrupted tail"
            );
            truncate_file_at(path, offset as u64)?;
            truncated_tails += 1;
            break;
        }

        let first_seq = last_seq.saturating_sub(event_count as u64) + 1;
        let class_bits = (flags >> 1) & 0b11;
        let max_classification = match class_bits {
            0b10 => DataClassification::SovereignStrict as i32,
            0b01 => DataClassification::RestrictedPii as i32,
            _ => DataClassification::Public as i32,
        };

        frames.push(FrameIndex {
            offset: offset as u64,
            frame_len: (WAL_HEADER_LEN + payload_len) as u64,
            first_seq_no: first_seq,
            last_seq_no: last_seq,
            event_count,
            max_classification,
        });

        valid_frames += 1;
        if last_seq > acked_seq_no {
            let unacked_in_frame = last_seq - acked_seq_no.max(first_seq - 1);
            unacked_events += unacked_in_frame as usize;
        }
        if last_seq > max_seq {
            max_seq = last_seq;
        }
        offset = frame_end;
    }

    let meta = SegmentMeta {
        base_seq_no: base_seq,
        path: path.to_path_buf(),
        byte_len: offset as u64,
        max_seq_no: max_seq,
        frames,
    };
    Ok((meta, valid_frames, unacked_events, truncated_tails))
}

fn read_verified_frame_payload(path: &Path, frame: &FrameIndex) -> Result<Vec<u8>, AgentError> {
    let mut buf = vec![0u8; frame.frame_len as usize];
    {
        let mut f = File::open(path)?;
        f.seek(SeekFrom::Start(frame.offset))?;
        f.read_exact(&mut buf)?;
    }
    let expected_crc = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let actual_crc = crc32c::crc32c(&buf[8..]);
    if actual_crc != expected_crc {
        return Err(AgentError::Wal(format!(
            "disk corruption detected reading {}: CRC32C 0x{actual_crc:08x} != 0x{expected_crc:08x}",
            path.display()
        )));
    }
    Ok(buf[WAL_HEADER_LEN..].to_vec())
}

fn truncate_file_at(path: &Path, valid_len: u64) -> Result<(), AgentError> {
    let f = OpenOptions::new().write(true).open(path)?;
    f.set_len(valid_len)?;
    f.sync_data()?;
    Ok(())
}

fn segment_path(dir: &Path, base_seq: u64) -> PathBuf {
    dir.join(format!("segment_{base_seq:020}.wal"))
}

fn list_sorted_segment_files(dir: &Path) -> Result<Vec<(u64, PathBuf)>, AgentError> {
    let mut out = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(num_part) = s
            .strip_prefix("segment_")
            .and_then(|rest| rest.strip_suffix(".wal"))
        {
            if let Ok(base_seq) = num_part.parse::<u64>() {
                out.push((base_seq, entry.path()));
            }
        }
    }
    out.sort_by_key(|(seq, _)| *seq);
    Ok(out)
}

fn write_cursor_file(dir: &Path, acked_seq: u64) -> Result<(), AgentError> {
    let tmp_path = dir.join("wal.cursor.tmp");
    let dst_path = dir.join("wal.cursor");

    let seq_bytes = acked_seq.to_le_bytes();
    let crc = crc32c::crc32c(&seq_bytes);
    let mut record = [0u8; 12];
    record[0..8].copy_from_slice(&seq_bytes);
    record[8..12].copy_from_slice(&crc.to_le_bytes());

    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(&record)?;
        f.sync_data()?;
    } // Explicit File handle drop BEFORE rename on Windows NTFS
    fs::rename(&tmp_path, &dst_path)?;
    Ok(())
}

fn read_cursor_file(dir: &Path) -> Result<u64, AgentError> {
    let path = dir.join("wal.cursor");
    if !path.exists() {
        return Ok(0);
    }
    let raw = fs::read(&path)?;
    if raw.len() != 12 {
        warn!("corrupted wal.cursor length {}; resetting watermark to 0", raw.len());
        return Ok(0);
    }
    let seq = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let expected_crc = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if crc32c::crc32c(&raw[0..8]) != expected_crc {
        warn!("corrupted wal.cursor CRC32C; resetting watermark to 0");
        return Ok(0);
    }
    Ok(seq)
}

fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}
