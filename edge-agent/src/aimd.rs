use std::time::Duration;

use crate::proto::sovereign::v1::{BackpressureLevel, TelemetryAck};

/// Tunable bounds for the Edge Agent's AIMD (Additive Increase / Multiplicative Decrease)
/// flow-control and reconnect backoff state machine.
#[derive(Debug, Clone)]
pub struct AimdConfig {
    pub min_batch_size: usize,
    pub max_batch_size: usize,
    pub initial_batch_size: usize,
    pub additive_increase_step: usize,
    pub min_flush_interval_ms: u64,
    pub max_flush_interval_ms: u64,
    pub initial_flush_interval_ms: u64,
    pub base_reconnect_backoff_ms: u64,
    pub max_reconnect_backoff_ms: u64,
}

impl Default for AimdConfig {
    fn default() -> Self {
        Self {
            min_batch_size: 16,
            max_batch_size: 512,
            initial_batch_size: 64,
            additive_increase_step: 16,
            min_flush_interval_ms: 5,
            max_flush_interval_ms: 1_000,
            initial_flush_interval_ms: 15,
            base_reconnect_backoff_ms: 40,
            max_reconnect_backoff_ms: 2_000,
        }
    }
}

/// AIMD pacing controller reacting dynamically to Gateway `TelemetryAck` congestion signals
/// (`NORMAL`, `ELEVATED`, `CONGESTED`, `SHED`) and transport disconnects.
#[derive(Debug, Clone)]
pub struct AimdController {
    cfg: AimdConfig,
    batch_size: usize,
    flush_interval_ms: u64,
    last_level: BackpressureLevel,
    disconnect_attempts: u32,
    shed_count: u64,
}

impl AimdController {
    pub fn new(cfg: AimdConfig) -> Self {
        let batch_size = cfg
            .initial_batch_size
            .clamp(cfg.min_batch_size, cfg.max_batch_size);
        let flush_interval_ms = cfg
            .initial_flush_interval_ms
            .clamp(cfg.min_flush_interval_ms, cfg.max_flush_interval_ms);
        Self {
            cfg,
            batch_size,
            flush_interval_ms,
            last_level: BackpressureLevel::Normal,
            disconnect_attempts: 0,
            shed_count: 0,
        }
    }

    pub fn batch_size(&self) -> usize {
        self.batch_size
    }

    pub fn flush_interval(&self) -> Duration {
        Duration::from_millis(self.flush_interval_ms)
    }

    pub fn flush_interval_ms(&self) -> u64 {
        self.flush_interval_ms
    }

    pub fn last_level(&self) -> BackpressureLevel {
        self.last_level
    }

    pub fn shed_count(&self) -> u64 {
        self.shed_count
    }

    /// Adjusts batch size and flush interval based on a Gateway `TelemetryAck`.
    pub fn on_ack(&mut self, ack: &TelemetryAck) {
        self.disconnect_attempts = 0;
        let level = BackpressureLevel::try_from(ack.backpressure)
            .unwrap_or(BackpressureLevel::Normal);
        self.last_level = level;

        let gw_batch = ack.recommended_batch_size as usize;
        let gw_flush = ack.recommended_flush_interval_ms as u64;

        match level {
            BackpressureLevel::Unspecified | BackpressureLevel::Normal => {
                // Additive Increase
                let mut next = (self.batch_size + self.cfg.additive_increase_step)
                    .min(self.cfg.max_batch_size);
                if gw_batch > 0 {
                    next = next.min(gw_batch).max(self.cfg.min_batch_size);
                }
                self.batch_size = next;
                self.flush_interval_ms = self
                    .flush_interval_ms
                    .saturating_sub(5)
                    .max(self.cfg.min_flush_interval_ms);
            }
            BackpressureLevel::Elevated => {
                // Mild multiplicative reduction (0.75x)
                let mut next = ((self.batch_size * 3) / 4).max(self.cfg.min_batch_size);
                if gw_batch > 0 {
                    next = next.min(gw_batch).max(self.cfg.min_batch_size);
                }
                self.batch_size = next;
                self.flush_interval_ms = (self.flush_interval_ms + 20)
                    .max(gw_flush)
                    .clamp(self.cfg.min_flush_interval_ms, self.cfg.max_flush_interval_ms);
            }
            BackpressureLevel::Congested => {
                // Multiplicative Decrease (0.5x)
                let mut next = (self.batch_size / 2).max(self.cfg.min_batch_size);
                if gw_batch > 0 {
                    next = next.min(gw_batch).max(self.cfg.min_batch_size);
                }
                self.batch_size = next;
                self.flush_interval_ms = (self.flush_interval_ms.saturating_mul(2))
                    .max(gw_flush)
                    .clamp(self.cfg.min_flush_interval_ms, self.cfg.max_flush_interval_ms);
            }
            BackpressureLevel::Shed => {
                // Hard drop to minimum batch floor + backoff holdoff while preserving WAL frames
                self.shed_count += 1;
                self.batch_size = self.cfg.min_batch_size;
                self.flush_interval_ms = gw_flush
                    .max(250)
                    .clamp(self.cfg.min_flush_interval_ms, self.cfg.max_flush_interval_ms);
            }
        }
    }

    /// Multiplicatively decreases window size and computes jittered exponential reconnect backoff.
    pub fn on_disconnect(&mut self, jitter_seed: u64) -> Duration {
        self.batch_size = (self.batch_size / 2).max(self.cfg.min_batch_size);
        let shift = self.disconnect_attempts.min(8);
        self.disconnect_attempts = self.disconnect_attempts.saturating_add(1);

        let exp_ms = self
            .cfg
            .base_reconnect_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(self.cfg.max_reconnect_backoff_ms);

        // Deterministic +/- 20% jitter from seed so fleet reconnects avoid thundering herds
        let jitter_pct = (jitter_seed % 41) as i64 - 20; // -20..=+20%
        let adjusted = ((exp_ms as i64) * (100 + jitter_pct) / 100).max(10) as u64;
        Duration::from_millis(adjusted.min(self.cfg.max_reconnect_backoff_ms))
    }
}
