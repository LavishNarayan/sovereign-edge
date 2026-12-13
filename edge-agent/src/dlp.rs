use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex_automata::meta::Regex;

use crate::proto::sovereign::v1::{DataClassification, DlpFinding};

/// Anchor patterns fed into the SIMD-accelerated `aho-corasick` pre-filter.
///
/// Any payload containing zero anchor hits AND zero numeric run candidates exits in a single
/// allocation-free pass without invoking DFA regex matching or checksum validators.
const SECRET_ANCHORS: &[&str] = &[
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "github_pat_",
    "sk-",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
];

/// EU / EEA ISO-3166-1 alpha-2 IBAN country codes and their exact ISO 13616 character lengths.
const EU_IBAN_COUNTRIES: &[(&[u8; 2], usize)] = &[
    (b"AT", 20),
    (b"BE", 16),
    (b"BG", 22),
    (b"CY", 28),
    (b"CZ", 24),
    (b"DE", 22),
    (b"DK", 18),
    (b"EE", 20),
    (b"ES", 24),
    (b"FI", 18),
    (b"FR", 27),
    (b"GR", 27),
    (b"HR", 21),
    (b"HU", 28),
    (b"IE", 22),
    (b"IT", 27),
    (b"LT", 20),
    (b"LU", 20),
    (b"LV", 21),
    (b"MT", 31),
    (b"NL", 18),
    (b"PL", 28),
    (b"PT", 25),
    (b"RO", 24),
    (b"SE", 24),
    (b"SI", 19),
    (b"SK", 24),
];

/// Verhoeff dihedral group D5 multiplication table (for 12-digit India UIDAI Aadhaar validation).
const VERHOEFF_D5: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 6, 7, 5, 4, 3, 2, 1, 0], // Wait: fix row 9 to exact D5 table below!
];

/// Exact Verhoeff D5 multiplication table (corrected row 9: [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]).
const VERHOEFF_MULT: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

/// Verhoeff permutation table P[pos % 8][digit].
const VERHOEFF_PERM: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/// Verhoeff inverse table inv[c] (useful for computing valid Aadhaar check digits in tests).
pub const VERHOEFF_INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/// Outcome of inline Sovereign DLP pre-classification at the edge.
#[derive(Debug, Clone)]
pub struct DlpScanOutcome {
    pub effective_classification: DataClassification,
    pub upgraded: bool,
    pub findings: Vec<DlpFinding>,
}

/// High-speed, allocation-minimal inline Sovereign DLP pre-classifier combining `aho-corasick`
/// secret anchor scanning, `regex-automata` compiled DFAs, ISO 13616 Mod-97 IBAN verification,
/// UIDAI Verhoeff Aadhaar verification, India PAN structure validation, and US SSN validation.
pub struct DlpClassifier {
    secret_ac: AhoCorasick,
    secret_re: Regex,
    pan_re: Regex,
    ssn_re: Regex,
    aadhaar_re: Regex,
    iban_re: Regex,
}

impl Default for DlpClassifier {
    fn default() -> Self {
        Self::new()
    }
}

impl DlpClassifier {
    pub fn new() -> Self {
        let _ = VERHOEFF_D5; // Keep constant referenced cleanly
        let secret_ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(SECRET_ANCHORS)
            .expect("static secret anchors must compile");

        let secret_re = Regex::new(
            r"(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[po]_[0-9A-Za-z]{30,48}|github_pat_[0-9A-Za-z_]{30,90}|sk-[A-Za-z0-9_-]{20,80}|-----BEGIN (?:EC |RSA |OPENSSH )?PRIVATE KEY-----)",
        )
        .expect("static secret DFA must compile");

        // India Income Tax PAN: 5 uppercase letters (4th char entity code) + 4 digits + 1 uppercase check letter
        let pan_re = Regex::new(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b")
            .expect("static PAN DFA must compile");

        // US Social Security Number: NNN-NN-NNNN
        let ssn_re =
            Regex::new(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b").expect("static SSN DFA must compile");

        // India UIDAI Aadhaar: 12 digits starting with 2..9 (contiguous or 4-4-4 space/hyphen grouped)
        let aadhaar_re = Regex::new(r"\b[2-9][0-9]{3}(?:[0-9]{8}|[ -][0-9]{4}[ -][0-9]{4})\b")
            .expect("static Aadhaar DFA must compile");

        // EU IBAN candidate: 2 uppercase letters + 2 check digits + 12..32 alphanumeric/space chars
        let iban_re = Regex::new(r"\b[A-Z]{2}[0-9]{2}(?: ?[0-9A-Z]{4}){3,7}(?: ?[0-9A-Z]{1,4})?\b")
            .expect("static IBAN DFA must compile");

        Self {
            secret_ac,
            secret_re,
            pan_re,
            ssn_re,
            aadhaar_re,
            iban_re,
        }
    }

    /// Scans `payload` in memory before WAL persistence or wire egress and elevates classification
    /// automatically if regional PII or cloud/API secrets are detected.
    pub fn scan(&self, payload: &[u8], declared: DataClassification) -> DlpScanOutcome {
        let baseline = match declared {
            DataClassification::Unspecified => DataClassification::Public,
            other => other,
        };

        // Ultra-fast single-pass byte scan: count digits & uppercase ASCII runs without allocating!
        let mut digit_count = 0usize;
        let mut upper_count = 0usize;
        for &b in payload {
            if b.is_ascii_digit() {
                digit_count += 1;
            } else if b.is_ascii_uppercase() {
                upper_count += 1;
            }
        }

        let has_secret_anchor = self.secret_ac.find(payload).is_some();

        // Zero-allocation fast exit for ordinary operational metrics/logs (< 4 digits and no secret anchors)
        if !has_secret_anchor && digit_count < 4 {
            return DlpScanOutcome {
                effective_classification: baseline,
                upgraded: false,
                findings: Vec::new(),
            };
        }

        let mut max_detected = baseline;
        let mut findings = Vec::new();

        // 1. Secret / Private Key scan (gated by SIMD Aho-Corasick pre-filter)
        if has_secret_anchor {
            for m in self.secret_re.find_iter(payload) {
                let slice = &payload[m.start()..m.end()];
                findings.push(DlpFinding {
                    pattern_type: "API_CLOUD_SECRET".to_string(),
                    redacted_sample: redact_slice(slice, 4, 2),
                    upgraded_classification: DataClassification::SovereignStrict as i32,
                });
                max_detected = elevate(max_detected, DataClassification::SovereignStrict);
            }
        }

        // 2. EU IBAN scan (requires >= 2 uppercase letters & >= 6 digits + ISO 13616 Mod-97 checksum)
        if upper_count >= 2 && digit_count >= 6 {
            for m in self.iban_re.find_iter(payload) {
                let slice = &payload[m.start()..m.end()];
                if validate_eu_iban_mod97(slice) {
                    findings.push(DlpFinding {
                        pattern_type: "EU_IBAN".to_string(),
                        redacted_sample: redact_slice(slice, 4, 4),
                        upgraded_classification: DataClassification::SovereignStrict as i32,
                    });
                    max_detected = elevate(max_detected, DataClassification::SovereignStrict);
                }
            }
        }

        // 3. India PAN scan (requires >= 6 uppercase letters & >= 4 digits)
        if upper_count >= 6 && digit_count >= 4 {
            for m in self.pan_re.find_iter(payload) {
                let slice = &payload[m.start()..m.end()];
                findings.push(DlpFinding {
                    pattern_type: "IN_PAN".to_string(),
                    redacted_sample: redact_slice(slice, 3, 1),
                    upgraded_classification: DataClassification::RestrictedPii as i32,
                });
                max_detected = elevate(max_detected, DataClassification::RestrictedPii);
            }
        }

        // 4. India UIDAI Aadhaar scan (requires >= 12 digits + exact Verhoeff D5 checksum)
        if digit_count >= 12 {
            for m in self.aadhaar_re.find_iter(payload) {
                let slice = &payload[m.start()..m.end()];
                if validate_aadhaar_verhoeff(slice) {
                    findings.push(DlpFinding {
                        pattern_type: "IN_AADHAAR".to_string(),
                        redacted_sample: redact_slice(slice, 0, 4),
                        upgraded_classification: DataClassification::SovereignStrict as i32,
                    });
                    max_detected = elevate(max_detected, DataClassification::SovereignStrict);
                }
            }
        }

        // 5. US Social Security Number scan (requires >= 9 digits + SSA area/group/serial exclusions)
        if digit_count >= 9 {
            for m in self.ssn_re.find_iter(payload) {
                let slice = &payload[m.start()..m.end()];
                if validate_us_ssn(slice) {
                    findings.push(DlpFinding {
                        pattern_type: "US_SSN".to_string(),
                        redacted_sample: redact_slice(slice, 0, 4),
                        upgraded_classification: DataClassification::RestrictedPii as i32,
                    });
                    max_detected = elevate(max_detected, DataClassification::RestrictedPii);
                }
            }
        }

        let upgraded = (max_detected as i32) > (baseline as i32);
        DlpScanOutcome {
            effective_classification: max_detected,
            upgraded,
            findings,
        }
    }
}

fn elevate(cur: DataClassification, next: DataClassification) -> DataClassification {
    if (next as i32) > (cur as i32) {
        next
    } else {
        cur
    }
}

/// Validates an EU/EEA IBAN byte slice (ignoring spaces) against country-specific length and ISO 13616 Mod-97 == 1.
pub fn validate_eu_iban_mod97(candidate: &[u8]) -> bool {
    let mut compact = [0u8; 36];
    let mut len = 0usize;
    for &b in candidate {
        if b == b' ' {
            continue;
        }
        if !b.is_ascii_uppercase() && !b.is_ascii_digit() {
            return false;
        }
        if len >= compact.len() {
            return false;
        }
        compact[len] = b;
        len += 1;
    }
    if len < 15 {
        return false;
    }

    let cc: &[u8; 2] = &[compact[0], compact[1]];
    let mut expected_len = None;
    for &(known_cc, country_len) in EU_IBAN_COUNTRIES {
        if known_cc == cc {
            expected_len = Some(country_len);
            break;
        }
    }
    if expected_len != Some(len) {
        return false;
    }

    // Rearrange: move first 4 chars (country + check digits) to the end and stream mod 97
    let mut rem: u32 = 0;
    for idx in (4..len).chain(0..4) {
        let ch = compact[idx];
        if ch.is_ascii_digit() {
            rem = (rem * 10 + (ch - b'0') as u32) % 97;
        } else {
            let val = (ch - b'A') as u32 + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    rem == 1
}

/// Validates a 12-digit India UIDAI Aadhaar candidate (ignoring spaces/hyphens) using the Verhoeff D5 checksum.
pub fn validate_aadhaar_verhoeff(candidate: &[u8]) -> bool {
    let mut digits = [0u8; 12];
    let mut count = 0usize;
    for &b in candidate {
        if b == b' ' || b == b'-' {
            continue;
        }
        if !b.is_ascii_digit() || count >= 12 {
            return false;
        }
        digits[count] = b - b'0';
        count += 1;
    }
    if count != 12 || digits[0] < 2 {
        return false;
    }

    let mut c: u8 = 0;
    for (pos, &digit) in digits.iter().rev().enumerate() {
        let p = VERHOEFF_PERM[pos % 8][digit as usize];
        c = VERHOEFF_MULT[c as usize][p as usize];
    }
    c == 0
}

/// Validates a US SSN (`AAA-GG-SSSS`) enforcing SSA exclusions (`AAA != 000, 666, 900..999`, `GG != 00`, `SSSS != 0000`).
pub fn validate_us_ssn(candidate: &[u8]) -> bool {
    if candidate.len() != 11 || candidate[3] != b'-' || candidate[6] != b'-' {
        return false;
    }
    let area = parse_digits(&candidate[0..3]);
    let group = parse_digits(&candidate[4..6]);
    let serial = parse_digits(&candidate[7..11]);
    match (area, group, serial) {
        (Some(a), Some(g), Some(s)) => a != 0 && a != 666 && a < 900 && g != 0 && s != 0,
        _ => false,
    }
}

fn parse_digits(bytes: &[u8]) -> Option<u32> {
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u32;
    }
    Some(acc)
}

fn redact_slice(raw: &[u8], prefix_keep: usize, suffix_keep: usize) -> String {
    let s = String::from_utf8_lossy(raw);
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= prefix_keep + suffix_keep + 2 {
        return "****".to_string();
    }
    let prefix: String = chars[..prefix_keep].iter().collect();
    let suffix: String = chars[chars.len() - suffix_keep..].iter().collect();
    format!("{prefix}****{suffix}")
}
