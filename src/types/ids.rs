//! Deterministic SHA-256 fingerprint, canonical JSON, identifier validation, repository-relative
//! path normalization, and UTC timestamp formatting helpers for `oms-tool-security`.

use sha2::{Digest, Sha256};

use crate::{error::SecurityError, types::SecurityLocation};

/// Input parameters for computing a deterministic finding fingerprint.
#[derive(Debug, Clone, Copy)]
pub struct FindingFingerprintInput<'a> {
    pub rule_id: &'a str,
    pub category: &'a str,
    pub anchor: Option<&'a str>,
    pub locations: &'a [SecurityLocation],
}

/// Compute lowercase hex SHA-256 over arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn sha256_prefix(bytes: &[u8], prefix_chars: usize) -> String {
    sha256_hex(bytes).chars().take(prefix_chars).collect()
}

/// Recursively sort JSON object keys for deterministic SHA-256 hashing across platforms.
pub fn canonical_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonical_json_value).collect())
        }
        serde_json::Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                if let Some(item) = map.get(key) {
                    sorted.insert(key.clone(), canonical_json_value(item));
                }
            }
            serde_json::Value::Object(sorted)
        }
        other => other.clone(),
    }
}

/// Serialize a JSON value deterministically with sorted keys.
pub fn canonical_security_json(value: &serde_json::Value) -> String {
    let normalized = canonical_json_value(value);
    serde_json::to_string(&normalized).unwrap_or_default()
}

/// Normalize a repository-relative location path (`/` separators, no leading `./`), returning
/// `None` if empty, containing NUL, absolute, Windows-drive-prefixed, or containing `..`.
pub fn repository_relative_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.bytes().any(|byte| byte == 0) {
        return None;
    }
    let replaced = raw.replace('\\', "/");
    let stripped = replaced.strip_prefix("./").unwrap_or(&replaced);
    if stripped.is_empty() || stripped.starts_with('/') {
        return None;
    }
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return None;
    }

    let mut clean_segments: Vec<&str> = Vec::new();
    for segment in stripped.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        clean_segments.push(segment);
    }
    if clean_segments.is_empty() {
        return None;
    }
    Some(clean_segments.join("/"))
}

fn normalized_locations(locations: &[SecurityLocation]) -> Vec<SecurityLocation> {
    let mut normalized: Vec<SecurityLocation> = locations
        .iter()
        .map(|loc| SecurityLocation {
            path: loc
                .path
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_owned(),
            start_line: loc.start_line,
            end_line: loc.end_line,
            start_column: loc.start_column,
            end_column: loc.end_column,
            role: loc.role.clone(),
        })
        .collect();
    normalized.sort();
    normalized
}

/// Compute canonical deterministic SHA-256 fingerprint for a finding.
pub fn create_finding_fingerprint(input: FindingFingerprintInput<'_>) -> String {
    let locs = normalized_locations(input.locations);
    let anchor_norm = input
        .anchor
        .map(|val| val.trim().to_ascii_lowercase())
        .filter(|val| !val.is_empty());
    let payload = serde_json::json!({
        "ruleId": input.rule_id.trim().to_ascii_lowercase(),
        "category": input.category.trim().to_ascii_lowercase(),
        "anchor": anchor_norm,
        "locations": locs,
    });
    let digest = sha256_hex(canonical_security_json(&payload).as_bytes());
    format!("oms-security/v1:sha256:{digest}")
}

/// Compute deterministic finding identifier (`secf_<24 hex chars>`).
pub fn create_finding_id(fingerprint: &str) -> String {
    format!("secf_{}", sha256_prefix(fingerprint.as_bytes(), 24))
}

/// Compute deterministic occurrence identifier (`seco_<24 hex chars>`).
pub fn create_occurrence_id(fingerprint: &str, locations: &[SecurityLocation]) -> String {
    let payload = serde_json::json!({
        "fingerprint": fingerprint,
        "locations": normalized_locations(locations),
    });
    format!(
        "seco_{}",
        sha256_prefix(canonical_security_json(&payload).as_bytes(), 24)
    )
}

/// Compute deterministic evidence identifier (`sece_<24 hex chars>`).
pub fn create_evidence_id(fingerprint: &str, label: &str, ordinal: usize) -> String {
    let payload = serde_json::json!({
        "fingerprint": fingerprint,
        "label": label,
        "ordinal": ordinal,
    });
    format!(
        "sece_{}",
        sha256_prefix(canonical_security_json(&payload).as_bytes(), 24)
    )
}

/// Compute deterministic scan plan identifier (`secplan_<24 hex chars>`).
pub fn create_plan_id(fingerprint: &str) -> String {
    format!("secplan_{}", sha256_prefix(fingerprint.as_bytes(), 24))
}

/// Compute deterministic scan identifier (`secscan_<24 hex chars>`) from a unique seed.
pub fn create_scan_id(seed: &str) -> String {
    format!("secscan_{}", sha256_prefix(seed.as_bytes(), 24))
}

/// Compute deterministic operation identifier (`secop_<24 hex chars>`) from a unique seed.
pub fn create_operation_id(seed: &str) -> String {
    format!("secop_{}", sha256_prefix(seed.as_bytes(), 24))
}

/// Encode a canonical project key from `repository_root`.
pub fn encode_project_key(repository_root: &str) -> String {
    let normalized = repository_root.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    let mut readable = String::new();
    let mut prev_dash = true;
    for ch in trimmed.trim_start_matches('/').chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            readable.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            readable.push('-');
            prev_dash = true;
        }
    }
    let clean = readable.trim_matches('-');
    let suffix: String = if clean.len() > 64 {
        clean
            .chars()
            .rev()
            .take(64)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    } else if clean.is_empty() {
        "project".to_owned()
    } else {
        clean.to_owned()
    };
    let hash = sha256_prefix(trimmed.as_bytes(), 12);
    format!("{suffix}-{hash}")
}

/// Validate a canonical identifier (`secscan_...`, `secplan_...`, `secf_...`, `secop_...`).
pub fn validate_prefixed_id(value: &str, prefix: &str) -> Result<(), SecurityError> {
    let Some(rest) = value.strip_prefix(prefix) else {
        return Err(SecurityError::InvalidArgument(format!(
            "identifier `{value}` must start with `{prefix}`"
        )));
    };
    if rest.is_empty()
        || rest.len() > 128
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(SecurityError::InvalidArgument(format!(
            "identifier `{value}` contains invalid characters or length"
        )));
    }
    Ok(())
}

/// Format Unix epoch milliseconds into an RFC 3339 / ISO-8601 UTC string (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_utc_iso8601(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1_000;
    let millis = unix_ms % 1_000;
    let days_since_epoch = total_secs / 86_400;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z_days = i128::from(days_since_epoch) + 719_468;
    let era = z_days.div_euclid(146_097);
    let day_of_era = z_days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let raw_year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { raw_year + 1 } else { raw_year };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}
