//! Raw SARIF 2.1.0 deserialization schema and path/severity normalization helpers for
//! [`crate::sarif::SarifCodec`].

use std::{collections::BTreeMap, path::Path};

use oms_platform_fs_safe::WorkspaceBoundary;
use serde::Deserialize;
use url::Url;

use crate::{
    error::SecurityError,
    types::{
        MAX_LOCATIONS_PER_OCCURRENCE, SecurityLocation, SecuritySeverityLevel,
        canonical_security_json, repository_relative_path, sha256_hex,
    },
};

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifLog {
    pub(crate) version: Option<String>,
    pub(crate) runs: Option<Vec<RawSarifRun>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifRun {
    pub(crate) tool: Option<RawSarifTool>,
    pub(crate) results: Option<Vec<RawSarifResult>>,
    #[serde(default, rename = "originalUriBaseIds")]
    pub(crate) original_uri_base_ids: BTreeMap<String, RawSarifUriBase>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifTool {
    pub(crate) driver: Option<RawSarifDriver>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifDriver {
    pub(crate) name: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) rules: Option<Vec<RawSarifRule>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifRule {
    pub(crate) id: Option<String>,
    pub(crate) name: Option<String>,
    #[serde(rename = "shortDescription")]
    pub(crate) short_description: Option<RawSarifMessage>,
    #[serde(default)]
    pub(crate) properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifResult {
    #[serde(rename = "ruleId")]
    pub(crate) rule_id: Option<String>,
    pub(crate) level: Option<String>,
    pub(crate) message: Option<RawSarifMessage>,
    pub(crate) locations: Option<Vec<RawSarifLocationWrapper>>,
    #[serde(default)]
    pub(crate) fingerprints: BTreeMap<String, String>,
    #[serde(default, rename = "partialFingerprints")]
    pub(crate) partial_fingerprints: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifMessage {
    pub(crate) text: Option<String>,
    pub(crate) markdown: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifLocationWrapper {
    #[serde(rename = "physicalLocation")]
    pub(crate) physical_location: Option<RawSarifPhysicalLocation>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub(crate) artifact_location: Option<RawSarifArtifactLocation>,
    pub(crate) region: Option<RawSarifRegion>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifArtifactLocation {
    pub(crate) uri: Option<String>,
    #[serde(rename = "uriBaseId")]
    pub(crate) uri_base_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifRegion {
    #[serde(rename = "startLine")]
    pub(crate) start_line: Option<u32>,
    #[serde(rename = "endLine")]
    pub(crate) end_line: Option<u32>,
    #[serde(rename = "startColumn")]
    pub(crate) start_column: Option<u32>,
    #[serde(rename = "endColumn")]
    pub(crate) end_column: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawSarifUriBase {
    pub(crate) uri: Option<String>,
}

pub(crate) const fn sarif_level(level: SecuritySeverityLevel) -> &'static str {
    match level {
        SecuritySeverityLevel::Critical | SecuritySeverityLevel::High => "error",
        SecuritySeverityLevel::Medium => "warning",
        SecuritySeverityLevel::Low => "note",
        SecuritySeverityLevel::Informational => "none",
    }
}

pub(crate) fn parse_security_severity_score(
    props: &BTreeMap<String, serde_json::Value>,
) -> Option<f64> {
    let val = props.get("security-severity")?;
    let score = match val {
        serde_json::Value::Number(num) => num.as_f64()?,
        serde_json::Value::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    score.is_finite().then_some(score)
}

pub(crate) fn severity_from_sarif(
    result: &RawSarifResult,
    score: Option<f64>,
) -> SecuritySeverityLevel {
    if let Some(num) = score {
        if num >= 9.0 {
            return SecuritySeverityLevel::Critical;
        }
        if num >= 7.0 {
            return SecuritySeverityLevel::High;
        }
        if num >= 4.0 {
            return SecuritySeverityLevel::Medium;
        }
        if num > 0.0 {
            return SecuritySeverityLevel::Low;
        }
    }
    match result.level.as_deref() {
        Some("error") => SecuritySeverityLevel::High,
        Some("warning") => SecuritySeverityLevel::Medium,
        Some("note") => SecuritySeverityLevel::Low,
        _ => SecuritySeverityLevel::Informational,
    }
}

pub(crate) fn extract_rule_tags(rule: Option<&RawSarifRule>) -> Vec<String> {
    let Some(items) = rule
        .and_then(|item| item.properties.get("tags"))
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

pub(crate) fn is_cwe_tag(tag: &str) -> bool {
    let upper = tag.to_ascii_uppercase();
    upper.strip_prefix("CWE-").is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

pub(crate) fn semantic_result_anchor(
    rule_id: &str,
    category: &str,
    message: &str,
    locations: &[SecurityLocation],
) -> String {
    let payload = serde_json::json!({
        "ruleId": rule_id,
        "category": category,
        "message": message,
        "locations": locations,
    });
    format!(
        "sarif-result/v1:sha256:{}",
        sha256_hex(canonical_security_json(&payload).as_bytes())
    )
}

pub(crate) fn normalize_sarif_locations(
    result: &RawSarifResult,
    run: &RawSarifRun,
    boundary: &WorkspaceBoundary,
    canonical_root: &Path,
) -> Result<Vec<SecurityLocation>, SecurityError> {
    let mut locations = Vec::new();
    for wrapper in result.locations.as_deref().unwrap_or(&[]) {
        let Some(physical) = wrapper.physical_location.as_ref() else {
            continue;
        };
        let Some(artifact) = physical.artifact_location.as_ref() else {
            continue;
        };
        let Some(region) = physical.region.as_ref() else {
            continue;
        };
        let Some(start_line) = region.start_line.filter(|line| *line >= 1) else {
            continue;
        };
        if locations.len() >= MAX_LOCATIONS_PER_OCCURRENCE {
            return Err(SecurityError::LimitExceeded(format!(
                "SARIF result location count exceeds maximum {MAX_LOCATIONS_PER_OCCURRENCE}"
            )));
        }
        let resolved_rel = resolve_sarif_artifact_path(artifact, run, boundary, canonical_root)?;
        locations.push(SecurityLocation {
            path: resolved_rel,
            start_line,
            end_line: region.end_line,
            start_column: region.start_column,
            end_column: region.end_column,
            role: Some("primary".to_owned()),
        });
    }
    if locations.is_empty() {
        locations.push(SecurityLocation {
            path: "unknown".to_owned(),
            start_line: 1,
            end_line: None,
            start_column: None,
            end_column: None,
            role: Some("unknown".to_owned()),
        });
    }
    Ok(locations)
}

fn resolve_sarif_artifact_path(
    artifact: &RawSarifArtifactLocation,
    run: &RawSarifRun,
    boundary: &WorkspaceBoundary,
    canonical_root: &Path,
) -> Result<String, SecurityError> {
    let Some(raw_uri) = artifact.uri.as_deref().filter(|val| !val.trim().is_empty()) else {
        return Err(SecurityError::Sarif(
            "SARIF artifact location is missing its `uri`".to_owned(),
        ));
    };
    if raw_uri.bytes().any(|byte| byte == 0) {
        return Err(SecurityError::PathViolation(
            "SARIF artifact URI contains a NUL byte".to_owned(),
        ));
    }

    let root_url = Url::from_directory_path(canonical_root).map_err(|()| {
        SecurityError::PathViolation(format!(
            "repository root `{}` cannot be represented as a file URL",
            canonical_root.display()
        ))
    })?;

    let base_url = match artifact.uri_base_id.as_deref() {
        None => root_url.clone(),
        Some(base_id) => {
            if let Some(declared) = run
                .original_uri_base_ids
                .get(base_id)
                .and_then(|entry| entry.uri.as_deref())
            {
                root_url.join(declared).map_err(|err| {
                    SecurityError::Sarif(format!("invalid SARIF uriBaseId `{base_id}`: {err}"))
                })?
            } else if base_id == "%SRCROOT%" {
                root_url.clone()
            } else {
                return Err(SecurityError::Sarif(format!(
                    "SARIF artifact uses unknown uriBaseId `{base_id}`"
                )));
            }
        }
    };

    let candidate_path = if raw_uri.contains("://") {
        let parsed = Url::parse(raw_uri).map_err(|err| {
            SecurityError::Sarif(format!("invalid SARIF artifact URI `{raw_uri}`: {err}"))
        })?;
        if parsed.scheme() != "file" {
            return Err(SecurityError::PathViolation(format!(
                "SARIF artifact URI `{raw_uri}` must resolve to a local repository file"
            )));
        }
        parsed.to_file_path().map_err(|()| {
            SecurityError::PathViolation(format!(
                "SARIF artifact URI `{raw_uri}` cannot be mapped to a local path"
            ))
        })?
    } else if artifact.uri_base_id.is_some() {
        let slashed = raw_uri.replace('\\', "/");
        if slashed.split('/').any(|seg| seg == "..") {
            return Err(SecurityError::PathViolation(format!(
                "SARIF artifact URI `{raw_uri}` attempts parent traversal"
            )));
        }
        let resolved_url = base_url.join(&slashed).map_err(|err| {
            SecurityError::Sarif(format!("invalid SARIF artifact URI `{raw_uri}`: {err}"))
        })?;
        if resolved_url.scheme() != "file" {
            return Err(SecurityError::PathViolation(format!(
                "SARIF artifact URI `{raw_uri}` resolved to non-file scheme"
            )));
        }
        resolved_url.to_file_path().map_err(|()| {
            SecurityError::PathViolation(format!(
                "SARIF artifact URI `{raw_uri}` cannot be mapped to a local path"
            ))
        })?
    } else {
        let Some(rel) = repository_relative_path(raw_uri) else {
            return Err(SecurityError::PathViolation(format!(
                "SARIF artifact URI `{raw_uri}` escapes repository root"
            )));
        };
        canonical_root.join(rel)
    };

    let contained = boundary.resolve(&candidate_path)?;
    let rel_str = contained.relative.to_string_lossy().replace('\\', "/");
    repository_relative_path(&rel_str).ok_or_else(|| {
        SecurityError::PathViolation(format!(
            "SARIF artifact `{raw_uri}` resolved outside repository"
        ))
    })
}

pub(crate) fn format_srcroot_file_uri(repository_root: &str) -> String {
    if let Ok(url) = Url::from_directory_path(Path::new(repository_root)) {
        return url.to_string();
    }
    let normalized = repository_root.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.starts_with('/') {
        format!("file://{trimmed}/")
    } else {
        format!("file:///{trimmed}/")
    }
}
