//! Response parsing, normalization, attribution checks, and markdown report rendering for
//! [`crate::cloud::CloudSecurityClient`].

use std::collections::BTreeMap;

use url::Url;

use crate::{
    cloud::{CloudScanConfiguration, CloudScanStats},
    error::SecurityError,
    types::{
        FindingFingerprintInput, MAX_EVIDENCE_PER_FINDING, MAX_LOCATIONS_PER_OCCURRENCE,
        SecurityConfidence, SecurityConfidenceLevel, SecurityDisposition,
        SecurityDispositionStatus, SecurityEvidence, SecurityEvidenceKind, SecurityFinding,
        SecurityLocation, SecurityOccurrence, SecurityProducer, SecurityProducerKind,
        SecurityProvenance, SecuritySeverity, SecuritySeverityLevel, SecurityTaxonomy,
        SecurityUpstreamProvenance, SecurityValidation, SecurityValidationStatus,
        create_evidence_id, create_finding_fingerprint, create_finding_id, create_occurrence_id,
        repository_relative_path, sha256_hex,
    },
};

/// Upper bound on raw array items inspected for per-finding cloud location arrays (`CS-37`).
const MAX_RAW_CLOUD_ITEMS_PER_FIELD: usize = 1_024;

/// Attribution classification of a cloud finding summary or detail against a target configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CloudAttribution {
    /// Explicitly carries `configured_scan_id` matching `configuration.id` or `source_id`.
    Matching,
    /// Explicitly carries `configured_scan_id` belonging to a different configuration.
    OtherConfiguration(String),
    /// Missing or empty `configured_scan_id` (must fail closed).
    Missing,
}

pub(crate) fn require_object<'a>(
    value: &'a serde_json::Value,
    context: &str,
) -> Result<&'a serde_json::Map<String, serde_json::Value>, SecurityError> {
    value.as_object().ok_or_else(|| SecurityError::CloudApi {
        status: None,
        message: format!("{context} must be a JSON object"),
    })
}

pub(crate) fn require_non_empty_str(
    value: Option<&serde_json::Value>,
    field: &str,
) -> Result<String, SecurityError> {
    optional_non_empty_str(value).ok_or_else(|| SecurityError::CloudApi {
        status: None,
        message: format!("cloud payload missing required string field `{field}`"),
    })
}

pub(crate) fn optional_non_empty_str(value: Option<&serde_json::Value>) -> Option<String> {
    value
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) fn json_u64(value: Option<&serde_json::Value>) -> u64 {
    value.and_then(serde_json::Value::as_u64).unwrap_or(0)
}

pub(crate) fn normalize_configuration(
    value: &serde_json::Value,
) -> Result<CloudScanConfiguration, SecurityError> {
    let obj = require_object(value, "cloud scan configuration")?;
    let scan_input = obj
        .get("scan_input")
        .ok_or_else(|| SecurityError::CloudApi {
            status: None,
            message: "cloud configuration missing `scan_input`".to_owned(),
        })
        .and_then(|item| require_object(item, "scan_input"))?;

    let id = require_non_empty_str(obj.get("hid").or_else(|| obj.get("id")), "id")?;
    let source_id = optional_non_empty_str(obj.get("id")).filter(|val| val != &id);
    let repository_id = require_non_empty_str(scan_input.get("repo_id"), "repo_id")?;
    let repository_url = require_non_empty_str(scan_input.get("repo_url"), "repo_url")?;
    let environment_id = require_non_empty_str(scan_input.get("environment_id"), "environment_id")?;

    Ok(CloudScanConfiguration {
        id,
        source_id,
        repository_id,
        repository_url,
        environment_id,
        state: optional_non_empty_str(scan_input.get("state")),
        current_step: optional_non_empty_str(obj.get("current_step")),
        scan_type: optional_non_empty_str(scan_input.get("scan_type")),
        remaining_scans: obj
            .get("scans_remaining")
            .or_else(|| obj.get("remaining_scans"))
            .and_then(serde_json::Value::as_u64),
        total_scans: obj.get("total_scans").and_then(serde_json::Value::as_u64),
        created_at: optional_non_empty_str(obj.get("created_at")),
        updated_at: optional_non_empty_str(obj.get("updated_at")),
    })
}

pub(crate) fn check_configuration_attribution(
    item: &serde_json::Value,
    configuration: &CloudScanConfiguration,
) -> CloudAttribution {
    let Some(configured_id) = item
        .as_object()
        .and_then(|obj| optional_non_empty_str(obj.get("configured_scan_id")))
    else {
        return CloudAttribution::Missing;
    };
    if configured_id == configuration.id
        || configuration.source_id.as_deref() == Some(configured_id.as_str())
    {
        CloudAttribution::Matching
    } else {
        CloudAttribution::OtherConfiguration(configured_id)
    }
}

pub(crate) fn is_attributed_to_configuration(
    item: &serde_json::Value,
    configuration: &CloudScanConfiguration,
) -> bool {
    matches!(
        check_configuration_attribution(item, configuration),
        CloudAttribution::Matching
    )
}

pub(crate) fn normalize_cloud_finding(
    raw: &serde_json::Value,
    scan_id: &str,
    configuration: &CloudScanConfiguration,
    imported_at: &str,
) -> Result<SecurityFinding, SecurityError> {
    let obj = require_object(raw, "cloud finding detail")?;
    let cloud_id = require_non_empty_str(obj.get("hid").or_else(|| obj.get("id")), "finding id")?;
    if !is_attributed_to_configuration(raw, configuration) {
        return Err(SecurityError::CloudApi {
            status: None,
            message: format!(
                "cloud finding `{cloud_id}` is missing or has mismatched configured_scan_id attribution"
            ),
        });
    }
    let commit = obj
        .get("commit_analysis")
        .and_then(serde_json::Value::as_object);

    let title = require_non_empty_str(
        commit
            .and_then(|map| map.get("title"))
            .or_else(|| obj.get("title")),
        "finding title",
    )?;
    let rule_id = commit
        .and_then(|map| optional_non_empty_str(map.get("rule_id")))
        .unwrap_or_else(|| {
            let prefix: String = sha256_hex(title.trim().to_ascii_lowercase().as_bytes())
                .chars()
                .take(16)
                .collect();
            format!("codex-security:{prefix}")
        });
    let category = commit
        .and_then(|map| optional_non_empty_str(map.get("category")))
        .unwrap_or_else(|| "codex-security".to_owned());

    let (locations, mut evidence) = extract_cloud_locations_and_evidence(commit, &cloud_id)?;
    let fingerprint = create_finding_fingerprint(FindingFingerprintInput {
        rule_id: &rule_id,
        category: &category,
        anchor: None,
        locations: &locations,
    });
    for (idx, item) in evidence.iter_mut().enumerate() {
        item.id = create_evidence_id(&fingerprint, &item.label, idx);
    }

    let code_ev_ids: Vec<String> = evidence
        .iter()
        .filter(|item| item.kind == SecurityEvidenceKind::Code)
        .map(|item| item.id.clone())
        .collect();
    let val_ev_ids: Vec<String> = evidence
        .iter()
        .filter(|item| item.kind == SecurityEvidenceKind::Validation)
        .map(|item| item.id.clone())
        .collect();

    let severity_level = obj
        .get("criticality")
        .or_else(|| commit.and_then(|map| map.get("criticality")))
        .and_then(serde_json::Value::as_str)
        .and_then(|raw_sev| SecuritySeverityLevel::parse(raw_sev).ok())
        .unwrap_or(SecuritySeverityLevel::Informational);

    let confidence_level = commit
        .and_then(|map| map.get("validation_confidence"))
        .and_then(serde_json::Value::as_f64)
        .map_or_else(
            || {
                if commit
                    .and_then(|map| map.get("validated"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    SecurityConfidenceLevel::High
                } else {
                    SecurityConfidenceLevel::Medium
                }
            },
            |score| {
                if score >= 0.67 {
                    SecurityConfidenceLevel::High
                } else if score >= 0.34 {
                    SecurityConfidenceLevel::Medium
                } else {
                    SecurityConfidenceLevel::Low
                }
            },
        );

    let disposition_status = obj
        .get("status")
        .and_then(serde_json::Value::as_str)
        .map_or(
            SecurityDispositionStatus::Open,
            |raw_status| match raw_status {
                "fixed" => SecurityDispositionStatus::Fixed,
                "false_positive" => SecurityDispositionStatus::FalsePositive,
                "wontfix" => SecurityDispositionStatus::WontFix,
                "duplicate" => SecurityDispositionStatus::AcceptedRisk,
                _ => SecurityDispositionStatus::Open,
            },
        );

    let validated = commit
        .and_then(|map| map.get("validated"))
        .and_then(serde_json::Value::as_bool)
        == Some(true);

    let mut source_ids = BTreeMap::new();
    source_ids.insert("cloudConfigurationId".to_owned(), configuration.id.clone());
    source_ids.insert("cloudFindingId".to_owned(), cloud_id);

    let producer = SecurityProducer {
        kind: SecurityProducerKind::CodexSecurityCloud,
        name: "Codex Security cloud".to_owned(),
        version: None,
        vendor: Some("OpenAI".to_owned()),
        revision: None,
    };

    let summary = commit
        .and_then(|map| optional_non_empty_str(map.get("description")))
        .or_else(|| optional_non_empty_str(obj.get("description")))
        .unwrap_or_else(|| title.clone());
    let remediation = commit
        .and_then(|map| optional_non_empty_str(map.get("proposed_patch")))
        .or_else(|| optional_non_empty_str(obj.get("proposed_patch")));

    Ok(SecurityFinding {
        id: create_finding_id(&fingerprint),
        scan_id: scan_id.to_owned(),
        fingerprint: fingerprint.clone(),
        rule_id,
        anchor: None,
        title,
        summary,
        severity: SecuritySeverity {
            level: severity_level,
            score: None,
            scoring_system: None,
            vector: None,
            rationale: optional_non_empty_str(obj.get("criticality_reason")),
        },
        confidence: SecurityConfidence {
            level: confidence_level,
            rationale: None,
        },
        taxonomy: SecurityTaxonomy {
            category,
            cwe: Vec::new(),
            tags: Vec::new(),
        },
        occurrences: vec![SecurityOccurrence {
            id: create_occurrence_id(&fingerprint, &locations),
            locations,
            evidence_ids: code_ev_ids,
        }],
        evidence,
        remediation,
        validation: SecurityValidation {
            status: if validated {
                SecurityValidationStatus::Validated
            } else {
                SecurityValidationStatus::Unvalidated
            },
            summary: commit.and_then(|map| optional_non_empty_str(map.get("validation_report"))),
            evidence_ids: val_ev_ids,
            validated_at: commit
                .and_then(|map| optional_non_empty_str(map.get("validation_finished_at"))),
        },
        disposition: SecurityDisposition {
            status: disposition_status,
            rationale: optional_non_empty_str(obj.get("resolution_reason")),
            updated_at: optional_non_empty_str(obj.get("updated_at")),
            actor: None,
        },
        provenance: SecurityProvenance {
            producer,
            created_at: optional_non_empty_str(obj.get("created_at"))
                .unwrap_or_else(|| imported_at.to_owned()),
            imported_at: Some(imported_at.to_owned()),
            source_ids,
            vendor_fingerprints: BTreeMap::new(),
            upstream: Some(SecurityUpstreamProvenance {
                repository: Some(configuration.repository_url.clone()),
                revision: commit.and_then(|map| optional_non_empty_str(map.get("commit_hash"))),
                package_version: None,
            }),
            metadata: BTreeMap::new(),
        },
        extensions: BTreeMap::new(),
    })
}

fn extract_cloud_locations_and_evidence(
    commit: Option<&serde_json::Map<String, serde_json::Value>>,
    seed: &str,
) -> Result<(Vec<SecurityLocation>, Vec<SecurityEvidence>), SecurityError> {
    let mut locations = Vec::new();
    let mut evidence = Vec::new();

    if let Some(lines) = commit
        .and_then(|map| map.get("relevant_lines"))
        .and_then(serde_json::Value::as_array)
    {
        if lines.len() > MAX_RAW_CLOUD_ITEMS_PER_FIELD {
            return Err(SecurityError::LimitExceeded(format!(
                "cloud finding relevant_lines count {} exceeds maximum {MAX_RAW_CLOUD_ITEMS_PER_FIELD}",
                lines.len()
            )));
        }
        for (idx, item) in lines.iter().enumerate() {
            let Some(line_obj) = item.as_object() else {
                continue;
            };
            let Some(raw_path) = optional_non_empty_str(line_obj.get("path")) else {
                continue;
            };
            let Some(rel_path) = repository_relative_path(&raw_path) else {
                return Err(SecurityError::PathViolation(format!(
                    "cloud finding path `{raw_path}` escapes repository root"
                )));
            };
            let Some(start_line) = line_obj
                .get("start_line_number")
                .and_then(serde_json::Value::as_u64)
                .and_then(|val| u32::try_from(val).ok())
                .filter(|val| *val >= 1)
            else {
                continue;
            };
            let end_line = line_obj
                .get("end_line_number")
                .and_then(serde_json::Value::as_u64)
                .and_then(|val| u32::try_from(val).ok())
                .filter(|val| *val >= start_line);

            if locations.len() >= MAX_LOCATIONS_PER_OCCURRENCE {
                return Err(SecurityError::LimitExceeded(format!(
                    "cloud finding location count exceeds maximum {MAX_LOCATIONS_PER_OCCURRENCE}"
                )));
            }
            if evidence.len() >= MAX_EVIDENCE_PER_FINDING {
                return Err(SecurityError::LimitExceeded(format!(
                    "cloud finding evidence count exceeds maximum {MAX_EVIDENCE_PER_FINDING}"
                )));
            }

            let loc = SecurityLocation {
                path: rel_path,
                start_line,
                end_line,
                start_column: None,
                end_column: None,
                role: Some("primary".to_owned()),
            };
            locations.push(loc.clone());
            let label = format!("Cloud source evidence {}", idx.saturating_add(1));
            evidence.push(SecurityEvidence {
                id: create_evidence_id(seed, &label, idx),
                kind: SecurityEvidenceKind::Code,
                label,
                explanation: optional_non_empty_str(line_obj.get("comment")).unwrap_or_else(|| {
                    "Source location reported by Codex Security cloud.".to_owned()
                }),
                location: Some(loc),
                excerpt: optional_non_empty_str(line_obj.get("content")),
            });
        }
    }

    if locations.is_empty() {
        if let Some(files) = commit
            .and_then(|map| map.get("files_involved"))
            .and_then(serde_json::Value::as_array)
        {
            if files.len() > MAX_RAW_CLOUD_ITEMS_PER_FIELD {
                return Err(SecurityError::LimitExceeded(format!(
                    "cloud finding files_involved count {} exceeds maximum {MAX_RAW_CLOUD_ITEMS_PER_FIELD}",
                    files.len()
                )));
            }
            for item in files {
                if let Some(raw_path) = item.as_str() {
                    let Some(rel_path) = repository_relative_path(raw_path.trim()) else {
                        return Err(SecurityError::PathViolation(format!(
                            "cloud finding file `{raw_path}` escapes repository root"
                        )));
                    };
                    if locations.len() >= MAX_LOCATIONS_PER_OCCURRENCE {
                        return Err(SecurityError::LimitExceeded(format!(
                            "cloud finding location count exceeds maximum {MAX_LOCATIONS_PER_OCCURRENCE}"
                        )));
                    }
                    locations.push(SecurityLocation {
                        path: rel_path,
                        start_line: 1,
                        end_line: None,
                        start_column: None,
                        end_column: None,
                        role: Some("cloud-file".to_owned()),
                    });
                }
            }
        }
    }

    if locations.is_empty() {
        return Err(SecurityError::CloudApi {
            status: None,
            message: "cloud finding has no usable repository-relative location".to_owned(),
        });
    }

    if let Some(report) = commit.and_then(|map| {
        optional_non_empty_str(map.get("validation_report"))
            .or_else(|| optional_non_empty_str(map.get("fix_check_report")))
    }) {
        if evidence.len() >= MAX_EVIDENCE_PER_FINDING {
            return Err(SecurityError::LimitExceeded(format!(
                "cloud finding evidence count exceeds maximum {MAX_EVIDENCE_PER_FINDING}"
            )));
        }
        let ordinal = evidence.len();
        evidence.push(SecurityEvidence {
            id: create_evidence_id(seed, "Cloud validation", ordinal),
            kind: SecurityEvidenceKind::Validation,
            label: "Cloud validation".to_owned(),
            explanation: report,
            location: None,
            excerpt: None,
        });
    }

    Ok((locations, evidence))
}

pub(crate) fn repository_identity(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/').trim_end_matches(".git");
    if let Some(at_pos) = trimmed.find('@') {
        if let Some(rest) = trimmed.get(at_pos.saturating_add(1)..) {
            if !trimmed.contains("://") {
                if let Some((host, path)) = rest.split_once(':') {
                    return format!(
                        "{}/{}",
                        host.to_ascii_lowercase(),
                        path.trim_start_matches('/').to_ascii_lowercase()
                    );
                }
            }
        }
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        if let Some(host) = parsed.host_str() {
            return format!(
                "{}/{}",
                host.to_ascii_lowercase(),
                parsed.path().trim_start_matches('/').to_ascii_lowercase()
            );
        }
    }
    trimmed.to_ascii_lowercase()
}

pub(crate) fn render_cloud_report(
    configuration: &CloudScanConfiguration,
    stats: &CloudScanStats,
    findings: &[SecurityFinding],
) -> String {
    let mut lines = vec![
        "# Codex Security cloud results".to_owned(),
        String::new(),
        format!("- Configuration: {}", configuration.id),
        format!("- Repository: {}", configuration.repository_url),
        format!(
            "- Current step: {}",
            stats
                .current_step
                .as_deref()
                .or(configuration.current_step.as_deref())
                .unwrap_or("unknown")
        ),
        format!(
            "- Last scanned commit: {}",
            stats.last_scanned_commit.as_deref().unwrap_or("unknown")
        ),
        format!("- Findings imported: {}", findings.len()),
        String::new(),
        "## Findings".to_owned(),
        String::new(),
    ];
    for finding in findings {
        lines.push(format!(
            "- **{}** {} ({})",
            finding.severity.level.as_str(),
            finding.title,
            finding.id
        ));
    }
    lines.push(String::new());
    lines.join("\n")
}
