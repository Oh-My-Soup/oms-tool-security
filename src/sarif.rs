//! Bounded SARIF 2.1.0 codec (`SarifCodec::{import_sarif_2_1, export_sarif_2_1}`) with strict
//! repository path confinement on import and mandatory `oms-redaction-kernel` secret scrubbing on
//! export (`CS-37`, `CS-48`, `CS-55`).

mod model;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use oms_platform_fs_safe::WorkspaceBoundary;

use self::model::{
    RawSarifLog, RawSarifRule, extract_rule_tags, format_srcroot_file_uri, is_cwe_tag,
    normalize_sarif_locations, parse_security_severity_score, sarif_level, semantic_result_anchor,
    severity_from_sarif,
};
use crate::{
    error::SecurityError,
    redaction::SecretScrubber,
    types::{
        DEFAULT_MAX_FINDINGS_PER_SCAN, DEFAULT_MAX_SARIF_JSON_BYTES, FindingFingerprintInput,
        HARD_MAX_FINDINGS_PER_SCAN, HARD_MAX_SARIF_JSON_BYTES, SecurityConfidence,
        SecurityConfidenceLevel, SecurityCoverage, SecurityCoverageCompleteness,
        SecurityCoverageDeferred, SecurityDisposition, SecurityDispositionStatus, SecurityFinding,
        SecurityOccurrence, SecurityProducer, SecurityProducerKind, SecurityProvenance,
        SecurityScan, SecurityScanBundle, SecurityScanStatus, SecuritySeverity, SecurityTarget,
        SecurityTargetKind, SecurityTaxonomy, SecurityValidation, SecurityValidationStatus,
        create_finding_fingerprint, create_finding_id, create_occurrence_id, create_scan_id,
        encode_project_key, format_utc_iso8601, sha256_hex,
    },
};

/// SARIF 2.1.0 schema URI emitted on export.
pub const SARIF_2_1_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// SARIF 2.1.0 version string.
pub const SARIF_2_1_VERSION: &str = "2.1.0";

/// Maximum runs permitted in a single imported SARIF 2.1.0 document (`CS-37`).
pub const MAX_SARIF_RUNS: usize = 64;

/// Bounded resource caps enforced during SARIF 2.1.0 import and export (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SarifLimits {
    /// Maximum JSON byte size accepted on import or produced on export.
    pub max_json_bytes: usize,
    /// Maximum findings accepted on import or serialized on export.
    pub max_findings: usize,
    /// Maximum SARIF `runs` accepted on import.
    pub max_runs: usize,
}

impl Default for SarifLimits {
    fn default() -> Self {
        Self {
            max_json_bytes: DEFAULT_MAX_SARIF_JSON_BYTES,
            max_findings: DEFAULT_MAX_FINDINGS_PER_SCAN,
            max_runs: MAX_SARIF_RUNS,
        }
    }
}

impl SarifLimits {
    /// Clamp configured bounds to hard crate ceilings (`CS-37`).
    pub fn clamped(self) -> Self {
        Self {
            max_json_bytes: self.max_json_bytes.clamp(1, HARD_MAX_SARIF_JSON_BYTES),
            max_findings: self.max_findings.clamp(1, HARD_MAX_FINDINGS_PER_SCAN),
            max_runs: self.max_runs.clamp(1, MAX_SARIF_RUNS),
        }
    }
}

/// Options controlling [`SarifCodec::import_sarif_2_1`].
#[derive(Debug, Clone)]
pub struct SarifImportOptions {
    /// Absolute workspace/repository root used to verify artifact URIs and reject escapes.
    pub repository_root: PathBuf,
    /// Optional provenance source path recorded in scan metadata.
    pub source_path: Option<String>,
    /// Optional explicit ISO-8601 creation timestamp.
    pub created_at: Option<String>,
    /// Optional explicit `secscan_...` scan identifier.
    pub scan_id: Option<String>,
    /// Resource bounds enforced before parsing and during normalization.
    pub limits: SarifLimits,
    /// Mandatory secret scrubber applied to imported finding text and metadata (`CS-55`).
    pub scrubber: SecretScrubber,
}

impl SarifImportOptions {
    /// Create import options bound to `repository_root` with default [`SarifLimits`].
    pub fn new(repository_root: impl Into<PathBuf>) -> Self {
        Self {
            repository_root: repository_root.into(),
            source_path: None,
            created_at: None,
            scan_id: None,
            limits: SarifLimits::default(),
            scrubber: SecretScrubber::new(),
        }
    }
}

/// Options controlling [`SarifCodec::export_sarif_2_1`].
#[derive(Debug, Clone, Default)]
pub struct SarifExportOptions {
    /// Additional explicit secrets registered on top of built-in secret pattern detection.
    pub scrubber: SecretScrubber,
    /// Resource bounds enforced on export.
    pub limits: SarifLimits,
}

impl SarifExportOptions {
    /// Construct export options carrying a preconfigured [`SecretScrubber`].
    pub fn with_scrubber(scrubber: SecretScrubber) -> Self {
        Self {
            scrubber,
            limits: SarifLimits::default(),
        }
    }
}

/// SARIF 2.1.0 importer and mandatory-redacted exporter.
#[derive(Debug, Clone, Copy, Default)]
pub struct SarifCodec;

impl SarifCodec {
    /// Import a bounded SARIF 2.1.0 JSON byte slice into a canonical [`SecurityScanBundle`].
    pub fn import_sarif_2_1(
        raw_json: &[u8],
        options: &SarifImportOptions,
    ) -> Result<SecurityScanBundle, SecurityError> {
        let limits = options.limits.clamped();
        if raw_json.is_empty() {
            return Err(SecurityError::Sarif(
                "SARIF input must not be empty".to_owned(),
            ));
        }
        if raw_json.len() > limits.max_json_bytes {
            return Err(SecurityError::LimitExceeded(format!(
                "SARIF input size {} bytes exceeds maximum {} bytes",
                raw_json.len(),
                limits.max_json_bytes
            )));
        }

        let boundary = WorkspaceBoundary::new(&options.repository_root)?;
        let canonical_root = boundary.canonical_root().map_or_else(
            || boundary.as_path().to_path_buf(),
            std::borrow::Cow::into_owned,
        );

        let log: RawSarifLog = serde_json::from_slice(raw_json)
            .map_err(|err| SecurityError::Sarif(format!("invalid SARIF 2.1.0 JSON: {err}")))?;
        if log.version.as_deref() != Some(SARIF_2_1_VERSION) {
            return Err(SecurityError::Sarif(format!(
                "expected SARIF version `{SARIF_2_1_VERSION}`, got `{}`",
                log.version.as_deref().unwrap_or("<missing>")
            )));
        }
        let Some(runs) = log.runs else {
            return Err(SecurityError::Sarif(
                "SARIF 2.1.0 document is missing `runs` array".to_owned(),
            ));
        };
        if runs.len() > limits.max_runs {
            return Err(SecurityError::LimitExceeded(format!(
                "SARIF run count {} exceeds maximum {}",
                runs.len(),
                limits.max_runs
            )));
        }

        let input_digest = sha256_hex(raw_json);
        let scan_id = match &options.scan_id {
            Some(explicit) => explicit.clone(),
            None => create_scan_id(&format!("sarif:{input_digest}")),
        };
        let created_at = options
            .created_at
            .clone()
            .unwrap_or_else(|| format_utc_iso8601(0));

        let mut findings: Vec<SecurityFinding> = Vec::new();
        let mut seen_fingerprints: BTreeSet<String> = BTreeSet::new();
        let mut producer_name = "SARIF importer".to_owned();
        let mut producer_version: Option<String> = None;

        for run in &runs {
            let driver = run.tool.as_ref().and_then(|tool| tool.driver.as_ref());
            if let Some(name) = driver.and_then(|drv| drv.name.as_deref()) {
                if !name.trim().is_empty() {
                    name.trim().clone_into(&mut producer_name);
                }
            }
            if let Some(ver) = driver.and_then(|drv| drv.version.as_deref()) {
                if !ver.trim().is_empty() {
                    producer_version = Some(ver.trim().to_owned());
                }
            }

            let rule_map: BTreeMap<&str, &RawSarifRule> = driver
                .and_then(|drv| drv.rules.as_ref())
                .map_or_default(|rules| {
                    rules
                        .iter()
                        .filter_map(|rule| rule.id.as_deref().map(|id| (id, rule)))
                        .collect()
                });

            for result in run.results.as_deref().unwrap_or(&[]) {
                if findings.len() >= limits.max_findings {
                    return Err(SecurityError::LimitExceeded(format!(
                        "SARIF imported finding count exceeds maximum {}",
                        limits.max_findings
                    )));
                }
                let rule_id = result
                    .rule_id
                    .as_deref()
                    .filter(|val| !val.trim().is_empty())
                    .unwrap_or("sarif.unknown")
                    .to_owned();
                let rule = rule_map.get(rule_id.as_str()).copied();
                let locations = normalize_sarif_locations(result, run, &boundary, &canonical_root)?;

                let mut vendor_fingerprints = BTreeMap::new();
                for (key, val) in &result.fingerprints {
                    vendor_fingerprints.insert(key.clone(), val.clone());
                }
                for (key, val) in &result.partial_fingerprints {
                    vendor_fingerprints.insert(key.clone(), val.clone());
                }
                let first_vendor_fp = vendor_fingerprints
                    .values()
                    .find(|val| !val.is_empty())
                    .cloned();

                let category = result
                    .properties
                    .get("category")
                    .and_then(serde_json::Value::as_str)
                    .filter(|val| !val.trim().is_empty())
                    .map_or_else(
                        || {
                            rule_id
                                .split(['.', '/', '-'])
                                .next()
                                .filter(|part| !part.is_empty())
                                .unwrap_or("security")
                                .to_owned()
                        },
                        ToOwned::to_owned,
                    );

                let message = result
                    .message
                    .as_ref()
                    .and_then(|msg| msg.text.as_deref().or(msg.markdown.as_deref()))
                    .or_else(|| {
                        rule.and_then(|item| item.short_description.as_ref())
                            .and_then(|desc| desc.text.as_deref())
                    })
                    .unwrap_or(rule_id.as_str())
                    .to_owned();

                let anchor = first_vendor_fp.unwrap_or_else(|| {
                    semantic_result_anchor(&rule_id, &category, &message, &locations)
                });
                let fingerprint = create_finding_fingerprint(FindingFingerprintInput {
                    rule_id: &rule_id,
                    category: &category,
                    anchor: Some(&anchor),
                    locations: &locations,
                });
                if !seen_fingerprints.insert(fingerprint.clone()) {
                    continue;
                }

                let tags = extract_rule_tags(rule);
                let cwe: Vec<String> = tags
                    .iter()
                    .filter(|tag| is_cwe_tag(tag))
                    .map(|tag| tag.to_ascii_uppercase())
                    .collect();

                let producer = SecurityProducer {
                    kind: SecurityProducerKind::SarifImport,
                    name: producer_name.clone(),
                    version: producer_version.clone(),
                    vendor: None,
                    revision: None,
                };
                let mut metadata = BTreeMap::new();
                if let Some(src) = &options.source_path {
                    metadata.insert(
                        "sourcePath".to_owned(),
                        serde_json::Value::String(src.clone()),
                    );
                }

                let severity_score = parse_security_severity_score(&result.properties);
                let validation_status = result
                    .properties
                    .get("validation")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| SecurityValidationStatus::parse(raw).ok())
                    .unwrap_or(SecurityValidationStatus::Unvalidated);
                let disposition_status = result
                    .properties
                    .get("disposition")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| SecurityDispositionStatus::parse(raw).ok())
                    .unwrap_or(SecurityDispositionStatus::Open);

                let finding_id = create_finding_id(&fingerprint);
                let occurrence_id = create_occurrence_id(&fingerprint, &locations);
                let title = rule
                    .and_then(|item| {
                        item.short_description
                            .as_ref()
                            .and_then(|desc| desc.text.as_deref())
                            .or(item.name.as_deref())
                    })
                    .unwrap_or(rule_id.as_str())
                    .to_owned();

                findings.push(SecurityFinding {
                    id: finding_id,
                    scan_id: scan_id.clone(),
                    fingerprint,
                    rule_id,
                    anchor: Some(anchor),
                    title,
                    summary: message,
                    severity: SecuritySeverity {
                        level: severity_from_sarif(result, severity_score),
                        score: severity_score,
                        scoring_system: None,
                        vector: None,
                        rationale: None,
                    },
                    confidence: SecurityConfidence {
                        level: SecurityConfidenceLevel::Medium,
                        rationale: Some("Imported from SARIF 2.1.0".to_owned()),
                    },
                    taxonomy: SecurityTaxonomy {
                        category,
                        cwe,
                        tags,
                    },
                    occurrences: vec![SecurityOccurrence {
                        id: occurrence_id,
                        locations,
                        evidence_ids: Vec::new(),
                    }],
                    evidence: Vec::new(),
                    remediation: None,
                    validation: SecurityValidation {
                        status: validation_status,
                        summary: None,
                        evidence_ids: Vec::new(),
                        validated_at: None,
                    },
                    disposition: SecurityDisposition {
                        status: disposition_status,
                        rationale: None,
                        updated_at: None,
                        actor: None,
                    },
                    provenance: SecurityProvenance {
                        producer,
                        created_at: created_at.clone(),
                        imported_at: Some(created_at.clone()),
                        source_ids: BTreeMap::new(),
                        vendor_fingerprints,
                        upstream: None,
                        metadata,
                    },
                    extensions: BTreeMap::new(),
                });
            }
        }

        let canonical_root_str = canonical_root.to_string_lossy().into_owned();
        let display_name = canonical_root.file_name().map_or_else(
            || "repository".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        let scan_producer = SecurityProducer {
            kind: SecurityProducerKind::SarifImport,
            name: producer_name.clone(),
            version: producer_version,
            vendor: None,
            revision: None,
        };
        let mut scan_metadata = BTreeMap::new();
        if let Some(src) = &options.source_path {
            scan_metadata.insert(
                "sourcePath".to_owned(),
                serde_json::Value::String(src.clone()),
            );
        }

        let finding_ids: Vec<String> = findings.iter().map(|item| item.id.clone()).collect();
        let finding_count = findings.len();
        let scan = SecurityScan {
            id: scan_id,
            project_key: encode_project_key(&canonical_root_str),
            status: SecurityScanStatus::Completed,
            created_at: created_at.clone(),
            started_at: Some(created_at.clone()),
            completed_at: Some(created_at.clone()),
            plan_id: None,
            target: SecurityTarget {
                kind: SecurityTargetKind::Imported,
                repository_root: canonical_root_str,
                display_name,
                revision: None,
                base_revision: None,
                head_revision: None,
                include_paths: Vec::new(),
                exclude_paths: Vec::new(),
                tree_digest: format!("oms-security-sarif/v1:sha256:{input_digest}"),
            },
            producer: scan_producer.clone(),
            provenance: SecurityProvenance {
                producer: scan_producer,
                created_at: created_at.clone(),
                imported_at: Some(created_at),
                source_ids: BTreeMap::new(),
                vendor_fingerprints: BTreeMap::new(),
                upstream: None,
                metadata: scan_metadata,
            },
            finding_ids,
            coverage: SecurityCoverage {
                mode: "imported".to_owned(),
                completeness: SecurityCoverageCompleteness::Unknown,
                inventory_strategy: "imported".to_owned(),
                include_paths: Vec::new(),
                exclude_paths: Vec::new(),
                surfaces: Vec::new(),
                explicit_exclusions: Vec::new(),
                deferred: vec![SecurityCoverageDeferred {
                    id: "sarif-coverage".to_owned(),
                    reason: "SARIF 2.1.0 does not define repository coverage".to_owned(),
                    paths: Vec::new(),
                }],
            },
            error: None,
            metrics: None,
        };

        let mut raw_bundle = SecurityScanBundle {
            scan,
            findings,
            report: Some(format!(
                "# Imported SARIF 2.1.0 security results\n\nProducer: {producer_name}\n\nFindings: {finding_count}\n"
            )),
        };
        sanitize_bundle_control_sequences(&mut raw_bundle);
        let mut clean_bundle = options.scrubber.scrub_bundle(&raw_bundle)?;
        sanitize_bundle_control_sequences(&mut clean_bundle);
        Ok(clean_bundle)
    }

    /// Export a [`SecurityScanBundle`] as bounded SARIF 2.1.0 JSON with **mandatory**
    /// `oms-redaction-kernel` secret scrubbing (`CS-37`, `CS-55`).
    pub fn export_sarif_2_1(
        bundle: &SecurityScanBundle,
        options: &SarifExportOptions,
    ) -> Result<String, SecurityError> {
        let limits = options.limits.clamped();
        if bundle.findings.len() > limits.max_findings {
            return Err(SecurityError::LimitExceeded(format!(
                "SARIF export finding count {} exceeds maximum {}",
                bundle.findings.len(),
                limits.max_findings
            )));
        }

        let scrubbed_bundle = options.scrubber.scrub_bundle(bundle)?;

        let mut rules_by_id: BTreeMap<&str, &SecurityFinding> = BTreeMap::new();
        for finding in &scrubbed_bundle.findings {
            rules_by_id
                .entry(finding.rule_id.as_str())
                .or_insert(finding);
        }

        let rules_json: Vec<serde_json::Value> = rules_by_id
            .values()
            .map(|finding| {
                let mut tags = finding.taxonomy.cwe.clone();
                tags.extend(finding.taxonomy.tags.iter().cloned());
                let mut props = serde_json::Map::new();
                props.insert("tags".to_owned(), serde_json::json!(tags));
                if let Some(score) = finding.severity.score {
                    props.insert(
                        "security-severity".to_owned(),
                        serde_json::json!(format!("{score:.1}")),
                    );
                }
                serde_json::json!({
                    "id": finding.rule_id,
                    "name": finding.rule_id,
                    "shortDescription": { "text": finding.title },
                    "fullDescription": { "text": finding.summary },
                    "properties": serde_json::Value::Object(props),
                })
            })
            .collect();

        let results_json: Vec<serde_json::Value> = scrubbed_bundle
            .findings
            .iter()
            .map(|finding| {
                let locations: Vec<serde_json::Value> = finding
                    .occurrences
                    .iter()
                    .flat_map(|occ| occ.locations.iter())
                    .map(|loc| {
                        let mut region = serde_json::Map::new();
                        region.insert("startLine".to_owned(), serde_json::json!(loc.start_line));
                        if let Some(end_line) = loc.end_line {
                            region.insert("endLine".to_owned(), serde_json::json!(end_line));
                        }
                        if let Some(start_col) = loc.start_column {
                            region.insert("startColumn".to_owned(), serde_json::json!(start_col));
                        }
                        if let Some(end_col) = loc.end_column {
                            region.insert("endColumn".to_owned(), serde_json::json!(end_col));
                        }
                        serde_json::json!({
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": loc.path,
                                    "uriBaseId": "%SRCROOT%",
                                },
                                "region": serde_json::Value::Object(region),
                            }
                        })
                    })
                    .collect();

                let mut props = serde_json::Map::new();
                props.insert("findingId".to_owned(), serde_json::json!(finding.id));
                props.insert(
                    "confidence".to_owned(),
                    serde_json::json!(finding.confidence.level),
                );
                props.insert(
                    "validation".to_owned(),
                    serde_json::json!(finding.validation.status.as_str()),
                );
                props.insert(
                    "disposition".to_owned(),
                    serde_json::json!(finding.disposition.status.as_str()),
                );
                props.insert(
                    "category".to_owned(),
                    serde_json::json!(finding.taxonomy.category),
                );
                if let Some(score) = finding.severity.score {
                    props.insert(
                        "security-severity".to_owned(),
                        serde_json::json!(format!("{score:.1}")),
                    );
                }

                serde_json::json!({
                    "ruleId": finding.rule_id,
                    "level": sarif_level(finding.severity.level),
                    "message": { "text": finding.summary },
                    "locations": locations,
                    "fingerprints": {
                        "oms-security/v1": finding.fingerprint,
                    },
                    "properties": serde_json::Value::Object(props),
                })
            })
            .collect();

        let srcroot_uri = format_srcroot_file_uri(&scrubbed_bundle.scan.target.repository_root);
        let scrubbed_srcroot = options.scrubber.scrub_text(&srcroot_uri)?;

        let mut driver = serde_json::Map::new();
        driver.insert(
            "name".to_owned(),
            serde_json::json!(scrubbed_bundle.scan.producer.name),
        );
        if let Some(version) = &scrubbed_bundle.scan.producer.version {
            driver.insert("version".to_owned(), serde_json::json!(version));
        }
        driver.insert(
            "informationUri".to_owned(),
            serde_json::json!("https://github.com/Oh-My-Soup/oms-tool-security"),
        );
        driver.insert("rules".to_owned(), serde_json::Value::Array(rules_json));

        let sarif_doc = serde_json::json!({
            "$schema": SARIF_2_1_SCHEMA_URI,
            "version": SARIF_2_1_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": serde_json::Value::Object(driver),
                    },
                    "results": results_json,
                    "originalUriBaseIds": {
                        "%SRCROOT%": {
                            "uri": scrubbed_srcroot,
                        }
                    },
                }
            ]
        });

        let scrubbed_doc = options.scrubber.scrub_and_sanitize_json_value(&sarif_doc)?;
        let encoded = serde_json::to_string_pretty(&scrubbed_doc).map_err(|err| {
            SecurityError::Sarif(format!("failed serializing SARIF 2.1.0: {err}"))
        })?;
        let sanitized_encoded = oms_sdk::sanitize_terminal_text(&encoded);
        let final_text =
            oms_sdk::sanitize_terminal_text(&options.scrubber.scrub_text(&sanitized_encoded)?);
        if final_text.len() > limits.max_json_bytes {
            return Err(SecurityError::LimitExceeded(format!(
                "exported SARIF size {} bytes exceeds maximum {} bytes",
                final_text.len(),
                limits.max_json_bytes
            )));
        }
        Ok(final_text)
    }
}

fn sanitize_bundle_control_sequences(bundle: &mut SecurityScanBundle) {
    bundle.scan.producer.name = oms_sdk::sanitize_terminal_text(&bundle.scan.producer.name);
    if let Some(ref mut ver) = bundle.scan.producer.version {
        *ver = oms_sdk::sanitize_terminal_text(ver);
    }
    bundle.scan.provenance.producer.name =
        oms_sdk::sanitize_terminal_text(&bundle.scan.provenance.producer.name);
    if let Some(ref mut ver) = bundle.scan.provenance.producer.version {
        *ver = oms_sdk::sanitize_terminal_text(ver);
    }
    bundle.scan.target.display_name =
        oms_sdk::sanitize_terminal_text(&bundle.scan.target.display_name);
    if let Some(ref mut report) = bundle.report {
        *report = oms_sdk::sanitize_terminal_text(report);
    }
    for finding in &mut bundle.findings {
        finding.rule_id = oms_sdk::sanitize_terminal_text(&finding.rule_id);
        if let Some(ref mut anchor) = finding.anchor {
            *anchor = oms_sdk::sanitize_terminal_text(anchor);
        }
        finding.title = oms_sdk::sanitize_terminal_text(&finding.title);
        finding.summary = oms_sdk::sanitize_terminal_text(&finding.summary);
        finding.taxonomy.category = oms_sdk::sanitize_terminal_text(&finding.taxonomy.category);
        for cwe in &mut finding.taxonomy.cwe {
            *cwe = oms_sdk::sanitize_terminal_text(cwe);
        }
        for tag in &mut finding.taxonomy.tags {
            *tag = oms_sdk::sanitize_terminal_text(tag);
        }
        finding.provenance.producer.name =
            oms_sdk::sanitize_terminal_text(&finding.provenance.producer.name);
        if let Some(ref mut ver) = finding.provenance.producer.version {
            *ver = oms_sdk::sanitize_terminal_text(ver);
        }
        if let Some(ref mut remediation) = finding.remediation {
            *remediation = oms_sdk::sanitize_terminal_text(remediation);
        }
        for evidence in &mut finding.evidence {
            evidence.label = oms_sdk::sanitize_terminal_text(&evidence.label);
            evidence.explanation = oms_sdk::sanitize_terminal_text(&evidence.explanation);
            if let Some(ref mut excerpt) = evidence.excerpt {
                *excerpt = oms_sdk::sanitize_terminal_text(excerpt);
            }
        }
    }
}
