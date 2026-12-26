//! Built-in pure-Rust workspace-confined static security scanner powered by
//! [`oms_platform_fs_safe::ConfinedRoot`] and [`oms_platform_fs_safe::walk_confined`] (`CS-37`,
//! `CS-48`, `CS-55`).
//!
//! All file reads and tree digests resolve strictly through open directory handles without ever
//! following escaping symlinks, and obey hard file-count, per-file byte, and finding-count bounds.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, WalkConfig, walk_confined};
use oms_sdk::CancelSignal;
use sha2::{Digest, Sha256};

use crate::{
    error::SecurityError,
    redaction::SecretScrubber,
    types::{
        DEFAULT_MAX_FINDINGS_PER_SCAN, DEFAULT_MAX_SCAN_FILE_BYTES, DEFAULT_MAX_SCAN_FILES,
        FindingFingerprintInput, HARD_MAX_FINDINGS_PER_SCAN, HARD_MAX_SCAN_FILE_BYTES,
        HARD_MAX_SCAN_FILES, SECURITY_WORKFLOW_VERSION, SecurityConfidence,
        SecurityConfidenceLevel, SecurityDisposition, SecurityDispositionStatus, SecurityEvidence,
        SecurityEvidenceKind, SecurityFinding, SecurityLocation, SecurityOccurrence,
        SecurityProducer, SecurityProducerKind, SecurityProvenance, SecurityScanPlan,
        SecuritySeverity, SecuritySeverityLevel, SecurityTaxonomy, SecurityValidation,
        SecurityValidationStatus, create_evidence_id, create_finding_fingerprint,
        create_finding_id, create_occurrence_id, repository_relative_path,
    },
};

/// Directories skipped during static scanning and tree digesting to keep scans fast and bounded.
const SKIPPED_TOP_DIRS: &[&str] = &[".git", ".oms", "target", "node_modules"];

/// Bounded execution limits for [`crate::coordinator::ConfinedStaticScanRunner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticScanLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_findings: usize,
}

impl Default for StaticScanLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_SCAN_FILES,
            max_file_bytes: DEFAULT_MAX_SCAN_FILE_BYTES,
            max_findings: DEFAULT_MAX_FINDINGS_PER_SCAN,
        }
    }
}

impl StaticScanLimits {
    /// Clamp configured bounds to hard crate ceilings (`CS-37`).
    pub fn clamped(self) -> Self {
        Self {
            max_files: self.max_files.clamp(1, HARD_MAX_SCAN_FILES),
            max_file_bytes: self.max_file_bytes.clamp(1, HARD_MAX_SCAN_FILE_BYTES),
            max_findings: self.max_findings.clamp(1, HARD_MAX_FINDINGS_PER_SCAN),
        }
    }
}

/// Output produced by scanning a workspace against a [`SecurityScanPlan`].
#[derive(Debug, Clone)]
pub struct StaticScanOutput {
    pub findings: Vec<SecurityFinding>,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
}

/// Compute a deterministic SHA-256 tree digest over scoped workspace files strictly through
/// [`ConfinedRoot`] + [`walk_confined`].
pub(crate) fn compute_confined_tree_digest(
    workspace_root: &Path,
    include_paths: &[String],
    exclude_paths: &[String],
    limits: StaticScanLimits,
) -> Result<String, SecurityError> {
    let clamped = limits.clamped();
    let root = ConfinedRoot::open(workspace_root)?;
    let entries = collect_scoped_regular_files(&root, include_paths, exclude_paths, clamped)?;
    let max_read = usize::try_from(clamped.max_file_bytes).unwrap_or(usize::MAX);
    let mut hasher = Sha256::new();
    for rel_path in &entries {
        hasher.update(rel_path.as_bytes());
        hasher.update(b"\0");
        let bounded = root.read_file_bounded(rel_path, max_read)?;
        hasher.update(&bounded.bytes);
        if bounded.truncated {
            hasher.update(b"\0truncated:");
            hasher.update(bounded.total_size_bytes.to_le_bytes());
        }
        hasher.update(b"\0");
    }
    Ok(format!(
        "oms-security-tree/v1:sha256:{}",
        hex::encode(hasher.finalize())
    ))
}

/// Normalize and validate user-provided `include_paths` / `exclude_paths` against `workspace_root`.
pub(crate) fn normalize_scope_paths(raw_paths: &[String]) -> Result<Vec<String>, SecurityError> {
    let mut unique = BTreeSet::new();
    for raw in raw_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        let Some(rel) = repository_relative_path(trimmed) else {
            return Err(SecurityError::PathViolation(format!(
                "security scope path `{raw}` must be repository-relative"
            )));
        };
        unique.insert(rel);
    }
    Ok(unique.into_iter().collect())
}

/// Check whether `relative_path` matches `(include_paths, exclude_paths)`.
pub(crate) fn path_matches_scope(
    relative_path: &str,
    include_paths: &[String],
    exclude_paths: &[String],
) -> bool {
    let included = include_paths.is_empty()
        || include_paths
            .iter()
            .any(|prefix| scope_contains_path(prefix, relative_path));
    let excluded = exclude_paths
        .iter()
        .any(|prefix| scope_contains_path(prefix, relative_path));
    included && !excluded
}

fn scope_contains_path(prefix: &str, candidate: &str) -> bool {
    prefix.is_empty()
        || prefix == "."
        || candidate == prefix
        || candidate
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_skipped_path(rel_path: &str) -> bool {
    rel_path
        .split('/')
        .next()
        .is_some_and(|first| SKIPPED_TOP_DIRS.contains(&first))
}

fn collect_scoped_regular_files(
    root: &ConfinedRoot,
    include_paths: &[String],
    exclude_paths: &[String],
    limits: StaticScanLimits,
) -> Result<Vec<String>, SecurityError> {
    let walk_cfg = WalkConfig {
        max_entries: limits.max_files.saturating_mul(4).max(128),
        ..WalkConfig::default()
    };
    let report = walk_confined(root, &walk_cfg)?;
    let mut files = Vec::new();
    for entry in report.entries {
        if entry.file_type != EntryKind::File {
            continue;
        }
        if is_skipped_path(&entry.rel_path) {
            continue;
        }
        if !path_matches_scope(&entry.rel_path, include_paths, exclude_paths) {
            continue;
        }
        files.push(entry.rel_path);
        if files.len() >= limits.max_files {
            break;
        }
    }
    files.sort();
    Ok(files)
}

struct StaticRule {
    rule_id: &'static str,
    title: &'static str,
    category: &'static str,
    cwe: &'static str,
    severity: SecuritySeverityLevel,
    score: f64,
    confidence: SecurityConfidenceLevel,
    remediation: &'static str,
    matcher: fn(&str) -> bool,
}

const STATIC_RULES: &[StaticRule] = &[
    StaticRule {
        rule_id: "oms.sec.hardcoded-secret",
        title: "Hardcoded credential or API secret",
        category: "secrets",
        cwe: "CWE-798",
        severity: SecuritySeverityLevel::High,
        score: 8.2,
        confidence: SecurityConfidenceLevel::High,
        remediation: "Remove hardcoded secrets from source files and inject credentials via an opaque SecretHandleId and HttpCredentialBroker.",
        matcher: matches_hardcoded_secret,
    },
    StaticRule {
        rule_id: "oms.sec.tls-verify-disabled",
        title: "TLS certificate verification disabled",
        category: "cryptography",
        cwe: "CWE-295",
        severity: SecuritySeverityLevel::High,
        score: 7.5,
        confidence: SecurityConfidenceLevel::High,
        remediation: "Re-enable strict TLS certificate and hostname verification.",
        matcher: matches_tls_verify_disabled,
    },
    StaticRule {
        rule_id: "oms.sec.command-injection-shell",
        title: "Shell command execution sink",
        category: "injection",
        cwe: "CWE-78",
        severity: SecuritySeverityLevel::High,
        score: 8.0,
        confidence: SecurityConfidenceLevel::Medium,
        remediation: "Pass arguments as an explicit argv vector without invoking a shell interpreter.",
        matcher: matches_shell_exec_sink,
    },
    StaticRule {
        rule_id: "oms.sec.sql-string-interpolation",
        title: "Potential SQL query string interpolation",
        category: "injection",
        cwe: "CWE-89",
        severity: SecuritySeverityLevel::High,
        score: 8.1,
        confidence: SecurityConfidenceLevel::Medium,
        remediation: "Use parameterized SQL queries instead of string formatting or concatenation.",
        matcher: matches_sql_interpolation,
    },
    StaticRule {
        rule_id: "oms.sec.unsafe-eval",
        title: "Dynamic code evaluation sink",
        category: "injection",
        cwe: "CWE-95",
        severity: SecuritySeverityLevel::Medium,
        score: 6.5,
        confidence: SecurityConfidenceLevel::Medium,
        remediation: "Replace dynamic eval/Function execution with static parsing or typed dispatch.",
        matcher: matches_dynamic_eval,
    },
];

fn matches_hardcoded_secret(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with("//") || trimmed.starts_with('#') {
        return false;
    }
    let prefixes = [
        "sk-proj-",
        "sk-ant-",
        "sk-live-",
        "ghp_",
        "gho_",
        "github_pat_",
        "glpat-",
        "AKIA",
        "AIza",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
    ];
    prefixes.iter().any(|prefix| line.contains(prefix))
}

fn matches_tls_verify_disabled(line: &str) -> bool {
    line.contains("danger_accept_invalid_certs(true)")
        || line.contains("NODE_TLS_REJECT_UNAUTHORIZED")
        || line.contains("rejectUnauthorized: false")
        || line.contains("verify=False")
}

fn matches_shell_exec_sink(line: &str) -> bool {
    line.contains("Command::new(\"sh\")")
        || line.contains("Command::new(\"/bin/sh\")")
        || line.contains("child_process.exec(")
        || line.contains("subprocess.Popen(") && line.contains("shell=True")
        || line.contains("os.system(")
}

fn matches_sql_interpolation(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    let has_sql_verb = (upper.contains("SELECT ") && upper.contains(" FROM "))
        || upper.contains("DELETE FROM ")
        || upper.contains("UPDATE ") && upper.contains(" SET ");
    has_sql_verb && (line.contains("format!(") || line.contains("${") || line.contains(" + "))
}

fn matches_dynamic_eval(line: &str) -> bool {
    line.contains("eval(") || line.contains("new Function(")
}

/// Run the built-in confined static security analyzer over `workspace_root` using `plan`.
pub(crate) fn run_confined_static_scan(
    workspace_root: &Path,
    plan: &SecurityScanPlan,
    scan_id: &str,
    created_at: &str,
    limits: StaticScanLimits,
    scrubber: &SecretScrubber,
    cancel: &CancelSignal,
) -> Result<StaticScanOutput, SecurityError> {
    let clamped = limits.clamped();
    let root = ConfinedRoot::open(workspace_root)?;
    let files = collect_scoped_regular_files(
        &root,
        &plan.target.include_paths,
        &plan.target.exclude_paths,
        clamped,
    )?;

    let producer = SecurityProducer {
        kind: SecurityProducerKind::OmsNative,
        name: "OMS Native Security".to_owned(),
        version: Some(SECURITY_WORKFLOW_VERSION.to_owned()),
        vendor: Some("OMS".to_owned()),
        revision: None,
    };

    let mut findings = Vec::new();
    let mut seen_fingerprints = BTreeSet::new();
    let mut files_scanned: u64 = 0;
    let mut bytes_scanned: u64 = 0;

    let max_read = usize::try_from(clamped.max_file_bytes).unwrap_or(usize::MAX);
    for rel_path in &files {
        if cancel.is_cancelled() {
            return Err(SecurityError::Cancelled(
                "security scan cancelled while reading workspace".to_owned(),
            ));
        }
        let bounded = root.read_file_bounded(rel_path, max_read)?;
        files_scanned = files_scanned.saturating_add(1);
        bytes_scanned =
            bytes_scanned.saturating_add(u64::try_from(bounded.bytes.len()).unwrap_or(u64::MAX));

        let Ok(text) = std::str::from_utf8(&bounded.bytes) else {
            continue;
        };

        for (line_idx, raw_line) in text.lines().enumerate() {
            if findings.len() >= clamped.max_findings {
                break;
            }
            let line_no = u32::try_from(line_idx.saturating_add(1)).unwrap_or(u32::MAX);
            for rule in STATIC_RULES {
                if findings.len() >= clamped.max_findings {
                    break;
                }
                if !(rule.matcher)(raw_line) {
                    continue;
                }
                let loc = SecurityLocation {
                    path: rel_path.clone(),
                    start_line: line_no,
                    end_line: Some(line_no),
                    start_column: Some(1),
                    end_column: None,
                    role: Some("primary".to_owned()),
                };
                let locations = vec![loc.clone()];
                let fingerprint = create_finding_fingerprint(FindingFingerprintInput {
                    rule_id: rule.rule_id,
                    category: rule.category,
                    anchor: None,
                    locations: &locations,
                });
                if !seen_fingerprints.insert(fingerprint.clone()) {
                    continue;
                }

                // Scrub excerpts immediately through `oms-redaction-kernel` so secrets are never
                // persisted unredacted inside finding evidence (`CS-55`).
                let trimmed_excerpt = raw_line.trim();
                let clipped_excerpt: String = trimmed_excerpt.chars().take(240).collect();
                let safe_excerpt = scrubber.scrub_text(&clipped_excerpt)?;
                let ev_id = create_evidence_id(&fingerprint, "Matched source line", 0);
                let occ_id = create_occurrence_id(&fingerprint, &locations);

                findings.push(SecurityFinding {
                    id: create_finding_id(&fingerprint),
                    scan_id: scan_id.to_owned(),
                    fingerprint,
                    rule_id: rule.rule_id.to_owned(),
                    anchor: None,
                    title: rule.title.to_owned(),
                    summary: format!("{} detected at `{rel_path}:{line_no}`.", rule.title),
                    severity: SecuritySeverity {
                        level: rule.severity,
                        score: Some(rule.score),
                        scoring_system: Some("CVSS-3.1".to_owned()),
                        vector: None,
                        rationale: None,
                    },
                    confidence: SecurityConfidence {
                        level: rule.confidence,
                        rationale: Some("Matched deterministic static rule".to_owned()),
                    },
                    taxonomy: SecurityTaxonomy {
                        category: rule.category.to_owned(),
                        cwe: vec![rule.cwe.to_owned()],
                        tags: vec!["static-analysis".to_owned()],
                    },
                    occurrences: vec![SecurityOccurrence {
                        id: occ_id,
                        locations,
                        evidence_ids: vec![ev_id.clone()],
                    }],
                    evidence: vec![SecurityEvidence {
                        id: ev_id,
                        kind: SecurityEvidenceKind::Code,
                        label: "Matched source line".to_owned(),
                        explanation: format!(
                            "Static analyzer matched rule `{}` on line {line_no}.",
                            rule.rule_id
                        ),
                        location: Some(loc),
                        excerpt: Some(safe_excerpt),
                    }],
                    remediation: Some(rule.remediation.to_owned()),
                    validation: SecurityValidation {
                        status: SecurityValidationStatus::Unvalidated,
                        summary: None,
                        evidence_ids: Vec::new(),
                        validated_at: None,
                    },
                    disposition: SecurityDisposition {
                        status: SecurityDispositionStatus::Open,
                        rationale: None,
                        updated_at: None,
                        actor: None,
                    },
                    provenance: SecurityProvenance {
                        producer: producer.clone(),
                        created_at: created_at.to_owned(),
                        imported_at: None,
                        source_ids: BTreeMap::new(),
                        vendor_fingerprints: BTreeMap::new(),
                        upstream: None,
                        metadata: BTreeMap::new(),
                    },
                    extensions: BTreeMap::new(),
                });
            }
        }
    }

    Ok(StaticScanOutput {
        findings,
        files_scanned,
        bytes_scanned,
    })
}
