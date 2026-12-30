//! Built-in pure-Rust workspace-confined static security scanner powered by
//! [`oms_platform_fs_safe::ConfinedRoot`] and [`oms_platform_fs_safe::walk_confined`] (`CS-37`,
//! `CS-48`, `CS-55`).
//!
//! All file reads and tree digests resolve strictly through open directory handles without ever
//! following escaping symlinks, obey hard file-count, per-file byte, and finding-count bounds,
//! propagate truncation explicitly so capped scans are never marked `Completed`, and poll
//! cooperative cancellation across walk, file, and line loops.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use oms_platform_fs_safe::{
    ConfinedRoot, EntryKind, MAX_PATH_DEPTH, WalkConfig, WalkLimitReason, WalkProblemReason,
    walk_confined,
};
use oms_sdk::CancelSignal;
use sha2::{Digest, Sha256};

use crate::{
    error::SecurityError,
    redaction::SecretScrubber,
    types::{
        DEFAULT_MAX_FINDINGS_PER_SCAN, DEFAULT_MAX_SCAN_FILE_BYTES, DEFAULT_MAX_SCAN_FILES,
        FindingFingerprintInput, HARD_MAX_FINDINGS_PER_SCAN, HARD_MAX_SCAN_FILE_BYTES,
        HARD_MAX_SCAN_FILES, SECURITY_WORKFLOW_VERSION, SecurityConfidence,
        SecurityConfidenceLevel, SecurityCoverageDeferred, SecurityDisposition,
        SecurityDispositionStatus, SecurityEvidence, SecurityEvidenceKind, SecurityFinding,
        SecurityLocation, SecurityOccurrence, SecurityProducer, SecurityProducerKind,
        SecurityProvenance, SecurityScanPlan, SecuritySeverity, SecuritySeverityLevel,
        SecurityTaxonomy, SecurityValidation, SecurityValidationStatus, create_evidence_id,
        create_finding_fingerprint, create_finding_id, create_occurrence_id,
        repository_relative_path,
    },
};

/// Directories skipped during static scanning and tree digesting to keep scans fast and bounded.
const SKIPPED_TOP_DIRS: &[&str] = &[".git", ".oms", "target", "node_modules"];

/// Maximum directory entries inspected when building the complete scoped inventory (`CS-37`).
const MAX_INVENTORY_WALK_ENTRIES: usize = 200_000;

/// Maximum sample paths retained in any single [`SecurityCoverageDeferred`] entry (`CS-37`).
const MAX_DEFERRED_PATHS: usize = 64;

/// Fixed chunk size used when stream-hashing files for stale-plan tree digests (`CS-37`).
const TREE_DIGEST_CHUNK_BYTES: usize = 64 * 1024;

/// Number of files scanned per blocking batch before yielding back to Tokio for cooperative
/// scheduling and cancellation polling.
const ASYNC_SCAN_BATCH_FILES: usize = 16;

/// Number of source lines scanned between inner-loop cooperative cancellation polls.
const CANCEL_POLL_LINE_INTERVAL: usize = 64;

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
#[derive(Debug, Clone, Default)]
pub struct StaticScanOutput {
    pub findings: Vec<SecurityFinding>,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    /// `true` whenever a walk, file-count, per-file read, finding-count, or directory-access cap
    /// prevented complete coverage of the planned scope.
    pub truncated: bool,
    /// Explicit deferred-coverage entries describing every omitted slice when `truncated` is set.
    pub deferred: Vec<SecurityCoverageDeferred>,
}

impl StaticScanOutput {
    /// Construct a complete (non-truncated) scan output.
    pub const fn complete(
        findings: Vec<SecurityFinding>,
        files_scanned: u64,
        bytes_scanned: u64,
    ) -> Self {
        Self {
            findings,
            files_scanned,
            bytes_scanned,
            truncated: false,
            deferred: Vec::new(),
        }
    }
}

struct ScopedInventory {
    files: Vec<String>,
    walk_truncated: bool,
    walk_limit_reason: Option<WalkLimitReason>,
    unreadable_dirs: Vec<String>,
    omitted_problems: usize,
}

/// Compute a deterministic SHA-256 tree digest over the **complete** scoped workspace inventory
/// strictly through [`ConfinedRoot`] + [`walk_confined`], streaming full file contents in bounded
/// chunks so modifications past `max_files` or `max_file_bytes` always invalidate stale plans.
pub(crate) fn compute_confined_tree_digest(
    workspace_root: &Path,
    include_paths: &[String],
    exclude_paths: &[String],
    cancel: &CancelSignal,
) -> Result<String, SecurityError> {
    check_cancelled(cancel, "tree digest")?;
    let root = ConfinedRoot::open(workspace_root)?;
    let inventory = collect_full_scoped_inventory(&root, include_paths, exclude_paths, cancel)?;
    if inventory.walk_truncated {
        return Err(SecurityError::LimitExceeded(format!(
            "scoped workspace inventory exceeded walk ceiling ({}); narrow include_paths/exclude_paths",
            describe_walk_limit(inventory.walk_limit_reason)
        )));
    }
    if !inventory.unreadable_dirs.is_empty() || inventory.omitted_problems > 0 {
        return Err(SecurityError::PathViolation(format!(
            "cannot compute complete workspace digest: {} scoped director(y/ies) unreadable or symlink-blocked",
            inventory
                .unreadable_dirs
                .len()
                .saturating_add(inventory.omitted_problems)
        )));
    }

    let mut hasher = Sha256::new();
    let mut chunk_buf = vec![0_u8; TREE_DIGEST_CHUNK_BYTES];
    for rel_path in &inventory.files {
        check_cancelled(cancel, "tree digest")?;
        hasher.update(rel_path.as_bytes());
        hasher.update(b"\0");
        let mut file = root.open_file_readonly(rel_path)?;
        let mut total_bytes: u64 = 0;
        loop {
            check_cancelled(cancel, "tree digest")?;
            let bytes_read = file.read(&mut chunk_buf)?;
            if bytes_read == 0 {
                break;
            }
            if let Some(slice) = chunk_buf.get(..bytes_read) {
                hasher.update(slice);
            }
            total_bytes = total_bytes.saturating_add(u64::try_from(bytes_read).unwrap_or(u64::MAX));
        }
        hasher.update(b"\0len:");
        hasher.update(total_bytes.to_le_bytes());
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

fn check_cancelled(cancel: &CancelSignal, phase: &str) -> Result<(), SecurityError> {
    if cancel.is_cancelled() {
        return Err(SecurityError::Cancelled(format!(
            "security scan cancelled during {phase}"
        )));
    }
    Ok(())
}

fn build_inventory_walk_config() -> WalkConfig {
    let exclude_patterns = SKIPPED_TOP_DIRS
        .iter()
        .map(|dir| format!("/{dir}/"))
        .collect();
    WalkConfig {
        max_depth: MAX_PATH_DEPTH,
        max_entries: MAX_INVENTORY_WALK_ENTRIES,
        exclude_patterns,
        ..WalkConfig::default()
    }
}

fn collect_full_scoped_inventory(
    root: &ConfinedRoot,
    include_paths: &[String],
    exclude_paths: &[String],
    cancel: &CancelSignal,
) -> Result<ScopedInventory, SecurityError> {
    check_cancelled(cancel, "inventory walk")?;
    let walk_cfg = build_inventory_walk_config();
    let report = walk_confined(root, &walk_cfg)?;
    check_cancelled(cancel, "inventory collection")?;

    let mut files = Vec::new();
    for (entry_idx, entry) in report.entries.into_iter().enumerate() {
        if entry_idx.is_multiple_of(256) {
            check_cancelled(cancel, "inventory filtering")?;
        }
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
    }
    files.sort();

    let mut unreadable_dirs = Vec::new();
    for problem in report.problems {
        let is_dir_skip = matches!(
            problem.reason,
            WalkProblemReason::PermissionDenied
                | WalkProblemReason::SymlinkBlocked
                | WalkProblemReason::UnreadableDirectory
        );
        if !is_dir_skip || is_skipped_path(&problem.rel_path) {
            continue;
        }
        if !path_matches_scope(&problem.rel_path, include_paths, exclude_paths) {
            continue;
        }
        unreadable_dirs.push(problem.rel_path);
    }
    unreadable_dirs.sort();

    Ok(ScopedInventory {
        files,
        walk_truncated: report.truncated,
        walk_limit_reason: report.limit_reason,
        unreadable_dirs,
        omitted_problems: report.omitted_problems,
    })
}

const fn describe_walk_limit(reason: Option<WalkLimitReason>) -> &'static str {
    match reason {
        Some(WalkLimitReason::MaxEntries) => "max_entries",
        Some(WalkLimitReason::MaxDepth) => "max_depth",
        Some(WalkLimitReason::MaxScannedEntries) => "max_scanned_entries",
        Some(WalkLimitReason::MaxMatchSteps) => "max_match_steps",
        None => "walk_limit",
    }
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

struct ScanAccumulator {
    findings: Vec<SecurityFinding>,
    seen_fingerprints: BTreeSet<String>,
    files_scanned: u64,
    bytes_scanned: u64,
    oversized_file_count: usize,
    oversized_paths: Vec<String>,
    undecodable_file_count: usize,
    undecodable_paths: Vec<String>,
    findings_truncated: bool,
    finding_cap_path: Option<String>,
}

impl ScanAccumulator {
    const fn new() -> Self {
        Self {
            findings: Vec::new(),
            seen_fingerprints: BTreeSet::new(),
            files_scanned: 0,
            bytes_scanned: 0,
            oversized_file_count: 0,
            oversized_paths: Vec::new(),
            undecodable_file_count: 0,
            undecodable_paths: Vec::new(),
            findings_truncated: false,
            finding_cap_path: None,
        }
    }
}

struct ScanBatchParams {
    scan_id: String,
    created_at: String,
    producer: SecurityProducer,
    limits: StaticScanLimits,
    scrubber: SecretScrubber,
}

/// Cooperatively run the built-in confined static security analyzer across blocking file batches,
/// yielding back to the Tokio runtime between batches and polling `cancel` continuously so host
/// deadlines and cooperative cancellation take effect promptly without starving async workers.
pub(crate) async fn run_confined_static_scan_async(
    workspace_root: PathBuf,
    plan: SecurityScanPlan,
    scan_id: String,
    created_at: String,
    limits: StaticScanLimits,
    scrubber: SecretScrubber,
    cancel: CancelSignal,
) -> Result<StaticScanOutput, SecurityError> {
    check_cancelled(&cancel, "scan startup")?;
    let clamped = limits.clamped();

    let include_paths = plan.target.include_paths.clone();
    let exclude_paths = plan.target.exclude_paths.clone();
    let walk_cancel = cancel.clone();
    let (root, inventory) = tokio::task::spawn_blocking(move || {
        check_cancelled(&walk_cancel, "inventory open")?;
        let root = Arc::new(ConfinedRoot::open(&workspace_root)?);
        let inventory =
            collect_full_scoped_inventory(&root, &include_paths, &exclude_paths, &walk_cancel)?;
        Ok::<_, SecurityError>((root, inventory))
    })
    .await
    .map_err(|err| SecurityError::Store(format!("static scan inventory task failed: {err}")))??;

    check_cancelled(&cancel, "post-inventory")?;

    let mut deferred = Vec::new();
    if inventory.walk_truncated {
        deferred.push(SecurityCoverageDeferred {
            id: "walk-limit-exceeded".to_owned(),
            reason: format!(
                "Workspace walk stopped at `{}` before enumerating all scoped files",
                describe_walk_limit(inventory.walk_limit_reason)
            ),
            paths: Vec::new(),
        });
    }
    if !inventory.unreadable_dirs.is_empty() || inventory.omitted_problems > 0 {
        let total_dirs = inventory
            .unreadable_dirs
            .len()
            .saturating_add(inventory.omitted_problems);
        deferred.push(SecurityCoverageDeferred {
            id: "unreadable-directories".to_owned(),
            reason: format!(
                "{total_dirs} scoped director(y/ies) could not be traversed during confined scan"
            ),
            paths: inventory
                .unreadable_dirs
                .iter()
                .take(MAX_DEFERRED_PATHS)
                .cloned()
                .collect(),
        });
    }

    let files_to_scan = if inventory.files.len() > clamped.max_files {
        let omitted_count = inventory.files.len().saturating_sub(clamped.max_files);
        let omitted_sample: Vec<String> = inventory
            .files
            .iter()
            .skip(clamped.max_files)
            .take(MAX_DEFERRED_PATHS)
            .cloned()
            .collect();
        deferred.push(SecurityCoverageDeferred {
            id: "file-limit-exceeded".to_owned(),
            reason: format!(
                "Scan reached max_files limit ({}); {omitted_count} additional scoped file(s) were not scanned",
                clamped.max_files
            ),
            paths: omitted_sample,
        });
        inventory
            .files
            .into_iter()
            .take(clamped.max_files)
            .collect::<Vec<_>>()
    } else {
        inventory.files
    };

    let params = Arc::new(ScanBatchParams {
        scan_id,
        created_at,
        producer: SecurityProducer {
            kind: SecurityProducerKind::OmsNative,
            name: "OMS Native Security".to_owned(),
            version: Some(SECURITY_WORKFLOW_VERSION.to_owned()),
            vendor: Some("OMS".to_owned()),
            revision: None,
        },
        limits: clamped,
        scrubber,
    });

    let mut acc = ScanAccumulator::new();
    let mut offset: usize = 0;
    while offset < files_to_scan.len() {
        check_cancelled(&cancel, "batch dispatch")?;
        if acc.findings_truncated {
            break;
        }
        let batch_end = offset
            .saturating_add(ASYNC_SCAN_BATCH_FILES)
            .min(files_to_scan.len());
        let batch_files: Vec<String> = files_to_scan
            .get(offset..batch_end)
            .map_or_default(<[String]>::to_vec);
        offset = batch_end;

        let batch_root = Arc::clone(&root);
        let batch_params = Arc::clone(&params);
        let batch_cancel = cancel.clone();
        acc = tokio::task::spawn_blocking(move || {
            scan_file_batch(&batch_root, &batch_files, &batch_params, &batch_cancel, acc)
        })
        .await
        .map_err(|err| SecurityError::Store(format!("static scan batch task failed: {err}")))??;

        tokio::task::yield_now().await;
    }

    if acc.oversized_file_count > 0 {
        deferred.push(SecurityCoverageDeferred {
            id: "file-size-limit-exceeded".to_owned(),
            reason: format!(
                "{} file(s) exceeded max_file_bytes ({}) and had trailing bytes omitted",
                acc.oversized_file_count, clamped.max_file_bytes
            ),
            paths: acc.oversized_paths,
        });
    }
    if acc.undecodable_file_count > 0 {
        deferred.push(SecurityCoverageDeferred {
            id: "unsupported-text-encoding".to_owned(),
            reason: format!(
                "{} file(s) contained non-UTF-8 bytes; lossy analysis cannot prove complete coverage",
                acc.undecodable_file_count
            ),
            paths: acc.undecodable_paths,
        });
    }
    if acc.findings_truncated {
        let mut paths = Vec::new();
        if let Some(cap_path) = acc.finding_cap_path {
            paths.push(cap_path);
        }
        deferred.push(SecurityCoverageDeferred {
            id: "finding-limit-exceeded".to_owned(),
            reason: format!(
                "Scan reached max_findings limit ({}); additional findings were omitted",
                clamped.max_findings
            ),
            paths,
        });
    }

    let truncated = !deferred.is_empty();
    Ok(StaticScanOutput {
        findings: acc.findings,
        files_scanned: acc.files_scanned,
        bytes_scanned: acc.bytes_scanned,
        truncated,
        deferred,
    })
}

fn scan_file_batch(
    root: &ConfinedRoot,
    batch_files: &[String],
    params: &ScanBatchParams,
    cancel: &CancelSignal,
    mut acc: ScanAccumulator,
) -> Result<ScanAccumulator, SecurityError> {
    let max_read = usize::try_from(params.limits.max_file_bytes).unwrap_or(usize::MAX);
    for rel_path in batch_files {
        check_cancelled(cancel, "file read")?;
        if acc.findings_truncated {
            break;
        }
        let bounded = root.read_file_bounded(rel_path, max_read)?;
        acc.files_scanned = acc.files_scanned.saturating_add(1);
        acc.bytes_scanned = acc
            .bytes_scanned
            .saturating_add(u64::try_from(bounded.bytes.len()).unwrap_or(u64::MAX));

        if bounded.truncated {
            acc.oversized_file_count = acc.oversized_file_count.saturating_add(1);
            if acc.oversized_paths.len() < MAX_DEFERRED_PATHS {
                acc.oversized_paths.push(rel_path.clone());
            }
        }

        let text = match std::str::from_utf8(&bounded.bytes) {
            Ok(valid) => std::borrow::Cow::Borrowed(valid),
            Err(_) => {
                acc.undecodable_file_count = acc.undecodable_file_count.saturating_add(1);
                if acc.undecodable_paths.len() < MAX_DEFERRED_PATHS {
                    acc.undecodable_paths.push(rel_path.clone());
                }
                String::from_utf8_lossy(&bounded.bytes)
            }
        };

        for (line_idx, raw_line) in text.lines().enumerate() {
            if line_idx.is_multiple_of(CANCEL_POLL_LINE_INTERVAL) {
                check_cancelled(cancel, "line analysis")?;
            }
            if acc.findings_truncated {
                break;
            }
            let line_no = u32::try_from(line_idx.saturating_add(1)).unwrap_or(u32::MAX);
            for rule in STATIC_RULES {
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
                if acc.seen_fingerprints.contains(&fingerprint) {
                    continue;
                }
                if acc.findings.len() >= params.limits.max_findings {
                    acc.findings_truncated = true;
                    acc.finding_cap_path = Some(rel_path.clone());
                    break;
                }
                acc.seen_fingerprints.insert(fingerprint.clone());

                // Scrub excerpts immediately through `oms-redaction-kernel` so secrets are never
                // persisted unredacted inside finding evidence (`CS-55`).
                let trimmed_excerpt = raw_line.trim();
                let clipped_excerpt: String = trimmed_excerpt.chars().take(240).collect();
                let safe_excerpt = params.scrubber.scrub_text(&clipped_excerpt)?;
                let ev_id = create_evidence_id(&fingerprint, "Matched source line", 0);
                let occ_id = create_occurrence_id(&fingerprint, &locations);

                acc.findings.push(SecurityFinding {
                    id: create_finding_id(&fingerprint),
                    scan_id: params.scan_id.clone(),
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
                        producer: params.producer.clone(),
                        created_at: params.created_at.clone(),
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
    Ok(acc)
}
