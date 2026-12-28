//! Core domain contracts and bounded resource limits (`CS-37`) for `oms-tool-security`.

mod ids;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use self::ids::{
    FindingFingerprintInput, canonical_json_value, canonical_security_json, create_evidence_id,
    create_finding_fingerprint, create_finding_id, create_occurrence_id, create_operation_id,
    create_plan_id, create_scan_id, encode_project_key, format_utc_iso8601,
    repository_relative_path, sha256_hex, validate_prefixed_id,
};
use crate::error::SecurityError;

/// Canonical tool identifier registered on `oms_sdk::Tool`.
pub const SECURITY_SCAN_TOOL_ID: &str = "security_scan";

/// Default workspace root resource handle advertised in `oms-module.toml`.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Default maximum SARIF 2.1.0 JSON payload size in bytes (`8 MiB`, `CS-37`).
pub const DEFAULT_MAX_SARIF_JSON_BYTES: usize = 8 * 1024 * 1024;

/// Hard upper cap on SARIF 2.1.0 JSON payload size in bytes (`16 MiB`, `CS-37`).
pub const HARD_MAX_SARIF_JSON_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum findings permitted per scan or import (`2,000`, `CS-37`).
pub const DEFAULT_MAX_FINDINGS_PER_SCAN: usize = 2_000;

/// Hard upper cap on findings permitted per scan or import (`10,000`, `CS-37`).
pub const HARD_MAX_FINDINGS_PER_SCAN: usize = 10_000;

/// Default maximum workspace files scanned in one local scan (`4,000`, `CS-37`).
pub const DEFAULT_MAX_SCAN_FILES: usize = 4_000;

/// Hard upper cap on workspace files scanned in one local scan (`20,000`, `CS-37`).
pub const HARD_MAX_SCAN_FILES: usize = 20_000;

/// Default maximum byte length read from any single scanned file (`512 KiB`, `CS-37`).
pub const DEFAULT_MAX_SCAN_FILE_BYTES: u64 = 512 * 1024;

/// Hard upper cap on per-file read bytes during local scanning (`4 MiB`, `CS-37`).
pub const HARD_MAX_SCAN_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum locations retained on any single finding occurrence (`CS-37`).
pub const MAX_LOCATIONS_PER_OCCURRENCE: usize = 64;

/// Maximum evidence items retained on any single finding (`CS-37`).
pub const MAX_EVIDENCE_PER_FINDING: usize = 64;

/// Default maximum rows returned by `list` queries (`CS-37`).
pub const DEFAULT_LIST_LIMIT: usize = 100;

/// Hard maximum rows returned by `list` queries (`CS-37`).
pub const HARD_MAX_LIST_LIMIT: usize = 1_000;

/// Workflow semantic version embedded in native scan provenance.
pub const SECURITY_WORKFLOW_VERSION: &str = "1.0.0";

/// Severity tier of a [`SecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySeverityLevel {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl SecuritySeverityLevel {
    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parse a severity level name (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            "informational" | "info" => Ok(Self::Informational),
            other => Err(SecurityError::InvalidArgument(format!(
                "unknown severity level `{other}`"
            ))),
        }
    }
}

/// Confidence tier of a [`SecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityConfidenceLevel {
    Low,
    Medium,
    High,
}

/// Lifecycle status of a persisted [`SecurityScan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityScanStatus {
    Planned,
    Running,
    Completed,
    Partial,
    Cancelled,
    Failed,
}

impl SecurityScanStatus {
    /// Canonical lowercase status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    /// Parse a stored status string.
    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        match raw.trim() {
            "planned" => Ok(Self::Planned),
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "partial" => Ok(Self::Partial),
            "cancelled" => Ok(Self::Cancelled),
            "failed" => Ok(Self::Failed),
            other => Err(SecurityError::InvalidArgument(format!(
                "unknown scan status `{other}`"
            ))),
        }
    }
}

/// Completeness classification for scan coverage metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityCoverageCompleteness {
    Complete,
    Partial,
    Unknown,
}

impl SecurityCoverageCompleteness {
    /// Canonical lowercase completeness string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }
}

/// Validation state assigned to a [`SecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityValidationStatus {
    Unvalidated,
    Validated,
    Rejected,
    Partial,
    Error,
}

impl SecurityValidationStatus {
    /// Canonical lowercase status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unvalidated => "unvalidated",
            Self::Validated => "validated",
            Self::Rejected => "rejected",
            Self::Partial => "partial",
            Self::Error => "error",
        }
    }

    /// Parse a validation status name.
    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        match raw.trim() {
            "unvalidated" => Ok(Self::Unvalidated),
            "validated" => Ok(Self::Validated),
            "rejected" => Ok(Self::Rejected),
            "partial" => Ok(Self::Partial),
            "error" => Ok(Self::Error),
            other => Err(SecurityError::InvalidArgument(format!(
                "unknown validation status `{other}`"
            ))),
        }
    }
}

/// Triage disposition of a [`SecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityDispositionStatus {
    Open,
    FalsePositive,
    AcceptedRisk,
    Fixed,
    WontFix,
}

impl SecurityDispositionStatus {
    /// Canonical lowercase disposition string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::FalsePositive => "false_positive",
            Self::AcceptedRisk => "accepted_risk",
            Self::Fixed => "fixed",
            Self::WontFix => "wont_fix",
        }
    }

    /// Parse a disposition status string.
    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        match raw.trim() {
            "open" => Ok(Self::Open),
            "false_positive" => Ok(Self::FalsePositive),
            "accepted_risk" => Ok(Self::AcceptedRisk),
            "fixed" => Ok(Self::Fixed),
            "wont_fix" | "wontfix" => Ok(Self::WontFix),
            other => Err(SecurityError::InvalidArgument(format!(
                "unknown disposition status `{other}`"
            ))),
        }
    }
}

/// Kind of target covered by a security scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTargetKind {
    Repository,
    ScopedPath,
    RefDiff,
    WorkingTree,
    Imported,
}

impl SecurityTargetKind {
    /// Parse a requestable target kind string.
    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        match raw.trim() {
            "repository" => Ok(Self::Repository),
            "scoped_path" => Ok(Self::ScopedPath),
            "ref_diff" => Ok(Self::RefDiff),
            "working_tree" => Ok(Self::WorkingTree),
            "imported" => Ok(Self::Imported),
            other => Err(SecurityError::InvalidArgument(format!(
                "unknown target_kind `{other}`"
            ))),
        }
    }
}

/// Origin producer classification of a security scan or finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityProducerKind {
    OmsNative,
    CodexSecurityBundle,
    CodexSecurityCloud,
    SarifImport,
}

/// Category of supporting evidence attached to a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEvidenceKind {
    Code,
    Trace,
    Validation,
    Note,
}

/// Producer descriptor for a scan or finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityProducer {
    pub kind: SecurityProducerKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

/// Upstream repository or bundle provenance metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityUpstreamProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
}

/// Provenance record attached to scans and findings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityProvenance {
    pub producer: SecurityProducer,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_at: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub source_ids: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vendor_fingerprints: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<SecurityUpstreamProvenance>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, serde_json::Value>,
}

/// Repository-relative source code location.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecurityLocation {
    pub path: String,
    pub start_line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_column: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// Supporting evidence entry attached to a [`SecurityFinding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvidence {
    pub id: String,
    pub kind: SecurityEvidenceKind,
    pub label: String,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SecurityLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
}

/// Single occurrence linking one or more locations to evidence identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityOccurrence {
    pub id: String,
    pub locations: Vec<SecurityLocation>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

/// Severity descriptor including optional numeric score (for example CVSS).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecuritySeverity {
    pub level: SecuritySeverityLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoring_system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
}

/// Confidence descriptor for a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfidence {
    pub level: SecurityConfidenceLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
}

/// Vulnerability taxonomy classification (`category`, `cwe`, optional `tags`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityTaxonomy {
    pub category: String,
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Validation status record on a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityValidation {
    pub status: SecurityValidationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validated_at: Option<String>,
}

/// Triage disposition record on a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityDisposition {
    pub status: SecurityDispositionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

/// Canonical security finding entity persisted in `FindingStore` and exchanged across SARIF and
/// cloud imports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub id: String,
    pub scan_id: String,
    pub fingerprint: String,
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    pub title: String,
    pub summary: String,
    pub severity: SecuritySeverity,
    pub confidence: SecurityConfidence,
    pub taxonomy: SecurityTaxonomy,
    pub occurrences: Vec<SecurityOccurrence>,
    #[serde(default)]
    pub evidence: Vec<SecurityEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    pub validation: SecurityValidation,
    pub disposition: SecurityDisposition,
    pub provenance: SecurityProvenance,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// Reviewed attack surface record inside [`SecurityCoverage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityCoverageSurface {
    pub id: String,
    pub label: String,
    pub disposition: String,
    #[serde(default)]
    pub receipt_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_area: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Deferred coverage item explaining what was not covered during a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityCoverageDeferred {
    pub id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// Explicit scope exclusion entry inside [`SecurityCoverage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityCoverageExclusion {
    pub pattern: String,
    pub reason: String,
}

/// Scan coverage accounting structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityCoverage {
    pub mode: String,
    pub completeness: SecurityCoverageCompleteness,
    pub inventory_strategy: String,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default)]
    pub surfaces: Vec<SecurityCoverageSurface>,
    #[serde(default)]
    pub explicit_exclusions: Vec<SecurityCoverageExclusion>,
    #[serde(default)]
    pub deferred: Vec<SecurityCoverageDeferred>,
}

/// Normalized target captured in a [`SecurityScanPlan`] or [`SecurityScan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityTarget {
    pub kind: SecurityTargetKind,
    pub repository_root: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_revision: Option<String>,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    pub tree_digest: String,
}

/// Requested scan target before preflight normalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityTargetRequest {
    pub kind: SecurityTargetKind,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_revision: Option<String>,
}

impl Default for SecurityTargetRequest {
    fn default() -> Self {
        Self {
            kind: SecurityTargetKind::Repository,
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
            base_revision: None,
            head_revision: None,
        }
    }
}

/// Immutable reference to an optional knowledge-base file hashed during preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityKnowledgeBaseRef {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// Non-secret model reference bound to a scan plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityModelRef {
    pub provider: String,
    pub model_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_level: Option<String>,
}

/// Pre-flighted, fingerprinted security scan plan persisted before execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityScanPlan {
    pub id: String,
    pub project_key: String,
    pub created_at: String,
    pub repository_root: String,
    pub target: SecurityTarget,
    #[serde(default)]
    pub knowledge_bases: Vec<SecurityKnowledgeBaseRef>,
    pub model: SecurityModelRef,
    pub config_fingerprint: String,
    pub workflow_fingerprint: String,
    pub fingerprint: String,
}

/// Runtime metrics recorded for a completed scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityScanMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_scanned: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_scanned: Option<u64>,
}

/// Persisted scan manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityScan {
    pub id: String,
    pub project_key: String,
    pub status: SecurityScanStatus,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    pub target: SecurityTarget,
    pub producer: SecurityProducer,
    pub provenance: SecurityProvenance,
    pub finding_ids: Vec<String>,
    pub coverage: SecurityCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<SecurityScanMetrics>,
}

/// Lightweight scan listing summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityScanSummary {
    pub id: String,
    pub status: SecurityScanStatus,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    pub producer: SecurityProducer,
    pub finding_count: usize,
    pub target: SecurityTarget,
}

/// Complete scan bundle coupling a [`SecurityScan`] with its [`SecurityFinding`] records.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityScanBundle {
    pub scan: SecurityScan,
    pub findings: Vec<SecurityFinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
}

/// Live lifecycle status of a coordinated security scan operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityOperationState {
    Queued,
    Preparing,
    Reviewing,
    Publishing,
    Completed,
    Partial,
    Cancelled,
    Failed,
}

impl SecurityOperationState {
    /// Canonical lowercase state string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Preparing => "preparing",
            Self::Reviewing => "reviewing",
            Self::Publishing => "publishing",
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    /// Parse a stored operation state string.
    pub fn parse(raw: &str) -> Result<Self, SecurityError> {
        match raw.trim() {
            "queued" => Ok(Self::Queued),
            "preparing" => Ok(Self::Preparing),
            "reviewing" => Ok(Self::Reviewing),
            "publishing" => Ok(Self::Publishing),
            "completed" => Ok(Self::Completed),
            "partial" => Ok(Self::Partial),
            "cancelled" => Ok(Self::Cancelled),
            "failed" => Ok(Self::Failed),
            other => Err(SecurityError::InvalidArgument(format!(
                "unknown operation state `{other}`"
            ))),
        }
    }

    /// Whether this state is terminal (no further transitions occur).
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Partial | Self::Cancelled | Self::Failed
        )
    }
}

/// Snapshot of a tracked scan operation returned by `start`, `status`, and `cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityOperationSnapshot {
    pub operation_id: String,
    pub plan_id: String,
    pub scan_id: String,
    pub state: SecurityOperationState,
    pub created_at: String,
    pub updated_at: String,
    pub finding_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
