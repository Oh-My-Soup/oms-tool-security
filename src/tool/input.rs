//! Typed request argument DTOs and action enum for [`crate::tool::SecurityScanTool`].

use serde::{Deserialize, Serialize};

/// Supported `security_scan` tool action names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityScanAction {
    Preflight,
    Start,
    Status,
    Cancel,
    Validate,
    List,
    Compare,
    ExportSarif,
    CloudScans,
    CloudStart,
    CloudStatus,
    CloudPull,
}

impl SecurityScanAction {
    /// Canonical lowercase action identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Start => "start",
            Self::Status => "status",
            Self::Cancel => "cancel",
            Self::Validate => "validate",
            Self::List => "list",
            Self::Compare => "compare",
            Self::ExportSarif => "export_sarif",
            Self::CloudScans => "cloud_scans",
            Self::CloudStart => "cloud_start",
            Self::CloudStatus => "cloud_status",
            Self::CloudPull => "cloud_pull",
        }
    }
}

/// Optional validation evidence entry supplied in tool JSON arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolValidationEvidenceArg {
    pub label: String,
    pub explanation: String,
}

/// Lookback parameter accepted by `cloud_start` (`integer >= 1` or `"all"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ToolLookbackArg {
    Days(u32),
    Label(String),
}

/// Typed deserialization model for `security_scan` JSON arguments.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityScanInput {
    pub action: SecurityScanAction,
    #[serde(default)]
    pub plan_id: Option<String>,
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub target_kind: Option<String>,
    #[serde(default)]
    pub include_paths: Option<Vec<String>>,
    #[serde(default)]
    pub exclude_paths: Option<Vec<String>>,
    #[serde(default)]
    pub base_revision: Option<String>,
    #[serde(default)]
    pub head_revision: Option<String>,
    #[serde(default)]
    pub knowledge_base_paths: Option<Vec<String>>,
    #[serde(default)]
    pub background: Option<bool>,
    #[serde(default)]
    pub scan_id: Option<String>,
    #[serde(default)]
    pub before_scan_id: Option<String>,
    #[serde(default)]
    pub after_scan_id: Option<String>,
    #[serde(default)]
    pub compare_mode: Option<String>,
    #[serde(default)]
    pub finding_id: Option<String>,
    #[serde(default)]
    pub validation_status: Option<String>,
    #[serde(default)]
    pub validation_summary: Option<String>,
    #[serde(default)]
    pub validation_evidence: Option<Vec<ToolValidationEvidenceArg>>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub disposition_status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub cloud_configuration_id: Option<String>,
    #[serde(default)]
    pub repository_id: Option<String>,
    #[serde(default)]
    pub repository_url: Option<String>,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub lookback_days: Option<ToolLookbackArg>,
    #[serde(default)]
    pub maintainer_attack_concerns: Option<String>,
    #[serde(default)]
    pub maintainer_focus_areas: Option<String>,
    #[serde(default)]
    pub maintainer_additional_context: Option<String>,
    #[serde(default)]
    pub expected_repo_url: Option<String>,
}
