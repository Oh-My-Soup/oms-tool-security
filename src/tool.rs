//! [`SecurityScanTool`] implementing [`oms_sdk::Tool`] across all 12 security scan actions
//! (`preflight`, `start`, `status`, `cancel`, `validate`, `list`, `compare`, `export_sarif`,
//! `cloud_scans`, `cloud_start`, `cloud_status`, `cloud_pull`) with fail-closed capability grant
//! enforcement (`CS-34`, `R13`, `R19`, `B5`).

mod grants;
mod input;

use std::{fmt, path::PathBuf, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, FsConstraints, MountMode,
    NetworkProtocol, RedirectPolicy, ResourceHandleId, SchedulingClass, SecretHandleId,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};

use self::grants::{
    default_cloud_origin, fencing_epochs_from_invocation, has_deny_all_network_grant,
    has_fs_read_grant, has_fs_write_grant, has_secret_use_grant, parse_lookback_arg,
    require_non_empty, security_scan_input_schema, target_request_from_input, write_confined_sarif,
};
pub use self::input::{
    SecurityScanAction, SecurityScanInput, ToolLookbackArg, ToolValidationEvidenceArg,
};
use crate::{
    cloud::{CloudSecurityClient, DEFAULT_CLOUD_SECRET_HANDLE, StartCloudScanRequest},
    coordinator::{
        MAX_KNOWLEDGE_BASE_FILE_BYTES, SecurityCoordinator, SecurityCoordinatorConfig,
        SecurityPreflightRequest, SecurityStartRequest, ValidationEvidenceInput,
    },
    error::SecurityError,
    store::FindingFilter,
    types::{
        DEFAULT_MAX_SARIF_JSON_BYTES, SECURITY_SCAN_TOOL_ID, SecurityDispositionStatus,
        SecuritySeverityLevel, SecurityValidationStatus, WORKSPACE_ROOT_HANDLE,
    },
};

/// Default `max_write_bytes` declared for workspace SARIF/store writes (`16 MiB`).
const DEFAULT_MAX_WRITE_BYTES: u64 = 16 * 1024 * 1024;

/// Configuration for [`SecurityScanTool`].
#[derive(Clone)]
pub struct SecurityScanToolConfig {
    /// Coordinator settings (workspace root, optional db path, scanner, scrubber, clock).
    pub coordinator: SecurityCoordinatorConfig,
    /// Optional DNS-pinned [`CloudSecurityClient`] enabling `cloud_*` actions.
    pub cloud_client: Option<Arc<CloudSecurityClient>>,
    /// Workspace root resource handle required on `FsRead`/`FsWrite` grants.
    pub workspace_root_handle: String,
}

impl fmt::Debug for SecurityScanToolConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityScanToolConfig")
            .field("coordinator", &self.coordinator)
            .field("cloud_enabled", &self.cloud_client.is_some())
            .field("workspace_root_handle", &self.workspace_root_handle)
            .finish()
    }
}

impl SecurityScanToolConfig {
    /// Construct a default configuration anchored at `workspace_root`.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            coordinator: SecurityCoordinatorConfig::new(workspace_root),
            cloud_client: None,
            workspace_root_handle: WORKSPACE_ROOT_HANDLE.to_owned(),
        }
    }

    /// Override the SQLite store file path inside the workspace.
    pub fn with_db_path(mut self, db_path: impl Into<PathBuf>) -> Self {
        self.coordinator.db_path = Some(db_path.into());
        self
    }

    /// Attach a DNS-pinned [`CloudSecurityClient`] for `cloud_*` actions.
    pub fn with_cloud_client(mut self, client: Arc<CloudSecurityClient>) -> Self {
        self.cloud_client = Some(client);
        self
    }
}

/// Slot 3 Security Scan tool implementing [`oms_sdk::Tool`].
pub struct SecurityScanTool {
    coordinator: Arc<SecurityCoordinator>,
    cloud_client: Option<Arc<CloudSecurityClient>>,
    workspace_root_handle: String,
}

impl fmt::Debug for SecurityScanTool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityScanTool")
            .field("workspace_root_handle", &self.workspace_root_handle)
            .field("cloud_enabled", &self.cloud_client.is_some())
            .finish_non_exhaustive()
    }
}

impl SecurityScanTool {
    /// Construct a [`SecurityScanTool`] with lazy SQLite store initialization.
    pub fn new(config: SecurityScanToolConfig) -> Self {
        Self {
            coordinator: Arc::new(SecurityCoordinator::new_lazy(config.coordinator)),
            cloud_client: config.cloud_client,
            workspace_root_handle: config.workspace_root_handle,
        }
    }

    /// Construct a [`SecurityScanTool`] wrapping an existing [`SecurityCoordinator`].
    pub fn with_coordinator(
        coordinator: Arc<SecurityCoordinator>,
        cloud_client: Option<Arc<CloudSecurityClient>>,
    ) -> Self {
        Self {
            coordinator,
            cloud_client,
            workspace_root_handle: WORKSPACE_ROOT_HANDLE.to_owned(),
        }
    }

    /// Borrow the underlying [`SecurityCoordinator`].
    pub fn coordinator(&self) -> &Arc<SecurityCoordinator> {
        &self.coordinator
    }

    fn cloud_origin(&self) -> String {
        self.cloud_client
            .as_ref()
            .map_or_else(default_cloud_origin, |client| client.origin().to_owned())
    }

    fn cloud_protocol(&self) -> NetworkProtocol {
        if self.cloud_origin().starts_with("http://") {
            NetworkProtocol::Http
        } else {
            NetworkProtocol::Https
        }
    }

    fn cloud_secret_handle(&self) -> Option<SecretHandleId> {
        self.cloud_client
            .as_ref()
            .map(|client| client.secret_handle().clone())
            .or_else(|| SecretHandleId::new(DEFAULT_CLOUD_SECRET_HANDLE).ok())
    }

    fn required_read_bytes_for(
        &self,
        action: SecurityScanAction,
        has_knowledge_bases: bool,
    ) -> u64 {
        let scan_file_bytes = self
            .coordinator
            .config()
            .scan_limits
            .clamped()
            .max_file_bytes;
        match action {
            SecurityScanAction::Preflight | SecurityScanAction::Start => {
                if has_knowledge_bases {
                    scan_file_bytes.max(MAX_KNOWLEDGE_BASE_FILE_BYTES)
                } else {
                    scan_file_bytes
                }
            }
            _ => 1,
        }
    }

    fn required_capabilities_for(
        &self,
        action: SecurityScanAction,
        writes_output_file: bool,
        has_knowledge_bases: bool,
    ) -> Vec<CapabilitySpec> {
        let mut caps = Vec::new();
        let root_handle = ResourceHandleId::new(self.workspace_root_handle.clone()).ok();

        let needs_fs_read_tree = matches!(
            action,
            SecurityScanAction::Preflight | SecurityScanAction::Start
        );
        let needs_fs_read = needs_fs_read_tree
            || matches!(
                action,
                SecurityScanAction::Status
                    | SecurityScanAction::List
                    | SecurityScanAction::Compare
                    | SecurityScanAction::ExportSarif
            );
        let needs_fs_write = matches!(
            action,
            SecurityScanAction::Preflight
                | SecurityScanAction::Start
                | SecurityScanAction::Cancel
                | SecurityScanAction::Validate
                | SecurityScanAction::CloudPull
        ) || (action == SecurityScanAction::ExportSarif && writes_output_file);
        let needs_cloud = matches!(
            action,
            SecurityScanAction::CloudScans
                | SecurityScanAction::CloudStart
                | SecurityScanAction::CloudStatus
                | SecurityScanAction::CloudPull
        );

        if let Some(handle) = root_handle {
            if needs_fs_read {
                let req_bytes = self.required_read_bytes_for(action, has_knowledge_bases);
                caps.push(CapabilitySpec::FsRead {
                    root_handle: handle.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: needs_fs_read_tree.then_some(req_bytes),
                        allow_list_dir: needs_fs_read_tree,
                        allow_subdirectories: needs_fs_read_tree,
                        allowed_extensions: Vec::new(),
                    },
                });
            }
            if needs_fs_write {
                caps.push(CapabilitySpec::FsWrite {
                    root_handle: handle,
                    subpath: None,
                    max_write_bytes: Some(DEFAULT_MAX_WRITE_BYTES),
                });
            }
        }

        if needs_cloud {
            let origin = self.cloud_origin();
            caps.push(CapabilitySpec::NetworkConnect {
                origin: origin.clone(),
                protocol: self.cloud_protocol(),
                redirect_policy: RedirectPolicy::DenyAll,
            });
            if let Some(secret_handle) = self.cloud_secret_handle() {
                caps.push(CapabilitySpec::SecretUse {
                    secret_handle,
                    destination_origin: origin,
                    operation: action.as_str().to_owned(),
                });
            }
        }

        caps
    }

    fn verify_grants(
        &self,
        action: SecurityScanAction,
        writes_output_file: bool,
        has_knowledge_bases: bool,
        granted: &[CapabilitySpec],
    ) -> Result<(), SdkError> {
        if granted.is_empty() {
            return Err(SdkError::CapabilityDenied(format!(
                "security_scan action `{}` denied fail-closed: empty granted_capabilities",
                action.as_str()
            )));
        }

        let needs_fs_read_tree = matches!(
            action,
            SecurityScanAction::Preflight | SecurityScanAction::Start
        );
        let needs_fs_read = needs_fs_read_tree
            || matches!(
                action,
                SecurityScanAction::Status
                    | SecurityScanAction::List
                    | SecurityScanAction::Compare
                    | SecurityScanAction::ExportSarif
            );
        let needs_fs_write = matches!(
            action,
            SecurityScanAction::Preflight
                | SecurityScanAction::Start
                | SecurityScanAction::Cancel
                | SecurityScanAction::Validate
                | SecurityScanAction::CloudPull
        ) || (action == SecurityScanAction::ExportSarif && writes_output_file);
        let needs_cloud = matches!(
            action,
            SecurityScanAction::CloudScans
                | SecurityScanAction::CloudStart
                | SecurityScanAction::CloudStatus
                | SecurityScanAction::CloudPull
        );

        let required_read_bytes = self.required_read_bytes_for(action, has_knowledge_bases);
        if needs_fs_read
            && !has_fs_read_grant(
                granted,
                &self.workspace_root_handle,
                needs_fs_read_tree,
                required_read_bytes,
            )
        {
            return Err(SdkError::CapabilityDenied(format!(
                "security_scan action `{}` requires FsRead grant on `{}` (max_read_bytes >= {required_read_bytes}){}",
                action.as_str(),
                self.workspace_root_handle,
                if needs_fs_read_tree {
                    " with allow_list_dir and allow_subdirectories"
                } else {
                    ""
                }
            )));
        }

        if needs_fs_write && !has_fs_write_grant(granted, &self.workspace_root_handle, 1) {
            return Err(SdkError::CapabilityDenied(format!(
                "security_scan action `{}` requires FsWrite grant on `{}`",
                action.as_str(),
                self.workspace_root_handle
            )));
        }

        if needs_cloud {
            let expected_origin = self.cloud_origin();
            let expected_proto = self.cloud_protocol();
            if !has_deny_all_network_grant(granted, &expected_origin, expected_proto) {
                return Err(SdkError::CapabilityDenied(format!(
                    "security_scan action `{}` requires NetworkConnect grant for `{expected_origin}` with RedirectPolicy::DenyAll",
                    action.as_str()
                )));
            }
            let Some(expected_secret) = self.cloud_secret_handle() else {
                return Err(SdkError::CapabilityDenied(
                    "cloud secret handle is not configured".to_owned(),
                ));
            };
            if !has_secret_use_grant(granted, &expected_secret, &expected_origin) {
                return Err(SdkError::CapabilityDenied(format!(
                    "security_scan action `{}` requires SecretUse grant for `{expected_secret}` targeting `{expected_origin}`",
                    action.as_str()
                )));
            }
        }

        Ok(())
    }

    fn require_cloud_client(&self) -> Result<&Arc<CloudSecurityClient>, SecurityError> {
        self.cloud_client.as_ref().ok_or_else(|| {
            SecurityError::CapabilityDenied(
                "cloud security actions require a configured pinning-capable CloudSecurityClient"
                    .to_owned(),
            )
        })
    }

    async fn dispatch(
        &self,
        input: SecurityScanInput,
        invocation: &ToolInvocation,
        ctx: &ToolExecutionContext,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        match input.action {
            SecurityScanAction::Preflight => self.handle_preflight(&input),
            SecurityScanAction::Start => self.handle_start(&input, invocation, ctx).await,
            SecurityScanAction::Status => self.handle_status(&input),
            SecurityScanAction::Cancel => self.handle_cancel(&input),
            SecurityScanAction::Validate => self.handle_validate(input),
            SecurityScanAction::List => self.handle_list(&input),
            SecurityScanAction::Compare => self.handle_compare(&input),
            SecurityScanAction::ExportSarif => self.handle_export_sarif(&input, invocation),
            SecurityScanAction::CloudScans => self.handle_cloud_scans(invocation).await,
            SecurityScanAction::CloudStart => self.handle_cloud_start(input, invocation).await,
            SecurityScanAction::CloudStatus => self.handle_cloud_status(&input, invocation).await,
            SecurityScanAction::CloudPull => self.handle_cloud_pull(&input, invocation).await,
        }
    }

    fn handle_preflight(
        &self,
        input: &SecurityScanInput,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let target_req = target_request_from_input(input)?;
        let plan = self.coordinator.preflight(&SecurityPreflightRequest {
            target: target_req,
            knowledge_base_paths: input.knowledge_base_paths.clone().unwrap_or_default(),
            model: None,
        })?;
        let text = format!(
            "Security plan {} is ready. Fingerprint: {}. Start it with action=start and plan_id={}.",
            plan.id, plan.fingerprint, plan.id
        );
        Ok((
            text,
            serde_json::json!({ "action": "preflight", "plan": plan }),
        ))
    }

    async fn handle_start(
        &self,
        input: &SecurityScanInput,
        invocation: &ToolInvocation,
        ctx: &ToolExecutionContext,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let plan_id = require_non_empty(input.plan_id.as_deref(), "plan_id")?;
        if let Some(plan) = self.coordinator.store()?.get_plan(plan_id)? {
            if !plan.knowledge_bases.is_empty() {
                let kb_req = self.required_read_bytes_for(SecurityScanAction::Start, true);
                if !has_fs_read_grant(
                    &invocation.granted_capabilities,
                    &self.workspace_root_handle,
                    true,
                    kb_req,
                ) {
                    return Err(SecurityError::CapabilityDenied(format!(
                        "security_scan start for plan `{plan_id}` with knowledge_bases requires FsRead max_read_bytes >= {kb_req}"
                    )));
                }
            }
        }
        let req = SecurityStartRequest {
            plan_id: plan_id.to_owned(),
            background: input.background.unwrap_or(false),
        };
        let snapshot = self.coordinator.start(&req, ctx.cancel.clone()).await?;
        let text = format!(
            "Security scan {} ({}): {} ({} finding(s)).",
            snapshot.scan_id,
            snapshot.operation_id,
            snapshot.state.as_str(),
            snapshot.finding_count
        );
        Ok((
            text,
            serde_json::json!({ "action": "start", "operation": snapshot }),
        ))
    }

    fn handle_status(
        &self,
        input: &SecurityScanInput,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let op_id = require_non_empty(input.operation_id.as_deref(), "operation_id")?;
        let snapshot = self.coordinator.status(op_id)?.ok_or_else(|| {
            SecurityError::NotFound(format!("unknown security operation `{op_id}`"))
        })?;
        let text = format!(
            "Security scan {}: {}; {} finding(s).",
            snapshot.scan_id,
            snapshot.state.as_str(),
            snapshot.finding_count
        );
        Ok((
            text,
            serde_json::json!({ "action": "status", "operation": snapshot }),
        ))
    }

    fn handle_cancel(
        &self,
        input: &SecurityScanInput,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let op_id = require_non_empty(input.operation_id.as_deref(), "operation_id")?;
        let cancelled = self.coordinator.cancel(op_id)?;
        let operation = self.coordinator.status(op_id)?;
        let text = if cancelled {
            format!("Cancellation requested for {op_id}.")
        } else {
            format!("No running operation {op_id}.")
        };
        Ok((
            text,
            serde_json::json!({
                "action": "cancel",
                "cancelled": cancelled,
                "operation": operation,
            }),
        ))
    }

    fn handle_validate(
        &self,
        input: SecurityScanInput,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let scan_id = require_non_empty(input.scan_id.as_deref(), "scan_id")?;
        let finding_id = require_non_empty(input.finding_id.as_deref(), "finding_id")?;
        let status_raw =
            require_non_empty(input.validation_status.as_deref(), "validation_status")?;
        let status = SecurityValidationStatus::parse(status_raw)?;
        let summary = require_non_empty(input.validation_summary.as_deref(), "validation_summary")?;
        let evidence: Vec<ValidationEvidenceInput> = input
            .validation_evidence
            .unwrap_or_default()
            .into_iter()
            .map(|item| ValidationEvidenceInput {
                label: item.label,
                explanation: item.explanation,
            })
            .collect();
        let updated = self
            .coordinator
            .validate_finding(scan_id, finding_id, status, summary, &evidence)?;
        let text = format!(
            "Finding {} validation is now {}.",
            updated.id,
            updated.validation.status.as_str()
        );
        Ok((
            text,
            serde_json::json!({ "action": "validate", "finding": updated }),
        ))
    }

    fn handle_list(
        &self,
        input: &SecurityScanInput,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        if let Some(scan_id) = input
            .scan_id
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            let filter = FindingFilter {
                severity: input
                    .severity
                    .as_deref()
                    .map(SecuritySeverityLevel::parse)
                    .transpose()?,
                validation_status: input
                    .validation_status
                    .as_deref()
                    .map(SecurityValidationStatus::parse)
                    .transpose()?,
                disposition_status: input
                    .disposition_status
                    .as_deref()
                    .map(SecurityDispositionStatus::parse)
                    .transpose()?,
                limit: input.limit,
            };
            let findings = self.coordinator.list_findings(scan_id, &filter)?;
            let text = format!("Listed {} finding(s) for scan {scan_id}.", findings.len());
            Ok((
                text,
                serde_json::json!({ "action": "list", "scan_id": scan_id, "findings": findings }),
            ))
        } else {
            let scans = self.coordinator.list_scans(input.limit)?;
            let text = format!("Listed {} security scan(s).", scans.len());
            Ok((
                text,
                serde_json::json!({ "action": "list", "scans": scans }),
            ))
        }
    }

    fn handle_compare(
        &self,
        input: &SecurityScanInput,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let before_id = require_non_empty(input.before_scan_id.as_deref(), "before_scan_id")?;
        let after_id = require_non_empty(input.after_scan_id.as_deref(), "after_scan_id")?;
        let mode = input.compare_mode.as_deref().map_or("lineage", str::trim);
        match mode {
            "lineage" => {
                let report = self.coordinator.compare_lineage(before_id, after_id)?;
                let text = format!(
                    "Compared {before_id} -> {after_id}: {} unchanged, {} new, {} resolved.",
                    report.unchanged, report.introduced, report.resolved
                );
                Ok((
                    text,
                    serde_json::json!({
                        "action": "compare",
                        "mode": "lineage",
                        "comparison": report,
                    }),
                ))
            }
            "differential" => {
                let report = self.coordinator.compare_producers(before_id, after_id)?;
                let text = format!(
                    "Differential {before_id} vs {after_id}: {} matched (recall {:.2}, precision {:.2}, jaccard {:.2}).",
                    report.matched_finding_count,
                    report.recall_against_reference,
                    report.precision_against_reference,
                    report.jaccard_overlap
                );
                Ok((
                    text,
                    serde_json::json!({
                        "action": "compare",
                        "mode": "differential",
                        "differential": report,
                    }),
                ))
            }
            other => Err(SecurityError::InvalidArgument(format!(
                "unsupported compare_mode `{other}` (expected `lineage` or `differential`)"
            ))),
        }
    }

    fn handle_export_sarif(
        &self,
        input: &SecurityScanInput,
        invocation: &ToolInvocation,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let scan_id = require_non_empty(input.scan_id.as_deref(), "scan_id")?;
        let sarif_json = self.coordinator.export_sarif(scan_id)?;
        if sarif_json.len() > DEFAULT_MAX_SARIF_JSON_BYTES {
            return Err(SecurityError::LimitExceeded(format!(
                "exported SARIF length {} exceeds limit {DEFAULT_MAX_SARIF_JSON_BYTES}",
                sarif_json.len()
            )));
        }
        let written_path = if let Some(raw_out) = input
            .output_path
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            let byte_len = u64::try_from(sarif_json.len()).unwrap_or(u64::MAX);
            if !has_fs_write_grant(
                &invocation.granted_capabilities,
                &self.workspace_root_handle,
                byte_len,
            ) {
                return Err(SecurityError::CapabilityDenied(format!(
                    "FsWrite grant on `{}` does not permit writing {byte_len} SARIF bytes",
                    self.workspace_root_handle
                )));
            }
            let rel = write_confined_sarif(
                &self.coordinator.config().workspace_root,
                raw_out,
                sarif_json.as_bytes(),
            )?;
            Some(rel)
        } else {
            None
        };

        let text = match &written_path {
            Some(rel) => format!(
                "Exported redacted SARIF 2.1.0 for scan {scan_id} to `{rel}` ({} bytes).",
                sarif_json.len()
            ),
            None => format!(
                "Exported redacted SARIF 2.1.0 for scan {scan_id} ({} bytes).",
                sarif_json.len()
            ),
        };
        Ok((
            text,
            serde_json::json!({
                "action": "export_sarif",
                "scan_id": scan_id,
                "output_path": written_path,
                "sarif": sarif_json,
            }),
        ))
    }

    async fn handle_cloud_scans(
        &self,
        invocation: &ToolInvocation,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let client = self.require_cloud_client()?;
        let configs = client
            .list_all_configurations(fencing_epochs_from_invocation(invocation))
            .await?;
        let text = if configs.is_empty() {
            "No Codex Security cloud scan configurations are available.".to_owned()
        } else {
            configs
                .iter()
                .map(|item| {
                    format!(
                        "{} {} repo={} environment={} {}",
                        item.id,
                        item.current_step.as_deref().unwrap_or("unknown"),
                        item.repository_id,
                        item.environment_id,
                        item.repository_url
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        Ok((
            text,
            serde_json::json!({ "action": "cloud_scans", "cloud_configurations": configs }),
        ))
    }

    async fn handle_cloud_start(
        &self,
        input: SecurityScanInput,
        invocation: &ToolInvocation,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let client = self.require_cloud_client()?;
        let repository_id = require_non_empty(input.repository_id.as_deref(), "repository_id")?;
        let repository_url = require_non_empty(input.repository_url.as_deref(), "repository_url")?;
        let environment_id = require_non_empty(input.environment_id.as_deref(), "environment_id")?;
        let lookback = parse_lookback_arg(input.lookback_days.as_ref())?;
        let started = client
            .start_scan(
                &StartCloudScanRequest {
                    repository_id: repository_id.to_owned(),
                    repository_url: repository_url.to_owned(),
                    environment_id: environment_id.to_owned(),
                    lookback,
                    maintainer_attack_concerns: input.maintainer_attack_concerns,
                    maintainer_focus_areas: input.maintainer_focus_areas,
                    maintainer_additional_context: input.maintainer_additional_context,
                },
                fencing_epochs_from_invocation(invocation),
            )
            .await?;
        let text = format!(
            "Codex Security cloud scan {} started for {}.",
            started.id, started.repository_url
        );
        Ok((
            text,
            serde_json::json!({ "action": "cloud_start", "cloud_scan": started }),
        ))
    }

    async fn handle_cloud_status(
        &self,
        input: &SecurityScanInput,
        invocation: &ToolInvocation,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let client = self.require_cloud_client()?;
        let config_id = require_non_empty(
            input.cloud_configuration_id.as_deref(),
            "cloud_configuration_id",
        )?;
        let stats = client
            .get_stats(config_id, fencing_epochs_from_invocation(invocation))
            .await?;
        let text = format!(
            "Codex Security cloud scan {}: {}; {} finished commit(s), {} pending.",
            stats.configuration_id,
            stats.current_step.as_deref().unwrap_or("unknown"),
            stats.finished_commits,
            stats.pending_commits
        );
        Ok((
            text,
            serde_json::json!({ "action": "cloud_status", "cloud_stats": stats }),
        ))
    }

    async fn handle_cloud_pull(
        &self,
        input: &SecurityScanInput,
        invocation: &ToolInvocation,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let client = self.require_cloud_client()?;
        let config_id = require_non_empty(
            input.cloud_configuration_id.as_deref(),
            "cloud_configuration_id",
        )?;
        let store = self.coordinator.store()?;
        let repo_root = self
            .coordinator
            .config()
            .workspace_root
            .to_string_lossy()
            .into_owned();
        let bundle = client
            .pull_results(
                config_id,
                &repo_root,
                input.expected_repo_url.as_deref(),
                store.as_ref(),
                fencing_epochs_from_invocation(invocation),
            )
            .await?;
        let text = format!(
            "Imported {} Codex Security cloud finding(s) as security scan {}.",
            bundle.findings.len(),
            bundle.scan.id
        );
        Ok((
            text,
            serde_json::json!({
                "action": "cloud_pull",
                "imported_scan": {
                    "id": bundle.scan.id,
                    "finding_count": bundle.findings.len(),
                },
            }),
        ))
    }
}

#[async_trait]
impl Tool for SecurityScanTool {
    fn descriptor(&self) -> ToolDescriptor {
        let mut required_capabilities = Vec::new();
        if let Ok(root_handle) = ResourceHandleId::new(self.workspace_root_handle.clone()) {
            required_capabilities.push(CapabilitySpec::FsRead {
                root_handle: root_handle.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            });
            required_capabilities.push(CapabilitySpec::FsWrite {
                root_handle,
                subpath: None,
                max_write_bytes: Some(DEFAULT_MAX_WRITE_BYTES),
            });
        }

        ToolDescriptor {
            tool_id: SECURITY_SCAN_TOOL_ID.to_owned(),
            description: "Run workspace-confined security scans, persist and validate findings in SQLite WAL, compare scan lineage, export redacted SARIF 2.1.0, and perform brokered DNS-pinned Codex Security cloud operations."
                .to_owned(),
            input_schema_json: security_scan_input_schema(),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities,
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let parsed: SecurityScanInput =
            serde_json::from_value(arguments.clone()).map_err(|err| {
                SdkError::InvalidArgument(format!("invalid security_scan arguments: {err}"))
            })?;
        let writes_output = parsed
            .output_path
            .as_deref()
            .is_some_and(|val| !val.trim().is_empty());
        let has_kbs = parsed
            .knowledge_base_paths
            .as_ref()
            .is_some_and(|paths| !paths.is_empty());
        Ok(self.required_capabilities_for(parsed.action, writes_output, has_kbs))
    }

    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        let parsed: SecurityScanInput = serde_json::from_value(arguments.clone()).ok()?;
        let root_handle = ResourceHandleId::new(self.workspace_root_handle.clone()).ok()?;
        let writes_output = parsed
            .output_path
            .as_deref()
            .is_some_and(|val| !val.trim().is_empty());
        let mutating = matches!(
            parsed.action,
            SecurityScanAction::Preflight
                | SecurityScanAction::Start
                | SecurityScanAction::Cancel
                | SecurityScanAction::Validate
                | SecurityScanAction::CloudPull
        ) || (parsed.action == SecurityScanAction::ExportSarif && writes_output);

        if mutating {
            Some(ConflictFootprint {
                read_resources: vec![root_handle.clone()],
                write_resources: vec![root_handle],
                exclusive_lock_keys: vec!["oms-tool-security:store".to_owned()],
            })
        } else {
            Some(ConflictFootprint {
                read_resources: vec![root_handle],
                write_resources: Vec::new(),
                exclusive_lock_keys: Vec::new(),
            })
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if invocation.granted_capabilities.is_empty() {
            return Err(SdkError::CapabilityDenied(
                "security_scan denied fail-closed: granted_capabilities is empty".to_owned(),
            ));
        }

        let input: SecurityScanInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(format!("invalid security_scan arguments: {err}"))
            })?;
        let writes_output = input
            .output_path
            .as_deref()
            .is_some_and(|val| !val.trim().is_empty());
        let has_kbs = input
            .knowledge_base_paths
            .as_ref()
            .is_some_and(|paths| !paths.is_empty());
        self.verify_grants(
            input.action,
            writes_output,
            has_kbs,
            &invocation.granted_capabilities,
        )?;

        let (text, details) = self
            .dispatch(input, &invocation, &ctx)
            .await
            .map_err(SdkError::from)?;

        let scrubber = &self.coordinator.config().scrubber;
        let sanitized_text = oms_sdk::sanitize_terminal_text(&text);
        let scrubbed_text = scrubber
            .scrub_text(&sanitized_text)
            .map_err(SdkError::from)?;
        let scrubbed_details = scrubber
            .scrub_and_sanitize_json_value(&details)
            .map_err(SdkError::from)?;
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: oms_sdk::sanitize_terminal_text(&scrubbed_text),
            }],
            details_json: scrubbed_details,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
