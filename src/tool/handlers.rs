//! Per-action dispatch handlers for [`crate::tool::SecurityScanTool`].

use std::sync::Arc;

use oms_contracts::ToolInvocation;
use oms_sdk::ToolExecutionContext;

use super::{
    SecurityScanAction, SecurityScanInput, SecurityScanTool,
    grants::{
        fencing_epochs_from_invocation, has_fs_read_grant, has_fs_write_grant,
        has_secret_use_grant, parse_lookback_arg, require_non_empty, target_request_from_input,
        write_confined_sarif,
    },
};
use crate::{
    cloud::StartCloudScanRequest,
    coordinator::{SecurityPreflightRequest, SecurityStartRequest, ValidationEvidenceInput},
    error::SecurityError,
    sarif::{SarifCodec, SarifExportOptions},
    store::{FindingFilter, WriteByteMeter},
    types::{
        DEFAULT_MAX_SARIF_JSON_BYTES, SecurityDispositionStatus, SecuritySeverityLevel,
        SecurityValidationStatus,
    },
};

impl SecurityScanTool {
    pub(super) async fn dispatch(
        &self,
        input: SecurityScanInput,
        invocation: &ToolInvocation,
        ctx: &ToolExecutionContext,
        write_meter: Option<Arc<WriteByteMeter>>,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        match input.action {
            SecurityScanAction::Preflight => {
                self.handle_preflight(&input, ctx, write_meter).await
            }
            SecurityScanAction::Start => {
                self.handle_start(&input, invocation, ctx, write_meter)
                    .await
            }
            SecurityScanAction::Status => self.handle_status(&input),
            SecurityScanAction::Cancel => self.handle_cancel(&input, write_meter.as_deref()),
            SecurityScanAction::Validate => self.handle_validate(input, write_meter.as_deref()),
            SecurityScanAction::List => self.handle_list(&input),
            SecurityScanAction::Compare => self.handle_compare(&input),
            SecurityScanAction::ExportSarif => {
                self.handle_export_sarif(&input, invocation, write_meter.as_deref())
            }
            SecurityScanAction::CloudScans => self.handle_cloud_scans(invocation).await,
            SecurityScanAction::CloudStart => self.handle_cloud_start(input, invocation).await,
            SecurityScanAction::CloudStatus => self.handle_cloud_status(&input, invocation).await,
            SecurityScanAction::CloudPull => {
                self.handle_cloud_pull(&input, invocation, write_meter.as_deref())
                    .await
            }
        }
    }

    fn require_cloud_operation_grant(
        &self,
        invocation: &ToolInvocation,
        action: SecurityScanAction,
    ) -> Result<(), SecurityError> {
        let expected_origin = self.cloud_origin();
        let Some(expected_secret) = self.cloud_secret_handle() else {
            return Err(SecurityError::CapabilityDenied(
                "cloud secret handle is not configured".to_owned(),
            ));
        };
        if !has_secret_use_grant(
            &invocation.granted_capabilities,
            &expected_secret,
            &expected_origin,
            action.as_str(),
        ) {
            return Err(SecurityError::CapabilityDenied(format!(
                "security_scan action `{}` requires SecretUse grant for `{expected_secret}` targeting `{expected_origin}` with operation `{}`",
                action.as_str(),
                action.as_str()
            )));
        }
        Ok(())
    }

    async fn handle_preflight(
        &self,
        input: &SecurityScanInput,
        ctx: &ToolExecutionContext,
        write_meter: Option<Arc<WriteByteMeter>>,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let target_req = target_request_from_input(input)?;
        let plan = self
            .coordinator
            .preflight_metered_async(
                &SecurityPreflightRequest {
                    target: target_req,
                    knowledge_base_paths: input.knowledge_base_paths.clone().unwrap_or_default(),
                    model: None,
                },
                ctx.cancel.clone(),
                write_meter,
            )
            .await?;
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
        write_meter: Option<Arc<WriteByteMeter>>,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let plan_id = require_non_empty(input.plan_id.as_deref(), "plan_id")?;
        if let Some(plan) = self
            .coordinator
            .store_metered(write_meter.as_deref())?
            .get_plan(plan_id)?
        {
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
        let snapshot = self
            .coordinator
            .start_metered(&req, ctx.cancel.clone(), write_meter)
            .await?;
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
        let snapshot = self.coordinator.status_readonly(op_id)?.ok_or_else(|| {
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
        write_meter: Option<&WriteByteMeter>,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let op_id = require_non_empty(input.operation_id.as_deref(), "operation_id")?;
        let cancelled = self.coordinator.cancel_metered(op_id, write_meter)?;
        let operation = self.coordinator.status_readonly(op_id)?;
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
        write_meter: Option<&WriteByteMeter>,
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
        let updated = self.coordinator.validate_finding_metered(
            scan_id,
            finding_id,
            status,
            summary,
            &evidence,
            write_meter,
        )?;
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
        let store_opt = self.coordinator.store_if_exists()?;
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
            let findings = match store_opt {
                Some(store) => store.list_findings(scan_id, &filter)?,
                None => Vec::new(),
            };
            let text = format!("Listed {} finding(s) for scan {scan_id}.", findings.len());
            Ok((
                text,
                serde_json::json!({ "action": "list", "scan_id": scan_id, "findings": findings }),
            ))
        } else {
            let scans = match store_opt {
                Some(store) => store.list_scans(input.limit)?,
                None => Vec::new(),
            };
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
        let store = self
            .coordinator
            .store_if_exists()?
            .ok_or_else(|| SecurityError::NotFound(format!("unknown before scan `{before_id}`")))?;
        match mode {
            "lineage" => {
                let report = store.compare_lineage(before_id, after_id)?;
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
                let report = store.compare_producers(before_id, after_id)?;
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
        write_meter: Option<&WriteByteMeter>,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        let scan_id = require_non_empty(input.scan_id.as_deref(), "scan_id")?;
        let store = self
            .coordinator
            .store_if_exists()?
            .ok_or_else(|| SecurityError::NotFound(format!("unknown security scan `{scan_id}`")))?;
        let bundle = store
            .get_bundle(scan_id)?
            .ok_or_else(|| SecurityError::NotFound(format!("unknown security scan `{scan_id}`")))?;
        let opts = SarifExportOptions::with_scrubber(self.coordinator.config().scrubber.clone());
        let sarif_json = SarifCodec::export_sarif_2_1(&bundle, &opts)?;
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
                write_meter,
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
        self.require_cloud_operation_grant(invocation, SecurityScanAction::CloudScans)?;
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
        self.require_cloud_operation_grant(invocation, SecurityScanAction::CloudStart)?;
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
        self.require_cloud_operation_grant(invocation, SecurityScanAction::CloudStatus)?;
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
        write_meter: Option<&WriteByteMeter>,
    ) -> Result<(String, serde_json::Value), SecurityError> {
        self.require_cloud_operation_grant(invocation, SecurityScanAction::CloudPull)?;
        let client = self.require_cloud_client()?;
        let config_id = require_non_empty(
            input.cloud_configuration_id.as_deref(),
            "cloud_configuration_id",
        )?;
        let store = self.coordinator.store_metered(write_meter)?;
        let repo_root = self
            .coordinator
            .config()
            .workspace_root
            .to_string_lossy()
            .into_owned();
        let bundle = client
            .pull_results_metered(
                config_id,
                &repo_root,
                input.expected_repo_url.as_deref(),
                store.as_ref(),
                fencing_epochs_from_invocation(invocation),
                write_meter,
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
