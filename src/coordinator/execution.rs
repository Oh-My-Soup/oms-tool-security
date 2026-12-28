//! Scan execution lifecycle runner and state transitions for [`crate::coordinator::SecurityCoordinator`].

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

use oms_sdk::{CancelSignal, Clock};
use tokio::{sync::watch, task::JoinHandle};

use crate::{
    coordinator::SecurityScanRunner,
    error::SecurityError,
    redaction::SecretScrubber,
    store::{FindingStore, WriteByteMeter},
    types::{
        SECURITY_WORKFLOW_VERSION, SecurityCoverage, SecurityCoverageCompleteness,
        SecurityCoverageDeferred, SecurityOperationSnapshot, SecurityOperationState,
        SecurityProducer, SecurityProducerKind, SecurityProvenance, SecurityScan,
        SecurityScanBundle, SecurityScanMetrics, SecurityScanPlan, SecurityScanStatus,
        SecurityTargetKind, format_utc_iso8601,
    },
};

pub(crate) struct ActiveOperation {
    pub(crate) snapshot: SecurityOperationSnapshot,
    pub(crate) cancel_tx: watch::Sender<bool>,
    pub(crate) handle: Option<JoinHandle<SecurityOperationSnapshot>>,
}

pub(crate) struct ScanExecutionContext {
    pub(crate) workspace_root: PathBuf,
    pub(crate) plan: SecurityScanPlan,
    pub(crate) store: Arc<FindingStore>,
    pub(crate) runner: Arc<dyn SecurityScanRunner>,
    pub(crate) scrubber: SecretScrubber,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) active_ops: Arc<Mutex<BTreeMap<String, ActiveOperation>>>,
    pub(crate) write_meter: Option<Arc<WriteByteMeter>>,
}

/// Aborts the host-cancellation bridge task as soon as scan execution exits or is dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Bridge host `external_cancel` into the single operation `cancel_tx` channel so both
/// `SecurityCoordinator::cancel` and host invocation cancellation/deadlines drive the exact same
/// [`CancelSignal`] observed by the scan runner.
fn spawn_cancel_bridge(
    mut external_cancel: CancelSignal,
    cancel_tx: watch::Sender<bool>,
) -> AbortOnDrop {
    if external_cancel.is_cancelled() {
        let _prev = cancel_tx.send_replace(true);
    }
    let handle = tokio::spawn(async move {
        external_cancel.cancelled().await;
        let _prev = cancel_tx.send_replace(true);
    });
    AbortOnDrop(handle)
}

pub(crate) async fn execute_scan_operation(
    exec_ctx: ScanExecutionContext,
    mut snapshot: SecurityOperationSnapshot,
    cancel_tx: watch::Sender<bool>,
    op_cancel: &mut CancelSignal,
    external_cancel: CancelSignal,
) -> Result<SecurityOperationSnapshot, SecurityError> {
    let started_ms = exec_ctx.clock.now_unix_ms();
    let started_at = format_utc_iso8601(started_ms);
    let _cancel_bridge = spawn_cancel_bridge(external_cancel, cancel_tx);
    let meter = exec_ctx.write_meter.as_deref();

    snapshot.state = SecurityOperationState::Reviewing;
    snapshot.updated_at.clone_from(&started_at);
    snapshot.error = None;
    sync_active_op_memory(&snapshot, &exec_ctx.active_ops);

    let running_bundle = build_initial_bundle(
        &exec_ctx.plan,
        &snapshot,
        &started_at,
        SecurityScanStatus::Running,
        None,
    );
    if let Err(err) =
        exec_ctx
            .store
            .commit_scan_and_operation_metered(&running_bundle, &snapshot, meter)
    {
        if matches!(err, SecurityError::CapabilityDenied(_)) {
            prune_active_op(&snapshot.operation_id, &exec_ctx.active_ops);
            return Err(err);
        }
        update_snapshot_state(
            &mut snapshot,
            SecurityOperationState::Failed,
            Some(err.to_string()),
            &exec_ctx.store,
            &exec_ctx.active_ops,
            exec_ctx.clock.as_ref(),
            meter,
        );
        return Ok(snapshot);
    }

    if op_cancel.is_cancelled() {
        return Ok(finalize_cancelled(&exec_ctx, &mut snapshot, &started_at));
    }

    let runner_cancel = op_cancel.clone();
    let scan_result = tokio::select! {
        biased;
        res = exec_ctx.runner.run_scan(
            &exec_ctx.workspace_root,
            &exec_ctx.plan,
            &snapshot.scan_id,
            &started_at,
            &exec_ctx.scrubber,
            runner_cancel,
        ) => res,
        () = op_cancel.cancelled() => {
            Err(SecurityError::Cancelled("security scan cancelled".to_owned()))
        }
    };

    let finished_ms = exec_ctx.clock.now_unix_ms();
    let completed_at = format_utc_iso8601(finished_ms);
    let runtime_ms = finished_ms.saturating_sub(started_ms);

    match scan_result {
        Ok(output) => {
            let is_partial = output.truncated || !output.deferred.is_empty();
            let mut deferred = output.deferred;
            if is_partial && deferred.is_empty() {
                deferred.push(SecurityCoverageDeferred {
                    id: "scan-truncated".to_owned(),
                    reason: "Security scan stopped before covering the full planned scope"
                        .to_owned(),
                    paths: Vec::new(),
                });
            }
            let partial_summary = is_partial.then(|| {
                deferred
                    .iter()
                    .map(|item| item.reason.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            });

            let scan_status = if is_partial {
                SecurityScanStatus::Partial
            } else {
                SecurityScanStatus::Completed
            };
            let op_state = if is_partial {
                SecurityOperationState::Partial
            } else {
                SecurityOperationState::Completed
            };

            let mut bundle = build_initial_bundle(
                &exec_ctx.plan,
                &snapshot,
                &started_at,
                scan_status,
                partial_summary.clone(),
            );
            bundle.scan.completed_at = Some(completed_at.clone());
            bundle.scan.finding_ids = output.findings.iter().map(|item| item.id.clone()).collect();
            if is_partial {
                bundle.scan.coverage.completeness = SecurityCoverageCompleteness::Partial;
                bundle.scan.coverage.deferred = deferred;
            } else {
                bundle.scan.coverage.completeness = SecurityCoverageCompleteness::Complete;
                bundle.scan.coverage.deferred.clear();
            }
            bundle.scan.metrics = Some(SecurityScanMetrics {
                runtime_ms: Some(runtime_ms),
                files_scanned: Some(output.files_scanned),
                bytes_scanned: Some(output.bytes_scanned),
            });
            bundle.findings = output.findings;
            let report_suffix = partial_summary
                .as_ref()
                .map_or_else(String::new, |summary| {
                    format!("- Coverage: partial ({summary})\n")
                });
            bundle.report = Some(format!(
                "# OMS Security Scan Report\n\n- Scan: {}\n- Status: {}\n- Findings: {}\n- Files scanned: {}\n{report_suffix}",
                bundle.scan.id,
                scan_status.as_str(),
                bundle.findings.len(),
                output.files_scanned
            ));

            let persisted = exec_ctx.scrubber.scrub_bundle(&bundle).and_then(|clean| {
                snapshot.finding_count = clean.findings.len();
                snapshot.state = op_state;
                snapshot.updated_at.clone_from(&completed_at);
                snapshot.error = partial_summary;
                exec_ctx
                    .store
                    .commit_scan_and_operation_metered(&clean, &snapshot, meter)?;
                Ok(())
            });
            match persisted {
                Ok(()) => {
                    prune_active_op(&snapshot.operation_id, &exec_ctx.active_ops);
                }
                Err(err) => {
                    if matches!(err, SecurityError::CapabilityDenied(_)) {
                        prune_active_op(&snapshot.operation_id, &exec_ctx.active_ops);
                        return Err(err);
                    }
                    update_snapshot_state(
                        &mut snapshot,
                        SecurityOperationState::Failed,
                        Some(err.to_string()),
                        &exec_ctx.store,
                        &exec_ctx.active_ops,
                        exec_ctx.clock.as_ref(),
                        meter,
                    );
                }
            }
        }
        Err(SecurityError::Cancelled(_)) => {
            return Ok(finalize_cancelled(&exec_ctx, &mut snapshot, &started_at));
        }
        Err(err) => {
            let msg = exec_ctx
                .scrubber
                .scrub_text(&err.to_string())
                .unwrap_or_else(|_| "security scan failed".to_owned());
            let mut failed_bundle = build_initial_bundle(
                &exec_ctx.plan,
                &snapshot,
                &started_at,
                SecurityScanStatus::Failed,
                Some(msg.clone()),
            );
            failed_bundle.scan.completed_at = Some(completed_at.clone());
            snapshot.state = SecurityOperationState::Failed;
            snapshot.updated_at = completed_at;
            snapshot.error = Some(msg);
            drop(exec_ctx.store.commit_scan_and_operation_metered(
                &failed_bundle,
                &snapshot,
                meter,
            ));
            prune_active_op(&snapshot.operation_id, &exec_ctx.active_ops);
        }
    }

    Ok(snapshot)
}

fn build_initial_bundle(
    plan: &SecurityScanPlan,
    snapshot: &SecurityOperationSnapshot,
    started_at: &str,
    status: SecurityScanStatus,
    error: Option<String>,
) -> SecurityScanBundle {
    let producer = SecurityProducer {
        kind: SecurityProducerKind::OmsNative,
        name: "OMS Native Security".to_owned(),
        version: Some(SECURITY_WORKFLOW_VERSION.to_owned()),
        vendor: Some("OMS".to_owned()),
        revision: None,
    };
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "operationId".to_owned(),
        serde_json::Value::String(snapshot.operation_id.clone()),
    );
    metadata.insert(
        "planFingerprint".to_owned(),
        serde_json::Value::String(plan.fingerprint.clone()),
    );
    SecurityScanBundle {
        scan: SecurityScan {
            id: snapshot.scan_id.clone(),
            project_key: plan.project_key.clone(),
            status,
            created_at: plan.created_at.clone(),
            started_at: Some(started_at.to_owned()),
            completed_at: None,
            plan_id: Some(plan.id.clone()),
            target: plan.target.clone(),
            producer: producer.clone(),
            provenance: SecurityProvenance {
                producer,
                created_at: started_at.to_owned(),
                imported_at: None,
                source_ids: BTreeMap::new(),
                vendor_fingerprints: BTreeMap::new(),
                upstream: None,
                metadata,
            },
            finding_ids: Vec::new(),
            coverage: SecurityCoverage {
                mode: coverage_mode_for_target(plan.target.kind).to_owned(),
                completeness: SecurityCoverageCompleteness::Unknown,
                inventory_strategy: coverage_mode_for_target(plan.target.kind).to_owned(),
                include_paths: plan.target.include_paths.clone(),
                exclude_paths: plan.target.exclude_paths.clone(),
                surfaces: Vec::new(),
                explicit_exclusions: Vec::new(),
                deferred: vec![SecurityCoverageDeferred {
                    id: "scan-pending".to_owned(),
                    reason: "Security scan in progress".to_owned(),
                    paths: Vec::new(),
                }],
            },
            error,
            metrics: None,
        },
        findings: Vec::new(),
        report: None,
    }
}

fn finalize_cancelled(
    exec_ctx: &ScanExecutionContext,
    snapshot: &mut SecurityOperationSnapshot,
    started_at: &str,
) -> SecurityOperationSnapshot {
    let completed_at = format_utc_iso8601(exec_ctx.clock.now_unix_ms());
    let mut cancelled_bundle = build_initial_bundle(
        &exec_ctx.plan,
        snapshot,
        started_at,
        SecurityScanStatus::Cancelled,
        Some("security scan cancelled".to_owned()),
    );
    cancelled_bundle.scan.completed_at = Some(completed_at.clone());
    snapshot.state = SecurityOperationState::Cancelled;
    snapshot.updated_at = completed_at;
    snapshot.error = Some("security scan cancelled".to_owned());
    drop(exec_ctx.store.commit_scan_and_operation_metered(
        &cancelled_bundle,
        snapshot,
        exec_ctx.write_meter.as_deref(),
    ));
    prune_active_op(&snapshot.operation_id, &exec_ctx.active_ops);
    snapshot.clone()
}

fn update_snapshot_state(
    snapshot: &mut SecurityOperationSnapshot,
    state: SecurityOperationState,
    error: Option<String>,
    store: &FindingStore,
    active_ops: &Mutex<BTreeMap<String, ActiveOperation>>,
    clock: &dyn Clock,
    meter: Option<&WriteByteMeter>,
) {
    snapshot.state = state;
    snapshot.updated_at = format_utc_iso8601(clock.now_unix_ms());
    snapshot.error = error;
    drop(store.upsert_operation_metered(snapshot, meter));
    if state.is_terminal() {
        prune_active_op(&snapshot.operation_id, active_ops);
    } else {
        sync_active_op_memory(snapshot, active_ops);
    }
}

fn sync_active_op_memory(
    snapshot: &SecurityOperationSnapshot,
    active_ops: &Mutex<BTreeMap<String, ActiveOperation>>,
) {
    let mut ops = active_ops.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(active) = ops.get_mut(&snapshot.operation_id) {
        active.snapshot = snapshot.clone();
    }
}

fn prune_active_op(operation_id: &str, active_ops: &Mutex<BTreeMap<String, ActiveOperation>>) {
    let mut ops = active_ops.lock().unwrap_or_else(PoisonError::into_inner);
    ops.remove(operation_id);
}

const fn coverage_mode_for_target(kind: SecurityTargetKind) -> &'static str {
    match kind {
        SecurityTargetKind::RefDiff => "diff",
        SecurityTargetKind::WorkingTree => "working_tree",
        SecurityTargetKind::ScopedPath => "scoped_path",
        SecurityTargetKind::Imported => "imported",
        SecurityTargetKind::Repository => "repository",
    }
}
