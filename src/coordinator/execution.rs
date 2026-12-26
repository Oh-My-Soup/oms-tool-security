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
    store::FindingStore,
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
}

pub(crate) async fn execute_scan_operation(
    exec_ctx: ScanExecutionContext,
    mut snapshot: SecurityOperationSnapshot,
    op_cancel: &mut CancelSignal,
    mut external_cancel: CancelSignal,
) -> SecurityOperationSnapshot {
    let started_ms = exec_ctx.clock.now_unix_ms();
    let started_at = format_utc_iso8601(started_ms);

    update_snapshot_state(
        &mut snapshot,
        SecurityOperationState::Reviewing,
        None,
        &exec_ctx.store,
        &exec_ctx.active_ops,
        exec_ctx.clock.as_ref(),
    );

    let running_bundle = build_initial_bundle(
        &exec_ctx.plan,
        &snapshot,
        &started_at,
        SecurityScanStatus::Running,
        None,
    );
    if let Err(err) = exec_ctx.store.put_bundle(&running_bundle) {
        update_snapshot_state(
            &mut snapshot,
            SecurityOperationState::Failed,
            Some(err.to_string()),
            &exec_ctx.store,
            &exec_ctx.active_ops,
            exec_ctx.clock.as_ref(),
        );
        return snapshot;
    }

    if op_cancel.is_cancelled() || external_cancel.is_cancelled() {
        return finalize_cancelled(&exec_ctx, &mut snapshot, &started_at);
    }

    let runner_cancel = op_cancel.clone();
    let scan_result = tokio::select! {
        res = exec_ctx.runner.run_scan(
            &exec_ctx.workspace_root,
            &exec_ctx.plan,
            &snapshot.scan_id,
            &started_at,
            &exec_ctx.scrubber,
            runner_cancel,
        ) => res,
        () = op_cancel.cancelled() => Err(SecurityError::Cancelled("security scan cancelled".to_owned())),
        () = external_cancel.cancelled() => Err(SecurityError::Cancelled("security scan cancelled".to_owned())),
    };

    let finished_ms = exec_ctx.clock.now_unix_ms();
    let completed_at = format_utc_iso8601(finished_ms);
    let runtime_ms = finished_ms.saturating_sub(started_ms);

    match scan_result {
        Ok(output) => {
            let mut bundle = build_initial_bundle(
                &exec_ctx.plan,
                &snapshot,
                &started_at,
                SecurityScanStatus::Completed,
                None,
            );
            bundle.scan.completed_at = Some(completed_at);
            bundle.scan.finding_ids = output.findings.iter().map(|item| item.id.clone()).collect();
            bundle.scan.coverage.completeness = SecurityCoverageCompleteness::Complete;
            bundle.scan.coverage.deferred.clear();
            bundle.scan.metrics = Some(SecurityScanMetrics {
                runtime_ms: Some(runtime_ms),
                files_scanned: Some(output.files_scanned),
                bytes_scanned: Some(output.bytes_scanned),
            });
            bundle.findings = output.findings;
            bundle.report = Some(format!(
                "# OMS Security Scan Report\n\n- Scan: {}\n- Findings: {}\n- Files scanned: {}\n",
                bundle.scan.id,
                bundle.findings.len(),
                output.files_scanned
            ));

            match exec_ctx.scrubber.scrub_bundle(&bundle).and_then(|clean| {
                let count = clean.findings.len();
                exec_ctx.store.put_bundle(&clean)?;
                Ok(count)
            }) {
                Ok(count) => {
                    snapshot.finding_count = count;
                    update_snapshot_state(
                        &mut snapshot,
                        SecurityOperationState::Completed,
                        None,
                        &exec_ctx.store,
                        &exec_ctx.active_ops,
                        exec_ctx.clock.as_ref(),
                    );
                }
                Err(err) => {
                    update_snapshot_state(
                        &mut snapshot,
                        SecurityOperationState::Failed,
                        Some(err.to_string()),
                        &exec_ctx.store,
                        &exec_ctx.active_ops,
                        exec_ctx.clock.as_ref(),
                    );
                }
            }
        }
        Err(SecurityError::Cancelled(_)) => {
            return finalize_cancelled(&exec_ctx, &mut snapshot, &started_at);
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
            failed_bundle.scan.completed_at = Some(completed_at);
            drop(exec_ctx.store.put_bundle(&failed_bundle));
            update_snapshot_state(
                &mut snapshot,
                SecurityOperationState::Failed,
                Some(msg),
                &exec_ctx.store,
                &exec_ctx.active_ops,
                exec_ctx.clock.as_ref(),
            );
        }
    }

    snapshot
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
    cancelled_bundle.scan.completed_at = Some(completed_at);
    drop(exec_ctx.store.put_bundle(&cancelled_bundle));
    update_snapshot_state(
        snapshot,
        SecurityOperationState::Cancelled,
        Some("security scan cancelled".to_owned()),
        &exec_ctx.store,
        &exec_ctx.active_ops,
        exec_ctx.clock.as_ref(),
    );
    snapshot.clone()
}

fn update_snapshot_state(
    snapshot: &mut SecurityOperationSnapshot,
    state: SecurityOperationState,
    error: Option<String>,
    store: &FindingStore,
    active_ops: &Mutex<BTreeMap<String, ActiveOperation>>,
    clock: &dyn Clock,
) {
    snapshot.state = state;
    snapshot.updated_at = format_utc_iso8601(clock.now_unix_ms());
    snapshot.error = error;
    drop(store.upsert_operation(snapshot));
    let mut ops = active_ops.lock().unwrap_or_else(PoisonError::into_inner);
    if state.is_terminal() {
        // Prune terminal entries so `active_ops` stays strictly bounded (`CS-37`) and subsequent
        // `status`/`wait` calls observe the authoritative persisted SQLite record.
        ops.remove(&snapshot.operation_id);
    } else if let Some(active) = ops.get_mut(&snapshot.operation_id) {
        active.snapshot = snapshot.clone();
    }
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
