//! Scan execution lifecycle runner and state transitions for [`crate::coordinator::SecurityCoordinator`].

use std::{
    collections::{BTreeMap, VecDeque},
    io,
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

/// Maximum number of recorded terminal persistence errors retained in memory for post-exit
/// `status()` / `wait()` propagation (`CS-37`).
pub(crate) const MAX_RECORDED_TERMINAL_ERRORS: usize = 256;

/// Bounded FIFO store of terminal persistence errors emitted by background or foreground scan
/// operations so post-exit `status()` / `status_readonly()` / `wait()` calls propagate the exact
/// failure rather than falling back to unmetered disk recovery.
#[derive(Debug, Default)]
pub(crate) struct TerminalErrorStore {
    order: VecDeque<String>,
    errors: BTreeMap<String, SecurityError>,
}

impl TerminalErrorStore {
    pub(crate) fn record(&mut self, operation_id: &str, err: &SecurityError) {
        let cloned = clone_security_error(err);
        if self.errors.contains_key(operation_id) {
            self.errors.insert(operation_id.to_owned(), cloned);
            return;
        }
        while self.errors.len() >= MAX_RECORDED_TERMINAL_ERRORS {
            if let Some(oldest) = self.order.pop_front() {
                self.errors.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(operation_id.to_owned());
        self.errors.insert(operation_id.to_owned(), cloned);
    }

    pub(crate) fn get(&self, operation_id: &str) -> Option<SecurityError> {
        self.errors.get(operation_id).map(clone_security_error)
    }
}

fn clone_security_error(err: &SecurityError) -> SecurityError {
    match err {
        SecurityError::CapabilityDenied(msg) => SecurityError::CapabilityDenied(msg.clone()),
        SecurityError::InvalidArgument(msg) => SecurityError::InvalidArgument(msg.clone()),
        SecurityError::NotFound(msg) => SecurityError::NotFound(msg.clone()),
        SecurityError::StalePlan { expected, actual } => SecurityError::StalePlan {
            expected: expected.clone(),
            actual: actual.clone(),
        },
        SecurityError::PathViolation(msg) => SecurityError::PathViolation(msg.clone()),
        SecurityError::LimitExceeded(msg) => SecurityError::LimitExceeded(msg.clone()),
        SecurityError::TransportSecurity(msg) => SecurityError::TransportSecurity(msg.clone()),
        SecurityError::CloudApi { status, message } => SecurityError::CloudApi {
            status: *status,
            message: message.clone(),
        },
        SecurityError::Sarif(msg) => SecurityError::Sarif(msg.clone()),
        SecurityError::Redaction(msg) => SecurityError::Redaction(msg.clone()),
        SecurityError::Store(msg) => SecurityError::Store(msg.clone()),
        SecurityError::Cancelled(msg) => SecurityError::Cancelled(msg.clone()),
        SecurityError::TimedOut(msg) => SecurityError::TimedOut(msg.clone()),
        SecurityError::Io(io_err) => {
            SecurityError::Io(io::Error::new(io_err.kind(), io_err.to_string()))
        }
    }
}

pub(crate) struct ActiveOperation {
    pub(crate) snapshot: SecurityOperationSnapshot,
    pub(crate) cancel_tx: watch::Sender<bool>,
    pub(crate) handle: Option<JoinHandle<Result<SecurityOperationSnapshot, SecurityError>>>,
}

pub(crate) struct ScanExecutionContext {
    pub(crate) workspace_root: PathBuf,
    pub(crate) plan: SecurityScanPlan,
    pub(crate) store: Arc<FindingStore>,
    pub(crate) runner: Arc<dyn SecurityScanRunner>,
    pub(crate) scrubber: SecretScrubber,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) active_ops: Arc<Mutex<BTreeMap<String, ActiveOperation>>>,
    pub(crate) terminal_errors: Arc<Mutex<TerminalErrorStore>>,
    pub(crate) write_meter: Option<Arc<WriteByteMeter>>,
}

/// Aborts the host-cancellation bridge task as soon as scan execution exits or is dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ActiveRegistrationGuard {
    operation_id: String,
    active_ops: Arc<Mutex<BTreeMap<String, ActiveOperation>>>,
}

impl Drop for ActiveRegistrationGuard {
    fn drop(&mut self) {
        prune_active_op(&self.operation_id, &self.active_ops);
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
    snapshot: SecurityOperationSnapshot,
    cancel_tx: watch::Sender<bool>,
    op_cancel: &mut CancelSignal,
    external_cancel: CancelSignal,
) -> Result<SecurityOperationSnapshot, SecurityError> {
    let op_id = snapshot.operation_id.clone();
    let active_ops = Arc::clone(&exec_ctx.active_ops);
    let terminal_errors = Arc::clone(&exec_ctx.terminal_errors);
    let _registration_guard = ActiveRegistrationGuard {
        operation_id: op_id.clone(),
        active_ops: Arc::clone(&active_ops),
    };
    let outcome =
        execute_scan_operation_inner(exec_ctx, snapshot, cancel_tx, op_cancel, external_cancel)
            .await;
    // Record any terminal persistence error BEFORE pruning `active_ops` so post-exit `status()`,
    // `status_readonly()`, and `wait()` calls can never miss the error or fall back to unmetered
    // stale-operation recovery.
    if let Err(ref err) = outcome {
        record_terminal_error(&terminal_errors, &op_id, err);
    }
    outcome
}

async fn execute_scan_operation_inner(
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
        )?;
        return Ok(snapshot);
    }

    if op_cancel.is_cancelled() {
        return finalize_cancelled(&exec_ctx, &mut snapshot, &started_at);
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
                Ok(()) => {}
                Err(err) => {
                    if matches!(err, SecurityError::CapabilityDenied(_)) {
                        return Err(err);
                    }
                    let msg = exec_ctx
                        .scrubber
                        .scrub_text(&err.to_string())
                        .unwrap_or_else(|_| "security scan persistence failed".to_owned());
                    let mut failed_bundle = build_initial_bundle(
                        &exec_ctx.plan,
                        &snapshot,
                        &started_at,
                        SecurityScanStatus::Failed,
                        Some(msg.clone()),
                    );
                    failed_bundle.scan.completed_at = Some(completed_at.clone());
                    snapshot.finding_count = 0;
                    snapshot.state = SecurityOperationState::Failed;
                    snapshot.updated_at = completed_at;
                    snapshot.error = Some(msg);
                    exec_ctx.store.commit_scan_and_operation_metered(
                        &failed_bundle,
                        &snapshot,
                        meter,
                    )?;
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
            failed_bundle.scan.completed_at = Some(completed_at.clone());
            snapshot.state = SecurityOperationState::Failed;
            snapshot.updated_at = completed_at;
            snapshot.error = Some(msg);
            exec_ctx
                .store
                .commit_scan_and_operation_metered(&failed_bundle, &snapshot, meter)?;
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
) -> Result<SecurityOperationSnapshot, SecurityError> {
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
    exec_ctx.store.commit_scan_and_operation_metered(
        &cancelled_bundle,
        snapshot,
        exec_ctx.write_meter.as_deref(),
    )?;
    Ok(snapshot.clone())
}

fn update_snapshot_state(
    snapshot: &mut SecurityOperationSnapshot,
    state: SecurityOperationState,
    error: Option<String>,
    store: &FindingStore,
    active_ops: &Mutex<BTreeMap<String, ActiveOperation>>,
    clock: &dyn Clock,
    meter: Option<&WriteByteMeter>,
) -> Result<(), SecurityError> {
    snapshot.state = state;
    snapshot.updated_at = format_utc_iso8601(clock.now_unix_ms());
    snapshot.error = error;
    store.upsert_operation_metered(snapshot, meter)?;
    if !state.is_terminal() {
        sync_active_op_memory(snapshot, active_ops);
    }
    Ok(())
}

fn record_terminal_error(
    terminal_errors: &Mutex<TerminalErrorStore>,
    operation_id: &str,
    err: &SecurityError,
) {
    let mut store = terminal_errors
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    store.record(operation_id, err);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_error_store_preserves_variants_and_evicts_fifo_at_bound() {
        let mut store = TerminalErrorStore::default();
        for idx in 0..=MAX_RECORDED_TERMINAL_ERRORS {
            let op_id = format!("secop_fifo_{idx:04}");
            store.record(
                &op_id,
                &SecurityError::CapabilityDenied(format!("budget exceeded {idx}")),
            );
        }
        assert!(
            store.get("secop_fifo_0000").is_none(),
            "oldest entry must be evicted once MAX_RECORDED_TERMINAL_ERRORS is exceeded"
        );
        let newest = store
            .get(&format!("secop_fifo_{MAX_RECORDED_TERMINAL_ERRORS:04}"))
            .expect("newest entry must remain recorded");
        assert!(matches!(newest, SecurityError::CapabilityDenied(_)));
        assert!(
            store.get("secop_fifo_0001").is_some(),
            "second entry must remain retained after single eviction"
        );
    }
}
