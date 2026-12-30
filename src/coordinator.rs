//! [`SecurityCoordinator`] orchestrating preflight planning, plan freshness verification, bounded
//! workspace scanning, cooperative cancellation, operation status tracking, and store persistence.

mod execution;
pub mod scanner;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use oms_platform_fs_safe::{ConfinedRoot, WorkspaceBoundary};
use oms_sdk::{CancelSignal, Clock, SystemClock};

pub use self::scanner::{StaticScanLimits, StaticScanOutput};
use self::{
    execution::{
        ActiveOperation, ScanExecutionContext, TerminalErrorStore, execute_scan_operation,
    },
    scanner::{
        compute_confined_tree_digest, normalize_scope_paths, run_confined_static_scan_async,
    },
};
use crate::{
    comparison::{DifferentialReport, FindingComparisonReport},
    error::SecurityError,
    redaction::SecretScrubber,
    sarif::{SarifCodec, SarifExportOptions},
    store::{FindingFilter, FindingStore, WriteByteMeter},
    types::{
        SECURITY_WORKFLOW_VERSION, SecurityEvidence, SecurityEvidenceKind, SecurityFinding,
        SecurityKnowledgeBaseRef, SecurityModelRef, SecurityOperationSnapshot,
        SecurityOperationState, SecurityScanPlan, SecurityScanSummary, SecurityTarget,
        SecurityTargetKind, SecurityTargetRequest, SecurityValidation, SecurityValidationStatus,
        canonical_security_json, create_evidence_id, create_operation_id, create_plan_id,
        create_scan_id, encode_project_key, format_utc_iso8601, repository_relative_path,
        sha256_hex,
    },
};

/// Maximum byte size accepted for any single knowledge-base file (`2 MiB`, `CS-37`).
pub const MAX_KNOWLEDGE_BASE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum concurrent in-flight background operations tracked in memory (`CS-37`).
pub const MAX_ACTIVE_OPERATIONS: usize = 64;

/// Pluggable scan execution backend invoked by [`SecurityCoordinator`].
#[async_trait]
pub trait SecurityScanRunner: Send + Sync + fmt::Debug {
    /// Execute a scan for `plan` under `workspace_root`, honoring cooperative `cancel`.
    async fn run_scan(
        &self,
        workspace_root: &Path,
        plan: &SecurityScanPlan,
        scan_id: &str,
        created_at: &str,
        scrubber: &SecretScrubber,
        cancel: CancelSignal,
    ) -> Result<StaticScanOutput, SecurityError>;
}

/// Default pure-Rust confined static security scanner implementing [`SecurityScanRunner`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfinedStaticScanRunner {
    pub limits: StaticScanLimits,
}

#[async_trait]
impl SecurityScanRunner for ConfinedStaticScanRunner {
    async fn run_scan(
        &self,
        workspace_root: &Path,
        plan: &SecurityScanPlan,
        scan_id: &str,
        created_at: &str,
        scrubber: &SecretScrubber,
        cancel: CancelSignal,
    ) -> Result<StaticScanOutput, SecurityError> {
        run_confined_static_scan_async(
            workspace_root.to_path_buf(),
            plan.clone(),
            scan_id.to_owned(),
            created_at.to_owned(),
            self.limits,
            scrubber.clone(),
            cancel,
        )
        .await
    }
}

/// Request arguments for [`SecurityCoordinator::preflight`].
#[derive(Debug, Clone, Default)]
pub struct SecurityPreflightRequest {
    pub target: SecurityTargetRequest,
    pub knowledge_base_paths: Vec<String>,
    pub model: Option<SecurityModelRef>,
}

/// Request arguments for [`SecurityCoordinator::start`].
#[derive(Debug, Clone)]
pub struct SecurityStartRequest {
    pub plan_id: String,
    /// When `true`, spawn the scan onto Tokio and return immediately so callers can observe live
    /// `status` or trigger `cancel`. When `false` (default), await completion before returning.
    pub background: bool,
}

impl SecurityStartRequest {
    /// Create a foreground start request for `plan_id`.
    pub fn foreground(plan_id: impl Into<String>) -> Self {
        Self {
            plan_id: plan_id.into(),
            background: false,
        }
    }

    /// Create a background start request for `plan_id`.
    pub fn background(plan_id: impl Into<String>) -> Self {
        Self {
            plan_id: plan_id.into(),
            background: true,
        }
    }
}

/// Validation evidence item supplied to `validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationEvidenceInput {
    pub label: String,
    pub explanation: String,
}

/// Configuration for [`SecurityCoordinator`].
#[derive(Clone)]
pub struct SecurityCoordinatorConfig {
    /// Workspace root directory scanned by this coordinator.
    pub workspace_root: PathBuf,
    /// Optional explicit SQLite store path (confined inside `workspace_root`).
    pub db_path: Option<PathBuf>,
    /// Default model reference captured into plans when callers do not specify one.
    pub default_model: SecurityModelRef,
    /// Bounded static scan limits used for tree digesting and built-in scanning.
    pub scan_limits: StaticScanLimits,
    /// Optional pluggable scan runner (defaults to [`ConfinedStaticScanRunner`]).
    pub runner: Arc<dyn SecurityScanRunner>,
    default_runner: Arc<dyn SecurityScanRunner>,
    /// Mandatory secret scrubber backed by `oms-redaction-kernel`.
    pub scrubber: SecretScrubber,
    /// Clock used for timestamps and runtime metrics.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for SecurityCoordinatorConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityCoordinatorConfig")
            .field("workspace_root", &self.workspace_root)
            .field("db_path", &self.db_path)
            .field("default_model", &self.default_model)
            .field("scan_limits", &self.scan_limits)
            .field("runner", &self.runner)
            .finish_non_exhaustive()
    }
}

impl SecurityCoordinatorConfig {
    /// Create a default configuration anchored at `workspace_root`.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        let scan_limits = StaticScanLimits::default();
        let runner: Arc<dyn SecurityScanRunner> =
            Arc::new(ConfinedStaticScanRunner { limits: scan_limits });
        Self {
            workspace_root: workspace_root.into(),
            db_path: None,
            default_model: SecurityModelRef {
                provider: "oms-native".to_owned(),
                model_id: "static-analyzer-v1".to_owned(),
                thinking_level: None,
            },
            scan_limits,
            runner: Arc::clone(&runner),
            default_runner: runner,
            scrubber: SecretScrubber::new(),
            clock: Arc::new(SystemClock),
        }
    }
}

/// Coordinates preflight planning, plan freshness checks, scan execution, cancellation, and
/// finding-store persistence.
pub struct SecurityCoordinator {
    config: SecurityCoordinatorConfig,
    store: Mutex<Option<Arc<FindingStore>>>,
    active_ops: Arc<Mutex<BTreeMap<String, ActiveOperation>>>,
    terminal_errors: Arc<Mutex<TerminalErrorStore>>,
    next_seq: AtomicU64,
}

impl fmt::Debug for SecurityCoordinator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityCoordinator")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl SecurityCoordinator {
    /// Construct a [`SecurityCoordinator`] with lazy [`FindingStore`] initialization so
    /// zero-capability handshake probes never touch the filesystem.
    pub fn new_lazy(mut config: SecurityCoordinatorConfig) -> Self {
        configure_default_runner(&mut config);
        Self {
            config,
            store: Mutex::new(None),
            active_ops: Arc::new(Mutex::new(BTreeMap::new())),
            terminal_errors: Arc::new(Mutex::new(TerminalErrorStore::default())),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Construct a [`SecurityCoordinator`] bound to an already-opened [`FindingStore`].
    pub fn with_store(
        mut config: SecurityCoordinatorConfig,
        store: Arc<FindingStore>,
    ) -> Self {
        configure_default_runner(&mut config);
        Self {
            config,
            store: Mutex::new(Some(store)),
            active_ops: Arc::new(Mutex::new(BTreeMap::new())),
            terminal_errors: Arc::new(Mutex::new(TerminalErrorStore::default())),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Count of currently active (non-terminal) operations tracked in memory.
    pub fn active_operation_count(&self) -> usize {
        self.lock_ops().len()
    }

    /// Borrow coordinator configuration.
    pub fn config(&self) -> &SecurityCoordinatorConfig {
        &self.config
    }

    /// Open (or reuse) the backing [`FindingStore`].
    pub fn store(&self) -> Result<Arc<FindingStore>, SecurityError> {
        self.store_metered(None)
    }

    /// Open (or reuse) the backing [`FindingStore`], metering any initial schema persistence
    /// against `meter`.
    pub(crate) fn store_metered(
        &self,
        meter: Option<&WriteByteMeter>,
    ) -> Result<Arc<FindingStore>, SecurityError> {
        let mut guard = self.lock_store();
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let opened = Arc::new(FindingStore::open_in_workspace_metered(
            &self.config.workspace_root,
            self.config.db_path.as_deref(),
            meter,
        )?);
        *guard = Some(Arc::clone(&opened));
        Ok(opened)
    }

    /// Reuse an already-open [`FindingStore`] or open an existing, already-migrated on-disk store
    /// strictly read-only without creating files/directories, running `chmod`, acquiring
    /// lockfiles, or writing any bytes (used by `FsRead`-only tool actions).
    pub(crate) fn store_if_exists(&self) -> Result<Option<Arc<FindingStore>>, SecurityError> {
        {
            let guard = self.lock_store();
            if let Some(existing) = guard.as_ref() {
                return Ok(Some(Arc::clone(existing)));
            }
        }
        let opened = FindingStore::open_in_workspace_readonly(
            &self.config.workspace_root,
            self.config.db_path.as_deref(),
        )?;
        Ok(opened.map(Arc::new))
    }

    /// Run preflight planning: validate target scope, hash knowledge bases, compute deterministic
    /// workspace `tree_digest` and plan fingerprint, and persist the [`SecurityScanPlan`].
    pub fn preflight(
        &self,
        request: &SecurityPreflightRequest,
    ) -> Result<SecurityScanPlan, SecurityError> {
        self.preflight_metered(request, None)
    }

    /// Run preflight planning while metering exact SQLite write bytes against `meter`.
    pub(crate) fn preflight_metered(
        &self,
        request: &SecurityPreflightRequest,
        meter: Option<&WriteByteMeter>,
    ) -> Result<SecurityScanPlan, SecurityError> {
        let plan = build_plan_for_config(&self.config, request, &CancelSignal::never())?;
        let store = self.store_metered(meter)?;
        store.put_plan_metered(&plan, meter)?;
        Ok(plan)
    }

    /// Run preflight planning on the blocking pool while observing invocation cancellation.
    pub async fn preflight_async(
        &self,
        request: &SecurityPreflightRequest,
        cancel: CancelSignal,
    ) -> Result<SecurityScanPlan, SecurityError> {
        self.preflight_metered_async(request, cancel, None).await
    }

    pub(crate) async fn preflight_metered_async(
        &self,
        request: &SecurityPreflightRequest,
        mut cancel: CancelSignal,
        meter: Option<Arc<WriteByteMeter>>,
    ) -> Result<SecurityScanPlan, SecurityError> {
        if cancel.is_cancelled() {
            return Err(SecurityError::Cancelled(
                "security scan preflight cancelled".to_owned(),
            ));
        }
        let config = self.config.clone();
        let request = request.clone();
        let worker_cancel = cancel.clone();
        let task = tokio::task::spawn_blocking(move || {
            build_plan_for_config(&config, &request, &worker_cancel)
        });
        let plan = tokio::select! {
            result = task => result.map_err(|err| {
                SecurityError::Store(format!("preflight planning task failed: {err}"))
            })??,
            () = cancel.cancelled() => {
                return Err(SecurityError::Cancelled(
                    "security scan preflight cancelled".to_owned(),
                ));
            }
        };
        self.store_metered(meter.as_deref())?
            .put_plan_metered(&plan, meter.as_deref())?;
        Ok(plan)
    }

    /// Verify plan freshness and start a security scan (either foreground or background).
    pub async fn start(
        &self,
        request: &SecurityStartRequest,
        external_cancel: CancelSignal,
    ) -> Result<SecurityOperationSnapshot, SecurityError> {
        self.start_metered(request, external_cancel, None).await
    }

    /// Verify plan freshness and start a security scan while metering all store writes (both
    /// foreground and background) against `write_meter`.
    pub(crate) async fn start_metered(
        &self,
        request: &SecurityStartRequest,
        external_cancel: CancelSignal,
        write_meter: Option<Arc<WriteByteMeter>>,
    ) -> Result<SecurityOperationSnapshot, SecurityError> {
        let store = self.store_metered(write_meter.as_deref())?;
        let plan = store.get_plan(&request.plan_id)?.ok_or_else(|| {
            SecurityError::NotFound(format!("unknown security scan plan `{}`", request.plan_id))
        })?;
        self.verify_plan_freshness_async(&plan, external_cancel.clone())
            .await?;

        // Early capacity check before creating a new persisted operation row (`CS-37`).
        {
            let mut ops = self.lock_ops();
            prune_finished_operations(&mut ops);
            if ops.len() >= MAX_ACTIVE_OPERATIONS {
                return Err(SecurityError::LimitExceeded(format!(
                    "active security operations exceed maximum {MAX_ACTIVE_OPERATIONS}"
                )));
            }
        }

        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let now_ms = self.config.clock.now_unix_ms();
        let created_at = format_utc_iso8601(now_ms);
        let op_id = create_operation_id(&format!("op:{}:{now_ms}:{seq}", plan.id));
        let scan_id = create_scan_id(&format!("scan:{}:{now_ms}:{seq}", plan.id));

        let initial_snapshot = SecurityOperationSnapshot {
            operation_id: op_id.clone(),
            plan_id: plan.id.clone(),
            scan_id,
            state: SecurityOperationState::Queued,
            created_at: created_at.clone(),
            updated_at: created_at,
            finding_count: 0,
            error: None,
        };
        if request.background {
            store.upsert_operation_metered(&initial_snapshot, write_meter.as_deref())?;
        }

        let (cancel_tx, mut op_cancel) = CancelSignal::channel();
        if external_cancel.is_cancelled() {
            let _prev = cancel_tx.send_replace(true);
        }
        let bridge_cancel_tx = cancel_tx.clone();

        let exec_ctx = ScanExecutionContext {
            workspace_root: self.config.workspace_root.clone(),
            plan,
            store: Arc::clone(&store),
            runner: Arc::clone(&self.config.runner),
            scrubber: self.config.scrubber.clone(),
            clock: Arc::clone(&self.config.clock),
            active_ops: Arc::clone(&self.active_ops),
            terminal_errors: Arc::clone(&self.terminal_errors),
            write_meter: write_meter.clone(),
        };
        let initial_task = initial_snapshot.clone();
        let task_future = async move {
            execute_scan_operation(
                exec_ctx,
                initial_task,
                bridge_cancel_tx,
                &mut op_cancel,
                external_cancel,
            )
            .await
        };

        // Insert the active operation atomically with spawning (under the mutex) so a
        // fast-completing background task can never race ahead of insertion, leave a stale
        // `Queued` snapshot in `active_ops`, or expose a `handle: None` window.
        if request.background {
            let mut ops = self.lock_ops();
            prune_finished_operations(&mut ops);
            if ops.len() >= MAX_ACTIVE_OPERATIONS {
                drop(ops);
                let mut failed = initial_snapshot;
                failed.state = SecurityOperationState::Failed;
                failed.updated_at = format_utc_iso8601(self.config.clock.now_unix_ms());
                failed.error = Some(format!(
                    "active security operations exceed maximum {MAX_ACTIVE_OPERATIONS}"
                ));
                store.upsert_operation_metered(&failed, write_meter.as_deref())?;
                return Err(SecurityError::LimitExceeded(format!(
                    "active security operations exceed maximum {MAX_ACTIVE_OPERATIONS}"
                )));
            }
            let handle = tokio::spawn(task_future);
            ops.insert(
                op_id,
                ActiveOperation {
                    snapshot: initial_snapshot.clone(),
                    cancel_tx,
                    handle: Some(handle),
                },
            );
            Ok(initial_snapshot)
        } else {
            {
                let mut ops = self.lock_ops();
                prune_finished_operations(&mut ops);
                if ops.len() >= MAX_ACTIVE_OPERATIONS {
                    return Err(SecurityError::LimitExceeded(format!(
                        "active security operations exceed maximum {MAX_ACTIVE_OPERATIONS}"
                    )));
                }
                ops.insert(
                    op_id.clone(),
                    ActiveOperation {
                        snapshot: initial_snapshot,
                        cancel_tx,
                        handle: None,
                    },
                );
            }
            let outcome = task_future.await;
            let mut ops = self.lock_ops();
            ops.remove(&op_id);
            outcome
        }
    }

    /// Retrieve current status of `operation_id`, checking in-memory active tasks first and falling
    /// back to persisted SQLite state (marking crashed non-terminal operations as `failed`).
    pub fn status(
        &self,
        operation_id: &str,
    ) -> Result<Option<SecurityOperationSnapshot>, SecurityError> {
        self.status_inner(operation_id, true)
    }

    /// Read-only status lookup used by `SecurityScanTool` (never writes to disk when the store
    /// does not yet exist or when recovering a stale operation under an `FsRead`-only grant).
    pub(crate) fn status_readonly(
        &self,
        operation_id: &str,
    ) -> Result<Option<SecurityOperationSnapshot>, SecurityError> {
        self.status_inner(operation_id, false)
    }

    fn status_inner(
        &self,
        operation_id: &str,
        allow_persist_recovery: bool,
    ) -> Result<Option<SecurityOperationSnapshot>, SecurityError> {
        if let Some(recorded_err) = self.recorded_terminal_error(operation_id) {
            return Err(recorded_err);
        }
        {
            let ops = self.lock_ops();
            if let Some(active) = ops.get(operation_id) {
                return Ok(Some(active.snapshot.clone()));
            }
        }
        // Re-check after releasing `active_ops` so an operation that recorded a terminal
        // persistence error and pruned concurrently can never fall through to stale recovery.
        if let Some(recorded_err) = self.recorded_terminal_error(operation_id) {
            return Err(recorded_err);
        }
        let store = if allow_persist_recovery {
            self.store()?
        } else {
            let Some(existing) = self.store_if_exists()? else {
                return Ok(None);
            };
            existing
        };
        let Some(mut persisted) = store.get_operation(operation_id)? else {
            return Ok(None);
        };
        if !persisted.state.is_terminal() {
            persisted.state = SecurityOperationState::Failed;
            persisted.updated_at = format_utc_iso8601(self.config.clock.now_unix_ms());
            persisted.error =
                Some("security scan operation was interrupted before completion".to_owned());
            if allow_persist_recovery {
                store.upsert_operation(&persisted)?;
            }
        }
        Ok(Some(persisted))
    }

    /// Request cooperative cancellation of an active scan operation.
    pub fn cancel(&self, operation_id: &str) -> Result<bool, SecurityError> {
        self.cancel_metered(operation_id, None)
    }

    /// Request cooperative cancellation while metering the persisted status write against `meter`.
    pub(crate) fn cancel_metered(
        &self,
        operation_id: &str,
        meter: Option<&WriteByteMeter>,
    ) -> Result<bool, SecurityError> {
        let candidate_snapshot = {
            let ops = self.lock_ops();
            let Some(active) = ops.get(operation_id) else {
                return Ok(false);
            };
            if active.snapshot.state.is_terminal() {
                return Ok(false);
            }
            let _prev = active.cancel_tx.send_replace(true);
            let mut next = active.snapshot.clone();
            next.state = SecurityOperationState::Cancelled;
            next.updated_at = format_utc_iso8601(self.config.clock.now_unix_ms());
            next.error = Some("security scan cancelled by caller".to_owned());
            next
        };
        let store = self.store_metered(meter)?;
        store.upsert_operation_metered(&candidate_snapshot, meter)?;
        let mut ops = self.lock_ops();
        if let Some(active) = ops.get_mut(operation_id) {
            active.snapshot = candidate_snapshot;
        }
        Ok(true)
    }

    /// Await completion of a background scan operation started with `background: true`.
    pub async fn wait(
        &self,
        operation_id: &str,
    ) -> Result<SecurityOperationSnapshot, SecurityError> {
        let handle = {
            let mut ops = self.lock_ops();
            ops.get_mut(operation_id)
                .and_then(|active| active.handle.take())
        };

        if let Some(join) = handle {
            let outcome = join.await.map_err(|err| {
                self.lock_ops().remove(operation_id);
                SecurityError::Store(format!(
                    "scan task join failure for `{operation_id}`: {err}"
                ))
            })?;
            return outcome;
        }

        if let Some(recorded_err) = self.recorded_terminal_error(operation_id) {
            return Err(recorded_err);
        }

        self.status(operation_id)?.ok_or_else(|| {
            SecurityError::NotFound(format!("unknown security operation `{operation_id}`"))
        })
    }

    /// List persisted operation snapshots newest first.
    pub fn list_operations(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<SecurityOperationSnapshot>, SecurityError> {
        self.store()?.list_operations(limit)
    }

    /// List persisted scan summaries newest first.
    pub fn list_scans(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<SecurityScanSummary>, SecurityError> {
        self.store()?.list_scans(limit)
    }

    /// List filtered findings for `scan_id`.
    pub fn list_findings(
        &self,
        scan_id: &str,
        filter: &FindingFilter,
    ) -> Result<Vec<SecurityFinding>, SecurityError> {
        self.store()?.list_findings(scan_id, filter)
    }

    /// Validate a finding and persist supporting validation evidence.
    pub fn validate_finding(
        &self,
        scan_id: &str,
        finding_id: &str,
        status: SecurityValidationStatus,
        summary: &str,
        evidence_inputs: &[ValidationEvidenceInput],
    ) -> Result<SecurityFinding, SecurityError> {
        self.validate_finding_metered(scan_id, finding_id, status, summary, evidence_inputs, None)
    }

    /// Validate a finding and persist supporting evidence while metering exact SQLite write bytes.
    pub(crate) fn validate_finding_metered(
        &self,
        scan_id: &str,
        finding_id: &str,
        status: SecurityValidationStatus,
        summary: &str,
        evidence_inputs: &[ValidationEvidenceInput],
        meter: Option<&WriteByteMeter>,
    ) -> Result<SecurityFinding, SecurityError> {
        let trimmed_summary = summary.trim();
        if trimmed_summary.is_empty() {
            return Err(SecurityError::InvalidArgument(
                "validation_summary must not be empty".to_owned(),
            ));
        }
        let store = self.store_metered(meter)?;
        let existing = store.get_finding(scan_id, finding_id)?.ok_or_else(|| {
            SecurityError::NotFound(format!(
                "unknown security finding `{finding_id}` in scan `{scan_id}`"
            ))
        })?;
        let base_ordinal = existing.evidence.len();
        let mut new_evidence = Vec::with_capacity(evidence_inputs.len());
        for (idx, item) in evidence_inputs.iter().enumerate() {
            let label = item.label.trim();
            if label.is_empty() {
                return Err(SecurityError::InvalidArgument(
                    "validation evidence label must not be empty".to_owned(),
                ));
            }
            let safe_label = self.config.scrubber.scrub_text(label)?;
            let safe_explanation = self.config.scrubber.scrub_text(item.explanation.trim())?;
            let ev_id = create_evidence_id(
                &existing.fingerprint,
                &format!("validation:{safe_label}"),
                base_ordinal.saturating_add(idx),
            );
            new_evidence.push(SecurityEvidence {
                id: ev_id,
                kind: SecurityEvidenceKind::Validation,
                label: safe_label,
                explanation: safe_explanation,
                location: None,
                excerpt: None,
            });
        }
        let evidence_ids: Vec<String> = new_evidence.iter().map(|item| item.id.clone()).collect();
        let safe_summary = self.config.scrubber.scrub_text(trimmed_summary)?;
        let validation = SecurityValidation {
            status,
            summary: Some(safe_summary),
            evidence_ids,
            validated_at: Some(format_utc_iso8601(self.config.clock.now_unix_ms())),
        };
        store.update_validation_metered(scan_id, finding_id, validation, &new_evidence, meter)
    }

    /// Compare two scans chronologically (`before` -> `after`).
    pub fn compare_lineage(
        &self,
        before_scan_id: &str,
        after_scan_id: &str,
    ) -> Result<FindingComparisonReport, SecurityError> {
        self.store()?.compare_lineage(before_scan_id, after_scan_id)
    }

    /// Compare two scans as producer differential analysis.
    pub fn compare_producers(
        &self,
        reference_scan_id: &str,
        candidate_scan_id: &str,
    ) -> Result<DifferentialReport, SecurityError> {
        self.store()?
            .compare_producers(reference_scan_id, candidate_scan_id)
    }

    /// Export a persisted scan bundle as mandatory-redacted SARIF 2.1.0 JSON.
    pub fn export_sarif(&self, scan_id: &str) -> Result<String, SecurityError> {
        let store = self.store()?;
        let bundle = store
            .get_bundle(scan_id)?
            .ok_or_else(|| SecurityError::NotFound(format!("unknown security scan `{scan_id}`")))?;
        let opts = SarifExportOptions::with_scrubber(self.config.scrubber.clone());
        SarifCodec::export_sarif_2_1(&bundle, &opts)
    }

    async fn verify_plan_freshness_async(
        &self,
        plan: &SecurityScanPlan,
        cancel: CancelSignal,
    ) -> Result<(), SecurityError> {
        let config = self.config.clone();
        let expected_plan = plan.clone();
        tokio::task::spawn_blocking(move || {
            let recomputed_req = SecurityPreflightRequest {
                target: SecurityTargetRequest {
                    kind: expected_plan.target.kind,
                    include_paths: expected_plan.target.include_paths.clone(),
                    exclude_paths: expected_plan.target.exclude_paths.clone(),
                    base_revision: expected_plan.target.base_revision.clone(),
                    head_revision: expected_plan.target.head_revision.clone(),
                },
                knowledge_base_paths: expected_plan
                    .knowledge_bases
                    .iter()
                    .map(|kb| kb.path.clone())
                    .collect(),
                model: Some(expected_plan.model.clone()),
            };
            let current = build_plan_for_config(&config, &recomputed_req, &cancel)?;
            if current.fingerprint != expected_plan.fingerprint {
                return Err(SecurityError::StalePlan {
                    expected: expected_plan.fingerprint,
                    actual: current.fingerprint,
                });
            }
            Ok(())
        })
        .await
        .map_err(|err| {
            SecurityError::Store(format!("plan freshness verification task failed: {err}"))
        })?
    }

    fn lock_store(&self) -> MutexGuard<'_, Option<Arc<FindingStore>>> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_ops(&self) -> MutexGuard<'_, BTreeMap<String, ActiveOperation>> {
        self.active_ops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn recorded_terminal_error(&self, operation_id: &str) -> Option<SecurityError> {
        self.terminal_errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(operation_id)
    }
}

fn build_plan_for_config(
    config: &SecurityCoordinatorConfig,
    request: &SecurityPreflightRequest,
    cancel: &CancelSignal,
) -> Result<SecurityScanPlan, SecurityError> {
    let boundary = WorkspaceBoundary::new(&config.workspace_root)?;
    let canonical_root = boundary.canonical_root().map_or_else(
        || boundary.as_path().to_path_buf(),
        std::borrow::Cow::into_owned,
    );
    let canonical_root_str = canonical_root.to_string_lossy().into_owned();
    let display_name = canonical_root.file_name().map_or_else(
        || "repository".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );

    let include_paths = normalize_scope_paths(&request.target.include_paths)?;
    let mut exclude_paths = normalize_scope_paths(&request.target.exclude_paths)?;
    exclude_paths.extend(store_artifact_exclusions(config, &canonical_root)?);
    exclude_paths.sort();
    exclude_paths.dedup();

    match request.target.kind {
        SecurityTargetKind::ScopedPath if include_paths.is_empty() => {
            return Err(SecurityError::InvalidArgument(
                "scoped_path security scans require at least one include_paths entry".to_owned(),
            ));
        }
        SecurityTargetKind::RefDiff => {
            if request
                .target
                .base_revision
                .as_deref()
                .is_none_or(|val| val.trim().is_empty())
                || request
                    .target
                    .head_revision
                    .as_deref()
                    .is_none_or(|val| val.trim().is_empty())
            {
                return Err(SecurityError::InvalidArgument(
                    "ref_diff preflight requires non-empty base_revision and head_revision"
                        .to_owned(),
                ));
            }
        }
        SecurityTargetKind::Imported => {
            return Err(SecurityError::InvalidArgument(
                "target_kind `imported` cannot be planned via preflight".to_owned(),
            ));
        }
        SecurityTargetKind::Repository
        | SecurityTargetKind::ScopedPath
        | SecurityTargetKind::WorkingTree => {}
    }

    for rel in include_paths.iter().chain(exclude_paths.iter()) {
        let candidate = canonical_root.join(rel);
        let _contained = boundary.resolve(&candidate)?;
    }

    let knowledge_bases = hash_knowledge_bases(&canonical_root, &request.knowledge_base_paths)?;

    let tree_digest =
        compute_confined_tree_digest(&canonical_root, &include_paths, &exclude_paths, cancel)?;

    let target = SecurityTarget {
        kind: request.target.kind,
        repository_root: canonical_root_str.clone(),
        display_name,
        revision: None,
        base_revision: request.target.base_revision.clone(),
        head_revision: request.target.head_revision.clone(),
        include_paths,
        exclude_paths,
        tree_digest,
    };

    let model = request
        .model
        .clone()
        .unwrap_or_else(|| config.default_model.clone());
    let config_fingerprint = compute_config_fingerprint(config);
    let workflow_fingerprint = compute_workflow_fingerprint();

    let material = serde_json::json!({
        "repositoryRoot": canonical_root_str,
        "target": target,
        "knowledgeBases": knowledge_bases,
        "model": model,
        "configFingerprint": config_fingerprint,
        "workflowFingerprint": workflow_fingerprint,
    });
    let fingerprint = format!(
        "oms-security-plan/v1:sha256:{}",
        sha256_hex(canonical_security_json(&material).as_bytes())
    );

    Ok(SecurityScanPlan {
        id: create_plan_id(&fingerprint),
        project_key: encode_project_key(&canonical_root_str),
        created_at: format_utc_iso8601(config.clock.now_unix_ms()),
        repository_root: canonical_root_str,
        target,
        knowledge_bases,
        model,
        config_fingerprint,
        workflow_fingerprint,
        fingerprint,
    })
}

fn hash_knowledge_bases(
    canonical_root: &Path,
    paths: &[String],
) -> Result<Vec<SecurityKnowledgeBaseRef>, SecurityError> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let root = ConfinedRoot::open(canonical_root)?;
    let mut refs = Vec::with_capacity(paths.len());
    for raw in paths {
        let Some(rel) = repository_relative_path(raw.trim()) else {
            return Err(SecurityError::PathViolation(format!(
                "knowledge base path `{raw}` must be repository-relative"
            )));
        };
        let max_kb_bytes = usize::try_from(MAX_KNOWLEDGE_BASE_FILE_BYTES).unwrap_or(usize::MAX);
        let bounded = root.read_file_bounded(&rel, max_kb_bytes)?;
        if bounded.truncated {
            return Err(SecurityError::LimitExceeded(format!(
                "knowledge base file `{rel}` exceeds {MAX_KNOWLEDGE_BASE_FILE_BYTES} byte limit"
            )));
        }
        refs.push(SecurityKnowledgeBaseRef {
            path: rel,
            sha256: sha256_hex(&bounded.bytes),
            size: bounded.total_size_bytes,
        });
    }
    refs.sort_by(|lhs, rhs| lhs.path.cmp(&rhs.path));
    Ok(refs)
}

fn store_artifact_exclusions(
    config: &SecurityCoordinatorConfig,
    canonical_root: &Path,
) -> Result<Vec<String>, SecurityError> {
    let configured = config
        .db_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(crate::store::DEFAULT_STORE_RELATIVE_PATH));
    let relative = if configured.is_absolute() {
        configured.strip_prefix(canonical_root).map_err(|_| {
            SecurityError::PathViolation(format!(
                "SQLite database path `{}` escapes workspace root `{}`",
                configured.display(),
                canonical_root.display()
            ))
        })?
    } else {
        configured.as_path()
    };
    let Some(db_path) = repository_relative_path(&relative.to_string_lossy()) else {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database path `{}` must be workspace-relative",
            configured.display()
        )));
    };
    let mut excluded = BTreeSet::new();
    excluded.insert(db_path.clone());
    excluded.insert(format!("{db_path}.lock"));
    for suffix in ["-wal", "-shm", "-journal"] {
        excluded.insert(format!("{db_path}{suffix}"));
    }
    Ok(excluded.into_iter().collect())
}

fn configure_default_runner(config: &mut SecurityCoordinatorConfig) {
    if Arc::ptr_eq(&config.runner, &config.default_runner) {
        let runner: Arc<dyn SecurityScanRunner> = Arc::new(ConfinedStaticScanRunner {
            limits: config.scan_limits,
        });
        config.runner = Arc::clone(&runner);
        config.default_runner = runner;
    }
}

fn compute_config_fingerprint(config: &SecurityCoordinatorConfig) -> String {
    let clamped = config.scan_limits.clamped();
    let payload = serde_json::json!({
        "maxFiles": clamped.max_files,
        "maxFileBytes": clamped.max_file_bytes,
        "maxFindings": clamped.max_findings,
    });
    format!(
        "oms-security-config/v1:sha256:{}",
        sha256_hex(canonical_security_json(&payload).as_bytes())
    )
}

fn prune_finished_operations(ops: &mut BTreeMap<String, ActiveOperation>) {
    ops.retain(|_, active| {
        !active.snapshot.state.is_terminal()
            && !active
                .handle
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
    });
}

fn compute_workflow_fingerprint() -> String {
    let payload = serde_json::json!({
        "workflowVersion": SECURITY_WORKFLOW_VERSION,
        "engine": "oms-tool-security",
    });
    format!(
        "oms-security-workflow/v1:sha256:{}",
        sha256_hex(canonical_security_json(&payload).as_bytes())
    )
}
