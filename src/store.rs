//! Handle-confined SQLite [`FindingStore`] for security plans, scans, findings, validation
//! updates, triage dispositions, and operation snapshots (`CS-34`, `CS-37`, `CS-48`, `CS-49`).
//!
//! SQLite executes strictly in memory (`Connection::open_in_memory()` + `deserialize` /
//! `serialize`) while all reads, exclusive locking, and atomic commits execute strictly relative
//! to a pinned [`oms_platform_fs_safe::ConfinedRoot`] directory handle with exact pre-write byte
//! metering against `FsWrite` capability grants.

#[cfg(any(target_os = "macos", windows, test))]
mod confined_private_dir;
mod schema;
mod sqlite_dir;
mod sqlite_open;
mod sqlite_paths;
mod validate;
mod write_meter;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use rusqlite::{Connection, OptionalExtension, params};

pub use self::write_meter::WriteByteMeter;
use self::{
    sqlite_open::{CommitBudget, ConfinedStorage, HARD_MAX_STORED_DB_BYTES, SnapshotVersion},
    validate::{
        approx_operation_bytes, check_write_budget, clamp_list_limit, prepare_serialized_bundle,
        row_to_operation_snapshot, write_operation_in_tx, write_prepared_bundle_in_tx,
    },
};
use crate::{
    comparison::{DifferentialReport, FindingComparison, FindingComparisonReport},
    error::SecurityError,
    tool::DEFAULT_MAX_WRITE_BYTES,
    types::{
        MAX_EVIDENCE_PER_FINDING, SecurityDisposition, SecurityDispositionStatus, SecurityEvidence,
        SecurityFinding, SecurityOperationSnapshot, SecurityScan, SecurityScanBundle,
        SecurityScanPlan, SecurityScanSummary, SecuritySeverityLevel, SecurityValidation,
        SecurityValidationStatus, validate_prefixed_id,
    },
};

/// Default workspace-relative SQLite store location when no custom path is provided.
pub const DEFAULT_STORE_RELATIVE_PATH: &str = ".oms/security/findings.sqlite";

/// Maximum serialized JSON payload bytes accepted in a single [`FindingStore`] write transaction
/// (`4 MiB`), keeping even worst-case SQLite B-tree and index expansion safely inside the
/// `16 MiB` `FsWrite` ceiling while every actual serialized database commit is additionally
/// metered byte-for-byte before writing to disk (`CS-37`).
pub const MAX_STORE_WRITE_BYTES: usize = 4 * 1024 * 1024;

/// Optional query filters applied by [`FindingStore::list_findings`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilter {
    pub severity: Option<SecuritySeverityLevel>,
    pub validation_status: Option<SecurityValidationStatus>,
    pub disposition_status: Option<SecurityDispositionStatus>,
    pub limit: Option<usize>,
}

struct StoreState {
    conn: Connection,
    version: Option<SnapshotVersion>,
    dirty: bool,
}

/// Handle-confined SQLite store for security scan plans, scans, findings, and operation snapshots.
///
/// Runs SQLite strictly in memory and persists complete serialized SQLite images atomically
/// through a pinned [`oms_platform_fs_safe::ConfinedRoot`] directory handle (zero ambient SQLite
/// opens or `-wal`/`-shm` sidecars, macOS `/var -> /private/var` safe, Unix `0o600` private-seed
/// preservation, and exact pre-write byte metering).
pub struct FindingStore {
    state: Mutex<StoreState>,
    storage: ConfinedStorage,
    max_write_bytes: u64,
    total_bytes_written: AtomicU64,
    last_write_bytes: AtomicU64,
}

impl fmt::Debug for FindingStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FindingStore")
            .field("db_path", &self.storage.target_path())
            .field("max_write_bytes", &self.max_write_bytes)
            .field("total_bytes_written", &self.total_bytes_written())
            .finish_non_exhaustive()
    }
}

impl FindingStore {
    /// Open (or initialize) a [`FindingStore`] confined inside `workspace_root` at
    /// `workspace_root/<DEFAULT_STORE_RELATIVE_PATH>` (or a custom workspace-contained `db_path`).
    pub fn open_in_workspace(
        workspace_root: &Path,
        db_path: Option<&Path>,
    ) -> Result<Self, SecurityError> {
        Self::open_in_workspace_metered(workspace_root, db_path, None)
    }

    /// Open (or initialize) a workspace-confined [`FindingStore`], metering any initial schema
    /// persistence against `meter`.
    pub(crate) fn open_in_workspace_metered(
        workspace_root: &Path,
        db_path: Option<&Path>,
        meter: Option<&WriteByteMeter>,
    ) -> Result<Self, SecurityError> {
        let candidate = match db_path {
            Some(path) if path.is_absolute() => path.to_path_buf(),
            Some(rel) => workspace_root.join(rel),
            None => workspace_root.join(DEFAULT_STORE_RELATIVE_PATH),
        };
        let opened = sqlite_open::open_confined_store(
            &candidate,
            Some(workspace_root),
            meter,
            DEFAULT_MAX_WRITE_BYTES,
        )?;
        Ok(Self {
            state: Mutex::new(StoreState {
                conn: opened.conn,
                version: opened.version,
                dirty: false,
            }),
            storage: opened.storage,
            max_write_bytes: DEFAULT_MAX_WRITE_BYTES,
            total_bytes_written: AtomicU64::new(opened.initial_bytes_written),
            last_write_bytes: AtomicU64::new(opened.initial_bytes_written),
        })
    }

    /// Open an existing, already-migrated workspace [`FindingStore`] strictly read-only without
    /// creating directories, tightening permissions, acquiring lockfiles, or writing any bytes.
    ///
    /// Returns `Ok(None)` when the workspace, parent directory, or database file is missing, 0
    /// bytes, or not yet initialized to the current schema version.
    pub(crate) fn open_in_workspace_readonly(
        workspace_root: &Path,
        db_path: Option<&Path>,
    ) -> Result<Option<Self>, SecurityError> {
        let candidate = match db_path {
            Some(path) if path.is_absolute() => path.to_path_buf(),
            Some(rel) => workspace_root.join(rel),
            None => workspace_root.join(DEFAULT_STORE_RELATIVE_PATH),
        };
        let Some(opened) = sqlite_open::open_confined_store_readonly(&candidate, workspace_root)?
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            state: Mutex::new(StoreState {
                conn: opened.conn,
                version: opened.version,
                dirty: false,
            }),
            storage: opened.storage,
            max_write_bytes: DEFAULT_MAX_WRITE_BYTES,
            total_bytes_written: AtomicU64::new(0),
            last_write_bytes: AtomicU64::new(0),
        }))
    }

    /// Open (or initialize) a [`FindingStore`] at an explicit database file path.
    ///
    /// Canonicalizes the verified parent directory (so OS ancestor symlinks like macOS
    /// `/var -> /private/var` work seamlessly), refuses symlinked database files and
    /// `-wal`/`-shm`/`-journal` sidecars, and commits atomically via a pinned `ConfinedRoot`.
    pub fn open_at_path(db_path: &Path) -> Result<Self, SecurityError> {
        let opened =
            sqlite_open::open_confined_store(db_path, None, None, DEFAULT_MAX_WRITE_BYTES)?;
        Ok(Self {
            state: Mutex::new(StoreState {
                conn: opened.conn,
                version: opened.version,
                dirty: false,
            }),
            storage: opened.storage,
            max_write_bytes: DEFAULT_MAX_WRITE_BYTES,
            total_bytes_written: AtomicU64::new(opened.initial_bytes_written),
            last_write_bytes: AtomicU64::new(opened.initial_bytes_written),
        })
    }

    /// Configure an explicit maximum serialized SQLite database size ceiling in bytes for commits
    /// executed directly on this [`FindingStore`] handle.
    pub fn with_max_write_bytes(mut self, max_bytes: u64) -> Self {
        self.max_write_bytes = max_bytes.max(1);
        self
    }

    /// Exact cumulative disk bytes written by this [`FindingStore`] handle across initial schema
    /// creation, lockfiles, and atomic database commits.
    pub fn total_bytes_written(&self) -> u64 {
        self.total_bytes_written.load(Ordering::Acquire)
    }

    /// Exact serialized database byte length written in the most recent commit.
    pub fn last_write_bytes(&self) -> u64 {
        self.last_write_bytes.load(Ordering::Acquire)
    }

    /// Resolved canonicalized-parent path of the underlying SQLite database file.
    pub fn db_path(&self) -> &Path {
        self.storage.target_path()
    }

    /// Query the active SQLite `journal_mode` pragma (`"memory"` for handle-confined in-memory
    /// atomic persistence).
    pub fn journal_mode(&self) -> Result<String, SecurityError> {
        self.read_with(|conn| {
            let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
            Ok(mode)
        })
    }

    /// Persist or replace a [`SecurityScanPlan`].
    pub fn put_plan(&self, plan: &SecurityScanPlan) -> Result<(), SecurityError> {
        self.put_plan_metered(plan, None)
    }

    /// Persist or replace a [`SecurityScanPlan`], metering exact disk bytes against `meter`.
    pub fn put_plan_metered(
        &self,
        plan: &SecurityScanPlan,
        meter: Option<&WriteByteMeter>,
    ) -> Result<(), SecurityError> {
        validate_prefixed_id(&plan.id, "secplan_")?;
        let plan_json = serde_json::to_string(plan)
            .map_err(|err| SecurityError::Store(format!("failed serializing plan: {err}")))?;
        check_write_budget(plan_json.len(), "plan")?;
        self.mutate_and_commit(meter, |conn| {
            conn.execute(
                "INSERT INTO security_plans (id, project_key, fingerprint, created_at, plan_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                    project_key = excluded.project_key,
                    fingerprint = excluded.fingerprint,
                    created_at = excluded.created_at,
                    plan_json = excluded.plan_json",
                params![
                    &plan.id,
                    &plan.project_key,
                    &plan.fingerprint,
                    &plan.created_at,
                    &plan_json
                ],
            )?;
            Ok(())
        })
    }

    /// Load a persisted [`SecurityScanPlan`] by identifier.
    pub fn get_plan(&self, plan_id: &str) -> Result<Option<SecurityScanPlan>, SecurityError> {
        validate_prefixed_id(plan_id, "secplan_")?;
        self.read_with(|conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT plan_json FROM security_plans WHERE id = ?1",
                    params![plan_id],
                    |row| row.get(0),
                )
                .optional()?;
            match raw {
                Some(json) => {
                    let plan = serde_json::from_str(&json).map_err(|err| {
                        SecurityError::Store(format!("corrupt scan plan `{plan_id}`: {err}"))
                    })?;
                    Ok(Some(plan))
                }
                None => Ok(None),
            }
        })
    }

    /// Atomically persist a complete [`SecurityScanBundle`] (manifest + all findings).
    pub fn put_bundle(&self, bundle: &SecurityScanBundle) -> Result<(), SecurityError> {
        self.put_bundle_metered(bundle, None)
    }

    /// Atomically persist a complete [`SecurityScanBundle`], metering exact serialized SQLite
    /// bytes (tables, indexes, B-tree pages, and lockfile) against `meter` before writing to disk.
    pub fn put_bundle_metered(
        &self,
        bundle: &SecurityScanBundle,
        meter: Option<&WriteByteMeter>,
    ) -> Result<(), SecurityError> {
        let prepared = prepare_serialized_bundle(bundle)?;
        self.mutate_and_commit(meter, |conn| {
            let tx = conn.transaction()?;
            write_prepared_bundle_in_tx(&tx, bundle, &prepared)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Atomically persist both a [`SecurityScanBundle`] and its [`SecurityOperationSnapshot`] in
    /// one SQLite transaction and one atomic commit (cutting write amplification in half and
    /// ensuring crash-atomicity between scan rows and operation state).
    pub(crate) fn commit_scan_and_operation_metered(
        &self,
        bundle: &SecurityScanBundle,
        snapshot: &SecurityOperationSnapshot,
        meter: Option<&WriteByteMeter>,
    ) -> Result<(), SecurityError> {
        validate_prefixed_id(&snapshot.operation_id, "secop_")?;
        let prepared = prepare_serialized_bundle(bundle)?;
        let op_approx = approx_operation_bytes(snapshot);
        check_write_budget(
            prepared.total_payload_bytes.saturating_add(op_approx),
            "scan bundle and operation",
        )?;
        let op_finding_count = i64::try_from(snapshot.finding_count).unwrap_or(i64::MAX);
        self.mutate_and_commit(meter, |conn| {
            let tx = conn.transaction()?;
            write_prepared_bundle_in_tx(&tx, bundle, &prepared)?;
            write_operation_in_tx(&tx, snapshot, op_finding_count)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Load a persisted [`SecurityScan`] manifest without its findings.
    pub fn get_scan(&self, scan_id: &str) -> Result<Option<SecurityScan>, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        self.read_with(|conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT scan_json FROM security_scans WHERE id = ?1",
                    params![scan_id],
                    |row| row.get(0),
                )
                .optional()?;
            match raw {
                Some(json) => {
                    let scan = serde_json::from_str(&json).map_err(|err| {
                        SecurityError::Store(format!("corrupt scan `{scan_id}`: {err}"))
                    })?;
                    Ok(Some(scan))
                }
                None => Ok(None),
            }
        })
    }

    /// Load a full [`SecurityScanBundle`] (manifest, findings, optional markdown report).
    pub fn get_bundle(&self, scan_id: &str) -> Result<Option<SecurityScanBundle>, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        self.read_with(|conn| {
            let header: Option<(String, Option<String>)> = conn
                .query_row(
                    "SELECT scan_json, report_md FROM security_scans WHERE id = ?1",
                    params![scan_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((scan_json, report)) = header else {
                return Ok(None);
            };
            let scan: SecurityScan = serde_json::from_str(&scan_json)
                .map_err(|err| SecurityError::Store(format!("corrupt scan `{scan_id}`: {err}")))?;

            let mut stmt = conn.prepare(
                "SELECT finding_json FROM security_findings
                 WHERE scan_id = ?1
                 ORDER BY rowid ASC",
            )?;
            let rows = stmt.query_map(params![scan_id], |row| row.get::<_, String>(0))?;
            let mut findings = Vec::new();
            for row in rows {
                let raw = row?;
                let finding: SecurityFinding = serde_json::from_str(&raw).map_err(|err| {
                    SecurityError::Store(format!("corrupt finding in scan `{scan_id}`: {err}"))
                })?;
                findings.push(finding);
            }

            Ok(Some(SecurityScanBundle {
                scan,
                findings,
                report,
            }))
        })
    }

    /// List persisted scan summaries, newest first, bounded by `limit`.
    pub fn list_scans(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<SecurityScanSummary>, SecurityError> {
        let clamped = clamp_list_limit(limit);
        let limit_i64 = i64::try_from(clamped).unwrap_or(i64::MAX);
        self.read_with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT scan_json, finding_count FROM security_scans
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit_i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            let mut summaries = Vec::new();
            for row in rows {
                let (scan_json, count_i64) = row?;
                let scan: SecurityScan = serde_json::from_str(&scan_json)
                    .map_err(|err| SecurityError::Store(format!("corrupt scan row: {err}")))?;
                let finding_count = usize::try_from(count_i64).unwrap_or(scan.finding_ids.len());
                summaries.push(SecurityScanSummary {
                    id: scan.id,
                    status: scan.status,
                    created_at: scan.created_at,
                    completed_at: scan.completed_at,
                    producer: scan.producer,
                    finding_count,
                    target: scan.target,
                });
            }
            Ok(summaries)
        })
    }

    /// Fetch a single finding by `(scan_id, finding_id)`.
    pub fn get_finding(
        &self,
        scan_id: &str,
        finding_id: &str,
    ) -> Result<Option<SecurityFinding>, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        validate_prefixed_id(finding_id, "secf_")?;
        self.read_with(|conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT finding_json FROM security_findings
                     WHERE scan_id = ?1 AND finding_id = ?2",
                    params![scan_id, finding_id],
                    |row| row.get(0),
                )
                .optional()?;
            match raw {
                Some(json) => {
                    let finding = serde_json::from_str(&json).map_err(|err| {
                        SecurityError::Store(format!("corrupt finding `{finding_id}`: {err}"))
                    })?;
                    Ok(Some(finding))
                }
                None => Ok(None),
            }
        })
    }

    /// List findings for `scan_id` applying optional severity/validation/disposition filters and a
    /// bounded row cap.
    pub fn list_findings(
        &self,
        scan_id: &str,
        filter: &FindingFilter,
    ) -> Result<Vec<SecurityFinding>, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        let clamped = clamp_list_limit(filter.limit);
        let limit_i64 = i64::try_from(clamped).unwrap_or(i64::MAX);
        let severity_str = filter.severity.map(SecuritySeverityLevel::as_str);
        let validation_str = filter
            .validation_status
            .map(SecurityValidationStatus::as_str);
        let disposition_str = filter
            .disposition_status
            .map(SecurityDispositionStatus::as_str);

        self.read_with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT finding_json FROM security_findings
                 WHERE scan_id = ?1
                   AND (?2 IS NULL OR severity = ?2)
                   AND (?3 IS NULL OR validation_status = ?3)
                   AND (?4 IS NULL OR disposition_status = ?4)
                 ORDER BY rowid ASC
                 LIMIT ?5",
            )?;
            let rows = stmt.query_map(
                params![
                    scan_id,
                    severity_str,
                    validation_str,
                    disposition_str,
                    limit_i64
                ],
                |row| row.get::<_, String>(0),
            )?;
            let mut findings = Vec::new();
            for row in rows {
                let raw = row?;
                let finding: SecurityFinding = serde_json::from_str(&raw).map_err(|err| {
                    SecurityError::Store(format!("corrupt finding in `{scan_id}`: {err}"))
                })?;
                findings.push(finding);
            }
            Ok(findings)
        })
    }

    /// Atomically update validation metadata and append supporting evidence for a finding.
    pub fn update_validation(
        &self,
        scan_id: &str,
        finding_id: &str,
        validation: SecurityValidation,
        additional_evidence: &[SecurityEvidence],
    ) -> Result<SecurityFinding, SecurityError> {
        self.update_validation_metered(scan_id, finding_id, validation, additional_evidence, None)
    }

    /// Atomically update validation metadata and append supporting evidence, metering exact disk
    /// bytes against `meter`.
    pub fn update_validation_metered(
        &self,
        scan_id: &str,
        finding_id: &str,
        validation: SecurityValidation,
        additional_evidence: &[SecurityEvidence],
        meter: Option<&WriteByteMeter>,
    ) -> Result<SecurityFinding, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        validate_prefixed_id(finding_id, "secf_")?;

        self.mutate_and_commit(meter, |conn| {
            let tx = conn.transaction()?;
            let raw: Option<String> = tx
                .query_row(
                    "SELECT finding_json FROM security_findings
                     WHERE scan_id = ?1 AND finding_id = ?2",
                    params![scan_id, finding_id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(existing_json) = raw else {
                return Err(SecurityError::NotFound(format!(
                    "unknown security finding `{finding_id}` in scan `{scan_id}`"
                )));
            };
            let mut finding: SecurityFinding =
                serde_json::from_str(&existing_json).map_err(|err| {
                    SecurityError::Store(format!("corrupt finding `{finding_id}`: {err}"))
                })?;

            let mut evidence_by_id: BTreeMap<String, SecurityEvidence> = finding
                .evidence
                .iter()
                .cloned()
                .map(|item| (item.id.clone(), item))
                .collect();
            for item in additional_evidence {
                evidence_by_id.insert(item.id.clone(), item.clone());
            }
            if evidence_by_id.len() > MAX_EVIDENCE_PER_FINDING {
                return Err(SecurityError::LimitExceeded(format!(
                    "finding `{finding_id}` evidence count exceeds maximum {MAX_EVIDENCE_PER_FINDING}"
                )));
            }

            let mut dedup_evidence_ids = Vec::new();
            let mut seen_ids = BTreeSet::new();
            for evidence_id in &validation.evidence_ids {
                if !evidence_by_id.contains_key(evidence_id) {
                    return Err(SecurityError::InvalidArgument(format!(
                        "validation references unknown evidence id `{evidence_id}`"
                    )));
                }
                if seen_ids.insert(evidence_id.clone()) {
                    dedup_evidence_ids.push(evidence_id.clone());
                }
            }

            finding.evidence = evidence_by_id.into_values().collect();
            finding.validation = SecurityValidation {
                status: validation.status,
                summary: validation.summary,
                evidence_ids: dedup_evidence_ids,
                validated_at: validation.validated_at,
            };

            let updated_json = serde_json::to_string(&finding).map_err(|err| {
                SecurityError::Store(format!("failed serializing updated finding: {err}"))
            })?;
            check_write_budget(updated_json.len(), "finding validation")?;
            tx.execute(
                "UPDATE security_findings
                 SET validation_status = ?1, finding_json = ?2
                 WHERE scan_id = ?3 AND finding_id = ?4",
                params![
                    finding.validation.status.as_str(),
                    &updated_json,
                    scan_id,
                    finding_id
                ],
            )?;
            tx.commit()?;
            Ok(finding)
        })
    }

    /// Atomically update the triage disposition of a finding.
    pub fn update_disposition(
        &self,
        scan_id: &str,
        finding_id: &str,
        disposition: SecurityDisposition,
    ) -> Result<SecurityFinding, SecurityError> {
        self.update_disposition_metered(scan_id, finding_id, disposition, None)
    }

    /// Atomically update the triage disposition of a finding, metering exact disk bytes against
    /// `meter`.
    pub fn update_disposition_metered(
        &self,
        scan_id: &str,
        finding_id: &str,
        disposition: SecurityDisposition,
        meter: Option<&WriteByteMeter>,
    ) -> Result<SecurityFinding, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        validate_prefixed_id(finding_id, "secf_")?;

        self.mutate_and_commit(meter, |conn| {
            let tx = conn.transaction()?;
            let raw: Option<String> = tx
                .query_row(
                    "SELECT finding_json FROM security_findings
                     WHERE scan_id = ?1 AND finding_id = ?2",
                    params![scan_id, finding_id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(existing_json) = raw else {
                return Err(SecurityError::NotFound(format!(
                    "unknown security finding `{finding_id}` in scan `{scan_id}`"
                )));
            };
            let mut finding: SecurityFinding =
                serde_json::from_str(&existing_json).map_err(|err| {
                    SecurityError::Store(format!("corrupt finding `{finding_id}`: {err}"))
                })?;
            finding.disposition = disposition;

            let updated_json = serde_json::to_string(&finding).map_err(|err| {
                SecurityError::Store(format!("failed serializing updated finding: {err}"))
            })?;
            check_write_budget(updated_json.len(), "finding disposition")?;
            tx.execute(
                "UPDATE security_findings
                 SET disposition_status = ?1, finding_json = ?2
                 WHERE scan_id = ?3 AND finding_id = ?4",
                params![
                    finding.disposition.status.as_str(),
                    &updated_json,
                    scan_id,
                    finding_id
                ],
            )?;
            tx.commit()?;
            Ok(finding)
        })
    }

    /// Persist or update a [`SecurityOperationSnapshot`].
    pub fn upsert_operation(
        &self,
        snapshot: &SecurityOperationSnapshot,
    ) -> Result<(), SecurityError> {
        self.upsert_operation_metered(snapshot, None)
    }

    /// Persist or update a [`SecurityOperationSnapshot`], metering exact disk bytes against
    /// `meter`.
    pub fn upsert_operation_metered(
        &self,
        snapshot: &SecurityOperationSnapshot,
        meter: Option<&WriteByteMeter>,
    ) -> Result<(), SecurityError> {
        validate_prefixed_id(&snapshot.operation_id, "secop_")?;
        check_write_budget(approx_operation_bytes(snapshot), "operation snapshot")?;
        let finding_count = i64::try_from(snapshot.finding_count).unwrap_or(i64::MAX);
        self.mutate_and_commit(meter, |conn| {
            let tx = conn.transaction()?;
            write_operation_in_tx(&tx, snapshot, finding_count)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Load a persisted [`SecurityOperationSnapshot`].
    pub fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<SecurityOperationSnapshot>, SecurityError> {
        validate_prefixed_id(operation_id, "secop_")?;
        self.read_with(|conn| {
            let row = conn
                .query_row(
                    "SELECT operation_id, plan_id, scan_id, state, created_at, updated_at, finding_count, error_text
                     FROM security_operations
                     WHERE operation_id = ?1",
                    params![operation_id],
                    row_to_operation_snapshot,
                )
                .optional()?;
            row.transpose()
        })
    }

    /// List persisted operation snapshots newest first, bounded by `limit`.
    pub fn list_operations(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<SecurityOperationSnapshot>, SecurityError> {
        let clamped = clamp_list_limit(limit);
        let limit_i64 = i64::try_from(clamped).unwrap_or(i64::MAX);
        self.read_with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT operation_id, plan_id, scan_id, state, created_at, updated_at, finding_count, error_text
                 FROM security_operations
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit_i64], row_to_operation_snapshot)?;
            let mut snapshots = Vec::new();
            for row in rows {
                snapshots.push(row??);
            }
            Ok(snapshots)
        })
    }

    /// Run a lineage comparison between two persisted scans (requiring a completed `after_scan`
    /// with `Complete` coverage and zero deferred coverage items).
    pub fn compare_lineage(
        &self,
        before_scan_id: &str,
        after_scan_id: &str,
    ) -> Result<FindingComparisonReport, SecurityError> {
        let before = self.get_bundle(before_scan_id)?.ok_or_else(|| {
            SecurityError::NotFound(format!("unknown before scan `{before_scan_id}`"))
        })?;
        let after = self.get_bundle(after_scan_id)?.ok_or_else(|| {
            SecurityError::NotFound(format!("unknown after scan `{after_scan_id}`"))
        })?;
        FindingComparison::compare_lineage(&before, &after)
    }

    /// Run a producer differential comparison between two persisted scans.
    pub fn compare_producers(
        &self,
        reference_scan_id: &str,
        candidate_scan_id: &str,
    ) -> Result<DifferentialReport, SecurityError> {
        let reference = self.get_bundle(reference_scan_id)?.ok_or_else(|| {
            SecurityError::NotFound(format!("unknown reference scan `{reference_scan_id}`"))
        })?;
        let candidate = self.get_bundle(candidate_scan_id)?.ok_or_else(|| {
            SecurityError::NotFound(format!("unknown candidate scan `{candidate_scan_id}`"))
        })?;
        Ok(FindingComparison::compare_producers(&reference, &candidate))
    }

    fn read_with<T>(
        &self,
        query: impl FnOnce(&Connection) -> Result<T, SecurityError>,
    ) -> Result<T, SecurityError> {
        let mut state_guard = self.lock_state();
        let state = &mut *state_guard;
        let force_reload = state.dirty;
        if force_reload {
            state.version = None;
            state.dirty = false;
        }
        self.storage.refresh_connection_if_changed(
            &mut state.conn,
            &mut state.version,
            HARD_MAX_STORED_DB_BYTES,
            force_reload,
        )?;
        query(&state.conn)
    }

    fn mutate_and_commit<T>(
        &self,
        meter: Option<&WriteByteMeter>,
        mutate: impl FnOnce(&mut Connection) -> Result<T, SecurityError>,
    ) -> Result<T, SecurityError> {
        let mut state_guard = self.lock_state();
        let state = &mut *state_guard;
        let lock = self.storage.acquire_exclusive_lock(
            meter,
            self.max_write_bytes,
            &self.total_bytes_written,
        )?;
        let force_reload = state.dirty;
        if force_reload {
            state.version = None;
            state.dirty = false;
        }
        self.storage.refresh_connection_if_changed(
            &mut state.conn,
            &mut state.version,
            HARD_MAX_STORED_DB_BYTES,
            force_reload,
        )?;

        // Mark state dirty until the atomic disk commit succeeds so any error or budget refusal
        // forces the next read/write to reload the unmodified on-disk snapshot.
        state.dirty = true;
        state.version = None;
        let outcome = mutate(&mut state.conn)?;

        let budget = CommitBudget {
            meter,
            store_max_bytes: self.max_write_bytes,
            total_written: &self.total_bytes_written,
            last_written: &self.last_write_bytes,
        };
        let _committed = self.storage.commit_connection_under_lock(
            &lock,
            &mut state.conn,
            &mut state.version,
            &budget,
        )?;
        state.dirty = false;
        drop(lock);
        Ok(outcome)
    }

    fn lock_state(&self) -> MutexGuard<'_, StoreState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
