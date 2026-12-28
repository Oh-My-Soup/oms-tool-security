//! SQLite WAL-backed [`FindingStore`] for security plans, scans, findings, validation updates,
//! triage dispositions, and operation snapshots.

mod schema;
mod sqlite_open;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use rusqlite::{Connection, OptionalExtension, params};

use self::sqlite_open::SqliteConfinementGuard;
use crate::{
    comparison::{DifferentialReport, FindingComparison, FindingComparisonReport},
    error::SecurityError,
    types::{
        DEFAULT_LIST_LIMIT, DEFAULT_MAX_FINDINGS_PER_SCAN, HARD_MAX_LIST_LIMIT,
        MAX_EVIDENCE_PER_FINDING, MAX_LOCATIONS_PER_OCCURRENCE, SecurityDisposition,
        SecurityDispositionStatus, SecurityEvidence, SecurityFinding, SecurityOperationSnapshot,
        SecurityOperationState, SecurityScan, SecurityScanBundle, SecurityScanPlan,
        SecurityScanSummary, SecuritySeverityLevel, SecurityValidation, SecurityValidationStatus,
        validate_prefixed_id,
    },
};

/// Default workspace-relative SQLite store location when no custom path is provided.
pub const DEFAULT_STORE_RELATIVE_PATH: &str = ".oms/security/findings.sqlite";

/// Maximum serialized payload bytes accepted in a single [`FindingStore`] write transaction
/// (`8 MiB`), keeping total SQLite + WAL/index disk writes safely inside the `16 MiB` `FsWrite`
/// capability budget (`CS-37`).
pub const MAX_STORE_WRITE_BYTES: usize = 8 * 1024 * 1024;

/// Optional query filters applied by [`FindingStore::list_findings`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilter {
    pub severity: Option<SecuritySeverityLevel>,
    pub validation_status: Option<SecurityValidationStatus>,
    pub disposition_status: Option<SecurityDispositionStatus>,
    pub limit: Option<usize>,
}

/// SQLite WAL-backed store for security scan plans, scans, findings, and operation snapshots.
///
/// Opens SQLite strictly with `SQLITE_OPEN_NOFOLLOW`, verified-parent canonicalization (macOS
/// `/var -> /private/var` safe), sidecar symlink rejection, and private file permissions.
pub struct FindingStore {
    conn: Mutex<Connection>,
    db_path: PathBuf,
    confinement: SqliteConfinementGuard,
}

impl fmt::Debug for FindingStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FindingStore")
            .field("db_path", &self.db_path)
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
        let candidate = match db_path {
            Some(path) if path.is_absolute() => path.to_path_buf(),
            Some(rel) => workspace_root.join(rel),
            None => workspace_root.join(DEFAULT_STORE_RELATIVE_PATH),
        };
        let (conn, resolved_path, confinement) =
            sqlite_open::open_sqlite_wal(&candidate, Some(workspace_root))?;
        schema::migrate_schema(&conn)?;
        confinement.verify_live(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: resolved_path,
            confinement,
        })
    }

    /// Open (or initialize) a [`FindingStore`] at an explicit database file path.
    ///
    /// Canonicalizes the verified parent directory (so OS ancestor symlinks like macOS
    /// `/var -> /private/var` work seamlessly) while rejecting symlinked database files and
    /// `-wal`/`-shm`/`-journal` sidecars with `SQLITE_OPEN_NOFOLLOW`.
    pub fn open_at_path(db_path: &Path) -> Result<Self, SecurityError> {
        let (conn, resolved_path, confinement) = sqlite_open::open_sqlite_wal(db_path, None)?;
        schema::migrate_schema(&conn)?;
        confinement.verify_live(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: resolved_path,
            confinement,
        })
    }

    /// Resolved canonicalized-parent path of the underlying SQLite database file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Query the active SQLite `journal_mode` pragma (expected `"wal"`).
    pub fn journal_mode(&self) -> Result<String, SecurityError> {
        let conn = self.lock_conn();
        let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode)
    }

    /// Persist or replace a [`SecurityScanPlan`].
    pub fn put_plan(&self, plan: &SecurityScanPlan) -> Result<(), SecurityError> {
        validate_prefixed_id(&plan.id, "secplan_")?;
        let plan_json = serde_json::to_string(plan)
            .map_err(|err| SecurityError::Store(format!("failed serializing plan: {err}")))?;
        check_write_budget(plan_json.len(), "plan")?;
        let conn = self.lock_conn();
        self.confinement.verify_live(&conn)?;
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
    }

    /// Load a persisted [`SecurityScanPlan`] by identifier.
    pub fn get_plan(&self, plan_id: &str) -> Result<Option<SecurityScanPlan>, SecurityError> {
        validate_prefixed_id(plan_id, "secplan_")?;
        let conn = self.lock_conn();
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
    }

    /// Atomically persist a complete [`SecurityScanBundle`] (manifest + all findings).
    pub fn put_bundle(&self, bundle: &SecurityScanBundle) -> Result<(), SecurityError> {
        validate_bundle_invariants(bundle)?;
        let scan_json = serde_json::to_string(&bundle.scan)
            .map_err(|err| SecurityError::Store(format!("failed serializing scan: {err}")))?;
        let finding_count = i64::try_from(bundle.findings.len()).map_err(|_| {
            SecurityError::LimitExceeded("finding count overflowed SQLite integer".to_owned())
        })?;

        let mut serialized_findings = Vec::with_capacity(bundle.findings.len());
        let mut total_payload_bytes = scan_json
            .len()
            .saturating_add(bundle.report.as_ref().map_or(0, String::len));
        check_write_budget(total_payload_bytes, "scan bundle")?;
        for finding in &bundle.findings {
            let finding_json = serde_json::to_string(finding).map_err(|err| {
                SecurityError::Store(format!(
                    "failed serializing finding `{}`: {err}",
                    finding.id
                ))
            })?;
            total_payload_bytes = total_payload_bytes.saturating_add(finding_json.len());
            check_write_budget(total_payload_bytes, "scan bundle")?;
            serialized_findings.push((finding, finding_json));
        }

        let mut conn = self.lock_conn();
        self.confinement.verify_live(&conn)?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO security_scans
                (id, project_key, status, created_at, completed_at, finding_count, scan_json, report_md)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                project_key = excluded.project_key,
                status = excluded.status,
                created_at = excluded.created_at,
                completed_at = excluded.completed_at,
                finding_count = excluded.finding_count,
                scan_json = excluded.scan_json,
                report_md = excluded.report_md",
            params![
                &bundle.scan.id,
                &bundle.scan.project_key,
                bundle.scan.status.as_str(),
                &bundle.scan.created_at,
                &bundle.scan.completed_at,
                finding_count,
                &scan_json,
                &bundle.report
            ],
        )?;

        tx.execute(
            "DELETE FROM security_findings WHERE scan_id = ?1",
            params![&bundle.scan.id],
        )?;

        {
            let mut stmt = tx.prepare(
                "INSERT INTO security_findings
                    (scan_id, finding_id, fingerprint, rule_id, severity, validation_status, disposition_status, finding_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (finding, finding_json) in &serialized_findings {
                stmt.execute(params![
                    &bundle.scan.id,
                    &finding.id,
                    &finding.fingerprint,
                    &finding.rule_id,
                    finding.severity.level.as_str(),
                    finding.validation.status.as_str(),
                    finding.disposition.status.as_str(),
                    finding_json
                ])?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    /// Load a persisted [`SecurityScan`] manifest without its findings.
    pub fn get_scan(&self, scan_id: &str) -> Result<Option<SecurityScan>, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        let conn = self.lock_conn();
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
    }

    /// Load a full [`SecurityScanBundle`] (manifest, findings, optional markdown report).
    pub fn get_bundle(&self, scan_id: &str) -> Result<Option<SecurityScanBundle>, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        let conn = self.lock_conn();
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
    }

    /// List persisted scan summaries, newest first, bounded by `limit`.
    pub fn list_scans(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<SecurityScanSummary>, SecurityError> {
        let clamped = clamp_list_limit(limit);
        let limit_i64 = i64::try_from(clamped).unwrap_or(i64::MAX);
        let conn = self.lock_conn();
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
    }

    /// Fetch a single finding by `(scan_id, finding_id)`.
    pub fn get_finding(
        &self,
        scan_id: &str,
        finding_id: &str,
    ) -> Result<Option<SecurityFinding>, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        validate_prefixed_id(finding_id, "secf_")?;
        let conn = self.lock_conn();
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

        let conn = self.lock_conn();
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
    }

    /// Atomically update validation metadata and append supporting evidence for a finding.
    pub fn update_validation(
        &self,
        scan_id: &str,
        finding_id: &str,
        validation: SecurityValidation,
        additional_evidence: &[SecurityEvidence],
    ) -> Result<SecurityFinding, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        validate_prefixed_id(finding_id, "secf_")?;

        let mut conn = self.lock_conn();
        self.confinement.verify_live(&conn)?;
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
        let mut finding: SecurityFinding = serde_json::from_str(&existing_json).map_err(|err| {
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
    }

    /// Atomically update the triage disposition of a finding.
    pub fn update_disposition(
        &self,
        scan_id: &str,
        finding_id: &str,
        disposition: SecurityDisposition,
    ) -> Result<SecurityFinding, SecurityError> {
        validate_prefixed_id(scan_id, "secscan_")?;
        validate_prefixed_id(finding_id, "secf_")?;

        let mut conn = self.lock_conn();
        self.confinement.verify_live(&conn)?;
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
        let mut finding: SecurityFinding = serde_json::from_str(&existing_json).map_err(|err| {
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
    }

    /// Persist or update a [`SecurityOperationSnapshot`].
    pub fn upsert_operation(
        &self,
        snapshot: &SecurityOperationSnapshot,
    ) -> Result<(), SecurityError> {
        validate_prefixed_id(&snapshot.operation_id, "secop_")?;
        let approx_bytes = snapshot
            .operation_id
            .len()
            .saturating_add(snapshot.plan_id.len())
            .saturating_add(snapshot.scan_id.len())
            .saturating_add(snapshot.error.as_ref().map_or(0, String::len));
        check_write_budget(approx_bytes, "operation snapshot")?;
        let finding_count = i64::try_from(snapshot.finding_count).unwrap_or(i64::MAX);
        let conn = self.lock_conn();
        self.confinement.verify_live(&conn)?;
        conn.execute(
            "INSERT INTO security_operations
                (operation_id, plan_id, scan_id, state, created_at, updated_at, finding_count, error_text)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(operation_id) DO UPDATE SET
                state = excluded.state,
                updated_at = excluded.updated_at,
                finding_count = excluded.finding_count,
                error_text = excluded.error_text",
            params![
                &snapshot.operation_id,
                &snapshot.plan_id,
                &snapshot.scan_id,
                snapshot.state.as_str(),
                &snapshot.created_at,
                &snapshot.updated_at,
                finding_count,
                &snapshot.error
            ],
        )?;
        Ok(())
    }

    /// Load a persisted [`SecurityOperationSnapshot`].
    pub fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<SecurityOperationSnapshot>, SecurityError> {
        validate_prefixed_id(operation_id, "secop_")?;
        let conn = self.lock_conn();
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
    }

    /// List persisted operation snapshots newest first, bounded by `limit`.
    pub fn list_operations(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<SecurityOperationSnapshot>, SecurityError> {
        let clamped = clamp_list_limit(limit);
        let limit_i64 = i64::try_from(clamped).unwrap_or(i64::MAX);
        let conn = self.lock_conn();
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
    }

    /// Run a lineage comparison between two persisted scans (requiring a completed `after_scan`).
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

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn clamp_list_limit(limit: Option<usize>) -> usize {
    limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, HARD_MAX_LIST_LIMIT)
}

fn row_to_operation_snapshot(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<SecurityOperationSnapshot, SecurityError>> {
    let operation_id: String = row.get(0)?;
    let plan_id: String = row.get(1)?;
    let scan_id: String = row.get(2)?;
    let state_raw: String = row.get(3)?;
    let created_at: String = row.get(4)?;
    let updated_at: String = row.get(5)?;
    let finding_count_i64: i64 = row.get(6)?;
    let error: Option<String> = row.get(7)?;
    let parsed = SecurityOperationState::parse(&state_raw).map(|state| SecurityOperationSnapshot {
        operation_id,
        plan_id,
        scan_id,
        state,
        created_at,
        updated_at,
        finding_count: usize::try_from(finding_count_i64).unwrap_or(0),
        error,
    });
    Ok(parsed)
}

fn check_write_budget(bytes: usize, label: &str) -> Result<(), SecurityError> {
    if bytes > MAX_STORE_WRITE_BYTES {
        return Err(SecurityError::LimitExceeded(format!(
            "{label} write payload size {bytes} bytes exceeds store write budget {MAX_STORE_WRITE_BYTES} bytes"
        )));
    }
    Ok(())
}

fn validate_bundle_invariants(bundle: &SecurityScanBundle) -> Result<(), SecurityError> {
    validate_prefixed_id(&bundle.scan.id, "secscan_")?;
    if bundle.findings.len() > DEFAULT_MAX_FINDINGS_PER_SCAN {
        return Err(SecurityError::LimitExceeded(format!(
            "scan `{}` finding count {} exceeds limit {}",
            bundle.scan.id,
            bundle.findings.len(),
            DEFAULT_MAX_FINDINGS_PER_SCAN
        )));
    }
    let mut finding_ids = BTreeSet::new();
    for finding in &bundle.findings {
        validate_prefixed_id(&finding.id, "secf_")?;
        if finding.scan_id != bundle.scan.id {
            return Err(SecurityError::InvalidArgument(format!(
                "finding `{}` belongs to scan `{}`, expected `{}`",
                finding.id, finding.scan_id, bundle.scan.id
            )));
        }
        if !finding_ids.insert(finding.id.as_str()) {
            return Err(SecurityError::InvalidArgument(format!(
                "duplicate finding id `{}` in scan `{}`",
                finding.id, bundle.scan.id
            )));
        }
        if finding.evidence.len() > MAX_EVIDENCE_PER_FINDING {
            return Err(SecurityError::LimitExceeded(format!(
                "finding `{}` evidence count {} exceeds maximum {MAX_EVIDENCE_PER_FINDING}",
                finding.id,
                finding.evidence.len()
            )));
        }
        if finding.occurrences.len() > MAX_LOCATIONS_PER_OCCURRENCE {
            return Err(SecurityError::LimitExceeded(format!(
                "finding `{}` occurrence count {} exceeds maximum {MAX_LOCATIONS_PER_OCCURRENCE}",
                finding.id,
                finding.occurrences.len()
            )));
        }
        let mut evidence_ids = BTreeSet::new();
        for ev in &finding.evidence {
            if !evidence_ids.insert(ev.id.as_str()) {
                return Err(SecurityError::InvalidArgument(format!(
                    "duplicate evidence id `{}` on finding `{}`",
                    ev.id, finding.id
                )));
            }
        }
        let mut occ_ids = BTreeSet::new();
        for occ in &finding.occurrences {
            if !occ_ids.insert(occ.id.as_str()) {
                return Err(SecurityError::InvalidArgument(format!(
                    "duplicate occurrence id `{}` on finding `{}`",
                    occ.id, finding.id
                )));
            }
            if occ.locations.len() > MAX_LOCATIONS_PER_OCCURRENCE {
                return Err(SecurityError::LimitExceeded(format!(
                    "occurrence `{}` location count {} exceeds maximum {MAX_LOCATIONS_PER_OCCURRENCE}",
                    occ.id,
                    occ.locations.len()
                )));
            }
            if occ.evidence_ids.len() > MAX_EVIDENCE_PER_FINDING {
                return Err(SecurityError::LimitExceeded(format!(
                    "occurrence `{}` evidence reference count {} exceeds maximum {MAX_EVIDENCE_PER_FINDING}",
                    occ.id,
                    occ.evidence_ids.len()
                )));
            }
            for ref_ev in &occ.evidence_ids {
                if !evidence_ids.contains(ref_ev.as_str()) {
                    return Err(SecurityError::InvalidArgument(format!(
                        "occurrence `{}` references missing evidence `{ref_ev}`",
                        occ.id
                    )));
                }
            }
        }
        if finding.validation.evidence_ids.len() > MAX_EVIDENCE_PER_FINDING {
            return Err(SecurityError::LimitExceeded(format!(
                "finding `{}` validation evidence reference count {} exceeds maximum {MAX_EVIDENCE_PER_FINDING}",
                finding.id,
                finding.validation.evidence_ids.len()
            )));
        }
        let mut seen_val_ev = BTreeSet::new();
        for ref_ev in &finding.validation.evidence_ids {
            if !seen_val_ev.insert(ref_ev.as_str()) {
                return Err(SecurityError::InvalidArgument(format!(
                    "finding `{}` validation lists duplicate evidence id `{ref_ev}`",
                    finding.id
                )));
            }
            if !evidence_ids.contains(ref_ev.as_str()) {
                return Err(SecurityError::InvalidArgument(format!(
                    "finding `{}` validation references missing evidence `{ref_ev}`",
                    finding.id
                )));
            }
        }
    }

    let mut manifest_ids = BTreeSet::new();
    for manifest_id in &bundle.scan.finding_ids {
        if !manifest_ids.insert(manifest_id.as_str()) {
            return Err(SecurityError::InvalidArgument(format!(
                "scan `{}` manifest lists duplicate finding id `{manifest_id}`",
                bundle.scan.id
            )));
        }
        if !finding_ids.contains(manifest_id.as_str()) {
            return Err(SecurityError::InvalidArgument(format!(
                "scan `{}` manifest references missing finding `{manifest_id}`",
                bundle.scan.id
            )));
        }
    }
    if manifest_ids.len() != finding_ids.len() {
        return Err(SecurityError::InvalidArgument(format!(
            "scan `{}` manifest finding_ids does not match bundle findings",
            bundle.scan.id
        )));
    }
    Ok(())
}
