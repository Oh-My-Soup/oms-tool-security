//! Bundle invariant validation, serialization, and SQLite row persistence helpers for
//! [`crate::store::FindingStore`].

use std::collections::BTreeSet;

use rusqlite::{Transaction, params};

use super::MAX_STORE_WRITE_BYTES;
use crate::{
    error::SecurityError,
    types::{
        DEFAULT_LIST_LIMIT, DEFAULT_MAX_FINDINGS_PER_SCAN, HARD_MAX_LIST_LIMIT,
        MAX_EVIDENCE_PER_FINDING, MAX_LOCATIONS_PER_OCCURRENCE, SecurityFinding,
        SecurityOperationSnapshot, SecurityOperationState, SecurityScanBundle,
        validate_prefixed_id,
    },
};

pub(crate) struct PreparedBundle<'bundle> {
    pub(crate) scan_json: String,
    pub(crate) finding_count: i64,
    pub(crate) serialized_findings: Vec<(&'bundle SecurityFinding, String)>,
    pub(crate) total_payload_bytes: usize,
}

pub(crate) fn prepare_serialized_bundle(
    bundle: &SecurityScanBundle,
) -> Result<PreparedBundle<'_>, SecurityError> {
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

    Ok(PreparedBundle {
        scan_json,
        finding_count,
        serialized_findings,
        total_payload_bytes,
    })
}

pub(crate) fn write_prepared_bundle_in_tx(
    tx: &Transaction<'_>,
    bundle: &SecurityScanBundle,
    prepared: &PreparedBundle<'_>,
) -> Result<(), SecurityError> {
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
            prepared.finding_count,
            &prepared.scan_json,
            &bundle.report
        ],
    )?;

    tx.execute(
        "DELETE FROM security_findings WHERE scan_id = ?1",
        params![&bundle.scan.id],
    )?;

    let mut stmt = tx.prepare(
        "INSERT INTO security_findings
            (scan_id, finding_id, fingerprint, rule_id, severity, validation_status, disposition_status, finding_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    for (finding, finding_json) in &prepared.serialized_findings {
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
    Ok(())
}

pub(crate) fn write_operation_in_tx(
    tx: &Transaction<'_>,
    snapshot: &SecurityOperationSnapshot,
    finding_count: i64,
) -> Result<(), SecurityError> {
    tx.execute(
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

pub(crate) fn approx_operation_bytes(snapshot: &SecurityOperationSnapshot) -> usize {
    snapshot
        .operation_id
        .len()
        .saturating_add(snapshot.plan_id.len())
        .saturating_add(snapshot.scan_id.len())
        .saturating_add(snapshot.error.as_ref().map_or(0, String::len))
}

pub(crate) fn clamp_list_limit(limit: Option<usize>) -> usize {
    limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, HARD_MAX_LIST_LIMIT)
}

pub(crate) fn row_to_operation_snapshot(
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

pub(crate) fn check_write_budget(bytes: usize, label: &str) -> Result<(), SecurityError> {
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
