//! SQLite schema migrations for [`crate::store::FindingStore`].

use rusqlite::Connection;

use crate::error::SecurityError;

/// Current SQLite `PRAGMA user_version` schema revision.
pub(crate) const SCHEMA_VERSION: i64 = 1;

const SCHEMA_V1_SQL: &str = "
CREATE TABLE IF NOT EXISTS security_plans (
    id TEXT PRIMARY KEY NOT NULL,
    project_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    plan_json TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_security_plans_project
    ON security_plans (project_key, created_at DESC);

CREATE TABLE IF NOT EXISTS security_scans (
    id TEXT PRIMARY KEY NOT NULL,
    project_key TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    finding_count INTEGER NOT NULL DEFAULT 0,
    scan_json TEXT NOT NULL,
    report_md TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_security_scans_project
    ON security_scans (project_key, created_at DESC);

CREATE TABLE IF NOT EXISTS security_findings (
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    disposition_status TEXT NOT NULL,
    finding_json TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id),
    FOREIGN KEY (scan_id) REFERENCES security_scans(id) ON DELETE CASCADE
) STRICT;

CREATE INDEX IF NOT EXISTS idx_security_findings_scan_severity
    ON security_findings (scan_id, severity);

CREATE INDEX IF NOT EXISTS idx_security_findings_fingerprint
    ON security_findings (fingerprint);

CREATE TABLE IF NOT EXISTS security_operations (
    operation_id TEXT PRIMARY KEY NOT NULL,
    plan_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finding_count INTEGER NOT NULL DEFAULT 0,
    error_text TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_security_operations_created
    ON security_operations (created_at DESC);
";

/// Apply idempotent schema migrations inside a transaction.
///
/// Returns `Ok(true)` when schema DDL was applied and must be persisted, or `Ok(false)` when the
/// loaded database is already at [`SCHEMA_VERSION`].
pub(crate) fn migrate_schema(conn: &Connection) -> Result<bool, SecurityError> {
    let current: i64 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    if current > SCHEMA_VERSION {
        return Err(SecurityError::Store(format!(
            "unsupported finding store schema version {current} (max supported {SCHEMA_VERSION})"
        )));
    }
    if current < 1 {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let applied = conn
            .execute_batch(SCHEMA_V1_SQL)
            .and_then(|()| conn.execute_batch("PRAGMA user_version = 1;"))
            .and_then(|()| conn.execute_batch("COMMIT;"));
        if let Err(err) = applied {
            drop(conn.execute_batch("ROLLBACK;"));
            return Err(SecurityError::from(err));
        }
        return Ok(true);
    }
    Ok(false)
}
