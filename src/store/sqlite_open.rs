//! Handle-confined in-memory SQLite storage backed by [`oms_platform_fs_safe::ConfinedRoot`],
//! depth-1 `.oms` pinning, cross-handle ancestor verification, handle-confined OS advisory locks,
//! exact serialized byte metering, SHA-256 snapshot change detection, and Unix `0o600`
//! private-seed atomic commits (`CS-48`, `CS-49`, `CS-37`).
//!
//! SQLite itself runs **exclusively** in memory (`Connection::open_in_memory()` +
//! `deserialize_read_exact` / `serialize`), so SQLite **never** opens any ambient disk pathname or
//! creates `-wal`/`-shm` sidecar files on Linux, macOS, or Windows. All filesystem reads,
//! advisory lock acquisition, and atomic database commits execute strictly relative to a pinned
//! [`ConfinedRoot`] directory handle (`openat2` / `openat` / `NtCreateFile`).

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
    collections::BTreeMap,
    fs::{self, File, TryLockError},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use rusqlite::{Connection, MAIN_DB};
use sha2::{Digest, Sha256};

#[cfg(all(test, unix))]
use super::sqlite_paths::OpenRaceStage;
#[cfg(unix)]
use super::sqlite_paths::{FileIdentity, file_identity};
use super::{
    schema,
    sqlite_paths::{
        PreparedStoragePaths, WorkspaceAnchor, prepare_storage, prepare_workspace_storage_readonly,
        validate_db_filename, verify_cross_handle_db_file, verify_db_and_sidecars,
        verify_handle_regular_or_missing, verify_workspace_ancestors,
    },
    write_meter::WriteByteMeter,
};
use crate::error::SecurityError;

/// Maximum wait duration when contending on the handle-confined OS advisory store lock.
const LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// Initial polling backoff when another writer holds the advisory lock.
const LOCK_POLL_INITIAL: Duration = Duration::from_millis(2);

/// Maximum polling backoff while waiting for the advisory lock.
const LOCK_POLL_MAX: Duration = Duration::from_millis(20);

/// Hard upper bound on serialized SQLite image bytes loaded from disk (`32 MiB`, `CS-37`).
pub(crate) const HARD_MAX_STORED_DB_BYTES: usize = 32 * 1024 * 1024;

/// Hard upper bound on serialized SQLite image bytes as `u64`.
const HARD_MAX_STORED_DB_BYTES_U64: u64 = 32 * 1024 * 1024;

/// Stable contents of the persistent file whose ownership is enforced exclusively by the OS lock
/// held on its open handle. PID text is deliberately not used for ownership or stale recovery.
const ADVISORY_LOCK_CONTENTS: &[u8] = b"oms-security-advisory-lock\n";

/// Weak registry of per-path in-process store locks serializing threads in the same process
/// without leaking memory after stores are dropped.
static PROCESS_STORE_LOCKS: OnceLock<Mutex<BTreeMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();

/// Cross-platform snapshot identity of the last loaded or committed serialized SQLite image.
///
/// Includes a full SHA-256 content digest because SQLite's `:memory:` pager does not increment
/// header bytes `24..28` (`pager_incr_changecounter`) and an update can leave both file length
/// and the 100-byte SQLite header bit-for-bit identical on Windows and Unix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotVersion {
    file_len: u64,
    content_sha256: [u8; 32],
    #[cfg(unix)]
    file_id: FileIdentity,
}

/// Pinned handle-confined storage backend for [`crate::store::FindingStore`].
pub(crate) struct ConfinedStorage {
    target_path: PathBuf,
    storage_root: ConfinedRoot,
    rel_db_path: String,
    rel_lock_path: String,
    create_parents_on_write: bool,
    workspace_anchor: Option<WorkspaceAnchor>,
    process_lock: Arc<Mutex<()>>,
}

/// Held while an exclusive OS advisory lock is active on a handle-confined lock file.
///
/// The operating system releases ownership automatically when this handle is dropped or the
/// process exits. The file itself remains persistent and its contents never determine ownership.
pub(crate) struct ConfinedLockGuard<'store> {
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "the file handle itself owns the Windows lock")
    )]
    lock_file: File,
    _process_guard: MutexGuard<'store, ()>,
}

/// Bundled metering and ceiling parameters for [`ConfinedStorage::commit_connection_under_lock`].
pub(crate) struct CommitBudget<'meter> {
    pub(crate) meter: Option<&'meter WriteByteMeter>,
    pub(crate) store_max_bytes: u64,
    pub(crate) total_written: &'meter AtomicU64,
    pub(crate) last_written: &'meter AtomicU64,
}

impl ConfinedStorage {
    fn from_prepared(prepared: PreparedStoragePaths) -> Self {
        let process_lock = process_lock_for(&prepared.target_path);
        Self {
            target_path: prepared.target_path,
            storage_root: prepared.storage_root,
            rel_db_path: prepared.rel_db_path,
            rel_lock_path: prepared.rel_lock_path,
            create_parents_on_write: prepared.create_parents_on_write,
            workspace_anchor: prepared.workspace_anchor,
            process_lock,
        }
    }

    /// Resolved canonicalized path of the database file for diagnostics and `db_path()`.
    pub(crate) fn target_path(&self) -> &Path {
        &self.target_path
    }

    /// Re-verify workspace ancestors, pinned `.oms` identity, and non-symlink DB/sidecar status
    /// without writing any bytes.
    pub(crate) fn verify_confinement(&self) -> Result<(), SecurityError> {
        if let Some(anchor) = &self.workspace_anchor {
            verify_workspace_ancestors(anchor)?;
        }
        verify_db_and_sidecars(
            &self.storage_root,
            &self.rel_db_path,
            self.workspace_anchor.as_ref(),
            false,
        )
    }

    /// Acquire the in-process mutex and an exclusive OS advisory lock on a handle-confined file,
    /// proving cross-handle directory identity and metering its one-time creation.
    pub(crate) fn acquire_exclusive_lock(
        &self,
        meter: Option<&WriteByteMeter>,
        store_max_bytes: u64,
        total_written: &AtomicU64,
    ) -> Result<ConfinedLockGuard<'_>, SecurityError> {
        let process_guard = self
            .process_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.verify_confinement()?;

        verify_handle_regular_or_missing(&self.storage_root, &self.rel_lock_path, false)?;
        if matches!(
            self.storage_root.stat_entry(&self.rel_lock_path),
            Err(FsSafeError::NotFound { .. })
        ) {
            let byte_len = u64::try_from(ADVISORY_LOCK_CONTENTS.len()).unwrap_or(u64::MAX);
            if byte_len > store_max_bytes {
                return Err(SecurityError::LimitExceeded(format!(
                    "store lock file size {byte_len} bytes exceeds store write budget {store_max_bytes} bytes"
                )));
            }
            if let Some(active_meter) = meter {
                active_meter.try_reserve(byte_len, "SQLite store lock file")?;
            }
            match self.storage_root.write_file_atomic(
                &self.rel_lock_path,
                ADVISORY_LOCK_CONTENTS,
                self.create_parents_on_write,
                false,
            ) {
                Ok(()) => {
                    total_written.fetch_add(byte_len, Ordering::AcqRel);
                }
                Err(FsSafeError::AlreadyExists { .. }) => {}
                Err(err) => return Err(SecurityError::from(err)),
            }
        }

        let lock_file = self.storage_root.open_file_readonly(&self.rel_lock_path)?;
        let start = Instant::now();
        let mut backoff = LOCK_POLL_INITIAL;
        loop {
            match lock_file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if start.elapsed() < LOCK_ACQUIRE_TIMEOUT => {
                    thread::sleep(backoff);
                    backoff = (backoff.saturating_mul(2)).min(LOCK_POLL_MAX);
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(SecurityError::TimedOut(format!(
                        "timed out waiting for exclusive finding store lock `{}`",
                        self.rel_lock_path
                    )));
                }
                Err(TryLockError::Error(err)) => return Err(SecurityError::Io(err)),
            }
        }

        let guard = ConfinedLockGuard {
            lock_file,
            _process_guard: process_guard,
        };
        self.verify_lock_binding(&guard)?;
        Ok(guard)
    }

    /// Verify that the advisory lock handle is the same persistent file visible from the
    /// workspace handle, without trusting its contents as an ownership claim.
    pub(crate) fn verify_lock_binding(
        &self,
        guard: &ConfinedLockGuard<'_>,
    ) -> Result<(), SecurityError> {
        self.verify_confinement()?;
        let observed = self
            .storage_root
            .read_file_bounded(&self.rel_lock_path, 256)?;
        if observed.truncated {
            return Err(SecurityError::PathViolation(format!(
                "SQLite advisory lock file `{}` exceeds its bounded identity check",
                self.rel_lock_path
            )));
        }
        #[cfg(unix)]
        {
            let current_file = self.storage_root.open_file_readonly(&self.rel_lock_path)?;
            if file_identity(&guard.lock_file)? != file_identity(&current_file)? {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite advisory lock file `{}` was replaced after locking",
                    self.rel_lock_path
                )));
            }
        }
        #[cfg(windows)]
        let _ = guard;
        if let Some(anchor) = &self.workspace_anchor {
            let workspace_observed = anchor
                .ws_confined
                .read_file_bounded(&anchor.ws_rel_lock_path, 256)?;
            if workspace_observed.truncated || workspace_observed.bytes != observed.bytes {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite directory handle diverged from workspace path `{}`",
                    anchor.ws_rel_lock_path
                )));
            }
            #[cfg(unix)]
            {
                let ws_file = anchor
                    .ws_confined
                    .open_file_readonly(&anchor.ws_rel_lock_path)?;
                if file_identity(&guard.lock_file)? != file_identity(&ws_file)? {
                    return Err(SecurityError::PathViolation(format!(
                        "SQLite lockfile inode mismatch for `{}`",
                        anchor.ws_rel_lock_path
                    )));
                }
            }
        }
        Ok(())
    }

    /// Reload the in-memory SQLite connection from the pinned [`ConfinedRoot`] whenever the
    /// on-disk file changed (verified by length + full SHA-256 content digest across all
    /// platforms, plus Unix inode), or unconditionally when `force_reload` is `true`.
    pub(crate) fn refresh_connection_if_changed(
        &self,
        conn: &mut Connection,
        cached_version: &mut Option<SnapshotVersion>,
        max_load_bytes: usize,
        force_reload: bool,
    ) -> Result<(), SecurityError> {
        self.verify_confinement()?;
        let mut file = match self.storage_root.open_file_readonly(&self.rel_db_path) {
            Ok(opened) => opened,
            Err(FsSafeError::NotFound { .. }) => {
                if force_reload || cached_version.is_some() {
                    let fresh = open_empty_in_memory_conn()?;
                    let _migrated = schema::migrate_schema(&fresh)?;
                    *conn = fresh;
                    *cached_version = None;
                }
                return Ok(());
            }
            Err(err) => return Err(SecurityError::from(err)),
        };

        let meta = file.metadata()?;
        let file_len = meta.len();
        let cap_u64 = u64::try_from(max_load_bytes).unwrap_or(u64::MAX);
        if file_len > cap_u64 {
            return Err(SecurityError::LimitExceeded(format!(
                "persisted SQLite database size {file_len} bytes exceeds maximum load ceiling {max_load_bytes} bytes"
            )));
        }

        let mut full_bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0).min(65_536));
        file.by_ref()
            .take(cap_u64.saturating_add(1))
            .read_to_end(&mut full_bytes)?;
        if full_bytes.len() > max_load_bytes {
            return Err(SecurityError::LimitExceeded(format!(
                "persisted SQLite database size exceeds maximum load ceiling {max_load_bytes} bytes"
            )));
        }

        let content_sha256 = sha256_bytes(&full_bytes);
        if let Some(anchor) = &self.workspace_anchor {
            verify_cross_handle_db_file(&file, file_len, &content_sha256, anchor, max_load_bytes)?;
        }

        let version = build_snapshot_version(file_len, content_sha256, &meta);
        if !force_reload && cached_version.as_ref() == Some(&version) {
            return Ok(());
        }

        if full_bytes.is_empty() {
            let fresh = open_empty_in_memory_conn()?;
            let _migrated = schema::migrate_schema(&fresh)?;
            *conn = fresh;
            *cached_version = Some(version);
            return Ok(());
        }

        let loaded = deserialize_in_memory_conn(&full_bytes)?;
        *conn = loaded;
        *cached_version = Some(version);
        Ok(())
    }

    /// Serialize `conn`, enforce exact byte budgets BEFORE writing a single byte to disk, and
    /// commit atomically strictly through the pinned [`ConfinedRoot`] with `0o600` seed
    /// preservation on Unix.
    pub(crate) fn commit_connection_under_lock(
        &self,
        lock: &ConfinedLockGuard<'_>,
        conn: &mut Connection,
        cached_version: &mut Option<SnapshotVersion>,
        budget: &CommitBudget<'_>,
    ) -> Result<u64, SecurityError> {
        self.verify_lock_binding(lock)?;
        let serialized = conn.serialize(MAIN_DB)?;
        let db_bytes: &[u8] = &serialized;
        let byte_len = u64::try_from(db_bytes.len()).unwrap_or(u64::MAX);

        // Enforce finite `FsWrite` capability ceilings first (yielding `CapabilityDenied`) without
        // advancing the meter if the store cap check below rejects an unbounded grant.
        if let Some(active_meter) = budget.meter {
            if let Some(grant_cap) = active_meter.limit() {
                if active_meter.bytes_written().saturating_add(byte_len) > grant_cap {
                    active_meter.try_reserve(byte_len, "SQLite database commit")?;
                }
            }
        }
        let effective_store_cap = budget
            .meter
            .and_then(WriteByteMeter::limit)
            .map_or(budget.store_max_bytes, |grant_cap| {
                grant_cap.max(budget.store_max_bytes)
            })
            .min(HARD_MAX_STORED_DB_BYTES_U64);
        if byte_len > effective_store_cap {
            return Err(SecurityError::LimitExceeded(format!(
                "serialized SQLite database size {byte_len} bytes exceeds store ceiling {effective_store_cap} bytes"
            )));
        }
        if let Some(active_meter) = budget.meter {
            active_meter.try_reserve(byte_len, "SQLite database commit")?;
        }

        let content_sha256 = sha256_bytes(db_bytes);
        self.ensure_private_db_seed()?;
        self.verify_lock_binding(lock)?;
        self.storage_root
            .write_file_atomic(&self.rel_db_path, db_bytes, false, true)?;
        budget.last_written.store(byte_len, Ordering::Release);
        budget.total_written.fetch_add(byte_len, Ordering::AcqRel);

        let committed_file = self.storage_root.open_file_readonly(&self.rel_db_path)?;
        let committed_meta = committed_file.metadata()?;
        *cached_version = Some(build_snapshot_version(
            committed_meta.len(),
            content_sha256,
            &committed_meta,
        ));
        Ok(byte_len)
    }

    /// Ensure `<db>` exists as a regular `0o600` file inside `storage_root` before writing any
    /// database payload so `ConfinedRoot::write_file_atomic` preserves `0o600` on every temporary
    /// staging file before writing a single byte.
    fn ensure_private_db_seed(&self) -> Result<(), SecurityError> {
        verify_db_and_sidecars(
            &self.storage_root,
            &self.rel_db_path,
            self.workspace_anchor.as_ref(),
            false,
        )?;
        match self.storage_root.stat_entry(&self.rel_db_path) {
            Ok(info) if info.kind == EntryKind::File => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite file `{}` must not be a symlink",
                    self.rel_db_path
                )));
            }
            Ok(_) => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite file `{}` must be a regular file",
                    self.rel_db_path
                )));
            }
            Err(FsSafeError::NotFound { .. }) => {
                match self.storage_root.write_file_atomic(
                    &self.rel_db_path,
                    &[],
                    self.create_parents_on_write,
                    false,
                ) {
                    Ok(()) | Err(FsSafeError::AlreadyExists { .. }) => {}
                    Err(err) => return Err(SecurityError::from(err)),
                }
            }
            Err(err) => return Err(SecurityError::from(err)),
        }

        #[cfg(unix)]
        {
            let file = self.storage_root.open_file_readonly(&self.rel_db_path)?;
            let mode = file.metadata()?.permissions().mode() & 0o777;
            if mode != 0o600 {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
        }
        Ok(())
    }
}

/// Result returned by [`open_confined_store`] or [`open_confined_store_readonly`] containing the
/// handle-confined backend, in-memory SQLite connection, and initial snapshot version.
pub(crate) struct OpenedConfinedStore {
    pub(crate) storage: ConfinedStorage,
    pub(crate) conn: Connection,
    pub(crate) version: Option<SnapshotVersion>,
    pub(crate) initial_bytes_written: u64,
}

/// Open (or initialize) a handle-confined SQLite store at `db_path` (strictly inside
/// `workspace_root` when supplied).
///
/// SQLite executes solely in memory (`open_in_memory` + `deserialize` / `serialize`) while all
/// persistence runs strictly relative to a pinned [`ConfinedRoot`] directory handle.
pub(crate) fn open_confined_store(
    db_path: &Path,
    workspace_root: Option<&Path>,
    meter: Option<&WriteByteMeter>,
    store_max_bytes: u64,
) -> Result<OpenedConfinedStore, SecurityError> {
    #[cfg(all(test, unix))]
    {
        open_confined_store_inner(db_path, workspace_root, meter, store_max_bytes, None)
    }
    #[cfg(not(all(test, unix)))]
    {
        open_confined_store_inner(db_path, workspace_root, meter, store_max_bytes)
    }
}

/// Open an existing, already-migrated workspace-confined SQLite store strictly read-only.
///
/// Never creates directories, tightens permissions (`chmod`), acquires lockfiles, or writes any
/// bytes to disk. Returns `Ok(None)` when the workspace, parent directory, or database file does
/// not exist, is 0 bytes, or has `PRAGMA user_version < SCHEMA_VERSION`.
pub(crate) fn open_confined_store_readonly(
    db_path: &Path,
    workspace_root: &Path,
) -> Result<Option<OpenedConfinedStore>, SecurityError> {
    let Some(prepared) = prepare_workspace_storage_readonly(db_path, workspace_root)? else {
        return Ok(None);
    };
    let storage = ConfinedStorage::from_prepared(prepared);
    let mut conn = open_empty_in_memory_conn()?;
    let mut version = None;
    storage.refresh_connection_if_changed(
        &mut conn,
        &mut version,
        HARD_MAX_STORED_DB_BYTES,
        true,
    )?;
    if version
        .as_ref()
        .is_none_or(|snapshot| snapshot.file_len == 0)
    {
        return Ok(None);
    }

    let user_version: i64 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    if user_version > schema::SCHEMA_VERSION {
        return Err(SecurityError::Store(format!(
            "unsupported finding store schema version {user_version} (max supported {})",
            schema::SCHEMA_VERSION
        )));
    }
    if user_version < schema::SCHEMA_VERSION {
        return Ok(None);
    }

    Ok(Some(OpenedConfinedStore {
        storage,
        conn,
        version,
        initial_bytes_written: 0,
    }))
}

pub(super) fn open_confined_store_inner(
    db_path: &Path,
    workspace_root: Option<&Path>,
    meter: Option<&WriteByteMeter>,
    store_max_bytes: u64,
    #[cfg(all(test, unix))] race_hook: Option<&dyn Fn(OpenRaceStage)>,
) -> Result<OpenedConfinedStore, SecurityError> {
    let db_name = validate_db_filename(db_path)?;
    let prepared = prepare_storage(
        db_path,
        &db_name,
        workspace_root,
        #[cfg(all(test, unix))]
        race_hook,
    )?;
    let storage = ConfinedStorage::from_prepared(prepared);

    #[cfg(all(test, unix))]
    if let Some(hook) = race_hook {
        hook(OpenRaceStage::AfterOmsPinBeforeLock);
    }

    // Fast read-only open when an existing non-empty database file is already at SCHEMA_VERSION:
    // verifies full confinement & cross-handle identity without writing a single byte to disk.
    storage.verify_confinement()?;
    let existing_non_empty = match storage.storage_root.stat_entry(&storage.rel_db_path) {
        Ok(info) if info.kind == EntryKind::File && info.size_bytes.unwrap_or(0) > 0 => true,
        Ok(info) if info.kind == EntryKind::File => false,
        Ok(info) if info.kind == EntryKind::Symlink => {
            return Err(SecurityError::PathViolation(format!(
                "SQLite file `{}` must not be a symlink",
                storage.rel_db_path
            )));
        }
        Ok(_) => {
            return Err(SecurityError::PathViolation(format!(
                "SQLite file `{}` must be a regular file",
                storage.rel_db_path
            )));
        }
        Err(FsSafeError::NotFound { .. }) => false,
        Err(err) => return Err(SecurityError::from(err)),
    };

    if existing_non_empty {
        let mut conn = open_empty_in_memory_conn()?;
        let mut version = None;
        storage.refresh_connection_if_changed(
            &mut conn,
            &mut version,
            HARD_MAX_STORED_DB_BYTES,
            false,
        )?;
        let needs_migration = schema::migrate_schema(&conn)?;
        if !needs_migration {
            return Ok(OpenedConfinedStore {
                storage,
                conn,
                version,
                initial_bytes_written: 0,
            });
        }
    }

    // Fresh or unmigrated store: acquire the handle-confined OS advisory lock, verify cross-handle
    // binding, reload latest bytes (handling concurrent initializers), migrate schema, meter exact
    // serialized bytes, and publish atomically through `storage_root`.
    let total_written = AtomicU64::new(0);
    let last_written = AtomicU64::new(0);
    let lock = storage.acquire_exclusive_lock(meter, store_max_bytes, &total_written)?;

    #[cfg(all(test, unix))]
    if let Some(hook) = race_hook {
        hook(OpenRaceStage::AfterLockBeforeCommit);
    }

    let mut conn = open_empty_in_memory_conn()?;
    let mut version = None;
    let has_existing_bytes = match storage.storage_root.stat_entry(&storage.rel_db_path) {
        Ok(info) if info.kind == EntryKind::File => info.size_bytes.unwrap_or(0) > 0,
        Ok(info) if info.kind == EntryKind::Symlink => {
            return Err(SecurityError::PathViolation(format!(
                "SQLite file `{}` must not be a symlink",
                storage.rel_db_path
            )));
        }
        Ok(_) => {
            return Err(SecurityError::PathViolation(format!(
                "SQLite file `{}` must be a regular file",
                storage.rel_db_path
            )));
        }
        Err(FsSafeError::NotFound { .. }) => false,
        Err(err) => return Err(SecurityError::from(err)),
    };
    if has_existing_bytes {
        storage.refresh_connection_if_changed(
            &mut conn,
            &mut version,
            HARD_MAX_STORED_DB_BYTES,
            false,
        )?;
    }

    let migrated = schema::migrate_schema(&conn)?;
    if migrated || !has_existing_bytes {
        let budget = CommitBudget {
            meter,
            store_max_bytes,
            total_written: &total_written,
            last_written: &last_written,
        };
        let _committed =
            storage.commit_connection_under_lock(&lock, &mut conn, &mut version, &budget)?;
    }
    drop(lock);

    Ok(OpenedConfinedStore {
        storage,
        conn,
        version,
        initial_bytes_written: total_written.load(Ordering::Acquire),
    })
}

fn open_empty_in_memory_conn() -> Result<Connection, SecurityError> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA auto_vacuum = FULL;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(conn)
}

fn deserialize_in_memory_conn(bytes: &[u8]) -> Result<Connection, SecurityError> {
    let mut conn = Connection::open_in_memory()?;
    conn.deserialize_read_exact(MAIN_DB, bytes, bytes.len(), false)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    Ok(conn)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn build_snapshot_version(
    file_len: u64,
    content_sha256: [u8; 32],
    meta: &fs::Metadata,
) -> SnapshotVersion {
    #[cfg(not(unix))]
    let _ = meta;
    SnapshotVersion {
        file_len,
        content_sha256,
        #[cfg(unix)]
        file_id: FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    }
}

fn process_lock_for(target_path: &Path) -> Arc<Mutex<()>> {
    let registry = PROCESS_STORE_LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut map = registry.lock().unwrap_or_else(PoisonError::into_inner);
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = map.get(target_path).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(Mutex::new(()));
    map.insert(target_path.to_path_buf(), Arc::downgrade(&created));
    created
}

#[cfg(test)]
mod content_digest_tests {
    use super::*;

    #[test]
    fn snapshot_version_content_sha256_detects_in_memory_mutation_with_identical_len_and_header() {
        let mut conn = open_empty_in_memory_conn().unwrap();
        let migrated = schema::migrate_schema(&conn).unwrap();
        assert!(migrated);
        let initial_bytes = conn.serialize(MAIN_DB).unwrap().to_vec();

        conn.execute(
            "INSERT INTO security_plans (id, project_key, fingerprint, created_at, plan_json)
             VALUES ('secplan_digest_01', 'proj', 'fp', '2026-12-28T00:00:00Z', '{}')",
            [],
        )
        .unwrap();
        let updated_bytes = conn.serialize(MAIN_DB).unwrap().to_vec();

        // Confirm the :memory: pager keeps file length AND the 100-byte SQLite header identical,
        // yet SHA-256 content digests strictly diverge (preventing stale reads on Windows).
        assert_eq!(initial_bytes.len(), updated_bytes.len());
        assert_eq!(
            initial_bytes.get(..100),
            updated_bytes.get(..100),
            "expected identical 100-byte SQLite header on :memory: pager"
        );
        assert_ne!(
            sha256_bytes(&initial_bytes),
            sha256_bytes(&updated_bytes),
            "SHA-256 snapshot digest must change even when length and header bytes stay identical"
        );

        // Also exercise the Windows (`not(unix)`) cross-handle SHA-256 verifier directly on every
        // platform so both matching and identical-length/identical-header mismatch paths are
        // type-checked, linted, and tested everywhere.
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        let db_path = ws.join(".oms/security/findings.sqlite");
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        fs::write(&db_path, &initial_bytes).unwrap();
        let opened = open_confined_store_readonly(&db_path, &ws)
            .unwrap()
            .expect("migrated DB must open read-only");
        let anchor = opened
            .storage
            .workspace_anchor
            .as_ref()
            .expect("top-level `.oms` store must carry WorkspaceAnchor");
        let initial_len = u64::try_from(initial_bytes.len()).unwrap();
        super::super::sqlite_paths::verify_cross_handle_db_digest(
            initial_len,
            &sha256_bytes(&initial_bytes),
            anchor,
            HARD_MAX_STORED_DB_BYTES,
        )
        .unwrap();
        let mismatch = super::super::sqlite_paths::verify_cross_handle_db_digest(
            initial_len,
            &sha256_bytes(&updated_bytes),
            anchor,
            HARD_MAX_STORED_DB_BYTES,
        )
        .expect_err("divergent content digest with same len/header must fail closed");
        assert!(matches!(mismatch, SecurityError::PathViolation(_)));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::tool::DEFAULT_MAX_WRITE_BYTES;

    #[test]
    fn live_oms_swap_before_pin_fails_closed_in_kernel_without_touching_outside_victim() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        let oms_dir = ws.join(".oms");
        let security_dir = oms_dir.join("security");
        fs::create_dir_all(&security_dir).unwrap();

        let outside = tmp.path().join("outside");
        let outside_sec = outside.join("security");
        fs::create_dir_all(&outside_sec).unwrap();
        let victim_db = outside_sec.join("findings.sqlite");
        fs::write(&victim_db, b"external-victim-untouched").unwrap();

        let moved_oms = tmp.path().join("moved_oms");
        let db_path = security_dir.join("findings.sqlite");

        let Err(err) = open_confined_store_inner(
            &db_path,
            Some(&ws),
            None,
            DEFAULT_MAX_WRITE_BYTES,
            Some(&|stage| {
                if stage == OpenRaceStage::BeforeOmsPin {
                    fs::rename(&oms_dir, &moved_oms).unwrap();
                    symlink(&outside, &oms_dir).unwrap();
                }
            }),
        ) else {
            panic!("ancestor swap before depth-1 `.oms` pin must fail closed");
        };
        assert!(
            matches!(err, SecurityError::PathViolation(_)),
            "expected PathViolation, got {err:?}"
        );
        assert_eq!(
            fs::read(&victim_db).unwrap(),
            b"external-victim-untouched",
            "outside victim file must remain completely untouched"
        );
        let outside_entries: Vec<_> = fs::read_dir(&outside_sec)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            outside_entries,
            vec!["findings.sqlite".to_owned()],
            "no lockfile, temp file, or WAL/SHM sidecar may be created outside"
        );
    }

    #[test]
    fn live_nested_security_and_oms_swaps_after_pin_fail_closed_with_zero_outside_writes() {
        for swap_nested_security in [false, true] {
            for target_stage in [
                OpenRaceStage::AfterOmsPinBeforeLock,
                OpenRaceStage::AfterLockBeforeCommit,
            ] {
                let tmp = tempfile::tempdir().unwrap();
                let ws = tmp.path().join("repo");
                let oms_dir = ws.join(".oms");
                let security_dir = oms_dir.join("security");
                fs::create_dir_all(&security_dir).unwrap();

                let outside = tmp.path().join("outside");
                fs::create_dir_all(&outside).unwrap();
                let moved = tmp.path().join("moved_dir");
                let db_path = security_dir.join("findings.sqlite");

                let Err(err) = open_confined_store_inner(
                    &db_path,
                    Some(&ws),
                    None,
                    DEFAULT_MAX_WRITE_BYTES,
                    Some(&|stage| {
                        if stage == target_stage {
                            if swap_nested_security {
                                fs::rename(&security_dir, &moved).unwrap();
                                symlink(&outside, &security_dir).unwrap();
                            } else {
                                fs::rename(&oms_dir, &moved).unwrap();
                                symlink(&outside, &oms_dir).unwrap();
                            }
                        }
                    }),
                ) else {
                    panic!(
                        "swap (nested={swap_nested_security}) at {target_stage:?} must fail closed"
                    );
                };
                assert!(
                    matches!(err, SecurityError::PathViolation(_)),
                    "swap (nested={swap_nested_security}) at {target_stage:?} must return PathViolation, got {err:?}"
                );
                assert!(
                    fs::read_dir(&outside).unwrap().next().is_none(),
                    "outside directory must remain completely empty after swap (nested={swap_nested_security}) at {target_stage:?}"
                );
            }
        }
    }
}
