//! Handle-confined SQLite WAL opening with [`oms_platform_fs_safe::ConfinedRoot`], controlled
//! private pre-creation of `<db>`, `<db>-wal`, and `<db>-shm`, `SQLITE_OPEN_NOFOLLOW`,
//! `SQLITE_FCNTL_PERSIST_WAL`, `SQLITE_FCNTL_HAS_MOVED` verification, and owner-only permission
//! hardening (`CS-48`, `CS-49`).

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    ffi::{OsString, c_int},
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    sync::{Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use oms_platform_user::{canonicalize, home_dir, private};
use rusqlite::{Connection, ErrorCode, FileControl, MAIN_DB, OpenFlags};

use crate::error::SecurityError;

/// Maximum duration to retry switching a locked database into `WAL` mode.
const WAL_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Backoff pause between `PRAGMA journal_mode = WAL` retry attempts.
const WAL_BUSY_PAUSE: Duration = Duration::from_millis(5);

/// SQLite companion sidecar suffixes verified alongside the primary database file.
pub(crate) const SQLITE_SIDECAR_SUFFIXES: &[&str] = &["-wal", "-shm", "-journal"];

/// WAL/SHM sidecar suffixes pre-created privately before SQLite enables WAL mode.
const MANAGED_WAL_SIDECARS: &[&str] = &["-wal", "-shm"];

/// Shared system directories whose existing permissions must never be tightened.
const SHARED_DIRS: [&str; 6] = [
    "/",
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/private/tmp",
    "/private/var/tmp",
];

/// Process-wide guard serializing private file pre-creation so closing a temporary creation
/// descriptor never disturbs POSIX `fcntl` locks held by concurrent SQLite connections.
static CREATE_FILE_LOCK: Mutex<()> = Mutex::new(());

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
}

struct WorkspaceAnchor {
    canon_ws: PathBuf,
    ws_confined: ConfinedRoot,
    rel_parent_steps: Vec<String>,
}

/// Pinned directory-handle confinement guard held for the lifetime of a [`crate::store::FindingStore`].
pub(crate) struct SqliteConfinementGuard {
    target_path: PathBuf,
    db_name: String,
    canon_parent: PathBuf,
    parent_confined: ConfinedRoot,
    workspace_anchor: Option<WorkspaceAnchor>,
    #[cfg(unix)]
    parent_id: FileIdentity,
    #[cfg(unix)]
    db_id: FileIdentity,
    #[cfg(unix)]
    wal_id: FileIdentity,
    #[cfg(unix)]
    shm_id: FileIdentity,
}

impl SqliteConfinementGuard {
    /// Re-verify that neither the database file, its `-wal`/`-shm`/`-journal` sidecars, nor any
    /// confined ancestor directory has been moved or replaced by a symlink since open.
    pub(crate) fn verify_live(&self, conn: &Connection) -> Result<(), SecurityError> {
        #[cfg(unix)]
        verify_connection_not_moved(conn, &self.target_path)?;
        #[cfg(not(unix))]
        let _ = conn;

        if let Some(anchor) = &self.workspace_anchor {
            verify_workspace_ancestors(anchor, &self.canon_parent)?;
        }

        #[cfg(unix)]
        {
            let current_parent_id = require_regular_or_dir_identity(
                &self.canon_parent,
                true,
                "SQLite parent directory",
            )?;
            if current_parent_id != self.parent_id {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite parent directory `{}` was replaced concurrently",
                    self.canon_parent.display()
                )));
            }
        }

        verify_handle_regular_or_missing(&self.parent_confined, &self.db_name, true)?;
        private::check_owner_only(&self.target_path).map_err(|io_err| {
            SecurityError::PathViolation(format!(
                "SQLite database `{}` failed owner-only verification: {io_err}",
                self.target_path.display()
            ))
        })?;
        for suffix in SQLITE_SIDECAR_SUFFIXES {
            let sidecar_name = format!("{}{suffix}", self.db_name);
            verify_handle_regular_or_missing(&self.parent_confined, &sidecar_name, false)?;
        }

        #[cfg(unix)]
        {
            let cur_db =
                require_regular_or_dir_identity(&self.target_path, false, "SQLite database file")?;
            if cur_db != self.db_id {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite database file `{}` was replaced concurrently",
                    self.target_path.display()
                )));
            }
            for (suffix, expected_id) in [("-wal", self.wal_id), ("-shm", self.shm_id)] {
                let sidecar_path = sqlite_sidecar_path(&self.target_path, suffix);
                if let Some(cur_id) = optional_regular_identity(&sidecar_path, "SQLite sidecar")? {
                    if cur_id != expected_id {
                        return Err(SecurityError::PathViolation(format!(
                            "SQLite sidecar `{}` was replaced concurrently",
                            sidecar_path.display()
                        )));
                    }
                }
            }
        }

        Ok(())
    }
}

/// Build the companion sidecar path (`<db>-wal`, `<db>-shm`, `<db>-journal`).
pub(crate) fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os_path = OsString::from(db_path.as_os_str());
    os_path.push(suffix);
    PathBuf::from(os_path)
}

/// Validate that `db_path` has a safe final UTF-8 filename component (no traversal, no NUL, no
/// separators).
fn validate_db_filename(db_path: &Path) -> Result<String, SecurityError> {
    let Some(file_name) = db_path.file_name() else {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database path `{}` must end with a file name",
            db_path.display()
        )));
    };
    let Some(name_str) = file_name.to_str() else {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database filename `{}` must be valid UTF-8",
            db_path.display()
        )));
    };
    if name_str.is_empty()
        || name_str == "."
        || name_str == ".."
        || name_str.contains('/')
        || name_str.contains('\\')
        || name_str.bytes().any(|byte| byte == 0)
    {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database path `{}` has an invalid file name",
            db_path.display()
        )));
    }
    Ok(name_str.to_owned())
}

struct PreparedParent {
    canon_parent: PathBuf,
    parent_confined: ConfinedRoot,
    workspace_anchor: Option<WorkspaceAnchor>,
}

fn prepare_parent(
    db_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<PreparedParent, SecurityError> {
    let parent = db_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if let Some(ws_root) = workspace_root {
        prepare_confined_workspace_parent(db_path, parent, ws_root)
    } else {
        prepare_standalone_parent(parent)
    }
}

fn prepare_standalone_parent(parent: &Path) -> Result<PreparedParent, SecurityError> {
    match fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target_meta = fs::metadata(parent)?;
            if !target_meta.is_dir() {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite parent `{}` must be a directory",
                    parent.display()
                )));
            }
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(SecurityError::PathViolation(format!(
                "SQLite parent `{}` must be a directory",
                parent.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            private::create_dir_all(parent).map_err(|io_err| {
                SecurityError::PathViolation(format!(
                    "failed preparing private SQLite parent `{}`: {io_err}",
                    parent.display()
                ))
            })?;
        }
        Err(err) => return Err(SecurityError::Io(err)),
    }

    let canon_parent = canonicalize(parent).map_err(|io_err| {
        SecurityError::Store(format!(
            "unable to canonicalize SQLite parent directory `{}`: {io_err}",
            parent.display()
        ))
    })?;
    if !is_shared_dir(&canon_parent) {
        private::check_owner_only(&canon_parent).map_err(|io_err| {
            SecurityError::PathViolation(format!(
                "untrusted SQLite parent directory `{}`: {io_err}",
                canon_parent.display()
            ))
        })?;
        #[cfg(unix)]
        private::restrict_existing(&canon_parent).map_err(|io_err| {
            SecurityError::PathViolation(format!(
                "failed restricting SQLite parent directory `{}`: {io_err}",
                canon_parent.display()
            ))
        })?;
    }
    let parent_confined = ConfinedRoot::open(&canon_parent)?;
    Ok(PreparedParent {
        canon_parent,
        parent_confined,
        workspace_anchor: None,
    })
}

fn prepare_confined_workspace_parent(
    db_path: &Path,
    parent: &Path,
    workspace_root: &Path,
) -> Result<PreparedParent, SecurityError> {
    ensure_workspace_root_dir(workspace_root)?;
    let canon_ws = canonicalize(workspace_root).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "unable to canonicalize workspace root `{}`: {io_err}",
            workspace_root.display()
        ))
    })?;

    let rel_parent = parent
        .strip_prefix(workspace_root)
        .or_else(|_| parent.strip_prefix(&canon_ws))
        .map_err(|_| {
            SecurityError::PathViolation(format!(
                "SQLite database `{}` escapes workspace root `{}`",
                db_path.display(),
                workspace_root.display()
            ))
        })?;

    let ws_confined = ConfinedRoot::open(&canon_ws)?;
    let mut current = canon_ws.clone();
    let mut rel_steps = Vec::new();
    let mut rel_accum = String::new();

    for component in rel_parent.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => {
                let Some(seg_str) = segment.to_str() else {
                    return Err(SecurityError::PathViolation(format!(
                        "SQLite parent path `{}` contains non-UTF-8 component",
                        db_path.display()
                    )));
                };
                if !rel_accum.is_empty() {
                    rel_accum.push('/');
                }
                rel_accum.push_str(seg_str);
                current.push(seg_str);

                ensure_confined_private_subdir(&ws_confined, &rel_accum, &current)?;
                rel_steps.push(rel_accum.clone());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite database `{}` contains disallowed path component beneath workspace root",
                    db_path.display()
                )));
            }
        }
    }

    let canon_parent = canonicalize(&current).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "unable to canonicalize verified parent directory `{}`: {io_err}",
            current.display()
        ))
    })?;
    if !canon_parent.starts_with(&canon_ws) {
        return Err(SecurityError::PathViolation(format!(
            "canonical SQLite parent `{}` escapes workspace root `{}`",
            canon_parent.display(),
            canon_ws.display()
        )));
    }
    if !is_shared_dir(&canon_parent) {
        private::check_owner_only(&canon_parent).map_err(|io_err| {
            SecurityError::PathViolation(format!(
                "untrusted SQLite parent directory `{}`: {io_err}",
                canon_parent.display()
            ))
        })?;
    }

    let parent_confined = ConfinedRoot::open(&canon_parent)?;
    Ok(PreparedParent {
        canon_parent,
        parent_confined,
        workspace_anchor: Some(WorkspaceAnchor {
            canon_ws,
            ws_confined,
            rel_parent_steps: rel_steps,
        }),
    })
}

fn ensure_confined_private_subdir(
    ws_confined: &ConfinedRoot,
    rel_step: &str,
    abs_dir: &Path,
) -> Result<(), SecurityError> {
    match ws_confined.stat_entry(rel_step) {
        Ok(info) if info.kind == EntryKind::Directory => {
            private::check_owner_only(abs_dir).map_err(|io_err| {
                SecurityError::PathViolation(format!(
                    "untrusted SQLite parent directory `{}`: {io_err}",
                    abs_dir.display()
                ))
            })?;
            #[cfg(unix)]
            if !is_shared_dir(abs_dir) {
                private::restrict_existing(abs_dir).map_err(|io_err| {
                    SecurityError::PathViolation(format!(
                        "failed tightening SQLite parent directory `{}`: {io_err}",
                        abs_dir.display()
                    ))
                })?;
            }
            Ok(())
        }
        Ok(info) if info.kind == EntryKind::Symlink => Err(SecurityError::PathViolation(format!(
            "SQLite parent directory `{}` must not be a symlink",
            abs_dir.display()
        ))),
        Ok(_) => Err(SecurityError::PathViolation(format!(
            "SQLite parent `{}` must be a directory",
            abs_dir.display()
        ))),
        Err(FsSafeError::NotFound { .. }) => {
            private::create_trusted_dir(abs_dir).map_err(|io_err| {
                SecurityError::PathViolation(format!(
                    "failed creating private SQLite parent directory `{}`: {io_err}",
                    abs_dir.display()
                ))
            })?;
            let created = ws_confined.stat_entry(rel_step)?;
            if created.kind != EntryKind::Directory {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite parent `{}` is not a real directory after creation",
                    abs_dir.display()
                )));
            }
            Ok(())
        }
        Err(err) => Err(SecurityError::from(err)),
    }
}

fn ensure_workspace_root_dir(ws_root: &Path) -> Result<(), SecurityError> {
    match fs::symlink_metadata(ws_root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target_meta = fs::metadata(ws_root)?;
            if !target_meta.is_dir() {
                return Err(SecurityError::PathViolation(format!(
                    "workspace root `{}` must be a directory",
                    ws_root.display()
                )));
            }
            Ok(())
        }
        Ok(meta) if !meta.is_dir() => Err(SecurityError::PathViolation(format!(
            "workspace root `{}` must be a directory",
            ws_root.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(ws_root)?;
            Ok(())
        }
        Err(err) => Err(SecurityError::Io(err)),
    }
}

fn verify_workspace_ancestors(
    anchor: &WorkspaceAnchor,
    expected_parent: &Path,
) -> Result<(), SecurityError> {
    let mut expected_abs = anchor.canon_ws.clone();
    for step in &anchor.rel_parent_steps {
        let info = anchor.ws_confined.stat_entry(step)?;
        if info.kind != EntryKind::Directory {
            return Err(SecurityError::PathViolation(format!(
                "SQLite workspace ancestor `{step}` is no longer a non-symlink directory"
            )));
        }
    }
    if let Some(last_step) = anchor.rel_parent_steps.last() {
        expected_abs.push(last_step);
    }
    let current_canon = canonicalize(&expected_abs).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "SQLite parent directory `{}` can no longer be resolved: {io_err}",
            expected_abs.display()
        ))
    })?;
    if current_canon != expected_parent || !current_canon.starts_with(&anchor.canon_ws) {
        return Err(SecurityError::PathViolation(format!(
            "SQLite parent directory `{}` moved or escaped workspace `{}`",
            current_canon.display(),
            anchor.canon_ws.display()
        )));
    }
    Ok(())
}

fn verify_handle_regular_or_missing(
    parent_confined: &ConfinedRoot,
    leaf_name: &str,
    must_exist: bool,
) -> Result<(), SecurityError> {
    match parent_confined.stat_entry(leaf_name) {
        Ok(info) if info.kind == EntryKind::File => Ok(()),
        Ok(info) if info.kind == EntryKind::Symlink => Err(SecurityError::PathViolation(format!(
            "SQLite file `{leaf_name}` must not be a symlink"
        ))),
        Ok(_) => Err(SecurityError::PathViolation(format!(
            "SQLite file `{leaf_name}` must be a regular file"
        ))),
        Err(FsSafeError::NotFound { .. }) if !must_exist => Ok(()),
        Err(err) => Err(SecurityError::from(err)),
    }
}

fn ensure_private_regular_file(
    parent_confined: &ConfinedRoot,
    leaf_name: &str,
    full_path: &Path,
) -> Result<(), SecurityError> {
    verify_handle_regular_or_missing(parent_confined, leaf_name, false)?;
    match private::create_new_file(full_path) {
        Ok(file) => {
            #[cfg(unix)]
            let created_id = {
                let meta = file.metadata()?;
                FileIdentity {
                    dev: meta.dev(),
                    ino: meta.ino(),
                }
            };
            drop(file);
            verify_handle_regular_or_missing(parent_confined, leaf_name, true)?;
            #[cfg(unix)]
            {
                let observed_id = require_regular_or_dir_identity(full_path, false, "SQLite file")?;
                if observed_id != created_id {
                    return Err(SecurityError::PathViolation(format!(
                        "SQLite file `{}` was replaced immediately after creation",
                        full_path.display()
                    )));
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            verify_handle_regular_or_missing(parent_confined, leaf_name, true)?;
            private::restrict_existing(full_path).map_err(|restrict_err| {
                SecurityError::PathViolation(format!(
                    "failed restricting SQLite file `{}`: {restrict_err}",
                    full_path.display()
                ))
            })?;
        }
        Err(err) => {
            return Err(SecurityError::PathViolation(format!(
                "failed pre-creating private SQLite file `{}`: {err}",
                full_path.display()
            )));
        }
    }
    verify_handle_regular_or_missing(parent_confined, leaf_name, true)?;
    Ok(())
}

/// Open (or create) a handle-confined SQLite WAL connection at `db_path` with controlled private
/// `<db>`, `<db>-wal`, and `<db>-shm` pre-creation, `SQLITE_OPEN_NOFOLLOW`, `PersistWal(1)`,
/// `HasMoved` verification, and owner-only permissions (`CS-48`, `CS-49`).
pub(crate) fn open_sqlite_wal(
    db_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<(Connection, PathBuf, SqliteConfinementGuard), SecurityError> {
    let _create_guard = CREATE_FILE_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);

    let db_name = validate_db_filename(db_path)?;
    let prepared = prepare_parent(db_path, workspace_root)?;
    let target_path = prepared.canon_parent.join(&db_name);

    #[cfg(unix)]
    let parent_id =
        require_regular_or_dir_identity(&prepared.canon_parent, true, "SQLite parent directory")?;

    // Handle-relative inspection of primary file and all sidecars before any creation or open.
    verify_handle_regular_or_missing(&prepared.parent_confined, &db_name, false)?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar_name = format!("{db_name}{suffix}");
        verify_handle_regular_or_missing(&prepared.parent_confined, &sidecar_name, false)?;
    }

    // Control creation of the primary DB and `-wal`/`-shm` sidecars privately (`0600` / owner-only
    // ACL, `O_CREAT | O_EXCL` / `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`) before SQLite opens
    // them so concurrent sidecar symlink planting cannot redirect WAL/SHM writes outside.
    ensure_private_regular_file(&prepared.parent_confined, &db_name, &target_path)?;
    for suffix in MANAGED_WAL_SIDECARS {
        let sidecar_name = format!("{db_name}{suffix}");
        let sidecar_path = sqlite_sidecar_path(&target_path, suffix);
        ensure_private_regular_file(&prepared.parent_confined, &sidecar_name, &sidecar_path)?;
    }

    if let Some(anchor) = &prepared.workspace_anchor {
        verify_workspace_ancestors(anchor, &prepared.canon_parent)?;
    }
    #[cfg(unix)]
    {
        let current_parent_id = require_regular_or_dir_identity(
            &prepared.canon_parent,
            true,
            "SQLite parent directory",
        )?;
        if current_parent_id != parent_id {
            return Err(SecurityError::PathViolation(format!(
                "SQLite parent directory `{}` was replaced before open",
                prepared.canon_parent.display()
            )));
        }
    }

    #[cfg(unix)]
    let db_id = require_regular_or_dir_identity(&target_path, false, "SQLite database file")?;
    #[cfg(unix)]
    let wal_id = require_regular_or_dir_identity(
        &sqlite_sidecar_path(&target_path, "-wal"),
        false,
        "SQLite WAL sidecar",
    )?;
    #[cfg(unix)]
    let shm_id = require_regular_or_dir_identity(
        &sqlite_sidecar_path(&target_path, "-shm"),
        false,
        "SQLite SHM sidecar",
    )?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(&target_path, flags).map_err(|err| {
        if verify_handle_regular_or_missing(&prepared.parent_confined, &db_name, false).is_err() {
            return SecurityError::PathViolation(format!(
                "refusing to open symlinked SQLite database `{}`",
                target_path.display()
            ));
        }
        SecurityError::from(err)
    })?;

    // Persist WAL/SHM files across connection closes so no post-close window opens for symlink
    // planting in their place.
    let mut persist_wal: c_int = 1;
    conn.file_control(Some(MAIN_DB), FileControl::PersistWal(&mut persist_wal))?;

    let mode = enable_wal(&conn)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(SecurityError::Store(format!(
            "failed to enable SQLite WAL journal mode (observed `{mode}`)"
        )));
    }
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;",
    )?;

    let guard = SqliteConfinementGuard {
        target_path: target_path.clone(),
        db_name,
        canon_parent: prepared.canon_parent,
        parent_confined: prepared.parent_confined,
        workspace_anchor: prepared.workspace_anchor,
        #[cfg(unix)]
        parent_id,
        #[cfg(unix)]
        db_id,
        #[cfg(unix)]
        wal_id,
        #[cfg(unix)]
        shm_id,
    };

    guard.verify_live(&conn)?;

    private::harden_sqlite_db_files(&target_path).map_err(|io_err| {
        SecurityError::Store(format!(
            "failed hardening SQLite database permissions for `{}`: {io_err}",
            target_path.display()
        ))
    })?;

    Ok((conn, target_path, guard))
}

fn enable_wal(conn: &Connection) -> rusqlite::Result<String> {
    let start = Instant::now();
    loop {
        match conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0)) {
            Err(err) if is_locked(&err) && start.elapsed() < WAL_BUSY_TIMEOUT => {
                thread::sleep(WAL_BUSY_PAUSE);
            }
            switched => return switched,
        }
    }
}

fn is_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn is_shared_dir(dir: &Path) -> bool {
    let resolved = canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    resolved
        .to_str()
        .is_some_and(|text| SHARED_DIRS.contains(&text))
        || home_dir().is_some_and(|home| canonicalize(&home).unwrap_or(home) == resolved)
}

#[cfg(unix)]
fn verify_connection_not_moved(conn: &Connection, target_path: &Path) -> Result<(), SecurityError> {
    let mut has_moved: c_int = 0;
    conn.file_control(Some(MAIN_DB), FileControl::HasMoved(&mut has_moved))?;
    if has_moved != 0 {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database `{}` or an ancestor directory was moved or replaced",
            target_path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn require_regular_or_dir_identity(
    path: &Path,
    expect_dir: bool,
    label: &str,
) -> Result<FileIdentity, SecurityError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(SecurityError::PathViolation(format!(
            "{label} `{}` must not be a symlink",
            path.display()
        )));
    }
    if expect_dir && !meta.is_dir() {
        return Err(SecurityError::PathViolation(format!(
            "{label} `{}` must be a directory",
            path.display()
        )));
    }
    if !expect_dir && !meta.is_file() {
        return Err(SecurityError::PathViolation(format!(
            "{label} `{}` must be a regular file",
            path.display()
        )));
    }
    Ok(FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

#[cfg(unix)]
fn optional_regular_identity(
    path: &Path,
    label: &str,
) -> Result<Option<FileIdentity>, SecurityError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SecurityError::PathViolation(format!(
            "{label} `{}` must not be a symlink",
            path.display()
        ))),
        Ok(meta) if !meta.is_file() => Err(SecurityError::PathViolation(format!(
            "{label} `{}` must be a regular file",
            path.display()
        ))),
        Ok(meta) => Ok(Some(FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(SecurityError::Io(err)),
    }
}
