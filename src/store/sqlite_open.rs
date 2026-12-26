//! Safe SQLite WAL opening with `SQLITE_OPEN_NOFOLLOW`, verified-parent canonicalization
//! (preserving macOS `/var -> /private/var` ancestor symlinks while rejecting symlinked workspace
//! subdirectories, database files, and `-wal`/`-shm`/`-journal` sidecars), and owner-only file
//! hardening (`CS-48`, `CS-49`).

use std::{
    ffi::OsString,
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use rusqlite::{Connection, ErrorCode, OpenFlags};

use crate::error::SecurityError;

/// Maximum duration to retry switching a locked database into `WAL` mode.
const WAL_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Backoff pause between `PRAGMA journal_mode = WAL` retry attempts.
const WAL_BUSY_PAUSE: Duration = Duration::from_millis(5);

/// SQLite companion sidecar suffixes verified alongside the primary database file.
pub(crate) const SQLITE_SIDECAR_SUFFIXES: &[&str] = &["-wal", "-shm", "-journal"];

/// Build the companion sidecar path (`<db>-wal`, `<db>-shm`, `<db>-journal`).
pub(crate) fn sqlite_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os_path = OsString::from(db_path.as_os_str());
    os_path.push(suffix);
    PathBuf::from(os_path)
}

/// Validate that `db_path` has a safe final filename component (non-empty, no traversal, no NUL).
fn validate_db_filename(db_path: &Path) -> Result<OsString, SecurityError> {
    let Some(file_name) = db_path.file_name() else {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database path `{}` must end with a file name",
            db_path.display()
        )));
    };
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database path `{}` has an invalid file name",
            db_path.display()
        )));
    }
    if file_name.to_string_lossy().bytes().any(|byte| byte == 0) {
        return Err(SecurityError::PathViolation(
            "SQLite database filename must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(file_name.to_os_string())
}

/// Resolve and prepare the parent directory of `db_path`, verifying that no intermediate directory
/// beneath `workspace_root` (when confined) is a symlink, and return the canonicalized parent
/// joined with the uncanonicalized database filename.
///
/// Canonicalizing only the already-verified parent directory ensures OS-owned ancestor symlinks
/// (such as macOS `/var -> /private/var` or a user's symlinked workspace root) do not trigger
/// SQLite's `SQLITE_OPEN_NOFOLLOW`, while keeping the final database filename uncanonicalized so
/// `SQLITE_OPEN_NOFOLLOW` atomically rejects symlinked database files.
pub(crate) fn resolve_verified_sqlite_target(
    db_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<PathBuf, SecurityError> {
    let file_name = validate_db_filename(db_path)?;
    let parent = db_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let canon_parent = if let Some(ws_root) = workspace_root {
        prepare_confined_parent(db_path, parent, ws_root)?
    } else {
        fs::create_dir_all(parent)?;
        oms_platform_user::canonicalize(parent).map_err(|io_err| {
            SecurityError::Store(format!(
                "unable to canonicalize SQLite parent directory `{}`: {io_err}",
                parent.display()
            ))
        })?
    };

    Ok(canon_parent.join(file_name))
}

fn prepare_confined_parent(
    db_path: &Path,
    parent: &Path,
    workspace_root: &Path,
) -> Result<PathBuf, SecurityError> {
    ensure_workspace_root_dir(workspace_root)?;
    let canon_ws = oms_platform_user::canonicalize(workspace_root).map_err(|io_err| {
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

    let mut current = canon_ws.clone();
    for component in rel_parent.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => {
                current.push(segment);
                ensure_non_symlink_dir(&current)?;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite database `{}` contains disallowed path component beneath workspace root",
                    db_path.display()
                )));
            }
        }
    }

    let canon_parent = oms_platform_user::canonicalize(&current).map_err(|io_err| {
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
    Ok(canon_parent)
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

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), SecurityError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SecurityError::PathViolation(format!(
            "SQLite parent directory `{}` must not be a symlink",
            dir.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(SecurityError::PathViolation(format!(
            "SQLite parent `{}` must be a directory",
            dir.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => match fs::create_dir(dir) {
            Ok(()) => Ok(()),
            Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(dir)?;
                if meta.file_type().is_symlink() {
                    return Err(SecurityError::PathViolation(format!(
                        "SQLite parent directory `{}` must not be a symlink",
                        dir.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(SecurityError::PathViolation(format!(
                        "SQLite parent `{}` must be a directory",
                        dir.display()
                    )));
                }
                Ok(())
            }
            Err(create_err) => Err(SecurityError::Io(create_err)),
        },
        Err(err) => Err(SecurityError::Io(err)),
    }
}

/// Fail-closed check rejecting symlinks and non-regular files at `db_path` and its `-wal`, `-shm`,
/// and `-journal` sidecars.
pub(crate) fn validate_sqlite_db_and_sidecars(db_path: &Path) -> Result<(), SecurityError> {
    check_non_symlink_regular_or_missing(db_path, "SQLite database file")?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = sqlite_sidecar_path(db_path, suffix);
        check_non_symlink_regular_or_missing(&sidecar, "SQLite sidecar file")?;
    }
    Ok(())
}

fn check_non_symlink_regular_or_missing(path: &Path, label: &str) -> Result<(), SecurityError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SecurityError::PathViolation(format!(
            "{label} `{}` must not be a symlink",
            path.display()
        ))),
        Ok(meta) if !meta.is_file() => Err(SecurityError::PathViolation(format!(
            "{label} `{}` must be a regular file",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SecurityError::Io(err)),
    }
}

/// Open (or create) a SQLite WAL connection at `db_path` using verified-parent canonicalization,
/// sidecar validation, `SQLITE_OPEN_NOFOLLOW`, WAL mode, and private permission hardening.
pub(crate) fn open_sqlite_wal(
    db_path: &Path,
    workspace_root: Option<&Path>,
) -> Result<(Connection, PathBuf), SecurityError> {
    let target_path = resolve_verified_sqlite_target(db_path, workspace_root)?;
    validate_sqlite_db_and_sidecars(&target_path)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(&target_path, flags)?;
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

    oms_platform_user::private::harden_sqlite_db_files(&target_path).map_err(|io_err| {
        SecurityError::Store(format!(
            "failed hardening SQLite database permissions for `{}`: {io_err}",
            target_path.display()
        ))
    })?;

    Ok((conn, target_path))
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
