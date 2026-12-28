//! Workspace-confined path preparation, depth-1 `.oms` pinning, ancestor no-symlink verification,
//! and cross-handle identity helpers backing [`crate::store::sqlite_open::ConfinedStorage`]
//! (`CS-48`, `CS-49`).

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::{
    fs::{self, File},
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

use oms_platform_fs_safe::{
    ConfinedRoot, EntryKind, FsSafeError, is_reserved_metadata_component, validate_relative_path,
};
use oms_platform_user::{canonicalize, home_dir, private};
#[cfg(any(not(unix), test))]
use sha2::{Digest, Sha256};

use super::sqlite_dir::{
    pin_standalone_parent, pin_workspace_and_open_oms_readonly, pin_workspace_and_prepare_oms,
};
use crate::error::SecurityError;

/// SQLite companion sidecar suffixes refused whenever pre-planted as symlinks or special files.
pub(crate) const SQLITE_SIDECAR_SUFFIXES: &[&str] = &["-wal", "-shm", "-journal"];

/// Exclusive lockfile suffix created inside the pinned [`ConfinedRoot`] during mutations.
pub(crate) const LOCK_FILE_SUFFIX: &str = ".lock";

/// Shared system directories whose existing permissions must never be tightened.
const SHARED_DIRS: [&str; 6] = [
    "/",
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/private/tmp",
    "/private/var/tmp",
];

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

/// Workspace-root anchor kept alongside `storage_root` when the database lives under top-level
/// `.oms/...`, enabling full workspace-to-leaf no-symlink re-verification and cross-handle proofs
/// on Linux, macOS, and Windows.
///
/// Because `storage_root` is pinned at depth 1 on `<canon_ws>/.oms`, zero ambient directory
/// operations ever occur beneath `.oms`.
pub(crate) struct WorkspaceAnchor {
    pub(crate) canon_ws: PathBuf,
    pub(crate) ws_confined: ConfinedRoot,
    pub(crate) oms_component: String,
    pub(crate) rel_parent_steps_ws: Vec<String>,
    pub(crate) ws_rel_db_path: String,
    pub(crate) ws_rel_lock_path: String,
    pub(crate) canon_oms: PathBuf,
    #[cfg(unix)]
    pub(crate) pinned_ws_id: FileIdentity,
    #[cfg(unix)]
    pub(crate) pinned_oms_id: FileIdentity,
}

/// Prepared handles and relative paths returned by [`prepare_storage`] or
/// [`prepare_workspace_storage_readonly`].
pub(crate) struct PreparedStoragePaths {
    pub(crate) target_path: PathBuf,
    pub(crate) storage_root: ConfinedRoot,
    pub(crate) rel_db_path: String,
    pub(crate) rel_lock_path: String,
    pub(crate) create_parents_on_write: bool,
    pub(crate) workspace_anchor: Option<WorkspaceAnchor>,
}

#[cfg(all(test, unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenRaceStage {
    BeforeOmsPrepare,
    BeforeOmsCreate,
    BeforeOmsHarden,
    BeforeOmsPin,
    AfterOmsPinBeforeLock,
    AfterLockBeforeCommit,
}

pub(crate) fn validate_db_filename(db_path: &Path) -> Result<String, SecurityError> {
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
    validate_relative_path(name_str)?;
    if name_str.contains('/') || is_reserved_metadata_component(name_str) {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database path `{}` has a disallowed file name",
            db_path.display()
        )));
    }
    Ok(name_str.to_owned())
}

pub(crate) fn prepare_storage(
    db_path: &Path,
    db_name: &str,
    workspace_root: Option<&Path>,
    #[cfg(all(test, unix))] race_hook: Option<&dyn Fn(OpenRaceStage)>,
) -> Result<PreparedStoragePaths, SecurityError> {
    if let Some(ws_root) = workspace_root {
        prepare_workspace_storage(
            db_path,
            ws_root,
            #[cfg(all(test, unix))]
            race_hook,
        )
    } else {
        prepare_standalone_storage(db_path, db_name)
    }
}

struct ReadonlyOmsPin {
    component: String,
    abs_path: PathBuf,
    confined: ConfinedRoot,
    #[cfg(unix)]
    pinned_ws_id: FileIdentity,
    #[cfg(unix)]
    pinned_oms_id: FileIdentity,
}

/// Prepare a strictly read-only workspace storage handle without creating any directory,
/// tightening permissions, or writing any file. Returns `Ok(None)` when the workspace, any
/// ancestor directory, or the database file does not yet exist (or is 0 bytes).
pub(crate) fn prepare_workspace_storage_readonly(
    db_path: &Path,
    workspace_root: &Path,
) -> Result<Option<PreparedStoragePaths>, SecurityError> {
    let _db_name = validate_db_filename(db_path)?;
    match fs::symlink_metadata(workspace_root) {
        Ok(meta) if is_symlink_or_reparse_point(&meta) => {
            return Err(SecurityError::PathViolation(format!(
                "workspace root `{}` must not be a symlink",
                workspace_root.display()
            )));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(SecurityError::PathViolation(format!(
                "workspace root `{}` must be a directory",
                workspace_root.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(SecurityError::Io(err)),
    }

    let canon_ws = resolve_verified_workspace_root(workspace_root)?;
    let rel_components = workspace_relative_components(db_path, workspace_root, &canon_ws)?;
    let uses_oms_root = classify_workspace_parent_components(&rel_components, db_path)?;
    let parent_components = rel_components
        .get(..rel_components.len().saturating_sub(1))
        .unwrap_or(&[]);

    let (ws_confined, oms_pinned_opt) = if uses_oms_root {
        let Some(oms_component) = rel_components.first() else {
            return Ok(None);
        };
        let oms_abs = canon_ws.join(oms_component);
        let Some(pinned) = pin_workspace_and_open_oms_readonly(&canon_ws, oms_component, &oms_abs)?
        else {
            return Ok(None);
        };
        (
            pinned.ws_confined,
            Some(ReadonlyOmsPin {
                component: oms_component.clone(),
                abs_path: oms_abs,
                confined: pinned.oms_confined,
                #[cfg(unix)]
                pinned_ws_id: pinned.pinned_ws_id,
                #[cfg(unix)]
                pinned_oms_id: pinned.pinned_oms_id,
            }),
        )
    } else {
        (ConfinedRoot::open(&canon_ws)?, None)
    };

    // Verify all ancestor directories exist and are non-symlink directories strictly via
    // `ws_confined` without touching permissions or creating anything.
    let mut accum = String::new();
    let mut rel_parent_steps_ws = Vec::with_capacity(parent_components.len());
    for comp in parent_components {
        if !accum.is_empty() {
            accum.push('/');
        }
        accum.push_str(comp);
        match ws_confined.stat_entry(&accum) {
            Ok(info) if info.kind == EntryKind::Directory => {
                rel_parent_steps_ws.push(accum.clone());
            }
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite workspace ancestor `{accum}` must not be a symlink"
                )));
            }
            Ok(_) => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite workspace ancestor `{accum}` must be a directory"
                )));
            }
            Err(FsSafeError::NotFound { .. }) => return Ok(None),
            Err(err) => return Err(SecurityError::from(err)),
        }
    }

    let ws_rel_db_path = rel_components.join("/");
    match ws_confined.stat_entry(&ws_rel_db_path) {
        Ok(info) if info.kind == EntryKind::File => {
            if info.size_bytes.unwrap_or(0) == 0 {
                // Uninitialized 0-byte file: never initialize or write during FsRead-only ops.
                return Ok(None);
            }
        }
        Ok(info) if info.kind == EntryKind::Symlink => {
            return Err(SecurityError::PathViolation(format!(
                "SQLite file `{ws_rel_db_path}` must not be a symlink"
            )));
        }
        Ok(_) => {
            return Err(SecurityError::PathViolation(format!(
                "SQLite file `{ws_rel_db_path}` must be a regular file"
            )));
        }
        Err(FsSafeError::NotFound { .. }) => return Ok(None),
        Err(err) => return Err(SecurityError::from(err)),
    }

    let Some(oms_pin) = oms_pinned_opt else {
        let mut target_path = canon_ws;
        for comp in &rel_components {
            target_path.push(comp);
        }
        verify_db_and_sidecars(&ws_confined, &ws_rel_db_path, None, true)?;
        return Ok(Some(PreparedStoragePaths {
            target_path,
            storage_root: ws_confined,
            rel_lock_path: format!("{ws_rel_db_path}{LOCK_FILE_SUFFIX}"),
            rel_db_path: ws_rel_db_path,
            create_parents_on_write: false,
            workspace_anchor: None,
        }));
    };

    let canon_oms = canonicalize(&oms_pin.abs_path).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "unable to canonicalize `.oms` directory `{}`: {io_err}",
            oms_pin.abs_path.display()
        ))
    })?;
    if canon_oms != oms_pin.abs_path || !canon_oms.starts_with(&canon_ws) {
        return Err(SecurityError::PathViolation(format!(
            "canonical `.oms` directory `{}` escapes workspace root `{}`",
            canon_oms.display(),
            canon_ws.display()
        )));
    }
    let sub_components = rel_components.get(1..).unwrap_or(&[]);
    let rel_db_path = sub_components.join("/");
    let ws_rel_lock_path = format!("{ws_rel_db_path}{LOCK_FILE_SUFFIX}");
    let anchor = WorkspaceAnchor {
        canon_ws,
        ws_confined,
        oms_component: oms_pin.component,
        rel_parent_steps_ws,
        ws_rel_db_path,
        ws_rel_lock_path,
        canon_oms: canon_oms.clone(),
        #[cfg(unix)]
        pinned_ws_id: oms_pin.pinned_ws_id,
        #[cfg(unix)]
        pinned_oms_id: oms_pin.pinned_oms_id,
    };
    verify_workspace_ancestors(&anchor)?;

    let mut target_path = canon_oms;
    for comp in sub_components {
        target_path.push(comp);
    }
    verify_db_and_sidecars(&oms_pin.confined, &rel_db_path, Some(&anchor), true)?;
    Ok(Some(PreparedStoragePaths {
        target_path,
        storage_root: oms_pin.confined,
        rel_lock_path: format!("{rel_db_path}{LOCK_FILE_SUFFIX}"),
        rel_db_path,
        create_parents_on_write: false,
        workspace_anchor: Some(anchor),
    }))
}

fn prepare_workspace_storage(
    db_path: &Path,
    workspace_root: &Path,
    #[cfg(all(test, unix))] race_hook: Option<&dyn Fn(OpenRaceStage)>,
) -> Result<PreparedStoragePaths, SecurityError> {
    ensure_workspace_root_dir(workspace_root)?;
    let canon_ws = resolve_verified_workspace_root(workspace_root)?;
    let rel_components = workspace_relative_components(db_path, workspace_root, &canon_ws)?;
    let uses_oms_root = classify_workspace_parent_components(&rel_components, db_path)?;
    let parent_components = rel_components
        .get(..rel_components.len().saturating_sub(1))
        .unwrap_or(&[]);

    if !uses_oms_root {
        // Non-`.oms` workspace path: pin directly to `ws_confined` so every directory create,
        // lockfile, read, and atomic commit stays strictly handle-relative to the workspace root.
        let ws_confined = ConfinedRoot::open(&canon_ws)?;
        let mut accum = String::new();
        for comp in parent_components {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(comp);
            match ws_confined.stat_entry(&accum) {
                Ok(info) if info.kind == EntryKind::Directory => {}
                Ok(info) if info.kind == EntryKind::Symlink => {
                    return Err(SecurityError::PathViolation(format!(
                        "SQLite parent directory `{accum}` must not be a symlink"
                    )));
                }
                Ok(_) => {
                    return Err(SecurityError::PathViolation(format!(
                        "SQLite parent `{accum}` must be a directory"
                    )));
                }
                Err(FsSafeError::NotFound { .. }) => break,
                Err(err) => return Err(SecurityError::from(err)),
            }
        }
        let rel_db_path = rel_components.join("/");
        let mut target_path = canon_ws;
        for comp in &rel_components {
            target_path.push(comp);
        }
        verify_db_and_sidecars(&ws_confined, &rel_db_path, None, false)?;
        return Ok(PreparedStoragePaths {
            target_path,
            storage_root: ws_confined,
            rel_lock_path: format!("{rel_db_path}{LOCK_FILE_SUFFIX}"),
            rel_db_path,
            create_parents_on_write: true,
            workspace_anchor: None,
        });
    }

    // Top-level `.oms/...` workspace path: pin `canon_ws` first and create, verify, tighten, and
    // pin depth-1 `<canon_ws>/.oms` handle-relatively via `sqlite_dir` (zero ambient create/chmod
    // after stat). All deeper directories (e.g., `security/`) are created and accessed strictly
    // handle-relatively through `oms_confined`.
    let Some(oms_component) = rel_components.first() else {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database path `{}` must reference a file inside workspace",
            db_path.display()
        )));
    };
    let oms_abs = canon_ws.join(oms_component);
    let pinned = pin_workspace_and_prepare_oms(
        &canon_ws,
        oms_component,
        &oms_abs,
        #[cfg(all(test, unix))]
        race_hook,
    )?;
    let ws_confined = pinned.ws_confined;
    let oms_confined = pinned.oms_confined;

    // Build full list of workspace-relative parent steps (e.g. `[".oms", ".oms/security"]`) and
    // verify any already-existing nested directories strictly through `oms_confined`.
    let mut rel_parent_steps_ws = Vec::with_capacity(parent_components.len());
    let mut ws_accum = String::new();
    for comp in parent_components {
        if !ws_accum.is_empty() {
            ws_accum.push('/');
        }
        ws_accum.push_str(comp);
        rel_parent_steps_ws.push(ws_accum.clone());
    }

    let sub_parent_components = parent_components.get(1..).unwrap_or(&[]);
    let mut sub_accum = String::new();
    for comp in sub_parent_components {
        if !sub_accum.is_empty() {
            sub_accum.push('/');
        }
        sub_accum.push_str(comp);
        match oms_confined.stat_entry(&sub_accum) {
            Ok(info) if info.kind == EntryKind::Directory => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite parent directory `{oms_component}/{sub_accum}` must not be a symlink"
                )));
            }
            Ok(_) => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite parent `{oms_component}/{sub_accum}` must be a directory"
                )));
            }
            Err(FsSafeError::NotFound { .. }) => break,
            Err(err) => return Err(SecurityError::from(err)),
        }
    }

    let sub_components = rel_components.get(1..).unwrap_or(&[]);
    let rel_db_path = sub_components.join("/");
    let ws_rel_db_path = rel_components.join("/");
    let ws_rel_lock_path = format!("{ws_rel_db_path}{LOCK_FILE_SUFFIX}");
    let anchor = WorkspaceAnchor {
        canon_ws,
        ws_confined,
        oms_component: oms_component.clone(),
        rel_parent_steps_ws,
        ws_rel_db_path,
        ws_rel_lock_path,
        canon_oms: oms_abs.clone(),
        #[cfg(unix)]
        pinned_ws_id: pinned.pinned_ws_id,
        #[cfg(unix)]
        pinned_oms_id: pinned.pinned_oms_id,
    };
    verify_workspace_ancestors(&anchor)?;

    let mut target_path = oms_abs;
    for comp in sub_components {
        target_path.push(comp);
    }
    verify_db_and_sidecars(&oms_confined, &rel_db_path, Some(&anchor), false)?;
    Ok(PreparedStoragePaths {
        target_path,
        storage_root: oms_confined,
        rel_lock_path: format!("{rel_db_path}{LOCK_FILE_SUFFIX}"),
        rel_db_path,
        create_parents_on_write: true,
        workspace_anchor: Some(anchor),
    })
}

fn prepare_standalone_storage(
    db_path: &Path,
    db_name: &str,
) -> Result<PreparedStoragePaths, SecurityError> {
    let parent = db_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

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
    let parent_confined = pin_standalone_parent(&canon_parent)?;
    let target_path = canon_parent.join(db_name);
    verify_db_and_sidecars(&parent_confined, db_name, None, false)?;

    Ok(PreparedStoragePaths {
        target_path,
        storage_root: parent_confined,
        rel_db_path: db_name.to_owned(),
        rel_lock_path: format!("{db_name}{LOCK_FILE_SUFFIX}"),
        create_parents_on_write: false,
        workspace_anchor: None,
    })
}

/// Validate workspace parent components: allow `.oms` strictly at component index 0, while
/// rejecting nested `.oms`, `.git`, and `.oms-*` reserved directories everywhere.
fn classify_workspace_parent_components(
    rel_components: &[String],
    db_path: &Path,
) -> Result<bool, SecurityError> {
    let parent_components = rel_components
        .get(..rel_components.len().saturating_sub(1))
        .unwrap_or(&[]);
    let mut uses_oms_root = false;
    for (idx, comp) in parent_components.iter().enumerate() {
        if idx == 0 && comp.eq_ignore_ascii_case(".oms") {
            uses_oms_root = true;
        } else if is_reserved_metadata_component(comp) {
            return Err(SecurityError::PathViolation(format!(
                "SQLite database `{}` cannot reside inside reserved directory `{comp}`",
                db_path.display()
            )));
        }
    }
    Ok(uses_oms_root)
}

fn workspace_relative_components(
    db_path: &Path,
    workspace_root: &Path,
    canon_ws: &Path,
) -> Result<Vec<String>, SecurityError> {
    let rel_path = db_path
        .strip_prefix(workspace_root)
        .or_else(|_| db_path.strip_prefix(canon_ws))
        .map_err(|_| {
            SecurityError::PathViolation(format!(
                "SQLite database `{}` escapes workspace root `{}`",
                db_path.display(),
                workspace_root.display()
            ))
        })?;
    let mut components = Vec::new();
    for component in rel_path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => {
                let Some(seg_str) = segment.to_str() else {
                    return Err(SecurityError::PathViolation(format!(
                        "SQLite path `{}` contains non-UTF-8 component",
                        db_path.display()
                    )));
                };
                components.push(seg_str.to_owned());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite database `{}` contains disallowed path component beneath workspace root",
                    db_path.display()
                )));
            }
        }
    }
    if components.is_empty() {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database path `{}` must reference a file inside workspace",
            db_path.display()
        )));
    }
    let joined = components.join("/");
    validate_relative_path(&joined)?;
    Ok(components)
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ensure_workspace_root_dir(ws_root: &Path) -> Result<(), SecurityError> {
    match fs::symlink_metadata(ws_root) {
        Ok(meta) if is_symlink_or_reparse_point(&meta) => {
            Err(SecurityError::PathViolation(format!(
                "workspace root `{}` must not be a symlink",
                ws_root.display()
            )))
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

/// Canonicalize `workspace_root` (preserving OS ancestor symlinks such as macOS
/// `/var -> /private/var`) while refusing a symlinked `workspace_root` leaf and verifying on Unix
/// that `workspace_root` and its canonical path still refer to the exact same directory inode.
fn resolve_verified_workspace_root(workspace_root: &Path) -> Result<PathBuf, SecurityError> {
    #[cfg(unix)]
    let pre_id = require_regular_or_dir_identity(workspace_root, true, "workspace root")?;
    let canon_ws = canonicalize(workspace_root).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "unable to canonicalize workspace root `{}`: {io_err}",
            workspace_root.display()
        ))
    })?;
    let post_meta = fs::symlink_metadata(workspace_root).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "unable to re-verify workspace root `{}`: {io_err}",
            workspace_root.display()
        ))
    })?;
    if is_symlink_or_reparse_point(&post_meta) || !post_meta.is_dir() {
        return Err(SecurityError::PathViolation(format!(
            "workspace root `{}` must be a non-symlink directory",
            workspace_root.display()
        )));
    }
    #[cfg(unix)]
    {
        let post_id = FileIdentity {
            dev: post_meta.dev(),
            ino: post_meta.ino(),
        };
        let canon_id = require_regular_or_dir_identity(&canon_ws, true, "workspace root")?;
        if post_id != pre_id || canon_id != pre_id {
            return Err(SecurityError::PathViolation(format!(
                "workspace root `{}` was replaced concurrently during canonicalization",
                workspace_root.display()
            )));
        }
    }
    Ok(canon_ws)
}

pub(crate) fn verify_workspace_ancestors(anchor: &WorkspaceAnchor) -> Result<(), SecurityError> {
    #[cfg(unix)]
    {
        let current_ws = require_regular_or_dir_identity(&anchor.canon_ws, true, "workspace root")?;
        if current_ws != anchor.pinned_ws_id {
            return Err(SecurityError::PathViolation(format!(
                "workspace root `{}` was replaced concurrently",
                anchor.canon_ws.display()
            )));
        }
        let current_oms =
            require_regular_or_dir_identity(&anchor.canon_oms, true, "SQLite `.oms` directory")?;
        if current_oms != anchor.pinned_oms_id {
            return Err(SecurityError::PathViolation(format!(
                "SQLite `.oms` directory `{}` was replaced concurrently",
                anchor.canon_oms.display()
            )));
        }
    }
    let oms_info = anchor.ws_confined.stat_entry(&anchor.oms_component)?;
    if oms_info.kind != EntryKind::Directory {
        return Err(SecurityError::PathViolation(format!(
            "SQLite workspace ancestor `{}` is no longer a non-symlink directory",
            anchor.oms_component
        )));
    }
    for step in anchor.rel_parent_steps_ws.iter().skip(1) {
        match anchor.ws_confined.stat_entry(step) {
            Ok(info) if info.kind == EntryKind::Directory => {}
            Ok(_) => {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite workspace ancestor `{step}` is no longer a non-symlink directory"
                )));
            }
            Err(FsSafeError::NotFound { .. }) => {}
            Err(err) => return Err(SecurityError::from(err)),
        }
    }
    let current_ws_canon = canonicalize(&anchor.canon_ws).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "workspace root `{}` can no longer be resolved: {io_err}",
            anchor.canon_ws.display()
        ))
    })?;
    if current_ws_canon != anchor.canon_ws {
        return Err(SecurityError::PathViolation(format!(
            "workspace root `{}` moved concurrently to `{}`",
            anchor.canon_ws.display(),
            current_ws_canon.display()
        )));
    }
    // Push ONLY the single depth-1 `.oms` component so Windows `\\?\` verbatim paths stay valid.
    let expected_oms = anchor.canon_ws.join(&anchor.oms_component);
    let current_canon = canonicalize(&expected_oms).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "SQLite `.oms` directory `{}` can no longer be resolved: {io_err}",
            expected_oms.display()
        ))
    })?;
    if current_canon != anchor.canon_oms || !current_canon.starts_with(&anchor.canon_ws) {
        return Err(SecurityError::PathViolation(format!(
            "SQLite `.oms` directory `{}` moved or escaped workspace `{}`",
            current_canon.display(),
            anchor.canon_ws.display()
        )));
    }
    Ok(())
}

pub(crate) fn verify_db_and_sidecars(
    storage_root: &ConfinedRoot,
    rel_db_path: &str,
    anchor: Option<&WorkspaceAnchor>,
    must_exist: bool,
) -> Result<(), SecurityError> {
    verify_handle_regular_or_missing(storage_root, rel_db_path, must_exist)?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar = format!("{rel_db_path}{suffix}");
        verify_handle_regular_or_missing(storage_root, &sidecar, false)?;
    }
    if let Some(ws_anchor) = anchor {
        verify_handle_regular_or_missing(
            &ws_anchor.ws_confined,
            &ws_anchor.ws_rel_db_path,
            must_exist,
        )?;
        for suffix in SQLITE_SIDECAR_SUFFIXES {
            let ws_sidecar = format!("{}{suffix}", ws_anchor.ws_rel_db_path);
            verify_handle_regular_or_missing(&ws_anchor.ws_confined, &ws_sidecar, false)?;
        }
    }
    Ok(())
}

pub(crate) fn verify_handle_regular_or_missing(
    root: &ConfinedRoot,
    rel_name: &str,
    must_exist: bool,
) -> Result<(), SecurityError> {
    match root.stat_entry(rel_name) {
        Ok(info) if info.kind == EntryKind::File => Ok(()),
        Ok(info) if info.kind == EntryKind::Symlink => Err(SecurityError::PathViolation(format!(
            "SQLite file `{rel_name}` must not be a symlink"
        ))),
        Ok(_) => Err(SecurityError::PathViolation(format!(
            "SQLite file `{rel_name}` must be a regular file"
        ))),
        Err(FsSafeError::NotFound { .. }) if !must_exist => Ok(()),
        Err(err) => Err(SecurityError::from(err)),
    }
}

/// Cross-verify that the database file opened through `storage_root` matches the exact file
/// reachable through `anchor.ws_confined` (inode + length on Unix; exact SHA-256 content digest +
/// length on Windows where `ConfinedRoot` uses `NtCreateFile(FILE_OPEN_REPARSE_POINT)`).
pub(crate) fn verify_cross_handle_db_file(
    storage_file: &File,
    storage_len: u64,
    storage_sha256: &[u8; 32],
    anchor: &WorkspaceAnchor,
    max_load_bytes: usize,
) -> Result<(), SecurityError> {
    #[cfg(unix)]
    {
        let _ = (storage_sha256, max_load_bytes);
        let ws_file = anchor
            .ws_confined
            .open_file_readonly(&anchor.ws_rel_db_path)?;
        let ws_meta = ws_file.metadata()?;
        if ws_meta.len() != storage_len {
            return Err(SecurityError::PathViolation(format!(
                "SQLite database `{}` size diverged across workspace and directory handles",
                anchor.ws_rel_db_path
            )));
        }
        if file_identity(storage_file)? != file_identity(&ws_file)? {
            return Err(SecurityError::PathViolation(format!(
                "SQLite database `{}` inode diverged from workspace path",
                anchor.ws_rel_db_path
            )));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = storage_file;
        verify_cross_handle_db_digest(storage_len, storage_sha256, anchor, max_load_bytes)
    }
}

#[cfg(any(not(unix), test))]
pub(crate) fn verify_cross_handle_db_digest(
    storage_len: u64,
    storage_sha256: &[u8; 32],
    anchor: &WorkspaceAnchor,
    max_load_bytes: usize,
) -> Result<(), SecurityError> {
    let ws_bounded = anchor
        .ws_confined
        .read_file_bounded(&anchor.ws_rel_db_path, max_load_bytes)?;
    let observed_len = u64::try_from(ws_bounded.bytes.len()).unwrap_or(u64::MAX);
    if ws_bounded.truncated
        || ws_bounded.total_size_bytes != storage_len
        || observed_len != storage_len
    {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database `{}` size diverged across workspace and directory handles",
            anchor.ws_rel_db_path
        )));
    }
    let ws_digest: [u8; 32] = Sha256::digest(&ws_bounded.bytes).into();
    if ws_digest != *storage_sha256 {
        return Err(SecurityError::PathViolation(format!(
            "SQLite database `{}` content diverged across workspace and directory handles",
            anchor.ws_rel_db_path
        )));
    }
    Ok(())
}

pub(crate) fn is_shared_canonical_dir(canon_dir: &Path) -> bool {
    canon_dir
        .to_str()
        .is_some_and(|text| SHARED_DIRS.contains(&text))
        || home_dir().is_some_and(|home| canonicalize(&home).unwrap_or(home) == canon_dir)
}

#[cfg(unix)]
pub(crate) fn file_identity(file: &File) -> Result<FileIdentity, SecurityError> {
    let meta = file.metadata()?;
    Ok(FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

#[cfg(unix)]
pub(crate) fn require_regular_or_dir_identity(
    path: &Path,
    expect_dir: bool,
    label: &str,
) -> Result<FileIdentity, SecurityError> {
    let meta = fs::symlink_metadata(path).map_err(|io_err| {
        SecurityError::PathViolation(format!(
            "unable to inspect {label} `{}` while verifying confinement: {io_err}",
            path.display()
        ))
    })?;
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
