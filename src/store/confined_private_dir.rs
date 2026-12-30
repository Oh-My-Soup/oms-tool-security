//! Cross-bind OS directory handles with workspace and `.oms` [`ConfinedRoot`] instances.

use std::path::Path;

use oms_platform_fs_safe::ConfinedRoot;
use oms_platform_private_dir::{PinnedParent, same_file};

#[cfg(unix)]
use super::sqlite_paths::FileIdentity;
use crate::error::SecurityError;

pub(crate) struct BoundPrivateDir {
    pub(crate) parent_confined: ConfinedRoot,
    pub(crate) child_confined: ConfinedRoot,
    #[cfg(unix)]
    pub(crate) parent_id: FileIdentity,
    #[cfg(unix)]
    pub(crate) child_id: FileIdentity,
}

pub(crate) fn prepare_private_child_bound(
    canonical_parent: &Path,
    child: &str,
    after_parent_pin: Option<&dyn Fn()>,
    before_create: Option<&dyn Fn()>,
    before_harden: Option<&dyn Fn()>,
    before_confined_open: Option<&dyn Fn()>,
) -> Result<BoundPrivateDir, SecurityError> {
    let parent = PinnedParent::open(canonical_parent)
        .map_err(|err| handle_error(canonical_parent, "pin parent", &err))?;
    let parent_confined = ConfinedRoot::open(canonical_parent)?;
    bind_parent_confined(&parent, &parent_confined, canonical_parent)?;
    if let Some(hook) = after_parent_pin {
        hook();
    }

    #[cfg(unix)]
    let parent_id = file_identity(parent.unix_identity()?);
    let mut child_dir = parent
        .ensure_private_child(child, before_create, before_harden)
        .map_err(|err| handle_error(&canonical_parent.join(child), "prepare child", &err))?;
    #[cfg(unix)]
    let child_id = file_identity(child_dir.unix_identity()?);

    if let Some(hook) = before_confined_open {
        hook();
    }
    let child_path = canonical_parent.join(child);
    let child_confined = ConfinedRoot::open(&child_path)?;
    let parent_marker_path = format!("{child}/{}", child_dir.marker_name());
    let parent_marker = parent_confined.open_file_readonly(&parent_marker_path)?;
    let child_marker = child_confined.open_file_readonly(child_dir.marker_name())?;
    let same_parent = same_file(child_dir.marker_file(), &parent_marker)
        .map_err(|err| handle_error(&child_path, "bind parent ConfinedRoot", &err))?;
    let same_child = same_file(child_dir.marker_file(), &child_marker)
        .map_err(|err| handle_error(&child_path, "bind child ConfinedRoot", &err))?;
    drop(parent_marker);
    drop(child_marker);
    if !same_parent || !same_child {
        return Err(SecurityError::PathViolation(format!(
            "private directory `{}` diverged across pinned OS and confined handles",
            child_path.display()
        )));
    }
    child_dir
        .remove_marker()
        .map_err(|err| handle_error(&child_path, "remove identity marker", &err))?;

    Ok(BoundPrivateDir {
        parent_confined,
        child_confined,
        #[cfg(unix)]
        parent_id,
        #[cfg(unix)]
        child_id,
    })
}

#[cfg(windows)]
pub(crate) fn pin_existing_dir_bound(
    canonical_dir: &Path,
    harden: bool,
) -> Result<ConfinedRoot, SecurityError> {
    let parent = PinnedParent::open(canonical_dir)
        .map_err(|err| handle_error(canonical_dir, "pin directory", &err))?;
    let confined = ConfinedRoot::open(canonical_dir)?;
    bind_parent_confined(&parent, &confined, canonical_dir)?;
    if harden {
        parent
            .harden()
            .map_err(|err| handle_error(canonical_dir, "harden directory", &err))?;
    }
    Ok(confined)
}

fn bind_parent_confined(
    parent: &PinnedParent,
    confined: &ConfinedRoot,
    display_path: &Path,
) -> Result<(), SecurityError> {
    let (marker_name, marker) = parent
        .create_identity_marker()
        .map_err(|err| handle_error(display_path, "create identity marker", &err))?;
    let binding = match confined.open_file_readonly(&marker_name) {
        Ok(opened) => same_file(&marker, &opened)
            .map_err(|err| handle_error(display_path, "compare identity marker", &err)),
        Err(err) => Err(SecurityError::from(err)),
    };
    drop(marker);
    let cleanup = parent.remove_file(&marker_name);
    let same = binding?;
    cleanup.map_err(|err| handle_error(display_path, "remove identity marker", &err))?;
    if !same {
        return Err(SecurityError::PathViolation(format!(
            "directory `{}` diverged across pinned OS and confined handles",
            display_path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn file_identity((dev, ino): (u64, u64)) -> FileIdentity {
    FileIdentity { dev, ino }
}

fn handle_error(path: &Path, operation: &str, err: &std::io::Error) -> SecurityError {
    SecurityError::PathViolation(format!(
        "failed to {operation} `{}` relative to a pinned directory handle: {err}",
        path.display()
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::*;

    #[test]
    fn confined_roots_bind_to_the_same_created_private_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("workspace-success");
        fs::create_dir(&workspace).unwrap();

        let bound =
            prepare_private_child_bound(&workspace, ".oms", None, None, None, None).unwrap();
        assert_ne!(bound.parent_id.ino, 0);
        assert_ne!(bound.child_id.ino, 0);
        assert!(bound.parent_confined.stat_entry(".oms").is_ok());
        assert!(bound.child_confined.list_dir_bounded("", 1).is_ok());
    }

    #[test]
    fn confined_child_binding_rejects_leaf_swap_without_touching_outside() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("workspace");
        let oms_dir = workspace.join(".oms");
        fs::create_dir_all(&oms_dir).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let moved = tmp.path().join("moved-oms");

        let err = prepare_private_child_bound(
            &workspace,
            ".oms",
            None,
            None,
            None,
            Some(&|| {
                fs::rename(&oms_dir, &moved).unwrap();
                symlink(&outside, &oms_dir).unwrap();
            }),
        )
        .err()
        .expect("swapped live `.oms` path must not bind to the pinned directory");
        assert!(matches!(err, SecurityError::PathViolation(_)));
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
        assert!(fs::read_dir(&moved).unwrap().next().is_none());
    }
    #[test]
    fn parent_pin_hook_precedes_child_prepare_and_detects_workspace_aba_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = tmp.path().join("workspace-parent-swap");
        fs::create_dir(&workspace).unwrap();
        let decoy = tmp.path().join("decoy");
        fs::create_dir_all(decoy.join(".oms")).unwrap();
        let moved = tmp.path().join("moved-workspace");

        let err = prepare_private_child_bound(
            &workspace,
            ".oms",
            Some(&|| {
                fs::rename(&workspace, &moved).unwrap();
                fs::rename(&decoy, &workspace).unwrap();
            }),
            None,
            None,
            None,
        )
        .err()
        .expect("workspace ABA swap after parent pin must fail cross-handle binding");
        assert!(matches!(err, SecurityError::PathViolation(_)));
        assert!(
            fs::read_dir(workspace.join(".oms"))
                .unwrap()
                .next()
                .is_none()
        );
        assert!(moved.join(".oms").is_dir());
    }
}
