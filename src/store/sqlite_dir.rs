//! Descriptor-pinned, handle-relative directory preparation and hardening for SQLite storage
//! (`CS-48`, `CS-49`).
//!
//! Eliminates check-to-ambient-create and check-to-ambient-chmod race windows across platforms
//! under `#![forbid(unsafe_code)]`:
//! - **Linux**: pins the workspace directory fd (`O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`),
//!   constructs `ConfinedRoot` directly from `/proc/self/fd/{ws_fd}/.`, and creates, opens,
//!   `fstat`-checks, `fchmod(0o700)`-hardens, and pins depth-1 `.oms` strictly through
//!   `/proc/self/fd/{ws_fd}/.oms` (zero ambient path resolution; immune to workspace/ancestor
//!   renames and symlink swaps).
//! - **macOS**: pins the canonical workspace descriptor, creates/opens `.oms` with
//!   `mkdirat`/`openat`, hardens it with `fchmod`, and cross-binds both `ConfinedRoot` instances
//!   to the pinned descriptors before trusting database or sidecar paths.
//! - **Windows**: creates/opens `.oms` with `NtCreateFile` relative to the pinned workspace,
//!   validates its owner and applies a protected owner-only inheritable OICI ACL through the open
//!   handle, then file-ID-binds both `ConfinedRoot` instances with exclusive identity markers.

use std::path::Path;

use oms_platform_fs_safe::ConfinedRoot;

#[cfg(unix)]
use super::sqlite_paths::FileIdentity;
#[cfg(all(test, unix))]
use super::sqlite_paths::OpenRaceStage;
use crate::error::SecurityError;

/// Pinned workspace and depth-1 `.oms` [`ConfinedRoot`] handles plus verified Unix identities.
pub(crate) struct PinnedWorkspaceOms {
    pub(crate) ws_confined: ConfinedRoot,
    pub(crate) oms_confined: ConfinedRoot,
    #[cfg(unix)]
    pub(crate) pinned_ws_id: FileIdentity,
    #[cfg(unix)]
    pub(crate) pinned_oms_id: FileIdentity,
}

/// Pin `canon_ws` and prepare/harden/pin immediate depth-1 `<canon_ws>/<oms_component>` without
/// exposing a check-to-ambient-create or check-to-ambient-chmod window.
pub(crate) fn pin_workspace_and_prepare_oms(
    canon_ws: &Path,
    oms_component: &str,
    oms_abs: &Path,
    #[cfg(all(test, unix))] race_hook: Option<&dyn Fn(OpenRaceStage)>,
) -> Result<PinnedWorkspaceOms, SecurityError> {
    platform::pin_workspace_and_prepare_oms(
        canon_ws,
        oms_component,
        oms_abs,
        #[cfg(all(test, unix))]
        race_hook,
    )
}

/// Pin `canon_ws` and open existing depth-1 `<canon_ws>/<oms_component>` strictly read-only
/// (never creating directories, tightening permissions, or writing bytes). Returns `Ok(None)`
/// when `canon_ws` or `<oms_component>` does not exist.
pub(crate) fn pin_workspace_and_open_oms_readonly(
    canon_ws: &Path,
    oms_component: &str,
    oms_abs: &Path,
) -> Result<Option<PinnedWorkspaceOms>, SecurityError> {
    platform::pin_workspace_and_open_oms_readonly(canon_ws, oms_component, oms_abs)
}

/// Pin and harden an existing canonical standalone SQLite parent directory via an open directory
/// descriptor (preserving shared system directories untouched).
pub(crate) fn pin_standalone_parent(canon_parent: &Path) -> Result<ConfinedRoot, SecurityError> {
    platform::pin_standalone_parent(canon_parent)
}

#[cfg(unix)]
mod platform {
    #[cfg(target_os = "linux")]
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(not(target_os = "macos"))]
    use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};
    use std::{
        fs::{self, File, Metadata, OpenOptions},
        io::{self, ErrorKind},
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::{Path, PathBuf},
    };

    use oms_platform_fs_safe::{ConfinedRoot, EntryKind};
    use oms_platform_user::{canonicalize, unix::effective_user_id};

    #[cfg(all(test, unix))]
    use super::OpenRaceStage;
    use super::PinnedWorkspaceOms;
    #[cfg(target_os = "macos")]
    use crate::store::confined_private_dir::prepare_private_child_bound;
    use crate::{
        error::SecurityError,
        store::sqlite_paths::{
            FileIdentity, is_shared_canonical_dir, require_regular_or_dir_identity,
        },
    };

    const PRIVATE_DIR_MODE: u32 = 0o700;
    const WORLD_WRITABLE_BIT: u32 = 0o002;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const LINUX_DIR_NOFOLLOW_FLAGS: i32 = 0x4000 | 0x8000 | 0x800;

    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    const LINUX_DIR_NOFOLLOW_FLAGS: i32 = 0x10000 | 0x20000 | 0x80;

    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64"
        )),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    const LINUX_DIR_NOFOLLOW_FLAGS: i32 = 0x10000 | 0x20000 | 0x4000;

    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    const LINUX_DIR_NOFOLLOW_FLAGS: i32 = 0x10000 | 0x20000 | 0x800;

    #[cfg(target_os = "macos")]
    const MACOS_O_DIRECTORY: i32 = 0x0010_0000;
    #[cfg(target_os = "macos")]
    const MACOS_O_NOFOLLOW: i32 = 0x0000_0100;
    #[cfg(target_os = "macos")]
    const MACOS_O_NOFOLLOW_ANY: i32 = 0x2000_0000;
    #[cfg(target_os = "macos")]
    const MACOS_O_NONBLOCK: i32 = 0x0000_0004;

    #[cfg(target_os = "linux")]
    fn oms_access_path(ws_dir: &File, oms_component: &str, _oms_abs: &Path) -> PathBuf {
        PathBuf::from(format!(
            "/proc/self/fd/{}/{oms_component}",
            ws_dir.as_raw_fd()
        ))
    }

    #[cfg(not(target_os = "linux"))]
    fn oms_access_path(_ws_dir: &File, _oms_component: &str, oms_abs: &Path) -> PathBuf {
        oms_abs.to_path_buf()
    }

    #[cfg(target_os = "linux")]
    fn open_confined_for_dir(
        dir: &File,
        display_path: &Path,
    ) -> Result<ConfinedRoot, SecurityError> {
        let dot_path = PathBuf::from(format!("/proc/self/fd/{}/.", dir.as_raw_fd()));
        ConfinedRoot::open(&dot_path).map_err(|err| {
            SecurityError::PathViolation(format!(
                "unable to pin directory handle `{}` via /proc/self/fd: {err}",
                display_path.display()
            ))
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn open_confined_for_dir(dir: &File, canon_path: &Path) -> Result<ConfinedRoot, SecurityError> {
        let expected_id = dir_identity(&dir.metadata()?);
        let confined = ConfinedRoot::open(canon_path)?;
        let live_id = require_regular_or_dir_identity(canon_path, true, "directory")?;
        if live_id != expected_id {
            return Err(SecurityError::PathViolation(format!(
                "directory `{}` was replaced concurrently while pinning",
                canon_path.display()
            )));
        }
        Ok(confined)
    }

    #[cfg(target_os = "linux")]
    fn open_dir_nofollow(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(LINUX_DIR_NOFOLLOW_FLAGS)
            .open(path)
    }

    #[cfg(target_os = "macos")]
    fn open_dir_nofollow(path: &Path) -> io::Result<File> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(MACOS_O_DIRECTORY | MACOS_O_NOFOLLOW_ANY | MACOS_O_NONBLOCK)
            .open(path)
        {
            Err(err) if err.kind() == ErrorKind::InvalidInput => OpenOptions::new()
                .read(true)
                .custom_flags(MACOS_O_DIRECTORY | MACOS_O_NOFOLLOW | MACOS_O_NONBLOCK)
                .open(path),
            outcome => outcome,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn open_dir_nofollow(path: &Path) -> io::Result<File> {
        let before = fs::symlink_metadata(path)?;
        if before.file_type().is_symlink() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("`{}` is a symlink", path.display()),
            ));
        }
        if !before.is_dir() {
            return Err(io::Error::new(
                ErrorKind::NotADirectory,
                format!("`{}` is not a directory", path.display()),
            ));
        }
        let handle = OpenOptions::new().read(true).open(path)?;
        let opened = handle.metadata()?;
        if !opened.is_dir() || opened.dev() != before.dev() || opened.ino() != before.ino() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("`{}` changed concurrently while opening", path.display()),
            ));
        }
        Ok(handle)
    }

    fn dir_identity(meta: &Metadata) -> FileIdentity {
        FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    fn verify_dir_owner_only(
        meta: &Metadata,
        display_path: &Path,
        label: &str,
    ) -> Result<(), SecurityError> {
        if !meta.is_dir() {
            return Err(SecurityError::PathViolation(format!(
                "{label} `{}` must be a directory",
                display_path.display()
            )));
        }
        let current_uid = effective_user_id();
        if meta.uid() != current_uid {
            return Err(SecurityError::PathViolation(format!(
                "untrusted {label} `{}`: belongs to user {}, expected {current_uid}",
                display_path.display(),
                meta.uid()
            )));
        }
        if (meta.mode() & WORLD_WRITABLE_BIT) != 0 {
            return Err(SecurityError::PathViolation(format!(
                "untrusted {label} `{}`: every user can write to it",
                display_path.display()
            )));
        }
        Ok(())
    }

    fn tighten_dir_fd(
        dir: &File,
        meta: &Metadata,
        canon_path: &Path,
        label: &str,
    ) -> Result<(), SecurityError> {
        if is_shared_canonical_dir(canon_path) {
            return Ok(());
        }
        if (meta.mode() & 0o777) != PRIVATE_DIR_MODE {
            dir.set_permissions(fs::Permissions::from_mode(PRIVATE_DIR_MODE))
                .map_err(|io_err| {
                    SecurityError::PathViolation(format!(
                        "failed tightening {label} `{}`: {io_err}",
                        canon_path.display()
                    ))
                })?;
        }
        Ok(())
    }

    fn map_oms_open_error(
        err: &io::Error,
        ws_confined: &ConfinedRoot,
        oms_component: &str,
        oms_abs: &Path,
    ) -> SecurityError {
        match ws_confined.stat_entry(oms_component) {
            Ok(info) if info.kind == EntryKind::Symlink => SecurityError::PathViolation(format!(
                "SQLite `.oms` directory `{}` must not be a symlink",
                oms_abs.display()
            )),
            Ok(info) if info.kind != EntryKind::Directory => SecurityError::PathViolation(format!(
                "SQLite `.oms` path `{}` must be a directory",
                oms_abs.display()
            )),
            _ => SecurityError::PathViolation(format!(
                "failed opening confined `.oms` directory `{}`: {err}",
                oms_abs.display()
            )),
        }
    }

    fn verify_live_workspace_identity(
        canon_ws: &Path,
        expected_ws_id: FileIdentity,
    ) -> Result<(), SecurityError> {
        let live_id = require_regular_or_dir_identity(canon_ws, true, "workspace root")?;
        if live_id != expected_ws_id {
            return Err(SecurityError::PathViolation(format!(
                "workspace root `{}` was replaced concurrently",
                canon_ws.display()
            )));
        }
        let resolved = canonicalize(canon_ws).map_err(|io_err| {
            SecurityError::PathViolation(format!(
                "unable to verify workspace root `{}`: {io_err}",
                canon_ws.display()
            ))
        })?;
        if resolved != canon_ws {
            return Err(SecurityError::PathViolation(format!(
                "workspace root `{}` moved concurrently to `{}`",
                canon_ws.display(),
                resolved.display()
            )));
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    pub(super) fn pin_workspace_and_prepare_oms(
        canon_ws: &Path,
        oms_component: &str,
        oms_abs: &Path,
        #[cfg(test)] race_hook: Option<&dyn Fn(OpenRaceStage)>,
    ) -> Result<PinnedWorkspaceOms, SecurityError> {
        let ws_dir = open_dir_nofollow(canon_ws).map_err(|io_err| {
            SecurityError::PathViolation(format!(
                "failed pinning workspace root `{}`: {io_err}",
                canon_ws.display()
            ))
        })?;
        let ws_meta = ws_dir.metadata()?;
        if !ws_meta.is_dir() {
            return Err(SecurityError::PathViolation(format!(
                "workspace root `{}` must be a directory",
                canon_ws.display()
            )));
        }
        let pinned_ws_id = dir_identity(&ws_meta);
        verify_live_workspace_identity(canon_ws, pinned_ws_id)?;
        let ws_confined = open_confined_for_dir(&ws_dir, canon_ws)?;

        #[cfg(test)]
        if let Some(hook) = race_hook {
            hook(OpenRaceStage::BeforeOmsPrepare);
        }

        // On Linux, `oms_target` is `/proc/self/fd/{ws_fd}/{oms_component}`, confining mkdir,
        // open, fstat, and fchmod strictly beneath `ws_dir` regardless of live workspace/ancestor
        // renames or symlink swaps. On macOS, `open_dir_nofollow` uses `O_NOFOLLOW_ANY`.
        let oms_target = oms_access_path(&ws_dir, oms_component, oms_abs);
        let oms_dir = match open_dir_nofollow(&oms_target) {
            Ok(dir) => dir,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                #[cfg(not(target_os = "linux"))]
                verify_live_workspace_identity(canon_ws, pinned_ws_id)?;
                #[cfg(test)]
                if let Some(hook) = race_hook {
                    hook(OpenRaceStage::BeforeOmsCreate);
                }
                match DirBuilder::new().mode(PRIVATE_DIR_MODE).create(&oms_target) {
                    Ok(()) => {}
                    Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {}
                    Err(create_err) => {
                        return Err(SecurityError::PathViolation(format!(
                            "failed creating private `.oms` directory `{}`: {create_err}",
                            oms_abs.display()
                        )));
                    }
                }
                open_dir_nofollow(&oms_target).map_err(|open_err| {
                    map_oms_open_error(&open_err, &ws_confined, oms_component, oms_abs)
                })?
            }
            Err(err) => {
                return Err(map_oms_open_error(
                    &err,
                    &ws_confined,
                    oms_component,
                    oms_abs,
                ));
            }
        };

        let oms_meta = oms_dir.metadata()?;
        verify_dir_owner_only(&oms_meta, oms_abs, "`.oms` directory")?;
        let pinned_oms_id = dir_identity(&oms_meta);

        #[cfg(not(target_os = "linux"))]
        {
            verify_live_workspace_identity(canon_ws, pinned_ws_id)?;
            let live_oms_id =
                require_regular_or_dir_identity(oms_abs, true, "SQLite `.oms` directory")?;
            if live_oms_id != pinned_oms_id {
                return Err(SecurityError::PathViolation(format!(
                    "SQLite `.oms` directory `{}` changed concurrently before hardening",
                    oms_abs.display()
                )));
            }
        }
        #[cfg(test)]
        if let Some(hook) = race_hook {
            hook(OpenRaceStage::BeforeOmsHarden);
        }
        tighten_dir_fd(&oms_dir, &oms_meta, oms_abs, "`.oms` directory")?;

        #[cfg(test)]
        if let Some(hook) = race_hook {
            hook(OpenRaceStage::BeforeOmsPin);
        }

        let oms_dir_pin = open_dir_nofollow(&oms_target).map_err(|open_err| {
            map_oms_open_error(&open_err, &ws_confined, oms_component, oms_abs)
        })?;
        if dir_identity(&oms_dir_pin.metadata()?) != pinned_oms_id {
            return Err(SecurityError::PathViolation(format!(
                "SQLite `.oms` directory `{}` was replaced concurrently before pinning",
                oms_abs.display()
            )));
        }
        let oms_confined = open_confined_for_dir(&oms_dir_pin, oms_abs)?;
        drop(oms_dir_pin);
        drop(ws_dir);
        drop(oms_dir);

        Ok(PinnedWorkspaceOms {
            ws_confined,
            oms_confined,
            pinned_ws_id,
            pinned_oms_id,
        })
    }

    #[cfg(target_os = "macos")]
    pub(super) fn pin_workspace_and_prepare_oms(
        canon_ws: &Path,
        oms_component: &str,
        _oms_abs: &Path,
        #[cfg(test)] race_hook: Option<&dyn Fn(OpenRaceStage)>,
    ) -> Result<PinnedWorkspaceOms, SecurityError> {
        #[cfg(test)]
        let after_parent_pin = || {
            if let Some(hook) = race_hook {
                hook(OpenRaceStage::BeforeOmsPrepare);
            }
        };
        #[cfg(test)]
        let before_create = || {
            if let Some(hook) = race_hook {
                hook(OpenRaceStage::BeforeOmsCreate);
            }
        };
        #[cfg(test)]
        let before_harden = || {
            if let Some(hook) = race_hook {
                hook(OpenRaceStage::BeforeOmsHarden);
            }
        };
        #[cfg(test)]
        let before_pin = || {
            if let Some(hook) = race_hook {
                hook(OpenRaceStage::BeforeOmsPin);
            }
        };
        let bound = prepare_private_child_bound(
            canon_ws,
            oms_component,
            #[cfg(test)]
            Some(&after_parent_pin),
            #[cfg(not(test))]
            None,
            #[cfg(test)]
            Some(&before_create),
            #[cfg(not(test))]
            None,
            #[cfg(test)]
            Some(&before_harden),
            #[cfg(not(test))]
            None,
            #[cfg(test)]
            Some(&before_pin),
            #[cfg(not(test))]
            None,
        )?;
        Ok(PinnedWorkspaceOms {
            ws_confined: bound.parent_confined,
            oms_confined: bound.child_confined,
            pinned_ws_id: bound.parent_id,
            pinned_oms_id: bound.child_id,
        })
    }

    pub(super) fn pin_workspace_and_open_oms_readonly(
        canon_ws: &Path,
        oms_component: &str,
        oms_abs: &Path,
    ) -> Result<Option<PinnedWorkspaceOms>, SecurityError> {
        let ws_dir = match open_dir_nofollow(canon_ws) {
            Ok(dir) => dir,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(SecurityError::PathViolation(format!(
                    "failed pinning workspace root `{}`: {err}",
                    canon_ws.display()
                )));
            }
        };
        let ws_meta = ws_dir.metadata()?;
        if !ws_meta.is_dir() {
            return Err(SecurityError::PathViolation(format!(
                "workspace root `{}` must be a directory",
                canon_ws.display()
            )));
        }
        let pinned_ws_id = dir_identity(&ws_meta);
        verify_live_workspace_identity(canon_ws, pinned_ws_id)?;
        let ws_confined = open_confined_for_dir(&ws_dir, canon_ws)?;

        let oms_target = oms_access_path(&ws_dir, oms_component, oms_abs);
        let oms_dir = match open_dir_nofollow(&oms_target) {
            Ok(dir) => dir,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(map_oms_open_error(
                    &err,
                    &ws_confined,
                    oms_component,
                    oms_abs,
                ));
            }
        };
        let oms_meta = oms_dir.metadata()?;
        if !oms_meta.is_dir() {
            return Err(SecurityError::PathViolation(format!(
                "SQLite `.oms` path `{}` must be a directory",
                oms_abs.display()
            )));
        }
        let pinned_oms_id = dir_identity(&oms_meta);
        let oms_confined = open_confined_for_dir(&oms_dir, oms_abs)?;
        drop(ws_dir);
        drop(oms_dir);

        Ok(Some(PinnedWorkspaceOms {
            ws_confined,
            oms_confined,
            pinned_ws_id,
            pinned_oms_id,
        }))
    }

    pub(super) fn pin_standalone_parent(
        canon_parent: &Path,
    ) -> Result<ConfinedRoot, SecurityError> {
        let parent_dir = open_dir_nofollow(canon_parent).map_err(|io_err| {
            SecurityError::PathViolation(format!(
                "failed opening SQLite parent directory `{}`: {io_err}",
                canon_parent.display()
            ))
        })?;
        let parent_meta = parent_dir.metadata()?;
        if !parent_meta.is_dir() {
            return Err(SecurityError::PathViolation(format!(
                "SQLite parent `{}` must be a directory",
                canon_parent.display()
            )));
        }
        if !is_shared_canonical_dir(canon_parent) {
            verify_dir_owner_only(&parent_meta, canon_parent, "SQLite parent directory")?;
            tighten_dir_fd(
                &parent_dir,
                &parent_meta,
                canon_parent,
                "SQLite parent directory",
            )?;
        }
        let confined = open_confined_for_dir(&parent_dir, canon_parent)?;
        drop(parent_dir);
        Ok(confined)
    }
}

#[cfg(windows)]
mod platform {
    use std::{
        fs::{File, OpenOptions},
        io::{self, ErrorKind},
        os::windows::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
    };

    use oms_platform_fs_safe::{ConfinedRoot, EntryKind};
    use oms_platform_user::canonicalize;

    use super::PinnedWorkspaceOms;
    use crate::{
        error::SecurityError,
        store::{
            confined_private_dir::{pin_existing_dir_bound, prepare_private_child_bound},
            sqlite_paths::is_shared_canonical_dir,
        },
    };

    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    fn open_windows_dir_pin(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            // Omit `FILE_SHARE_DELETE` so NTFS kernel `IoSetShareAccess` prevents live renames or
            // deletions of `path` and every ancestor directory above it while held.
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    fn verify_windows_dir_handle(
        handle: &File,
        path: &Path,
        label: &str,
    ) -> Result<(), SecurityError> {
        let meta = handle.metadata()?;
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(SecurityError::PathViolation(format!(
                "{label} `{}` must not be a symlink or reparse point",
                path.display()
            )));
        }
        if !meta.is_dir() {
            return Err(SecurityError::PathViolation(format!(
                "{label} `{}` must be a directory",
                path.display()
            )));
        }
        Ok(())
    }

    fn verify_canonical_unchanged(path: &Path, label: &str) -> Result<(), SecurityError> {
        let resolved = canonicalize(path).map_err(|io_err| {
            SecurityError::PathViolation(format!(
                "unable to canonicalize {label} `{}`: {io_err}",
                path.display()
            ))
        })?;
        if resolved != path {
            return Err(SecurityError::PathViolation(format!(
                "{label} `{}` resolved outside expected canonical path `{}`",
                path.display(),
                resolved.display()
            )));
        }
        Ok(())
    }

    pub(super) fn pin_workspace_and_prepare_oms(
        canon_ws: &Path,
        oms_component: &str,
        _oms_abs: &Path,
    ) -> Result<PinnedWorkspaceOms, SecurityError> {
        let bound = prepare_private_child_bound(canon_ws, oms_component, None, None, None, None)?;
        Ok(PinnedWorkspaceOms {
            ws_confined: bound.parent_confined,
            oms_confined: bound.child_confined,
        })
    }

    pub(super) fn pin_workspace_and_open_oms_readonly(
        canon_ws: &Path,
        oms_component: &str,
        oms_abs: &Path,
    ) -> Result<Option<PinnedWorkspaceOms>, SecurityError> {
        let ws_pin = match open_windows_dir_pin(canon_ws) {
            Ok(pin) => pin,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(SecurityError::PathViolation(format!(
                    "failed pinning workspace root `{}`: {err}",
                    canon_ws.display()
                )));
            }
        };
        verify_windows_dir_handle(&ws_pin, canon_ws, "workspace root")?;
        verify_canonical_unchanged(canon_ws, "workspace root")?;
        let ws_confined = ConfinedRoot::open(canon_ws)?;

        let oms_pin = match open_windows_dir_pin(oms_abs) {
            Ok(pin) => pin,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(SecurityError::PathViolation(format!(
                    "failed opening `.oms` directory `{}`: {err}",
                    oms_abs.display()
                )));
            }
        };
        verify_windows_dir_handle(&oms_pin, oms_abs, "SQLite `.oms` directory")?;
        let oms_stat = ws_confined.stat_entry(oms_component)?;
        if oms_stat.kind != EntryKind::Directory {
            return Err(SecurityError::PathViolation(format!(
                "SQLite `.oms` directory `{}` must be a real directory",
                oms_abs.display()
            )));
        }
        verify_canonical_unchanged(oms_abs, "SQLite `.oms` directory")?;
        let oms_confined = ConfinedRoot::open(oms_abs)?;
        drop(oms_pin);
        drop(ws_pin);

        Ok(Some(PinnedWorkspaceOms {
            ws_confined,
            oms_confined,
        }))
    }

    pub(super) fn pin_standalone_parent(
        canon_parent: &Path,
    ) -> Result<ConfinedRoot, SecurityError> {
        pin_existing_dir_bound(canon_parent, !is_shared_canonical_dir(canon_parent))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    use super::*;
    use crate::{store::sqlite_open::open_confined_store_inner, tool::DEFAULT_MAX_WRITE_BYTES};

    #[test]
    fn live_ws_ancestor_swap_before_oms_create_never_creates_or_chmods_outside() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        fs::create_dir_all(&ws).unwrap();

        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();

        let moved_ws = tmp.path().join("moved_repo");
        let db_path = ws.join(".oms/security/findings.sqlite");

        let Err(err) = open_confined_store_inner(
            &db_path,
            Some(&ws),
            None,
            DEFAULT_MAX_WRITE_BYTES,
            Some(&|stage| {
                if stage == OpenRaceStage::BeforeOmsPrepare {
                    fs::rename(&ws, &moved_ws).unwrap();
                    symlink(&outside, &ws).unwrap();
                }
            }),
        ) else {
            panic!("workspace ancestor swap before `.oms` creation must fail closed");
        };
        assert!(
            matches!(err, SecurityError::PathViolation(_)),
            "expected PathViolation, got {err:?}"
        );
        assert!(
            fs::read_dir(&outside).unwrap().next().is_none(),
            "outside victim directory must remain 100% empty (`.oms` must never be created outside)"
        );
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o755,
            "outside victim directory permissions must stay untouched"
        );
    }

    #[test]
    fn live_ws_ancestor_swap_before_oms_harden_never_chmods_outside_oms_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        let ws_oms = ws.join(".oms");
        fs::create_dir_all(&ws_oms).unwrap();
        fs::set_permissions(&ws_oms, fs::Permissions::from_mode(0o755)).unwrap();

        let outside = tmp.path().join("outside");
        let outside_oms = outside.join(".oms");
        fs::create_dir_all(&outside_oms).unwrap();
        fs::set_permissions(&outside_oms, fs::Permissions::from_mode(0o755)).unwrap();
        let sentinel = outside_oms.join("sentinel.txt");
        fs::write(&sentinel, b"outside-untouched").unwrap();

        let moved_ws = tmp.path().join("moved_repo");
        let db_path = ws_oms.join("security/findings.sqlite");

        let Err(err) = open_confined_store_inner(
            &db_path,
            Some(&ws),
            None,
            DEFAULT_MAX_WRITE_BYTES,
            Some(&|stage| {
                if stage == OpenRaceStage::BeforeOmsPrepare {
                    fs::rename(&ws, &moved_ws).unwrap();
                    symlink(&outside, &ws).unwrap();
                }
            }),
        ) else {
            panic!("workspace ancestor swap before `.oms` hardening must fail closed");
        };
        assert!(
            matches!(err, SecurityError::PathViolation(_)),
            "expected PathViolation, got {err:?}"
        );
        assert_eq!(
            fs::symlink_metadata(&outside_oms)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "outside `.oms` directory must NEVER be chmodded when workspace root is swapped"
        );
        assert_eq!(fs::read(&sentinel).unwrap(), b"outside-untouched");
        let outside_entries: Vec<_> = fs::read_dir(&outside_oms)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(outside_entries, vec!["sentinel.txt".to_owned()]);
    }

    #[test]
    fn live_ws_aba_directory_swap_before_oms_prepare_fails_closed_without_touching_decoy() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        fs::create_dir_all(&ws).unwrap();

        let decoy = tmp.path().join("decoy_repo");
        let decoy_oms = decoy.join(".oms");
        fs::create_dir_all(&decoy_oms).unwrap();
        fs::set_permissions(&decoy_oms, fs::Permissions::from_mode(0o755)).unwrap();

        let moved_ws = tmp.path().join("moved_repo");
        let db_path = ws.join(".oms/security/findings.sqlite");

        let Err(err) = open_confined_store_inner(
            &db_path,
            Some(&ws),
            None,
            DEFAULT_MAX_WRITE_BYTES,
            Some(&|stage| {
                if stage == OpenRaceStage::BeforeOmsPrepare {
                    fs::rename(&ws, &moved_ws).unwrap();
                    fs::rename(&decoy, &ws).unwrap();
                }
            }),
        ) else {
            panic!("workspace ABA directory swap before `.oms` prepare must fail closed");
        };
        assert!(
            matches!(err, SecurityError::PathViolation(_)),
            "expected PathViolation, got {err:?}"
        );
        assert_eq!(
            fs::symlink_metadata(ws.join(".oms"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "decoy `.oms` permissions must stay untouched after ABA swap"
        );
        assert!(
            fs::read_dir(ws.join(".oms")).unwrap().next().is_none(),
            "decoy `.oms` must receive zero child directories or files"
        );
    }

    #[test]
    fn live_oms_symlink_planted_before_prepare_or_dangling_fails_closed_without_chmod() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        fs::create_dir_all(&ws).unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        let oms_link = ws.join(".oms");
        let db_path = oms_link.join("security/findings.sqlite");

        let Err(err) = open_confined_store_inner(
            &db_path,
            Some(&ws),
            None,
            DEFAULT_MAX_WRITE_BYTES,
            Some(&|stage| {
                if stage == OpenRaceStage::BeforeOmsPrepare {
                    symlink(&outside, &oms_link).unwrap();
                }
            }),
        ) else {
            panic!("symlink planted at `.oms` before prepare must fail closed");
        };
        assert!(matches!(err, SecurityError::PathViolation(_)));
        assert_eq!(
            fs::symlink_metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o755,
            "outside target of planted `.oms` symlink must not be chmodded"
        );
        assert!(fs::read_dir(&outside).unwrap().next().is_none());

        let ws_dangle = tmp.path().join("repo_dangle");
        fs::create_dir_all(&ws_dangle).unwrap();
        symlink(
            tmp.path().join("nonexistent_target"),
            ws_dangle.join(".oms"),
        )
        .unwrap();
        let dangle_err = open_confined_store_inner(
            &ws_dangle.join(".oms/security/findings.sqlite"),
            Some(&ws_dangle),
            None,
            DEFAULT_MAX_WRITE_BYTES,
            None,
        )
        .err()
        .expect("dangling `.oms` symlink must fail closed");
        assert!(matches!(dangle_err, SecurityError::PathViolation(_)));
        assert!(!tmp.path().join("nonexistent_target").exists());
    }

    #[test]
    fn immediate_pre_create_symlink_race_cannot_redirect_outside_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo_create");
        fs::create_dir_all(&ws).unwrap();
        let outside = tmp.path().join("outside_create");
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        let oms_dir = ws.join(".oms");

        let Err(err) = open_confined_store_inner(
            &oms_dir.join("security/findings.sqlite"),
            Some(&ws),
            None,
            DEFAULT_MAX_WRITE_BYTES,
            Some(&|stage| {
                if stage == OpenRaceStage::BeforeOmsCreate {
                    symlink(&outside, &oms_dir).unwrap();
                }
            }),
        ) else {
            panic!("symlink planted immediately before `.oms` create must fail closed");
        };
        assert!(matches!(err, SecurityError::PathViolation(_)));
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn immediate_pre_harden_swap_only_restricts_open_workspace_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo_harden");
        let oms_dir = ws.join(".oms");
        fs::create_dir_all(&oms_dir).unwrap();
        fs::set_permissions(&oms_dir, fs::Permissions::from_mode(0o770)).unwrap();
        let outside = tmp.path().join("outside_harden");
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        let moved_oms = tmp.path().join("moved_oms");

        let Err(err) = open_confined_store_inner(
            &oms_dir.join("security/findings.sqlite"),
            Some(&ws),
            None,
            DEFAULT_MAX_WRITE_BYTES,
            Some(&|stage| {
                if stage == OpenRaceStage::BeforeOmsHarden {
                    fs::rename(&oms_dir, &moved_oms).unwrap();
                    symlink(&outside, &oms_dir).unwrap();
                }
            }),
        ) else {
            panic!("swap immediately before `.oms` harden must fail closed");
        };
        assert!(matches!(err, SecurityError::PathViolation(_)));
        assert_eq!(
            fs::metadata(&moved_oms).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }
}
