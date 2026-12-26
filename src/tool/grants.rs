//! Capability grant checks, schema builder, argument parsing helpers, and confined SARIF file
//! writing for [`crate::tool::SecurityScanTool`] (`CS-34`, `CS-48`, `R13`, `R19`, `B5`).

use std::{
    fs,
    io::ErrorKind,
    path::{Component, Path},
};

use oms_contracts::{
    CapabilitySpec, NetworkProtocol, RedirectPolicy, SecretHandleId, ToolInvocation,
};
use oms_platform_fs_safe::WorkspaceBoundary;

use crate::{
    cloud::{CloudFencingEpochs, CloudLookback, DEFAULT_CLOUD_BASE_URL},
    error::SecurityError,
    tool::{SecurityScanInput, ToolLookbackArg},
    types::{SecurityTargetKind, SecurityTargetRequest, repository_relative_path},
};

pub(crate) fn security_scan_input_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["action"],
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "preflight",
                    "start",
                    "status",
                    "cancel",
                    "validate",
                    "list",
                    "compare",
                    "export_sarif",
                    "cloud_scans",
                    "cloud_start",
                    "cloud_status",
                    "cloud_pull"
                ]
            },
            "plan_id": { "type": "string" },
            "operation_id": { "type": "string" },
            "target_kind": {
                "type": "string",
                "enum": ["repository", "scoped_path", "ref_diff", "working_tree"]
            },
            "include_paths": { "type": "array", "items": { "type": "string" } },
            "exclude_paths": { "type": "array", "items": { "type": "string" } },
            "base_revision": { "type": "string" },
            "head_revision": { "type": "string" },
            "knowledge_base_paths": { "type": "array", "items": { "type": "string" } },
            "background": { "type": "boolean" },
            "scan_id": { "type": "string" },
            "before_scan_id": { "type": "string" },
            "after_scan_id": { "type": "string" },
            "compare_mode": { "type": "string", "enum": ["lineage", "differential"] },
            "finding_id": { "type": "string" },
            "validation_status": {
                "type": "string",
                "enum": ["unvalidated", "validated", "rejected", "partial", "error"]
            },
            "validation_summary": { "type": "string" },
            "validation_evidence": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["label", "explanation"],
                    "properties": {
                        "label": { "type": "string" },
                        "explanation": { "type": "string" }
                    }
                }
            },
            "severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low", "informational"]
            },
            "disposition_status": {
                "type": "string",
                "enum": ["open", "false_positive", "accepted_risk", "fixed", "wont_fix"]
            },
            "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
            "output_path": { "type": "string" },
            "cloud_configuration_id": { "type": "string" },
            "repository_id": { "type": "string" },
            "repository_url": { "type": "string" },
            "environment_id": { "type": "string" },
            "lookback_days": { "oneOf": [{ "type": "integer", "minimum": 1 }, { "const": "all" }] },
            "maintainer_attack_concerns": { "type": "string" },
            "maintainer_focus_areas": { "type": "string" },
            "maintainer_additional_context": { "type": "string" },
            "expected_repo_url": { "type": "string" }
        }
    })
}

pub(crate) fn default_cloud_origin() -> String {
    url::Url::parse(DEFAULT_CLOUD_BASE_URL).map_or_else(
        |_| "https://chatgpt.com".to_owned(),
        |parsed| parsed.origin().ascii_serialization(),
    )
}

pub(crate) fn has_fs_read_grant(
    granted: &[CapabilitySpec],
    expected_root: &str,
    require_tree: bool,
    required_read_bytes: u64,
) -> bool {
    let min_bytes = required_read_bytes.max(1);
    granted.iter().any(|cap| match cap {
        CapabilitySpec::FsRead {
            root_handle,
            subpath,
            constraints,
        } => {
            root_handle.as_str() == expected_root
                && subpath
                    .as_ref()
                    .is_none_or(oms_contracts::RelativeResourcePath::is_root)
                && constraints
                    .max_read_bytes
                    .is_none_or(|limit| limit >= min_bytes)
                && (!require_tree
                    || (constraints.allow_list_dir
                        && constraints.allow_subdirectories
                        && constraints.allowed_extensions.is_empty()))
        }
        _ => false,
    })
}

pub(crate) fn has_fs_write_grant(
    granted: &[CapabilitySpec],
    expected_root: &str,
    required_bytes: u64,
) -> bool {
    granted.iter().any(|cap| match cap {
        CapabilitySpec::FsWrite {
            root_handle,
            subpath,
            max_write_bytes,
        } => {
            root_handle.as_str() == expected_root
                && subpath
                    .as_ref()
                    .is_none_or(oms_contracts::RelativeResourcePath::is_root)
                && max_write_bytes.is_none_or(|limit| limit >= required_bytes)
        }
        _ => false,
    })
}

pub(crate) fn has_deny_all_network_grant(
    granted: &[CapabilitySpec],
    expected_origin: &str,
    expected_proto: NetworkProtocol,
) -> bool {
    granted.iter().any(|cap| match cap {
        CapabilitySpec::NetworkConnect {
            origin,
            protocol,
            redirect_policy,
        } => {
            origin.eq_ignore_ascii_case(expected_origin)
                && *protocol == expected_proto
                && *redirect_policy == RedirectPolicy::DenyAll
        }
        _ => false,
    })
}

pub(crate) fn has_secret_use_grant(
    granted: &[CapabilitySpec],
    expected_handle: &SecretHandleId,
    expected_origin: &str,
) -> bool {
    granted.iter().any(|cap| match cap {
        CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin,
            ..
        } => {
            secret_handle == expected_handle
                && destination_origin.eq_ignore_ascii_case(expected_origin)
        }
        _ => false,
    })
}

pub(crate) fn fencing_epochs_from_invocation(invocation: &ToolInvocation) -> CloudFencingEpochs {
    match &invocation.binding {
        Some(binding) => CloudFencingEpochs {
            lease_epoch: binding.lease_epoch,
            policy_epoch: binding.policy_epoch,
            capability_epoch: binding.capability_epoch,
        },
        None => CloudFencingEpochs::default(),
    }
}

pub(crate) fn require_non_empty<'a>(
    value: Option<&'a str>,
    field: &str,
) -> Result<&'a str, SecurityError> {
    value
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            SecurityError::InvalidArgument(format!("`{field}` is required for this action"))
        })
}

pub(crate) fn target_request_from_input(
    input: &SecurityScanInput,
) -> Result<SecurityTargetRequest, SecurityError> {
    let kind = match input.target_kind.as_deref() {
        Some(raw) => SecurityTargetKind::parse(raw)?,
        None => SecurityTargetKind::Repository,
    };
    Ok(SecurityTargetRequest {
        kind,
        include_paths: input.include_paths.clone().unwrap_or_default(),
        exclude_paths: input.exclude_paths.clone().unwrap_or_default(),
        base_revision: input.base_revision.clone(),
        head_revision: input.head_revision.clone(),
    })
}

pub(crate) fn parse_lookback_arg(
    raw: Option<&ToolLookbackArg>,
) -> Result<Option<CloudLookback>, SecurityError> {
    match raw {
        None => Ok(None),
        Some(ToolLookbackArg::Days(days)) if *days >= 1 => Ok(Some(CloudLookback::Days(*days))),
        Some(ToolLookbackArg::Days(_)) => Err(SecurityError::InvalidArgument(
            "lookback_days must be >= 1 or `all`".to_owned(),
        )),
        Some(ToolLookbackArg::Label(label)) if label.trim().eq_ignore_ascii_case("all") => {
            Ok(Some(CloudLookback::All))
        }
        Some(ToolLookbackArg::Label(other)) => Err(SecurityError::InvalidArgument(format!(
            "unsupported lookback_days `{other}` (expected integer >= 1 or `all`)"
        ))),
    }
}

pub(crate) fn write_confined_sarif(
    workspace_root: &Path,
    raw_output_path: &str,
    content: &[u8],
) -> Result<String, SecurityError> {
    let Some(rel_path) = repository_relative_path(raw_output_path) else {
        return Err(SecurityError::PathViolation(format!(
            "SARIF output_path `{raw_output_path}` must be repository-relative"
        )));
    };
    let boundary = WorkspaceBoundary::new(workspace_root)?;
    let canon_ws = boundary.canonical_root().map_or_else(
        || boundary.as_path().to_path_buf(),
        std::borrow::Cow::into_owned,
    );
    let target = canon_ws.join(&rel_path);
    let _contained = boundary.resolve(&target)?;

    if let Some(parent) = target.parent() {
        if let Ok(rel_parent) = parent.strip_prefix(&canon_ws) {
            let mut cursor = canon_ws.clone();
            for comp in rel_parent.components() {
                if let Component::Normal(seg) = comp {
                    cursor.push(seg);
                    match fs::symlink_metadata(&cursor) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(SecurityError::PathViolation(format!(
                                "SARIF output parent directory `{}` must not be a symlink",
                                cursor.display()
                            )));
                        }
                        Ok(meta) if !meta.is_dir() => {
                            return Err(SecurityError::PathViolation(format!(
                                "SARIF output parent `{}` must be a directory",
                                cursor.display()
                            )));
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            fs::create_dir(&cursor)?;
                        }
                        Err(err) => return Err(SecurityError::Io(err)),
                    }
                }
            }
        }
    }

    match fs::symlink_metadata(&target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SecurityError::PathViolation(format!(
                "SARIF output file `{}` must not be a symlink",
                target.display()
            )));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(SecurityError::PathViolation(format!(
                "SARIF output path `{}` must be a regular file",
                target.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(SecurityError::Io(err)),
    }

    oms_platform_user::private::replace_file(&target, content)?;
    Ok(rel_path)
}
