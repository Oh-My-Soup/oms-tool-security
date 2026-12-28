//! [`SecurityScanTool`] implementing [`oms_sdk::Tool`] across all 12 security scan actions
//! (`preflight`, `start`, `status`, `cancel`, `validate`, `list`, `compare`, `export_sarif`,
//! `cloud_scans`, `cloud_start`, `cloud_status`, `cloud_pull`) with fail-closed capability grant
//! enforcement (`CS-34`, `R13`, `R19`, `B5`).

mod grants;
mod handlers;
mod input;

use std::{fmt, path::PathBuf, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, FsConstraints, MountMode,
    NetworkProtocol, RedirectPolicy, ResourceHandleId, SchedulingClass, SecretHandleId,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};

use self::grants::{
    GrantedWriteBudget, default_cloud_origin, granted_fs_write_limit, has_deny_all_network_grant,
    has_fs_read_grant, has_fs_write_grant, has_secret_use_grant, security_scan_input_schema,
};
pub use self::input::{
    SecurityScanAction, SecurityScanInput, ToolLookbackArg, ToolValidationEvidenceArg,
};
use crate::{
    cloud::{CloudSecurityClient, DEFAULT_CLOUD_SECRET_HANDLE},
    coordinator::{MAX_KNOWLEDGE_BASE_FILE_BYTES, SecurityCoordinator, SecurityCoordinatorConfig},
    error::SecurityError,
    store::WriteByteMeter,
    types::{DEFAULT_MAX_SARIF_JSON_BYTES, SECURITY_SCAN_TOOL_ID, WORKSPACE_ROOT_HANDLE},
};

/// Default `max_write_bytes` declared and enforced for workspace SQLite store mutating actions
/// (`16 MiB`, metered byte-for-byte against actual lockfile and serialized SQLite database writes
/// before any byte hits disk).
pub const DEFAULT_MAX_WRITE_BYTES: u64 = 16 * 1024 * 1024;

/// Configuration for [`SecurityScanTool`].
#[derive(Clone)]
pub struct SecurityScanToolConfig {
    /// Coordinator settings (workspace root, optional db path, scanner, scrubber, clock).
    pub coordinator: SecurityCoordinatorConfig,
    /// Optional DNS-pinned [`CloudSecurityClient`] enabling `cloud_*` actions.
    pub cloud_client: Option<Arc<CloudSecurityClient>>,
    /// Workspace root resource handle required on `FsRead`/`FsWrite` grants.
    pub workspace_root_handle: String,
}

impl fmt::Debug for SecurityScanToolConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityScanToolConfig")
            .field("coordinator", &self.coordinator)
            .field("cloud_enabled", &self.cloud_client.is_some())
            .field("workspace_root_handle", &self.workspace_root_handle)
            .finish()
    }
}

impl SecurityScanToolConfig {
    /// Construct a default configuration anchored at `workspace_root`.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            coordinator: SecurityCoordinatorConfig::new(workspace_root),
            cloud_client: None,
            workspace_root_handle: WORKSPACE_ROOT_HANDLE.to_owned(),
        }
    }

    /// Override the SQLite store file path inside the workspace.
    pub fn with_db_path(mut self, db_path: impl Into<PathBuf>) -> Self {
        self.coordinator.db_path = Some(db_path.into());
        self
    }

    /// Attach a DNS-pinned [`CloudSecurityClient`] for `cloud_*` actions.
    pub fn with_cloud_client(mut self, client: Arc<CloudSecurityClient>) -> Self {
        self.cloud_client = Some(client);
        self
    }
}

/// Slot 3 Security Scan tool implementing [`oms_sdk::Tool`].
pub struct SecurityScanTool {
    coordinator: Arc<SecurityCoordinator>,
    cloud_client: Option<Arc<CloudSecurityClient>>,
    workspace_root_handle: String,
}

impl fmt::Debug for SecurityScanTool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityScanTool")
            .field("workspace_root_handle", &self.workspace_root_handle)
            .field("cloud_enabled", &self.cloud_client.is_some())
            .finish_non_exhaustive()
    }
}

impl SecurityScanTool {
    /// Construct a [`SecurityScanTool`] with lazy SQLite store initialization.
    pub fn new(config: SecurityScanToolConfig) -> Self {
        Self {
            coordinator: Arc::new(SecurityCoordinator::new_lazy(config.coordinator)),
            cloud_client: config.cloud_client,
            workspace_root_handle: config.workspace_root_handle,
        }
    }

    /// Construct a [`SecurityScanTool`] wrapping an existing [`SecurityCoordinator`].
    pub fn with_coordinator(
        coordinator: Arc<SecurityCoordinator>,
        cloud_client: Option<Arc<CloudSecurityClient>>,
    ) -> Self {
        Self {
            coordinator,
            cloud_client,
            workspace_root_handle: WORKSPACE_ROOT_HANDLE.to_owned(),
        }
    }

    /// Borrow the underlying [`SecurityCoordinator`].
    pub fn coordinator(&self) -> &Arc<SecurityCoordinator> {
        &self.coordinator
    }

    pub(super) fn cloud_origin(&self) -> String {
        self.cloud_client
            .as_ref()
            .map_or_else(default_cloud_origin, |client| client.origin().to_owned())
    }

    fn cloud_protocol(&self) -> NetworkProtocol {
        if self.cloud_origin().starts_with("http://") {
            NetworkProtocol::Http
        } else {
            NetworkProtocol::Https
        }
    }

    pub(super) fn cloud_secret_handle(&self) -> Option<SecretHandleId> {
        self.cloud_client
            .as_ref()
            .map(|client| client.secret_handle().clone())
            .or_else(|| SecretHandleId::new(DEFAULT_CLOUD_SECRET_HANDLE).ok())
    }

    pub(super) fn required_read_bytes_for(
        &self,
        action: SecurityScanAction,
        has_knowledge_bases: bool,
    ) -> u64 {
        let scan_file_bytes = self
            .coordinator
            .config()
            .scan_limits
            .clamped()
            .max_file_bytes;
        match action {
            SecurityScanAction::Preflight | SecurityScanAction::Start => {
                if has_knowledge_bases {
                    scan_file_bytes.max(MAX_KNOWLEDGE_BASE_FILE_BYTES)
                } else {
                    scan_file_bytes
                }
            }
            _ => 1,
        }
    }

    /// Exact `FsWrite.max_write_bytes` budget required for `action`, or `None` for read-only
    /// actions. Used identically by both `invocation_capabilities` and `verify_grants` so narrow
    /// write grants always fail closed.
    pub(super) const fn required_write_bytes_for(
        action: SecurityScanAction,
        writes_output_file: bool,
    ) -> Option<u64> {
        match action {
            SecurityScanAction::Preflight
            | SecurityScanAction::Start
            | SecurityScanAction::Cancel
            | SecurityScanAction::Validate
            | SecurityScanAction::CloudPull => Some(DEFAULT_MAX_WRITE_BYTES),
            SecurityScanAction::ExportSarif if writes_output_file => {
                Some(DEFAULT_MAX_SARIF_JSON_BYTES as u64)
            }
            _ => None,
        }
    }

    fn required_capabilities_for(
        &self,
        action: SecurityScanAction,
        writes_output_file: bool,
        has_knowledge_bases: bool,
    ) -> Vec<CapabilitySpec> {
        let mut caps = Vec::new();
        let root_handle = ResourceHandleId::new(self.workspace_root_handle.clone()).ok();

        let needs_fs_read_tree = matches!(
            action,
            SecurityScanAction::Preflight | SecurityScanAction::Start
        );
        let needs_fs_read = needs_fs_read_tree
            || matches!(
                action,
                SecurityScanAction::Status
                    | SecurityScanAction::List
                    | SecurityScanAction::Compare
                    | SecurityScanAction::ExportSarif
            );
        let required_write_bytes = Self::required_write_bytes_for(action, writes_output_file);
        let needs_cloud = matches!(
            action,
            SecurityScanAction::CloudScans
                | SecurityScanAction::CloudStart
                | SecurityScanAction::CloudStatus
                | SecurityScanAction::CloudPull
        );

        if let Some(handle) = root_handle {
            if needs_fs_read {
                let req_bytes = self.required_read_bytes_for(action, has_knowledge_bases);
                caps.push(CapabilitySpec::FsRead {
                    root_handle: handle.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: needs_fs_read_tree.then_some(req_bytes),
                        allow_list_dir: needs_fs_read_tree,
                        allow_subdirectories: needs_fs_read_tree,
                        allowed_extensions: Vec::new(),
                    },
                });
            }
            if let Some(write_bytes) = required_write_bytes {
                caps.push(CapabilitySpec::FsWrite {
                    root_handle: handle,
                    subpath: None,
                    max_write_bytes: Some(write_bytes),
                });
            }
        }

        if needs_cloud {
            let origin = self.cloud_origin();
            caps.push(CapabilitySpec::NetworkConnect {
                origin: origin.clone(),
                protocol: self.cloud_protocol(),
                redirect_policy: RedirectPolicy::DenyAll,
            });
            if let Some(secret_handle) = self.cloud_secret_handle() {
                caps.push(CapabilitySpec::SecretUse {
                    secret_handle,
                    destination_origin: origin,
                    operation: action.as_str().to_owned(),
                });
            }
        }

        caps
    }

    fn verify_grants(
        &self,
        action: SecurityScanAction,
        writes_output_file: bool,
        has_knowledge_bases: bool,
        granted: &[CapabilitySpec],
    ) -> Result<(), SdkError> {
        if granted.is_empty() {
            return Err(SdkError::CapabilityDenied(format!(
                "security_scan action `{}` denied fail-closed: empty granted_capabilities",
                action.as_str()
            )));
        }

        let needs_fs_read_tree = matches!(
            action,
            SecurityScanAction::Preflight | SecurityScanAction::Start
        );
        let needs_fs_read = needs_fs_read_tree
            || matches!(
                action,
                SecurityScanAction::Status
                    | SecurityScanAction::List
                    | SecurityScanAction::Compare
                    | SecurityScanAction::ExportSarif
            );
        let required_write_bytes = Self::required_write_bytes_for(action, writes_output_file);
        let needs_cloud = matches!(
            action,
            SecurityScanAction::CloudScans
                | SecurityScanAction::CloudStart
                | SecurityScanAction::CloudStatus
                | SecurityScanAction::CloudPull
        );

        let required_read_bytes = self.required_read_bytes_for(action, has_knowledge_bases);
        if needs_fs_read
            && !has_fs_read_grant(
                granted,
                &self.workspace_root_handle,
                needs_fs_read_tree,
                required_read_bytes,
            )
        {
            return Err(SdkError::CapabilityDenied(format!(
                "security_scan action `{}` requires FsRead grant on `{}` (max_read_bytes >= {required_read_bytes}){}",
                action.as_str(),
                self.workspace_root_handle,
                if needs_fs_read_tree {
                    " with allow_list_dir and allow_subdirectories"
                } else {
                    ""
                }
            )));
        }

        if let Some(write_bytes) = required_write_bytes {
            if !has_fs_write_grant(granted, &self.workspace_root_handle, write_bytes) {
                return Err(SdkError::CapabilityDenied(format!(
                    "security_scan action `{}` requires FsWrite grant on `{}` (max_write_bytes >= {write_bytes})",
                    action.as_str(),
                    self.workspace_root_handle
                )));
            }
        }

        if needs_cloud {
            let expected_origin = self.cloud_origin();
            let expected_proto = self.cloud_protocol();
            if !has_deny_all_network_grant(granted, &expected_origin, expected_proto) {
                return Err(SdkError::CapabilityDenied(format!(
                    "security_scan action `{}` requires NetworkConnect grant for `{expected_origin}` with RedirectPolicy::DenyAll",
                    action.as_str()
                )));
            }
            let Some(expected_secret) = self.cloud_secret_handle() else {
                return Err(SdkError::CapabilityDenied(
                    "cloud secret handle is not configured".to_owned(),
                ));
            };
            if !has_secret_use_grant(granted, &expected_secret, &expected_origin, action.as_str()) {
                return Err(SdkError::CapabilityDenied(format!(
                    "security_scan action `{}` requires SecretUse grant for `{expected_secret}` targeting `{expected_origin}` with operation `{}`",
                    action.as_str(),
                    action.as_str()
                )));
            }
        }

        Ok(())
    }

    pub(super) fn require_cloud_client(&self) -> Result<&Arc<CloudSecurityClient>, SecurityError> {
        self.cloud_client.as_ref().ok_or_else(|| {
            SecurityError::CapabilityDenied(
                "cloud security actions require a configured pinning-capable CloudSecurityClient"
                    .to_owned(),
            )
        })
    }
}

#[async_trait]
impl Tool for SecurityScanTool {
    fn descriptor(&self) -> ToolDescriptor {
        let mut required_capabilities = Vec::new();
        if let Ok(root_handle) = ResourceHandleId::new(self.workspace_root_handle.clone()) {
            required_capabilities.push(CapabilitySpec::FsRead {
                root_handle: root_handle.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes: None,
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            });
            required_capabilities.push(CapabilitySpec::FsWrite {
                root_handle,
                subpath: None,
                max_write_bytes: Some(DEFAULT_MAX_WRITE_BYTES),
            });
        }

        ToolDescriptor {
            tool_id: SECURITY_SCAN_TOOL_ID.to_owned(),
            description: "Run workspace-confined security scans, persist and validate findings in a handle-confined SQLite store, compare scan lineage, export redacted SARIF 2.1.0, and perform brokered DNS-pinned Codex Security cloud operations."
                .to_owned(),
            input_schema_json: security_scan_input_schema(),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities,
        }
    }

    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let parsed: SecurityScanInput =
            serde_json::from_value(arguments.clone()).map_err(|err| {
                SdkError::InvalidArgument(format!("invalid security_scan arguments: {err}"))
            })?;
        let writes_output = parsed
            .output_path
            .as_deref()
            .is_some_and(|val| !val.trim().is_empty());
        let has_kbs = parsed
            .knowledge_base_paths
            .as_ref()
            .is_some_and(|paths| !paths.is_empty());
        Ok(self.required_capabilities_for(parsed.action, writes_output, has_kbs))
    }

    fn invocation_footprint(&self, arguments: &serde_json::Value) -> Option<ConflictFootprint> {
        let parsed: SecurityScanInput = serde_json::from_value(arguments.clone()).ok()?;
        let root_handle = ResourceHandleId::new(self.workspace_root_handle.clone()).ok()?;
        let writes_output = parsed
            .output_path
            .as_deref()
            .is_some_and(|val| !val.trim().is_empty());
        let mutating = Self::required_write_bytes_for(parsed.action, writes_output).is_some();

        if mutating {
            Some(ConflictFootprint {
                read_resources: vec![root_handle.clone()],
                write_resources: vec![root_handle],
                exclusive_lock_keys: vec!["oms-tool-security:store".to_owned()],
            })
        } else {
            Some(ConflictFootprint {
                read_resources: vec![root_handle],
                write_resources: Vec::new(),
                exclusive_lock_keys: Vec::new(),
            })
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if invocation.granted_capabilities.is_empty() {
            return Err(SdkError::CapabilityDenied(
                "security_scan denied fail-closed: granted_capabilities is empty".to_owned(),
            ));
        }

        let input: SecurityScanInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|err| {
                SdkError::InvalidArgument(format!("invalid security_scan arguments: {err}"))
            })?;
        let writes_output = input
            .output_path
            .as_deref()
            .is_some_and(|val| !val.trim().is_empty());
        let has_kbs = input
            .knowledge_base_paths
            .as_ref()
            .is_some_and(|paths| !paths.is_empty());
        self.verify_grants(
            input.action,
            writes_output,
            has_kbs,
            &invocation.granted_capabilities,
        )?;

        let write_meter = match granted_fs_write_limit(
            &invocation.granted_capabilities,
            &self.workspace_root_handle,
        ) {
            GrantedWriteBudget::Denied => None,
            GrantedWriteBudget::Unbounded => {
                Some(Arc::new(WriteByteMeter::for_fs_write_grant(None)))
            }
            GrantedWriteBudget::Bounded(limit) => {
                Some(Arc::new(WriteByteMeter::for_fs_write_grant(Some(limit))))
            }
        };

        let (text, details) = self
            .dispatch(input, &invocation, &ctx, write_meter)
            .await
            .map_err(SdkError::from)?;

        let scrubber = &self.coordinator.config().scrubber;
        let sanitized_text = oms_sdk::sanitize_terminal_text(&text);
        let scrubbed_text = scrubber
            .scrub_text(&sanitized_text)
            .map_err(SdkError::from)?;
        let scrubbed_details = scrubber
            .scrub_and_sanitize_json_value(&details)
            .map_err(SdkError::from)?;
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: oms_sdk::sanitize_terminal_text(&scrubbed_text),
            }],
            details_json: scrubbed_details,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
