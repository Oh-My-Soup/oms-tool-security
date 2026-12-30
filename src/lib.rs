//! `oms-tool-security` — Automated security review, vulnerability finding store, SARIF 2.1.0
//! codec, and brokered Codex Security cloud client for OMS (`RFC-0001 §4.2–§4.4`, `R13`, `R19`,
//! `B5`).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` across library and binary targets (`CS-15`, `CS-64`); the
//!   descriptor-relative OS FFI lives in the reviewed `oms-platform-private-dir` platform TCB.
//! - **Fail-closed capability enforcement (`CS-34`, `R13`)**: every [`SecurityScanTool`] action
//!   rejects empty or insufficient `granted_capabilities` with [`oms_sdk::SdkError::CapabilityDenied`].
//! - **Handle-confined SQLite persistence (`CS-48`, `CS-49`)**: [`FindingStore`] executes SQLite
//!   strictly in memory and persists complete serialized database images atomically through a
//!   pinned [`oms_platform_fs_safe::ConfinedRoot`] directory handle (zero ambient SQLite opens or
//!   `-wal`/`-shm` sidecars, macOS `/var -> /private/var` safe, Unix `0o600` private-seed
//!   preservation, cross-handle ancestor verification, and exact pre-write byte metering).
//! - **Mandatory `oms-redaction-kernel` scrubbing (`CS-55`)**: every SARIF 2.1.0 export and
//!   outbound cloud payload passes through [`SecretScrubber`] backed by the Verus-verified
//!   `oms-redaction-kernel`.
//! - **Pinned brokered HTTP (`R19`, `B5`)**: [`CloudSecurityClient`] resolves DNS once, rejects
//!   private/loopback/link-local/metadata/IPv4-mapped SSRF addresses, dispatches strictly through
//!   [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] with
//!   [`oms_contracts::RedirectPolicy::DenyAll`], and fails closed when pinning is unavailable.

#![forbid(unsafe_code)]

pub mod cloud;
pub mod comparison;
pub mod coordinator;
pub mod error;
pub mod redaction;
pub mod sarif;
pub mod store;
pub mod tool;
pub mod types;

use std::sync::Arc;

pub use cloud::{
    CloudClientConfig, CloudDnsResolver, CloudFencingEpochs, CloudLookback, CloudScanConfiguration,
    CloudScanConfigurationPage, CloudScanStats, CloudSecurityClient, CloudSeverityCounts,
    DEFAULT_CLOUD_BASE_URL, DEFAULT_CLOUD_DNS_TIMEOUT, DEFAULT_CLOUD_SECRET_HANDLE,
    DEFAULT_CLOUD_TIMEOUT_MS, DEFAULT_MAX_CLOUD_PAGES, DEFAULT_MAX_CLOUD_RESPONSE_BYTES,
    HARD_MAX_CLOUD_DNS_TIMEOUT, HARD_MAX_CLOUD_PAGES, HARD_MAX_CLOUD_RESPONSE_BYTES,
    HARD_MAX_CLOUD_TIMEOUT_MS, MAX_CLOUD_RESOLVED_ADDRS, MAX_CLOUD_URL_BYTES,
    StartCloudScanRequest, StaticCloudDnsResolver, TokioCloudDnsResolver,
};
pub use comparison::{
    DifferentialFindingSummary, DifferentialMatch, DifferentialReport, DifferentialScanSummary,
    FindingComparison, FindingComparisonReport, FindingMatch, FindingMatchBasis,
    FindingMatchStatus, PrimaryLocationSummary,
};
pub use coordinator::{
    ConfinedStaticScanRunner, MAX_ACTIVE_OPERATIONS, MAX_KNOWLEDGE_BASE_FILE_BYTES,
    SecurityCoordinator, SecurityCoordinatorConfig, SecurityPreflightRequest, SecurityScanRunner,
    SecurityStartRequest, StaticScanLimits, StaticScanOutput, ValidationEvidenceInput,
};
pub use error::SecurityError;
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use redaction::{
    MAX_REGISTERED_SECRETS, MAX_SECRET_PATTERN_BYTES, REDACTED_MARKER, SecretScrubber,
    is_private_metadata_key,
};
pub use sarif::{
    MAX_SARIF_RUNS, SARIF_2_1_SCHEMA_URI, SARIF_2_1_VERSION, SarifCodec, SarifExportOptions,
    SarifImportOptions, SarifLimits,
};
pub use store::{
    DEFAULT_STORE_RELATIVE_PATH, FindingFilter, FindingStore, MAX_STORE_WRITE_BYTES, WriteByteMeter,
};
pub use tool::{
    DEFAULT_MAX_WRITE_BYTES, SecurityScanAction, SecurityScanInput, SecurityScanTool,
    SecurityScanToolConfig, ToolLookbackArg, ToolValidationEvidenceArg,
};
pub use types::{
    DEFAULT_LIST_LIMIT, DEFAULT_MAX_FINDINGS_PER_SCAN, DEFAULT_MAX_SARIF_JSON_BYTES,
    DEFAULT_MAX_SCAN_FILE_BYTES, DEFAULT_MAX_SCAN_FILES, FindingFingerprintInput,
    HARD_MAX_FINDINGS_PER_SCAN, HARD_MAX_LIST_LIMIT, HARD_MAX_SARIF_JSON_BYTES,
    HARD_MAX_SCAN_FILE_BYTES, HARD_MAX_SCAN_FILES, MAX_EVIDENCE_PER_FINDING,
    MAX_LOCATIONS_PER_OCCURRENCE, SECURITY_SCAN_TOOL_ID, SECURITY_WORKFLOW_VERSION,
    SecurityConfidence, SecurityConfidenceLevel, SecurityCoverage, SecurityCoverageCompleteness,
    SecurityCoverageDeferred, SecurityCoverageExclusion, SecurityCoverageSurface,
    SecurityDisposition, SecurityDispositionStatus, SecurityEvidence, SecurityEvidenceKind,
    SecurityFinding, SecurityKnowledgeBaseRef, SecurityLocation, SecurityModelRef,
    SecurityOccurrence, SecurityOperationSnapshot, SecurityOperationState, SecurityProducer,
    SecurityProducerKind, SecurityProvenance, SecurityScan, SecurityScanBundle,
    SecurityScanMetrics, SecurityScanPlan, SecurityScanStatus, SecurityScanSummary,
    SecuritySeverity, SecuritySeverityLevel, SecurityTarget, SecurityTargetKind,
    SecurityTargetRequest, SecurityTaxonomy, SecurityUpstreamProvenance, SecurityValidation,
    SecurityValidationStatus, WORKSPACE_ROOT_HANDLE, canonical_json_value, canonical_security_json,
    create_evidence_id, create_finding_fingerprint, create_finding_id, create_occurrence_id,
    create_operation_id, create_plan_id, create_scan_id, encode_project_key, format_utc_iso8601,
    repository_relative_path, sha256_hex, validate_prefixed_id,
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-security";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-security`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-security`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`SecurityScanTool`] for `config`.
pub fn build_rpc_server(config: SecurityScanToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(SecurityScanTool::new(config)))
}

/// Serve [`SecurityScanTool`] over confined Protobuf stdio RPC for `connection_epoch`.
pub async fn serve_tool_stdio(
    config: SecurityScanToolConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
