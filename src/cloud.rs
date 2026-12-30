//! Brokered, DNS-pinned [`CloudSecurityClient`] for Codex Security cloud operations (`R19`,
//! `B5`, `CS-34`, `CS-37`, `CS-54`, `CS-55`).
//!
//! # Security Guarantees
//! - Every outbound request resolves DNS **once** through [`CloudDnsResolver`], rejects SSRF
//!   IPv4/IPv6/hostname targets fail-closed, and dispatches **exclusively** through
//!   [`HttpCredentialBroker::execute_http_pinned`] with [`RedirectPolicy::DenyAll`]. If the broker
//!   does not support pinned execution, requests fail closed immediately and NEVER fall back to
//!   unpinned `execute_http`.
//! - Credentials are referenced strictly by opaque [`SecretHandleId`] injected at the broker
//!   boundary; no raw bearer tokens enter tool structs or diagnostic output.
//! - Outbound request bodies and diagnostic error excerpts are scrubbed through
//!   [`SecretScrubber`] (`oms-redaction-kernel`).

pub mod dns;
mod normalize;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::Duration,
};

use oms_contracts::{
    CapabilityEpoch, CredentialScope, HttpBrokerRequest, LeaseEpoch, PolicyEpoch, RedirectPolicy,
    SecretHandleId,
};
use oms_sdk::{Clock, HttpCredentialBroker, SdkError, SystemClock};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use url::Url;

pub use self::dns::{
    CloudDnsResolver, DEFAULT_CLOUD_DNS_TIMEOUT, HARD_MAX_CLOUD_DNS_TIMEOUT,
    MAX_CLOUD_RESOLVED_ADDRS, MAX_CLOUD_URL_BYTES, StaticCloudDnsResolver, TokioCloudDnsResolver,
};
use self::{
    dns::{
        canonical_origin, resolve_cloud_endpoint, validate_cloud_base_url,
        verify_deny_all_redirect_response,
    },
    normalize::{
        CloudAttribution, check_configuration_attribution, json_u64, normalize_cloud_finding,
        normalize_configuration, optional_non_empty_str, render_cloud_report, repository_identity,
        require_non_empty_str, require_object,
    },
};
use crate::{
    error::SecurityError,
    redaction::SecretScrubber,
    store::{FindingStore, WriteByteMeter},
    types::{
        DEFAULT_MAX_FINDINGS_PER_SCAN, SecurityCoverage, SecurityCoverageCompleteness,
        SecurityCoverageDeferred, SecurityProducer, SecurityProducerKind, SecurityProvenance,
        SecurityScan, SecurityScanBundle, SecurityScanStatus, SecurityTarget, SecurityTargetKind,
        SecurityUpstreamProvenance, create_scan_id, encode_project_key, format_utc_iso8601,
        sha256_hex,
    },
};

/// Default Codex Security cloud control-plane base URL.
pub const DEFAULT_CLOUD_BASE_URL: &str = "https://chatgpt.com/backend-api/aardvark";

/// Default opaque [`SecretHandleId`] used for brokered cloud authentication.
pub const DEFAULT_CLOUD_SECRET_HANDLE: &str = "codex-security-cloud-oauth";

/// Default cloud HTTP request timeout (`30s`, `CS-37`).
pub const DEFAULT_CLOUD_TIMEOUT_MS: u64 = 30_000;

/// Hard upper bound on cloud HTTP request timeout (`120s`, `CS-37`).
pub const HARD_MAX_CLOUD_TIMEOUT_MS: u64 = 120_000;

/// Default maximum cloud response payload size (`4 MiB`, `CS-37`).
pub const DEFAULT_MAX_CLOUD_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound on cloud response payload size (`16 MiB`, `CS-37`).
pub const HARD_MAX_CLOUD_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum pagination pages fetched in one listing call (`CS-37`).
pub const DEFAULT_MAX_CLOUD_PAGES: usize = 20;

/// Hard upper bound on pagination pages fetched in one listing call (`CS-37`).
pub const HARD_MAX_CLOUD_PAGES: usize = 100;

const ALL_CLOUD_FINDING_STATUSES: &str =
    "new,triaged,in_progress,fixed,wontfix,duplicate,false_positive";

/// Fencing epochs supplied with brokered HTTP requests (`RFC-0001 §4.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloudFencingEpochs {
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

impl Default for CloudFencingEpochs {
    fn default() -> Self {
        Self {
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }
}

/// Configuration for [`CloudSecurityClient`].
#[derive(Clone)]
pub struct CloudClientConfig {
    /// Cloud control-plane base URL (defaults to [`DEFAULT_CLOUD_BASE_URL`]).
    pub base_url: String,
    /// Opaque credential handle injected by [`HttpCredentialBroker`] (`R19`).
    pub secret_handle: SecretHandleId,
    /// Optional provider/account credential scope bound to the secret handle.
    pub credential_scope: Option<CredentialScope>,
    /// Optional non-secret account header (`ChatGPT-Account-Id`).
    pub account_id: Option<String>,
    /// Optional non-secret owner subject identifier sent on `start_scan`.
    pub owner_id: Option<String>,
    /// Per-request HTTP timeout in milliseconds (clamped to [`HARD_MAX_CLOUD_TIMEOUT_MS`]).
    pub timeout_ms: u64,
    /// Maximum accepted HTTP response body length in bytes (`CS-37`).
    pub max_response_bytes: usize,
    /// Maximum pagination pages per listing operation (`CS-37`).
    pub max_pages: usize,
    /// Maximum findings pulled per `pull_results` invocation (`CS-37`).
    pub max_findings: usize,
    /// DNS resolver used for single-resolve pinning.
    pub dns_resolver: Arc<dyn CloudDnsResolver>,
    /// DNS lookup timeout (clamped to [`HARD_MAX_CLOUD_DNS_TIMEOUT`]).
    pub dns_timeout: Duration,
    /// Pre-egress secret scrubber backed by `oms-redaction-kernel`.
    pub scrubber: SecretScrubber,
    /// Clock used for timestamps on imported bundles.
    pub clock: Arc<dyn Clock>,
    /// Test-only escape hatch allowing `http://127.0.0.1` / `http://localhost` mock servers.
    pub allow_loopback_for_tests: bool,
}

impl fmt::Debug for CloudClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CloudClientConfig")
            .field("base_url", &self.base_url)
            .field("secret_handle", &self.secret_handle)
            .field("credential_scope", &self.credential_scope)
            .field("account_id", &self.account_id)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_pages", &self.max_pages)
            .field("max_findings", &self.max_findings)
            .field("allow_loopback_for_tests", &self.allow_loopback_for_tests)
            .finish_non_exhaustive()
    }
}

impl CloudClientConfig {
    /// Construct a fail-closed default configuration bound to `secret_handle`.
    pub fn new(secret_handle: SecretHandleId) -> Self {
        Self {
            base_url: DEFAULT_CLOUD_BASE_URL.to_owned(),
            secret_handle,
            credential_scope: None,
            account_id: None,
            owner_id: None,
            timeout_ms: DEFAULT_CLOUD_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MAX_CLOUD_RESPONSE_BYTES,
            max_pages: DEFAULT_MAX_CLOUD_PAGES,
            max_findings: DEFAULT_MAX_FINDINGS_PER_SCAN,
            dns_resolver: Arc::new(TokioCloudDnsResolver::default()),
            dns_timeout: DEFAULT_CLOUD_DNS_TIMEOUT,
            scrubber: SecretScrubber::new(),
            clock: Arc::new(SystemClock),
            allow_loopback_for_tests: false,
        }
    }
}

/// Remote cloud scan configuration returned by `cloud_scans` and `cloud_start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudScanConfiguration {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub repository_id: String,
    pub repository_url: String,
    pub environment_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_scans: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_scans: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Single paginated response page of [`CloudScanConfiguration`] items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudScanConfigurationPage {
    pub items: Vec<CloudScanConfiguration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_in_account: Option<u64>,
}

/// Lookback horizon requested when starting a cloud security scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudLookback {
    /// Positive number of lookback days (`>= 1`).
    Days(u32),
    /// Scan entire repository history.
    All,
}

/// Request payload for starting a new Codex Security cloud scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartCloudScanRequest {
    pub repository_id: String,
    pub repository_url: String,
    pub environment_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookback: Option<CloudLookback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer_attack_concerns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer_focus_areas: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer_additional_context: Option<String>,
}

/// Per-severity finding counts reported by cloud scan statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudSeverityCounts {
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub informational: u64,
}

/// Remote cloud scan status and commit progress statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudScanStats {
    pub configuration_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_configuration_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_step: Option<String>,
    pub pending_commits: u64,
    pub finished_commits: u64,
    pub failed_commits: u64,
    pub finding_counts: CloudSeverityCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scanned_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scanned_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

struct CloudJsonResponse {
    value: serde_json::Value,
    body_len: usize,
}

/// DNS-pinned, brokered Codex Security cloud client (`R19`, `B5`).
pub struct CloudSecurityClient {
    broker: Arc<dyn HttpCredentialBroker>,
    base_url: Url,
    origin: String,
    config: CloudClientConfig,
}

impl fmt::Debug for CloudSecurityClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CloudSecurityClient")
            .field("origin", &self.origin)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl CloudSecurityClient {
    /// Construct a validated [`CloudSecurityClient`] backed by a pinning-capable
    /// [`HttpCredentialBroker`].
    pub fn new(
        broker: Arc<dyn HttpCredentialBroker>,
        config: CloudClientConfig,
    ) -> Result<Self, SecurityError> {
        let base_url = validate_cloud_base_url(&config.base_url, config.allow_loopback_for_tests)?;
        let origin = canonical_origin(&base_url);
        Ok(Self {
            broker,
            base_url,
            origin,
            config,
        })
    }

    /// Canonical `scheme://host[:port]` origin targeted by this client.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Configured opaque [`SecretHandleId`].
    pub fn secret_handle(&self) -> &SecretHandleId {
        &self.config.secret_handle
    }

    /// List one page of cloud scan configurations.
    pub async fn list_configurations(
        &self,
        limit: Option<u32>,
        cursor: Option<&str>,
        epochs: CloudFencingEpochs,
    ) -> Result<CloudScanConfigurationPage, SecurityError> {
        let clamped_limit = limit.unwrap_or(100).clamp(1, 500);
        let mut query = vec![("limit", clamped_limit.to_string())];
        if let Some(cur) = cursor {
            query.push(("cursor", cur.to_owned()));
        }
        let raw = self
            .send_json("GET", "scan_configurations", &query, None, epochs)
            .await?;
        let (items, next_cursor) =
            decode_page_envelope(&raw.value, "scan_configurations response")?;
        let items = items
            .iter()
            .map(normalize_configuration)
            .collect::<Result<Vec<_>, _>>()?;
        let total_in_account = raw
            .value
            .as_object()
            .and_then(|obj| obj.get("total_in_account"))
            .and_then(serde_json::Value::as_u64);
        Ok(CloudScanConfigurationPage {
            items,
            next_cursor,
            total_in_account,
        })
    }

    /// List all cloud scan configurations across bounded pagination pages.
    pub async fn list_all_configurations(
        &self,
        epochs: CloudFencingEpochs,
    ) -> Result<Vec<CloudScanConfiguration>, SecurityError> {
        let max_pages = self.config.max_pages.clamp(1, HARD_MAX_CLOUD_PAGES);
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        for _page_idx in 0..max_pages {
            let page = self
                .list_configurations(Some(500), cursor.as_deref(), epochs)
                .await?;
            all.extend(page.items);
            let Some(next) = page.next_cursor else {
                return Ok(all);
            };
            if !seen_cursors.insert(next.clone()) {
                return Err(SecurityError::CloudApi {
                    status: None,
                    message: "cloud pagination cursor loop detected".to_owned(),
                });
            }
            cursor = Some(next);
        }
        Err(SecurityError::LimitExceeded(format!(
            "cloud configuration listing exceeded maximum {max_pages} pages"
        )))
    }

    /// Look up a single configuration by `id` or `source_id`.
    pub async fn get_configuration(
        &self,
        configuration_id: &str,
        epochs: CloudFencingEpochs,
    ) -> Result<CloudScanConfiguration, SecurityError> {
        let trimmed = configuration_id.trim();
        if trimmed.is_empty() {
            return Err(SecurityError::InvalidArgument(
                "cloud_configuration_id must not be empty".to_owned(),
            ));
        }
        let all = self.list_all_configurations(epochs).await?;
        all.into_iter()
            .find(|cfg| cfg.id == trimmed || cfg.source_id.as_deref() == Some(trimmed))
            .ok_or_else(|| {
                SecurityError::NotFound(format!(
                    "unknown Codex Security cloud configuration `{trimmed}`"
                ))
            })
    }

    /// Start a new remote cloud scan with mandatory pre-egress redaction of request fields.
    pub async fn start_scan(
        &self,
        request: &StartCloudScanRequest,
        epochs: CloudFencingEpochs,
    ) -> Result<CloudScanConfiguration, SecurityError> {
        if request.repository_id.trim().is_empty()
            || request.repository_url.trim().is_empty()
            || request.environment_id.trim().is_empty()
        {
            return Err(SecurityError::InvalidArgument(
                "repository_id, repository_url, and environment_id are required".to_owned(),
            ));
        }
        let lookback_json = match request.lookback {
            None => serde_json::json!(30),
            Some(CloudLookback::All) => serde_json::Value::Null,
            Some(CloudLookback::Days(days)) if days >= 1 => serde_json::json!(days),
            Some(CloudLookback::Days(_)) => {
                return Err(SecurityError::InvalidArgument(
                    "lookback_days must be >= 1 or `all`".to_owned(),
                ));
            }
        };

        let mut scan_input = serde_json::Map::new();
        scan_input.insert(
            "environment_id".to_owned(),
            serde_json::json!(request.environment_id.trim()),
        );
        scan_input.insert("lookback_days".to_owned(), lookback_json);
        scan_input.insert("notification_rules".to_owned(), serde_json::json!([]));
        if let Some(owner_id) = &self.config.owner_id {
            scan_input.insert("owner_id".to_owned(), serde_json::json!(owner_id));
        }
        scan_input.insert(
            "repo_id".to_owned(),
            serde_json::json!(request.repository_id.trim()),
        );
        scan_input.insert(
            "repo_url".to_owned(),
            serde_json::json!(request.repository_url.trim()),
        );
        scan_input.insert("share_targets".to_owned(), serde_json::json!([]));
        scan_input.insert("state".to_owned(), serde_json::json!("enabled"));

        if let Some(concerns) = &request.maintainer_attack_concerns {
            scan_input.insert(
                "maintainer_attack_concerns".to_owned(),
                serde_json::json!(self.config.scrubber.scrub_text(concerns)?),
            );
        }
        if let Some(focus) = &request.maintainer_focus_areas {
            scan_input.insert(
                "maintainer_focus_areas".to_owned(),
                serde_json::json!(self.config.scrubber.scrub_text(focus)?),
            );
        }
        if let Some(ctx) = &request.maintainer_additional_context {
            scan_input.insert(
                "maintainer_additional_context".to_owned(),
                serde_json::json!(self.config.scrubber.scrub_text(ctx)?),
            );
        }

        let body = serde_json::json!({ "scan_input": serde_json::Value::Object(scan_input) });
        let raw = self
            .send_json("POST", "scan_configurations", &[], Some(&body), epochs)
            .await?;
        normalize_configuration(&raw.value)
    }

    /// Retrieve remote commit progress and severity statistics for `configuration_id`.
    pub async fn get_stats(
        &self,
        configuration_id: &str,
        epochs: CloudFencingEpochs,
    ) -> Result<CloudScanStats, SecurityError> {
        let trimmed = configuration_id.trim();
        if trimmed.is_empty() {
            return Err(SecurityError::InvalidArgument(
                "cloud_configuration_id must not be empty".to_owned(),
            ));
        }
        let encoded_id = encode_path_segment(trimmed)?;
        let path = format!("scan_configurations/{encoded_id}/stats");
        let raw = self.send_json("GET", &path, &[], None, epochs).await?;
        let obj = require_object(&raw.value, "cloud scan stats")?;
        let source_configuration_id =
            optional_non_empty_str(obj.get("config_id")).filter(|val| val != trimmed);

        Ok(CloudScanStats {
            configuration_id: trimmed.to_owned(),
            source_configuration_id,
            current_step: optional_non_empty_str(obj.get("current_step")),
            pending_commits: json_u64(obj.get("pending_commits")),
            finished_commits: json_u64(obj.get("finished_commits")),
            failed_commits: json_u64(obj.get("failed_commits")),
            finding_counts: CloudSeverityCounts {
                critical: json_u64(obj.get("critical_findings")),
                high: json_u64(obj.get("high_findings")),
                medium: json_u64(obj.get("medium_findings")),
                low: json_u64(obj.get("low_findings")),
                informational: json_u64(obj.get("informational_findings")),
            },
            last_scanned_commit: optional_non_empty_str(obj.get("last_scanned_commit_hash")),
            last_scanned_at: optional_non_empty_str(obj.get("last_scanned_commit_dt")),
            updated_at: optional_non_empty_str(obj.get("updated_at")),
        })
    }

    /// Pull cloud findings for `configuration_id`, normalize into a canonical
    /// [`SecurityScanBundle`], verify repository identity when `expected_repo_url` is supplied,
    /// scrub sensitive text, and persist atomically into `store`.
    pub async fn pull_results(
        &self,
        configuration_id: &str,
        repository_root: &str,
        expected_repo_url: Option<&str>,
        store: &FindingStore,
        epochs: CloudFencingEpochs,
    ) -> Result<SecurityScanBundle, SecurityError> {
        self.pull_results_metered(
            configuration_id,
            repository_root,
            expected_repo_url,
            store,
            epochs,
            None,
        )
        .await
    }

    /// Pull, scrub, and persist cloud findings while metering exact serialized SQLite bytes
    /// against `meter` before writing to disk.
    pub(crate) async fn pull_results_metered(
        &self,
        configuration_id: &str,
        repository_root: &str,
        expected_repo_url: Option<&str>,
        store: &FindingStore,
        epochs: CloudFencingEpochs,
        meter: Option<&WriteByteMeter>,
    ) -> Result<SecurityScanBundle, SecurityError> {
        let imported_at = format_utc_iso8601(self.config.clock.now_unix_ms());
        let configuration = self.get_configuration(configuration_id, epochs).await?;
        if let Some(expected_url) = expected_repo_url {
            if repository_identity(expected_url)
                != repository_identity(&configuration.repository_url)
            {
                return Err(SecurityError::InvalidArgument(
                    "cloud scan configuration repository URL does not match local project origin"
                        .to_owned(),
                ));
            }
        }
        let stats = self.get_stats(&configuration.id, epochs).await?;
        let details = self.list_finding_details(&configuration, epochs).await?;

        let scan_seed = format!(
            "cloud:{}:{}:{}",
            configuration.id,
            stats.last_scanned_commit.as_deref().unwrap_or("head"),
            self.config.clock.now_unix_ms()
        );
        let scan_id = create_scan_id(&scan_seed);

        let mut findings = Vec::with_capacity(details.len());
        let mut seen_ids = BTreeSet::new();
        for detail in &details {
            let finding = normalize_cloud_finding(detail, &scan_id, &configuration, &imported_at)?;
            if seen_ids.insert(finding.id.clone()) {
                findings.push(finding);
            }
        }

        let producer = SecurityProducer {
            kind: SecurityProducerKind::CodexSecurityCloud,
            name: "Codex Security cloud".to_owned(),
            version: None,
            vendor: Some("OpenAI".to_owned()),
            revision: None,
        };
        let mut source_ids = BTreeMap::new();
        source_ids.insert("cloudConfigurationId".to_owned(), configuration.id.clone());
        if let Some(src) = &configuration.source_id {
            source_ids.insert("cloudSourceConfigurationId".to_owned(), src.clone());
        }
        let mut metadata = BTreeMap::new();
        if let Some(step) = stats
            .current_step
            .as_deref()
            .or(configuration.current_step.as_deref())
        {
            metadata.insert(
                "cloudCurrentStep".to_owned(),
                serde_json::Value::String(step.to_owned()),
            );
        }

        let revision = stats.last_scanned_commit.clone();
        let digest_input = format!(
            "{}\0{}",
            configuration.repository_url,
            revision.as_deref().unwrap_or("unknown")
        );
        let report = render_cloud_report(&configuration, &stats, &findings);
        let finding_ids: Vec<String> = findings.iter().map(|item| item.id.clone()).collect();

        let bundle = SecurityScanBundle {
            scan: SecurityScan {
                id: scan_id,
                project_key: encode_project_key(repository_root),
                status: SecurityScanStatus::Completed,
                created_at: imported_at.clone(),
                started_at: configuration.created_at.clone(),
                completed_at: Some(imported_at.clone()),
                plan_id: None,
                target: SecurityTarget {
                    kind: SecurityTargetKind::Imported,
                    repository_root: repository_root.to_owned(),
                    display_name: configuration.repository_url.clone(),
                    revision: revision.clone(),
                    base_revision: None,
                    head_revision: None,
                    include_paths: Vec::new(),
                    exclude_paths: Vec::new(),
                    tree_digest: format!(
                        "oms-security-cloud/v1:sha256:{}",
                        sha256_hex(digest_input.as_bytes())
                    ),
                },
                producer: producer.clone(),
                provenance: SecurityProvenance {
                    producer,
                    created_at: configuration
                        .created_at
                        .clone()
                        .unwrap_or_else(|| imported_at.clone()),
                    imported_at: Some(imported_at),
                    source_ids,
                    vendor_fingerprints: BTreeMap::new(),
                    upstream: Some(SecurityUpstreamProvenance {
                        repository: Some(configuration.repository_url.clone()),
                        revision,
                        package_version: None,
                    }),
                    metadata,
                },
                finding_ids,
                coverage: SecurityCoverage {
                    mode: "imported".to_owned(),
                    completeness: SecurityCoverageCompleteness::Unknown,
                    inventory_strategy: "imported".to_owned(),
                    include_paths: Vec::new(),
                    exclude_paths: Vec::new(),
                    surfaces: Vec::new(),
                    explicit_exclusions: Vec::new(),
                    deferred: vec![SecurityCoverageDeferred {
                        id: "cloud-coverage".to_owned(),
                        reason: "Cloud coverage receipts are not exposed by the findings API"
                            .to_owned(),
                        paths: Vec::new(),
                    }],
                },
                error: None,
                metrics: None,
            },
            findings,
            report: Some(report),
        };

        let scrubbed = self.config.scrubber.scrub_bundle(&bundle)?;
        store.put_bundle_metered(&scrubbed, meter)?;
        Ok(scrubbed)
    }

    async fn list_finding_details(
        &self,
        configuration: &CloudScanConfiguration,
        epochs: CloudFencingEpochs,
    ) -> Result<Vec<serde_json::Value>, SecurityError> {
        let max_pages = self.config.max_pages.clamp(1, HARD_MAX_CLOUD_PAGES);
        let max_findings = self
            .config
            .max_findings
            .clamp(1, DEFAULT_MAX_FINDINGS_PER_SCAN);
        let mut summaries = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut retained_detail_bytes = 0usize;

        for _page_idx in 0..max_pages {
            let mut query = vec![
                ("repo", configuration.repository_url.clone()),
                ("limit", "500".to_owned()),
                ("status", ALL_CLOUD_FINDING_STATUSES.to_owned()),
            ];
            if let Some(cur) = &cursor {
                query.push(("cursor", cur.clone()));
            }
            let page = self
                .send_json("GET", "scan-findings", &query, None, epochs)
                .await?;
            let (items, next_cursor) = decode_page_envelope(&page.value, "scan-findings page")?;
            for item in items {
                if summaries.len() >= max_findings {
                    return Err(SecurityError::LimitExceeded(format!(
                        "cloud findings count exceeds maximum {max_findings}"
                    )));
                }
                summaries.push(item.clone());
            }
            let Some(next) = next_cursor else {
                cursor = None;
                break;
            };
            if !seen_cursors.insert(next.clone()) {
                return Err(SecurityError::CloudApi {
                    status: None,
                    message: "cloud finding pagination cursor loop detected".to_owned(),
                });
            }
            cursor = Some(next);
        }

        if cursor.is_some() {
            return Err(SecurityError::LimitExceeded(format!(
                "cloud finding listing exceeded maximum {max_pages} pages"
            )));
        }

        let mut details = Vec::new();
        for summary in &summaries {
            match check_configuration_attribution(summary, configuration) {
                CloudAttribution::Matching => {}
                CloudAttribution::OtherConfiguration(_) => continue,
                CloudAttribution::Missing => {
                    return Err(SecurityError::CloudApi {
                        status: None,
                        message:
                            "cloud finding summary missing required configured_scan_id attribution"
                                .to_owned(),
                    });
                }
            }
            let obj = require_object(summary, "cloud finding summary")?;
            let finding_id = require_non_empty_str(
                obj.get("hid").or_else(|| obj.get("id")),
                "cloud finding id",
            )?;
            let encoded_id = encode_path_segment(&finding_id)?;
            let path = format!("scan-findings/{encoded_id}");
            let detail = self.send_json("GET", &path, &[], None, epochs).await?;
            match check_configuration_attribution(&detail.value, configuration) {
                CloudAttribution::Matching => {
                    let max_detail_bytes = self
                        .config
                        .max_response_bytes
                        .clamp(1, HARD_MAX_CLOUD_RESPONSE_BYTES);
                    retained_detail_bytes = checked_detail_budget(
                        retained_detail_bytes,
                        detail.body_len,
                        max_detail_bytes,
                    )?;
                    details.push(detail.value);
                }
                CloudAttribution::Missing => {
                    return Err(SecurityError::CloudApi {
                        status: None,
                        message: format!(
                            "cloud finding `{finding_id}` detail missing required configured_scan_id attribution"
                        ),
                    });
                }
                CloudAttribution::OtherConfiguration(other) => {
                    return Err(SecurityError::CloudApi {
                        status: None,
                        message: format!(
                            "cloud finding `{finding_id}` detail attributed to `{other}`, expected `{}`",
                            configuration.id
                        ),
                    });
                }
            }
        }
        Ok(details)
    }

    async fn send_json(
        &self,
        method: &str,
        relative_path: &str,
        query: &[(&str, String)],
        json_body: Option<&serde_json::Value>,
        epochs: CloudFencingEpochs,
    ) -> Result<CloudJsonResponse, SecurityError> {
        let mut request_url = build_endpoint_url(&self.base_url, relative_path)?;
        if !query.is_empty() {
            let mut pairs = request_url.query_pairs_mut();
            for (key, val) in query {
                pairs.append_pair(key, val);
            }
        }

        let dns_timeout = self
            .config
            .dns_timeout
            .clamp(Duration::from_millis(100), HARD_MAX_CLOUD_DNS_TIMEOUT);
        let pinned = resolve_cloud_endpoint(
            &request_url,
            self.config.allow_loopback_for_tests,
            self.config.dns_resolver.as_ref(),
            dns_timeout,
        )
        .await?;

        let mut headers = BTreeMap::new();
        headers.insert("accept".to_owned(), "application/json".to_owned());
        if let Some(account_id) = &self.config.account_id {
            if !account_id.trim().is_empty() {
                headers.insert(
                    "chatgpt-account-id".to_owned(),
                    account_id.trim().to_owned(),
                );
            }
        }

        let body_bytes = match json_body {
            Some(payload) => {
                headers.insert("content-type".to_owned(), "application/json".to_owned());
                let raw_bytes = serde_json::to_vec(payload).map_err(|err| {
                    SecurityError::InvalidArgument(format!("failed serializing cloud body: {err}"))
                })?;
                // Mandatory pre-egress redaction through `oms-redaction-kernel` (`CS-55`).
                self.config.scrubber.scrub_bytes(&raw_bytes)?
            }
            None => Vec::new(),
        };

        let timeout_ms = if self.config.timeout_ms == 0 {
            DEFAULT_CLOUD_TIMEOUT_MS
        } else {
            self.config.timeout_ms.min(HARD_MAX_CLOUD_TIMEOUT_MS)
        };

        let broker_request = HttpBrokerRequest {
            method: method.to_owned(),
            url: pinned.url.to_string(),
            headers,
            body: body_bytes,
            secret_handle: Some(self.config.secret_handle.clone()),
            credential_header: Some("authorization".to_owned()),
            credential_prefix: Some("Bearer ".to_owned()),
            credential_scope: self.config.credential_scope.clone(),
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms,
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        };

        // Dispatch STRICTLY via `execute_http_pinned`; never fall back to unpinned `execute_http`.
        let response = self
            .broker
            .execute_http_pinned(broker_request, &pinned.pinned_addrs)
            .await
            .map_err(|sdk_err| map_broker_error(&sdk_err, &self.config.scrubber))?;

        verify_deny_all_redirect_response(&pinned.url, &response)?;

        let max_bytes = self
            .config
            .max_response_bytes
            .clamp(1, HARD_MAX_CLOUD_RESPONSE_BYTES);
        if response.body.len() > max_bytes {
            return Err(SecurityError::LimitExceeded(format!(
                "cloud response body size {} bytes exceeds maximum {max_bytes} bytes",
                response.body.len()
            )));
        }

        if !(200..300).contains(&response.status) {
            let excerpt = String::from_utf8_lossy(
                response
                    .body
                    .get(..response.body.len().min(512))
                    .unwrap_or(&[]),
            );
            let scrubbed_excerpt = self
                .config
                .scrubber
                .scrub_text(&excerpt)
                .unwrap_or_else(|_| "<redacted>".to_owned());
            return Err(SecurityError::CloudApi {
                status: Some(response.status),
                message: format!(
                    "request to `{}` failed: {}",
                    pinned.url.path(),
                    scrubbed_excerpt.trim()
                ),
            });
        }

        let value =
            serde_json::from_slice(&response.body).map_err(|err| SecurityError::CloudApi {
                status: Some(response.status),
                message: format!("invalid JSON payload from cloud control plane: {err}"),
            })?;
        Ok(CloudJsonResponse {
            value,
            body_len: response.body.len(),
        })
    }
}

fn map_broker_error(err: &SdkError, scrubber: &SecretScrubber) -> SecurityError {
    let raw_msg = err.to_string();
    let safe_msg = scrubber
        .scrub_text(&raw_msg)
        .unwrap_or_else(|_| "brokered HTTP execution denied".to_owned());
    match err {
        SdkError::CapabilityDenied(_) | SdkError::StaleEpoch(_) => {
            SecurityError::TransportSecurity(safe_msg)
        }
        SdkError::TimedOut(_) => SecurityError::TimedOut(safe_msg),
        SdkError::Cancelled(_) => SecurityError::Cancelled(safe_msg),
        SdkError::InvalidArgument(_) => SecurityError::InvalidArgument(safe_msg),
        _ => SecurityError::CloudApi {
            status: None,
            message: safe_msg,
        },
    }
}

fn build_endpoint_url(base_url: &Url, relative_path: &str) -> Result<Url, SecurityError> {
    let base_trimmed = base_url.as_str().trim_end_matches('/');
    let rel_trimmed = relative_path.trim_start_matches('/');
    let joined = format!("{base_trimmed}/{rel_trimmed}");
    Url::parse(&joined).map_err(|err| {
        SecurityError::TransportSecurity(format!("invalid cloud endpoint URL: {err}"))
    })
}

fn decode_page_envelope<'value>(
    value: &'value serde_json::Value,
    context: &str,
) -> Result<(&'value [serde_json::Value], Option<String>), SecurityError> {
    let obj = require_object(value, context)?;
    let items = obj
        .get("items")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| SecurityError::CloudApi {
            status: None,
            message: format!("{context} must contain an array `items` field"),
        })?;
    let next_cursor = match obj.get("next_cursor") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(cursor)) => {
            let trimmed = cursor.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => {
            return Err(SecurityError::CloudApi {
                status: None,
                message: format!(
                    "{context} field `next_cursor` must be absent, null, or a string"
                ),
            });
        }
    };
    Ok((items, next_cursor))
}

fn checked_detail_budget(
    retained_bytes: usize,
    response_bytes: usize,
    maximum_bytes: usize,
) -> Result<usize, SecurityError> {
    let aggregate = retained_bytes
        .checked_add(response_bytes)
        .ok_or_else(|| {
            SecurityError::LimitExceeded(
                "aggregate cloud finding detail byte count overflowed".to_owned(),
            )
        })?;
    if aggregate > maximum_bytes {
        return Err(SecurityError::LimitExceeded(format!(
            "aggregate cloud finding detail size {aggregate} bytes exceeds maximum {maximum_bytes} bytes"
        )));
    }
    Ok(aggregate)
}

/// RFC 3986 unreserved path-segment encoding set (preserves ASCII alphanumerics and `-`, `_`, `~`,
/// matching JavaScript `encodeURIComponent` for identifier segments while encoding `/` and `.`).
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'~');

fn encode_path_segment(segment: &str) -> Result<String, SecurityError> {
    let trimmed = segment.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|byte| byte == 0)
    {
        return Err(SecurityError::InvalidArgument(format!(
            "invalid cloud identifier segment `{segment}`"
        )));
    }
    Ok(utf8_percent_encode(trimmed, PATH_SEGMENT_ENCODE_SET).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_path_segment_encoder_preserves_unreserved_ids_and_rejects_traversal() {
        assert_eq!(
            encode_path_segment("cfg_cloud-1~a").unwrap(),
            "cfg_cloud-1~a"
        );
        assert!(encode_path_segment("").is_err());
        assert!(encode_path_segment(".").is_err());
        assert!(encode_path_segment("..").is_err());
        assert!(encode_path_segment("../admin").is_err());
        assert!(encode_path_segment("a/b").is_err());
        assert!(encode_path_segment("a\\b").is_err());
        assert!(encode_path_segment("bad\0id").is_err());
    }

    #[test]
    fn malformed_configuration_page_envelopes_fail_closed() {
        for malformed in [
            serde_json::json!({}),
            serde_json::json!({ "items": null }),
            serde_json::json!({ "items": {}, "next_cursor": null }),
            serde_json::json!({ "items": [], "next_cursor": 7 }),
        ] {
            assert!(decode_page_envelope(&malformed, "scan_configurations response").is_err());
        }
    }

    #[test]
    fn malformed_finding_page_envelopes_fail_closed() {
        for malformed in [
            serde_json::json!({ "next_cursor": "next" }),
            serde_json::json!({ "items": "not-an-array" }),
            serde_json::json!({ "items": [], "next_cursor": false }),
        ] {
            assert!(decode_page_envelope(&malformed, "scan-findings page").is_err());
        }
    }

    #[test]
    fn aggregate_finding_detail_budget_is_enforced_before_retention() {
        assert_eq!(checked_detail_budget(40, 60, 100).unwrap(), 100);
        assert!(matches!(
            checked_detail_budget(40, 61, 100),
            Err(SecurityError::LimitExceeded(_))
        ));
        assert!(checked_detail_budget(usize::MAX, 1, usize::MAX).is_err());
    }
}
