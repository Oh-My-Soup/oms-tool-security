//! Adversarial security invariant test suite for `oms-tool-security` (`CS-84`, `R13`, `R19`,
//! `B5`, `CS-34`, `CS-37`, `CS-48`, `CS-55`).

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, ConnectionEpoch, ContractSlot, FsConstraints, HttpBrokerRequest,
    HttpBrokerResponse, LogicalCallId, ModuleManifest, ModuleTransport, NetworkProtocol,
    RedirectPolicy, ResourceHandleId, SecretHandleId, SessionId, ToolInvocation, TrustClass,
    TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, FixedClock, HttpCredentialBroker, ProgressReporter,
    RpcToolClient, SdkError, Tool, ToolExecutionContext, default_handshake_info,
};
use oms_tool_security::{
    CloudClientConfig, CloudDnsResolver, CloudFencingEpochs, CloudSecurityClient,
    DEFAULT_MAX_SCAN_FILE_BYTES, FindingStore, MAX_KNOWLEDGE_BASE_FILE_BYTES, MODULE_ID,
    MODULE_VERSION, PUBLISHER_ID, REDACTED_MARKER, SECURITY_SCAN_TOOL_ID, SarifCodec,
    SarifExportOptions, SarifImportOptions, SarifLimits, SecretScrubber, SecurityConfidence,
    SecurityConfidenceLevel, SecurityCoverage, SecurityCoverageCompleteness, SecurityDisposition,
    SecurityDispositionStatus, SecurityError, SecurityEvidence, SecurityEvidenceKind,
    SecurityFinding, SecurityLocation, SecurityOccurrence, SecurityProducer, SecurityProducerKind,
    SecurityProvenance, SecurityScan, SecurityScanBundle, SecurityScanStatus, SecurityScanTool,
    SecurityScanToolConfig, SecuritySeverity, SecuritySeverityLevel, SecurityTarget,
    SecurityTargetKind, SecurityTaxonomy, SecurityValidation, SecurityValidationStatus,
    StartCloudScanRequest, StaticCloudDnsResolver, WORKSPACE_ROOT_HANDLE, build_rpc_server,
    create_evidence_id, create_finding_fingerprint, create_finding_id, create_occurrence_id,
    encode_project_key, handshake_info, module_manifest_toml,
};
use oms_wire::{WireDeadlines, WireLimits};

fn tool_context() -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unit test")),
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn invocation_with_grants(args: serde_json::Value, grants: Vec<CapabilitySpec>) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: SECURITY_SCAN_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: grants,
    }
}

/// Mock broker that implements ONLY `execute_http` and inherits the default fail-closed
/// `execute_http_pinned` (`SdkError::CapabilityDenied`).
struct UnpinnedOnlyBroker {
    unpinned_calls: AtomicUsize,
}

#[async_trait]
impl HttpCredentialBroker for UnpinnedOnlyBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"{"items":[]}"#.to_vec(),
            final_url: "https://chatgpt.com/backend-api/aardvark/scan_configurations".to_owned(),
            redirect_count: 0,
        })
    }
}

#[derive(Debug)]
struct RecordedPinnedCall {
    request: HttpBrokerRequest,
    pinned_addrs: Vec<SocketAddr>,
}

/// Pinning-capable mock broker recording every `execute_http_pinned` invocation and failing if
/// `execute_http` is ever invoked.
struct RecordingPinnedBroker {
    unpinned_calls: AtomicUsize,
    pinned_calls: Mutex<Vec<RecordedPinnedCall>>,
    next_response: Mutex<HttpBrokerResponse>,
}

impl RecordingPinnedBroker {
    fn responding_with(response: HttpBrokerResponse) -> Self {
        Self {
            unpinned_calls: AtomicUsize::new(0),
            pinned_calls: Mutex::new(Vec::new()),
            next_response: Mutex::new(response),
        }
    }

    fn take_pinned_calls(&self) -> Vec<RecordedPinnedCall> {
        self.pinned_calls.lock().unwrap().drain(..).collect()
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingPinnedBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Err(SdkError::CapabilityDenied(
            "unpinned execute_http must never be called by CloudSecurityClient".to_owned(),
        ))
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        if pinned_addrs.is_empty() {
            return Err(SdkError::InvalidArgument(
                "execute_http_pinned requires at least one pinned address".to_owned(),
            ));
        }
        self.pinned_calls.lock().unwrap().push(RecordedPinnedCall {
            request: req,
            pinned_addrs: pinned_addrs.to_vec(),
        });
        Ok(self.next_response.lock().unwrap().clone())
    }
}

/// Stateful DNS resolver simulating a DNS rebinding attack: lookup #1 returns a public IP, lookup
/// #2 returns the cloud metadata IP `169.254.169.254`.
#[derive(Debug)]
struct RebindingDnsResolver {
    lookups: AtomicUsize,
    first_ip: IpAddr,
    second_ip: IpAddr,
}

#[async_trait]
impl CloudDnsResolver for RebindingDnsResolver {
    async fn resolve(&self, _host: &str, port: u16) -> Result<Vec<SocketAddr>, SecurityError> {
        let idx = self.lookups.fetch_add(1, Ordering::SeqCst);
        let ip_addr = if idx == 0 {
            self.first_ip
        } else {
            self.second_ip
        };
        Ok(vec![SocketAddr::new(ip_addr, port)])
    }
}

fn sample_bundle_with_secrets(repo_root: &str) -> SecurityScanBundle {
    let loc = SecurityLocation {
        path: "src/config.rs".to_owned(),
        start_line: 14,
        end_line: Some(14),
        start_column: Some(1),
        end_column: None,
        role: Some("primary".to_owned()),
    };
    let fingerprint = create_finding_fingerprint(oms_tool_security::FindingFingerprintInput {
        rule_id: "oms.sec.hardcoded-secret",
        category: "secrets",
        anchor: None,
        locations: std::slice::from_ref(&loc),
    });
    let ev_id = create_evidence_id(&fingerprint, "Matched secret", 0);
    let finding_id = create_finding_id(&fingerprint);
    let occ_id = create_occurrence_id(&fingerprint, std::slice::from_ref(&loc));
    let producer = SecurityProducer {
        kind: SecurityProducerKind::OmsNative,
        name: "OMS Native Security".to_owned(),
        version: Some("1.0.0".to_owned()),
        vendor: Some("OMS".to_owned()),
        revision: None,
    };

    let mut metadata = BTreeMap::new();
    metadata.insert(
        "accessToken".to_owned(),
        serde_json::json!("should-be-stripped-completely"),
    );
    metadata.insert("email".to_owned(), serde_json::json!("dev@example.com"));
    metadata.insert(
        "safeNote".to_owned(),
        serde_json::json!("public-metadata-entry"),
    );

    let finding = SecurityFinding {
        id: finding_id.clone(),
        scan_id: "secscan_0123456789abcdef01234567".to_owned(),
        fingerprint,
        rule_id: "oms.sec.hardcoded-secret".to_owned(),
        anchor: None,
        title: "Leaked credential CUSTOM_TOP_SECRET_VALUE_999".to_owned(),
        summary: concat!(
            "Found OpenAI key sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv, ",
            "GitHub token ghp_1234567890abcdefghijklmnopqrstuv1234, ",
            "AWS key AKIAIOSFODNN7EXAMPLE, ",
            "URL https://admin:supersecretpass@internal.example/db, ",
            "and literal CUSTOM_TOP_SECRET_VALUE_999"
        )
        .to_owned(),
        severity: SecuritySeverity {
            level: SecuritySeverityLevel::Critical,
            score: Some(9.4),
            scoring_system: Some("CVSS-3.1".to_owned()),
            vector: None,
            rationale: None,
        },
        confidence: SecurityConfidence {
            level: SecurityConfidenceLevel::High,
            rationale: None,
        },
        taxonomy: SecurityTaxonomy {
            category: "secrets".to_owned(),
            cwe: vec!["CWE-798".to_owned()],
            tags: vec!["credentials".to_owned()],
        },
        occurrences: vec![SecurityOccurrence {
            id: occ_id,
            locations: vec![loc.clone()],
            evidence_ids: vec![ev_id.clone()],
        }],
        evidence: vec![SecurityEvidence {
            id: ev_id,
            kind: SecurityEvidenceKind::Code,
            label: "Key block".to_owned(),
            explanation: "Embedded private key material".to_owned(),
            location: Some(loc),
            excerpt: Some(
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecret\n-----END RSA PRIVATE KEY-----"
                    .to_owned(),
            ),
        }],
        remediation: Some("Rotate key and remove CUSTOM_TOP_SECRET_VALUE_999".to_owned()),
        validation: SecurityValidation {
            status: SecurityValidationStatus::Validated,
            summary: Some("Confirmed leak".to_owned()),
            evidence_ids: Vec::new(),
            validated_at: Some("2026-12-26T00:00:00.000Z".to_owned()),
        },
        disposition: SecurityDisposition {
            status: SecurityDispositionStatus::Open,
            rationale: None,
            updated_at: None,
            actor: None,
        },
        provenance: SecurityProvenance {
            producer: producer.clone(),
            created_at: "2026-12-26T00:00:00.000Z".to_owned(),
            imported_at: None,
            source_ids: BTreeMap::new(),
            vendor_fingerprints: BTreeMap::new(),
            upstream: None,
            metadata,
        },
        extensions: BTreeMap::new(),
    };

    SecurityScanBundle {
        scan: SecurityScan {
            id: "secscan_0123456789abcdef01234567".to_owned(),
            project_key: encode_project_key(repo_root),
            status: SecurityScanStatus::Completed,
            created_at: "2026-12-26T00:00:00.000Z".to_owned(),
            started_at: Some("2026-12-26T00:00:00.000Z".to_owned()),
            completed_at: Some("2026-12-26T00:00:01.000Z".to_owned()),
            plan_id: None,
            target: SecurityTarget {
                kind: SecurityTargetKind::Repository,
                repository_root: repo_root.to_owned(),
                display_name: "demo-repo".to_owned(),
                revision: None,
                base_revision: None,
                head_revision: None,
                include_paths: Vec::new(),
                exclude_paths: Vec::new(),
                tree_digest: "oms-security-tree/v1:sha256:00".to_owned(),
            },
            producer: producer.clone(),
            provenance: SecurityProvenance {
                producer,
                created_at: "2026-12-26T00:00:00.000Z".to_owned(),
                imported_at: None,
                source_ids: BTreeMap::new(),
                vendor_fingerprints: BTreeMap::new(),
                upstream: None,
                metadata: BTreeMap::new(),
            },
            finding_ids: vec![finding_id],
            coverage: SecurityCoverage {
                mode: "repository".to_owned(),
                completeness: SecurityCoverageCompleteness::Complete,
                inventory_strategy: "repository".to_owned(),
                include_paths: Vec::new(),
                exclude_paths: Vec::new(),
                surfaces: Vec::new(),
                explicit_exclusions: Vec::new(),
                deferred: Vec::new(),
            },
            error: None,
            metrics: None,
        },
        findings: vec![finding],
        report: None,
    }
}

#[test]
fn embedded_module_manifest_parses_as_confined_native_and_passes_host_compatibility() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml()).unwrap();
    manifest.check_host_compatibility().unwrap();
    assert_eq!(manifest.module_id.as_str(), MODULE_ID);
    assert_eq!(manifest.publisher_id.as_str(), PUBLISHER_ID);
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(
        manifest
            .entrypoint
            .as_ref()
            .map(oms_contracts::RelativeResourcePath::as_str),
        Some("bin/oms-tool-security")
    );

    let caps = &manifest.interfaces[0].capabilities;
    assert!(caps.contains(&CapabilitySpec::NetworkConnect {
        origin: "https://chatgpt.com".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::DenyAll,
    }));

    let limits = WireLimits::default();
    let info = handshake_info(&limits);
    let expected = default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        &limits,
    );
    assert_eq!(info.trust_class, expected.trust_class);
    assert_eq!(info.module_id, MODULE_ID);
}

#[tokio::test]
async fn empty_granted_capabilities_fail_closed_with_capability_denied_for_every_action() {
    let tmp = tempfile::tempdir().unwrap();
    let tool = SecurityScanTool::new(SecurityScanToolConfig::new(tmp.path()));

    let all_action_payloads = [
        serde_json::json!({ "action": "preflight" }),
        serde_json::json!({ "action": "start", "plan_id": "secplan_123456" }),
        serde_json::json!({ "action": "status", "operation_id": "secop_123456" }),
        serde_json::json!({ "action": "cancel", "operation_id": "secop_123456" }),
        serde_json::json!({
            "action": "validate",
            "scan_id": "secscan_123456",
            "finding_id": "secf_123456",
            "validation_status": "validated",
            "validation_summary": "checked"
        }),
        serde_json::json!({ "action": "list" }),
        serde_json::json!({
            "action": "compare",
            "before_scan_id": "secscan_1",
            "after_scan_id": "secscan_2"
        }),
        serde_json::json!({ "action": "export_sarif", "scan_id": "secscan_1" }),
        serde_json::json!({ "action": "cloud_scans" }),
        serde_json::json!({
            "action": "cloud_start",
            "repository_id": "r1",
            "repository_url": "https://github.com/org/repo",
            "environment_id": "env1"
        }),
        serde_json::json!({ "action": "cloud_status", "cloud_configuration_id": "cfg1" }),
        serde_json::json!({ "action": "cloud_pull", "cloud_configuration_id": "cfg1" }),
    ];

    for payload in all_action_payloads {
        let action_label = payload["action"].as_str().unwrap().to_owned();
        let err = tool
            .execute(invocation_with_grants(payload, Vec::new()), tool_context())
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "action `{action_label}` must return CapabilityDenied on empty grants, got {err:?}"
        );
    }
}

#[tokio::test]
async fn insufficient_or_mismatched_capability_grants_fail_closed_with_capability_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let broker = Arc::new(RecordingPinnedBroker::responding_with(HttpBrokerResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: br#"{"items":[]}"#.to_vec(),
        final_url: "https://chatgpt.com/backend-api/aardvark/scan_configurations".to_owned(),
        redirect_count: 0,
    }));
    let secret_handle = SecretHandleId::new("cloud-oauth").unwrap();
    let mut cloud_cfg = CloudClientConfig::new(secret_handle.clone());
    cloud_cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let cloud_client = Arc::new(CloudSecurityClient::new(broker, cloud_cfg).unwrap());
    let tool = SecurityScanTool::new(
        SecurityScanToolConfig::new(tmp.path()).with_cloud_client(cloud_client),
    );

    let root = ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap();
    let shallow_read = vec![CapabilitySpec::FsRead {
        root_handle: root.clone(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: false,
            allow_subdirectories: false,
            allowed_extensions: Vec::new(),
        },
    }];

    // `preflight` requires both tree FsRead and FsWrite.
    let preflight_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                shallow_read.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(preflight_err, SdkError::CapabilityDenied(_)));

    // `export_sarif` with `output_path` requires FsWrite in addition to FsRead.
    let export_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "export_sarif",
                    "scan_id": "secscan_abc",
                    "output_path": "out/results.sarif"
                }),
                shallow_read,
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(export_err, SdkError::CapabilityDenied(_)));

    // `cloud_scans` refuses NetworkConnect with SameOriginOnly instead of DenyAll.
    let non_deny_all_grants = vec![
        CapabilitySpec::NetworkConnect {
            origin: "https://chatgpt.com".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::SameOriginOnly,
        },
        CapabilitySpec::SecretUse {
            secret_handle: secret_handle.clone(),
            destination_origin: "https://chatgpt.com".to_owned(),
            operation: "cloud_scans".to_owned(),
        },
    ];
    let redirect_policy_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "cloud_scans" }),
                non_deny_all_grants,
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(redirect_policy_err, SdkError::CapabilityDenied(_)));

    // `cloud_scans` refuses NetworkConnect(DenyAll) when SecretUse is absent.
    let missing_secret_use = vec![CapabilitySpec::NetworkConnect {
        origin: "https://chatgpt.com".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::DenyAll,
    }];
    let secret_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "cloud_scans" }),
                missing_secret_use,
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(secret_err, SdkError::CapabilityDenied(_)));

    // `cloud_pull` refuses when FsWrite is absent even if network + secret grants are present.
    let cloud_only_grants = vec![
        CapabilitySpec::NetworkConnect {
            origin: "https://chatgpt.com".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::DenyAll,
        },
        CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin: "https://chatgpt.com".to_owned(),
            operation: "cloud_pull".to_owned(),
        },
    ];
    let pull_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "cloud_pull", "cloud_configuration_id": "cfg1" }),
                cloud_only_grants,
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(pull_err, SdkError::CapabilityDenied(_)));

    // `validate` refuses FsRead-only grant without FsWrite.
    let read_only = vec![CapabilitySpec::FsRead {
        root_handle: root,
        subpath: None,
        constraints: FsConstraints::default(),
    }];
    let validate_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "validate",
                    "scan_id": "secscan_1",
                    "finding_id": "secf_1",
                    "validation_status": "validated",
                    "validation_summary": "confirmed"
                }),
                read_only,
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(validate_err, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn cloud_client_fails_closed_when_broker_omits_execute_http_pinned() {
    let broker = Arc::new(UnpinnedOnlyBroker {
        unpinned_calls: AtomicUsize::new(0),
    });
    let mut cfg = CloudClientConfig::new(SecretHandleId::new("cloud-oauth").unwrap());
    cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let client =
        CloudSecurityClient::new(Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>, cfg)
            .unwrap();

    let err = client
        .list_configurations(Some(10), None, CloudFencingEpochs::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, SecurityError::TransportSecurity(_)),
        "expected TransportSecurity fail-closed error when pinning unavailable, got {err:?}"
    );
    assert_eq!(
        broker.unpinned_calls.load(Ordering::SeqCst),
        0,
        "CloudSecurityClient must never fall back to unpinned execute_http"
    );
}

#[tokio::test]
async fn cloud_client_defends_against_dns_rebinding_with_single_resolve_pinning() {
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let metadata_ip = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    let resolver = Arc::new(RebindingDnsResolver {
        lookups: AtomicUsize::new(0),
        first_ip: public_ip,
        second_ip: metadata_ip,
    });
    let broker = Arc::new(RecordingPinnedBroker::responding_with(HttpBrokerResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: br#"{"items":[]}"#.to_vec(),
        final_url: "https://chatgpt.com/backend-api/aardvark/scan_configurations".to_owned(),
        redirect_count: 0,
    }));

    let mut cfg = CloudClientConfig::new(SecretHandleId::new("cloud-oauth").unwrap());
    cfg.dns_resolver = Arc::clone(&resolver) as Arc<dyn CloudDnsResolver>;
    let client =
        CloudSecurityClient::new(Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>, cfg)
            .unwrap();

    // Call #1 resolves ONCE to public_ip and pins it on execute_http_pinned.
    let page = client
        .list_configurations(Some(10), None, CloudFencingEpochs::default())
        .await
        .unwrap();
    assert_eq!(page.items, []);
    assert_eq!(resolver.lookups.load(Ordering::SeqCst), 1);
    assert_eq!(broker.unpinned_calls.load(Ordering::SeqCst), 0);

    let recorded = broker.take_pinned_calls();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].pinned_addrs,
        vec![SocketAddr::new(public_ip, 443)]
    );
    assert_eq!(recorded[0].request.redirect_policy, RedirectPolicy::DenyAll);
    assert_eq!(
        recorded[0]
            .request
            .secret_handle
            .as_ref()
            .map(SecretHandleId::as_str),
        Some("cloud-oauth")
    );
    assert!(!recorded[0].request.headers.contains_key("authorization"));

    // Call #2 receives the rebound metadata IP (169.254.169.254) and fails closed BEFORE broker dispatch.
    let rebind_err = client
        .list_configurations(Some(10), None, CloudFencingEpochs::default())
        .await
        .unwrap_err();
    assert!(
        matches!(rebind_err, SecurityError::TransportSecurity(_)),
        "expected SSRF rejection on DNS rebinding to metadata IP, got {rebind_err:?}"
    );
    assert!(
        broker.take_pinned_calls().is_empty(),
        "rebound request must be blocked before calling broker"
    );
}

#[tokio::test]
async fn cloud_client_rejects_ssrf_urls_private_ips_ipv4_mapped_ipv6_and_redirects() {
    let broker = Arc::new(RecordingPinnedBroker::responding_with(HttpBrokerResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: br#"{"items":[]}"#.to_vec(),
        final_url: "https://chatgpt.com/backend-api/aardvark/scan_configurations".to_owned(),
        redirect_count: 0,
    }));

    // Base URL SSRF & syntax rejections.
    for bad_url in [
        "http://chatgpt.com/backend-api/aardvark",
        "https://localhost/backend-api/aardvark",
        "https://127.0.0.1/backend-api/aardvark",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/api",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://user:pass@chatgpt.com/backend-api/aardvark",
        "https://chatgpt.com/backend-api/../secret",
        "https://[::1]/api",
        "https://[::ffff:127.0.0.1]/api",
        "https://[fd00:ec2::254]/api",
    ] {
        let mut cfg = CloudClientConfig::new(SecretHandleId::new("cloud-oauth").unwrap());
        cfg.base_url = bad_url.to_owned();
        let res =
            CloudSecurityClient::new(Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>, cfg);
        assert!(
            matches!(res, Err(SecurityError::TransportSecurity(_))),
            "bad base URL `{bad_url}` must fail closed"
        );
    }

    // DNS-resolved SSRF IPv4 and IPv6 addresses must all fail closed.
    let forbidden_ips: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("fd00:ec2::254".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("64:ff9b::1".parse().unwrap()),
    ];
    for ip_addr in forbidden_ips {
        let mut cfg = CloudClientConfig::new(SecretHandleId::new("cloud-oauth").unwrap());
        cfg.dns_resolver =
            Arc::new(StaticCloudDnsResolver::new().with_record("chatgpt.com", vec![ip_addr]));
        let client =
            CloudSecurityClient::new(Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>, cfg)
                .unwrap();
        let err = client
            .list_configurations(Some(10), None, CloudFencingEpochs::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, SecurityError::TransportSecurity(_)),
            "resolved SSRF IP `{ip_addr}` must fail closed, got {err:?}"
        );
    }

    // Belt-and-suspenders rejection when broker reports a redirect or cross-origin final_url.
    for bad_response in [
        HttpBrokerResponse {
            status: 302,
            headers: BTreeMap::new(),
            body: Vec::new(),
            final_url: "https://chatgpt.com/backend-api/aardvark/scan_configurations".to_owned(),
            redirect_count: 0,
        },
        HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"{"items":[]}"#.to_vec(),
            final_url: "https://evil.example/steal".to_owned(),
            redirect_count: 1,
        },
    ] {
        let redirect_broker = Arc::new(RecordingPinnedBroker::responding_with(bad_response));
        let mut cfg = CloudClientConfig::new(SecretHandleId::new("cloud-oauth").unwrap());
        cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
            "chatgpt.com",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        ));
        let client = CloudSecurityClient::new(redirect_broker, cfg).unwrap();
        let err = client
            .list_configurations(Some(10), None, CloudFencingEpochs::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, SecurityError::TransportSecurity(_)),
            "redirect response must fail closed under RedirectPolicy::DenyAll, got {err:?}"
        );
    }
}

#[tokio::test]
async fn cloud_client_scrubs_secrets_from_outbound_requests_via_redaction_kernel() {
    let response_json = serde_json::json!({
        "hid": "cfg_redacted_test",
        "scan_input": {
            "repo_id": "repo_1",
            "repo_url": "https://github.com/org/repo",
            "environment_id": "env_1",
            "state": "enabled"
        }
    });
    let broker = Arc::new(RecordingPinnedBroker::responding_with(HttpBrokerResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: serde_json::to_vec(&response_json).unwrap(),
        final_url: "https://chatgpt.com/backend-api/aardvark/scan_configurations".to_owned(),
        redirect_count: 0,
    }));

    let mut cfg = CloudClientConfig::new(SecretHandleId::new("cloud-oauth").unwrap());
    cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    cfg.scrubber = SecretScrubber::new()
        .with_secret("INTERNAL_CUSTOMER_TOKEN_8888")
        .unwrap();
    cfg.clock = Arc::new(FixedClock::new(1_766_700_000_000));

    let client =
        CloudSecurityClient::new(Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>, cfg)
            .unwrap();
    let started = client
        .start_scan(
            &StartCloudScanRequest {
                repository_id: "repo_1".to_owned(),
                repository_url: "https://github.com/org/repo".to_owned(),
                environment_id: "env_1".to_owned(),
                lookback: None,
                maintainer_attack_concerns: Some(
                    "Do not leak sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv".to_owned(),
                ),
                maintainer_focus_areas: Some(
                    "Watch INTERNAL_CUSTOMER_TOKEN_8888 in auth flow".to_owned(),
                ),
                maintainer_additional_context: Some(
                    "Saw ghp_1234567890abcdefghijklmnopqrstuv1234 in old logs".to_owned(),
                ),
            },
            CloudFencingEpochs::default(),
        )
        .await
        .unwrap();
    assert_eq!(started.id, "cfg_redacted_test");

    let recorded = broker.take_pinned_calls();
    assert_eq!(recorded.len(), 1);
    let sent_body = String::from_utf8(recorded[0].request.body.clone()).unwrap();
    assert!(!sent_body.contains("sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv"));
    assert!(!sent_body.contains("INTERNAL_CUSTOMER_TOKEN_8888"));
    assert!(!sent_body.contains("ghp_1234567890abcdefghijklmnopqrstuv1234"));
    assert!(sent_body.contains(REDACTED_MARKER));
}

#[cfg(unix)]
#[test]
fn finding_store_opens_cleanly_through_symlinked_ancestor_simulating_macos_private_var() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let private_var = tmp.path().join("private").join("var").join("folders");
    let real_workspace = private_var.join("workspace");
    std::fs::create_dir_all(&real_workspace).unwrap();

    // Simulate macOS `/var -> /private/var` ancestor symlink above the workspace root.
    let var_symlink = tmp.path().join("var");
    symlink(tmp.path().join("private").join("var"), &var_symlink).unwrap();

    let symlinked_workspace = var_symlink.join("folders").join("workspace");
    let store = FindingStore::open_in_workspace(&symlinked_workspace, None).unwrap();
    assert_eq!(store.journal_mode().unwrap().to_ascii_lowercase(), "memory");
    assert!(store.db_path().exists());
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(
            !std::path::Path::new(&format!("{}{suffix}", store.db_path().display())).exists(),
            "handle-confined in-memory store must not create ambient `{suffix}` sidecars"
        );
    }

    // Standalone open through the simulated `/var -> /private/var` ancestor symlink also succeeds.
    let standalone_path = var_symlink.join("folders").join("standalone.sqlite");
    let standalone = FindingStore::open_at_path(&standalone_path).unwrap();
    assert_eq!(
        standalone.journal_mode().unwrap().to_ascii_lowercase(),
        "memory"
    );
    assert!(standalone.db_path().exists());
}

#[cfg(unix)]
#[test]
fn finding_store_rejects_symlinked_database_sidecars_and_workspace_subdirs_with_nofollow() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws).unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    // 1. Symlinked database file must be rejected without creating the external victim file.
    let victim = outside.join("victim.sqlite");
    let linked_db = ws.join("linked.sqlite");
    symlink(&victim, &linked_db).unwrap();
    let err = FindingStore::open_in_workspace(&ws, Some(&linked_db)).unwrap_err();
    assert!(matches!(err, SecurityError::PathViolation(_)));
    assert!(
        !victim.exists(),
        "SQLITE_OPEN_NOFOLLOW must not create external symlink target"
    );

    // 2. Symlinked `-wal`, `-shm`, or `-journal` sidecar must be rejected fail-closed.
    for suffix in ["-wal", "-shm", "-journal"] {
        let base_db = ws.join(format!(
            "sidecar_test_{}.sqlite",
            suffix.trim_start_matches('-')
        ));
        let sidecar = ws.join(format!(
            "sidecar_test_{}.sqlite{suffix}",
            suffix.trim_start_matches('-')
        ));
        let outside_sidecar = outside.join(format!("evil{suffix}"));
        symlink(&outside_sidecar, &sidecar).unwrap();
        let sidecar_err = FindingStore::open_in_workspace(&ws, Some(&base_db)).unwrap_err();
        assert!(
            matches!(sidecar_err, SecurityError::PathViolation(_)),
            "symlinked `{suffix}` sidecar must be rejected, got {sidecar_err:?}"
        );
    }

    // 3. Symlinked intermediate workspace directory (`.oms` -> outside) must be rejected.
    let ws_subdir_attack = tmp.path().join("workspace_subdir_attack");
    std::fs::create_dir_all(&ws_subdir_attack).unwrap();
    symlink(&outside, ws_subdir_attack.join(".oms")).unwrap();
    let subdir_err = FindingStore::open_in_workspace(&ws_subdir_attack, None).unwrap_err();
    assert!(
        matches!(subdir_err, SecurityError::PathViolation(_)),
        "symlinked intermediate workspace directory must be rejected, got {subdir_err:?}"
    );
}

#[test]
fn finding_store_rejects_database_path_escaping_workspace_boundary() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let abs_escape = outside.join("escape.sqlite");
    let err_abs = FindingStore::open_in_workspace(&ws, Some(&abs_escape)).unwrap_err();
    assert!(matches!(err_abs, SecurityError::PathViolation(_)));

    let rel_escape = std::path::Path::new("../outside/escape.sqlite");
    let err_rel = FindingStore::open_in_workspace(&ws, Some(rel_escape)).unwrap_err();
    assert!(matches!(err_rel, SecurityError::PathViolation(_)));
}

#[test]
fn sarif_export_unconditionally_scrubs_registered_and_detected_secrets_via_redaction_kernel() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().to_string_lossy().into_owned();
    let bundle = sample_bundle_with_secrets(&repo_root);

    let scrubber = SecretScrubber::new()
        .with_secret("CUSTOM_TOP_SECRET_VALUE_999")
        .unwrap();
    let exported =
        SarifCodec::export_sarif_2_1(&bundle, &SarifExportOptions::with_scrubber(scrubber))
            .unwrap();

    for forbidden in [
        "CUSTOM_TOP_SECRET_VALUE_999",
        "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv",
        "ghp_1234567890abcdefghijklmnopqrstuv1234",
        "AKIAIOSFODNN7EXAMPLE",
        "admin:supersecretpass",
        "MIIEowIBAAKCAQEAsecret",
        "should-be-stripped-completely",
        "dev@example.com",
    ] {
        assert!(
            !exported.contains(forbidden),
            "exported SARIF leaked forbidden secret `{forbidden}`"
        );
    }
    assert!(exported.contains(REDACTED_MARKER));

    let parsed: serde_json::Value = serde_json::from_str(&exported).unwrap();
    assert_eq!(parsed["version"], "2.1.0");
    assert_eq!(parsed["runs"][0]["results"].as_array().unwrap().len(), 1);
}

#[test]
fn sarif_import_enforces_byte_and_finding_caps_and_rejects_path_escapes_and_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/app.rs"), "fn main() {}\n").unwrap();

    // 1. Byte cap enforced before parsing.
    let mut tiny_opts = SarifImportOptions::new(&repo);
    tiny_opts.limits = SarifLimits {
        max_json_bytes: 32,
        ..SarifLimits::default()
    };
    let size_err = SarifCodec::import_sarif_2_1(&[b' '; 64], &tiny_opts).unwrap_err();
    assert!(matches!(size_err, SecurityError::LimitExceeded(_)));

    // 2. Finding cap enforced.
    let two_results = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "scanner" } },
            "results": [
                {
                    "ruleId": "r1",
                    "message": { "text": "one" },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/app.rs" }, "region": { "startLine": 1 } } }]
                },
                {
                    "ruleId": "r2",
                    "message": { "text": "two" },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/app.rs" }, "region": { "startLine": 1 } } }]
                }
            ]
        }]
    });
    let mut cap_opts = SarifImportOptions::new(&repo);
    cap_opts.limits = SarifLimits {
        max_findings: 1,
        ..SarifLimits::default()
    };
    let cap_err =
        SarifCodec::import_sarif_2_1(&serde_json::to_vec(&two_results).unwrap(), &cap_opts)
            .unwrap_err();
    assert!(matches!(cap_err, SecurityError::LimitExceeded(_)));

    // 3. Path traversal, absolute path, and remote URL artifacts all fail closed.
    for bad_uri in ["../secret.txt", "/etc/passwd", "https://evil.example/a.rs"] {
        let malicious = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "scanner" } },
                "results": [{
                    "ruleId": "r1",
                    "message": { "text": "escape" },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": bad_uri }, "region": { "startLine": 1 } } }]
                }]
            }]
        });
        let err = SarifCodec::import_sarif_2_1(
            &serde_json::to_vec(&malicious).unwrap(),
            &SarifImportOptions::new(&repo),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                SecurityError::PathViolation(_) | SecurityError::Sarif(_)
            ),
            "malicious SARIF URI `{bad_uri}` must fail closed, got {err:?}"
        );
    }

    // 4. Escaping symlink inside repo must fail closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_file = tmp.path().join("outside_secret.txt");
        std::fs::write(&outside_file, "top-secret").unwrap();
        symlink(&outside_file, repo.join("src/link.rs")).unwrap();

        let symlink_sarif = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "scanner" } },
                "results": [{
                    "ruleId": "r1",
                    "message": { "text": "symlink" },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/link.rs" }, "region": { "startLine": 1 } } }]
                }]
            }]
        });
        let symlink_err = SarifCodec::import_sarif_2_1(
            &serde_json::to_vec(&symlink_sarif).unwrap(),
            &SarifImportOptions::new(&repo),
        )
        .unwrap_err();
        assert!(matches!(symlink_err, SecurityError::PathViolation(_)));
    }
}

#[tokio::test]
async fn rpc_tool_server_advertises_security_scan_and_rejects_ungranted_invocation() {
    let tmp = tempfile::tempdir().unwrap();
    let server = build_rpc_server(SecurityScanToolConfig::new(tmp.path()));

    let (client_to_server_tx, server_rx) = tokio::io::duplex(64 * 1024);
    let (server_to_client_tx, client_rx) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        server
            .serve(server_rx, server_to_client_tx, ConnectionEpoch::new(1))
            .await
    });

    let client = RpcToolClient::connect(
        client_rx,
        client_to_server_tx,
        ConnectionEpoch::new(1),
        default_handshake_info(
            "oms/test-host",
            "0.1.0",
            TrustClass::TrustedStatic,
            &[ContractSlot::Tool],
            &WireLimits::default(),
        ),
        Arc::new(DenyAllHostCapProxy::new("rpc test")),
        WireLimits::default(),
        WireDeadlines::default(),
    )
    .await
    .unwrap();

    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_id, SECURITY_SCAN_TOOL_ID);

    // Invoking over RPC with empty grants must fail closed with CapabilityDenied.
    let rpc_err = client
        .invoke_tool(invocation_with_grants(
            serde_json::json!({ "action": "list" }),
            Vec::new(),
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(rpc_err, SdkError::CapabilityDenied(_)),
        "RPC invocation with empty grants must fail closed with CapabilityDenied, got {rpc_err:?}"
    );

    drop(client);
    drop(server_task.await);
}

#[test]
fn sarif_import_scrubs_secrets_and_sanitizes_terminal_escape_sequences() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/app.rs"), "fn main() {}\n").unwrap();

    let untrusted_sarif = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "EvilScanner \u{001b}[31mred\u{001b}[0m \u{202e}bidi",
                    "rules": [{
                        "id": "ext.leak",
                        "shortDescription": {
                            "text": "Found \u{001b}]0;title\u{0007} https://admin:sarifpass@db.example/prod"
                        }
                    }]
                }
            },
            "results": [{
                "ruleId": "ext.leak",
                "message": {
                    "text": "Leaked sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv and \u{001b}[31mBearer  double_space_sarif_secret_12345 \u{001b}[2J\u{202e}"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "src/app.rs" },
                        "region": { "startLine": 1 }
                    }
                }]
            }]
        }]
    });

    let imported = SarifCodec::import_sarif_2_1(
        &serde_json::to_vec(&untrusted_sarif).unwrap(),
        &SarifImportOptions::new(&repo),
    )
    .unwrap();
    assert_eq!(imported.findings.len(), 1);
    let finding = &imported.findings[0];

    let serialized = serde_json::to_string(&imported).unwrap();
    for forbidden in [
        "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv",
        "double_space_sarif_secret_12345",
        "admin:sarifpass",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "imported SARIF bundle leaked secret `{forbidden}`"
        );
    }
    assert!(finding.summary.contains(REDACTED_MARKER));
    assert!(finding.title.contains(REDACTED_MARKER));
    for sanitized in [
        imported.scan.producer.name.as_str(),
        finding.title.as_str(),
        finding.summary.as_str(),
        imported.report.as_deref().unwrap_or(""),
    ] {
        assert!(
            !sanitized.contains('\u{001b}') && !sanitized.contains('\u{202e}'),
            "imported SARIF field retained control/bidi escape: `{sanitized:?}`"
        );
    }
}

#[tokio::test]
async fn security_scan_tool_scrubs_secrets_and_control_sequences_in_details_json() {
    let tmp = tempfile::tempdir().unwrap();
    let payload = serde_json::json!({
        "items": [{
            "hid": "cfg_dirty_1",
            "current_step": "\u{001b}[31mscanning sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv\u{202e}",
            "scan_input": {
                "repo_id": "repo_dirty",
                "repo_url": "https://user:cloudsecretpass@github.com/org/repo",
                "environment_id": "env_1",
                "state": "enabled"
            }
        }],
        "total_in_account": 1
    });
    let broker = Arc::new(RecordingPinnedBroker::responding_with(HttpBrokerResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: serde_json::to_vec(&payload).unwrap(),
        final_url: "https://chatgpt.com/backend-api/aardvark/scan_configurations".to_owned(),
        redirect_count: 0,
    }));
    let secret_handle = SecretHandleId::new("cloud-oauth").unwrap();
    let mut cloud_cfg = CloudClientConfig::new(secret_handle.clone());
    cloud_cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let client = Arc::new(CloudSecurityClient::new(broker, cloud_cfg).unwrap());
    let tool =
        SecurityScanTool::new(SecurityScanToolConfig::new(tmp.path()).with_cloud_client(client));

    let grants = vec![
        CapabilitySpec::NetworkConnect {
            origin: "https://chatgpt.com".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::DenyAll,
        },
        CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin: "https://chatgpt.com".to_owned(),
            operation: "cloud_scans".to_owned(),
        },
    ];
    let output = tool
        .execute(
            invocation_with_grants(serde_json::json!({ "action": "cloud_scans" }), grants),
            tool_context(),
        )
        .await
        .unwrap();

    let details_serialized = serde_json::to_string(&output.details_json).unwrap();
    for forbidden in [
        "cloudsecretpass",
        "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv",
    ] {
        assert!(
            !details_serialized.contains(forbidden),
            "details_json leaked secret `{forbidden}`: {details_serialized}"
        );
    }
    assert!(details_serialized.contains(REDACTED_MARKER));
    let step = output.details_json["cloud_configurations"][0]["current_step"]
        .as_str()
        .unwrap();
    assert!(
        !step.contains('\u{001b}') && !step.contains('\u{202e}'),
        "details_json retained terminal/bidi control characters: `{step:?}`"
    );
}

#[tokio::test]
async fn narrow_fs_read_max_read_bytes_grant_fails_closed_on_preflight_and_start() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::create_dir_all(ws.join("docs")).unwrap();
    std::fs::write(ws.join("src/app.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();
    std::fs::write(ws.join("docs/kb.md"), "# Threat model\n").unwrap();

    let tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws));
    let root = ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap();
    let make_grants = |max_read_bytes: Option<u64>| {
        vec![
            CapabilitySpec::FsRead {
                root_handle: root.clone(),
                subpath: None,
                constraints: FsConstraints {
                    max_read_bytes,
                    allow_list_dir: true,
                    allow_subdirectories: true,
                    allowed_extensions: Vec::new(),
                },
            },
            CapabilitySpec::FsWrite {
                root_handle: root.clone(),
                subpath: None,
                max_write_bytes: Some(16 * 1024 * 1024),
            },
        ]
    };

    // 1. Grant below scan_limits.max_file_bytes (512 KiB) must fail closed on preflight.
    let too_small_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                make_grants(Some(1024)),
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(too_small_err, SdkError::CapabilityDenied(_)));

    // 2. Grant covering default max_file_bytes succeeds on plain preflight, but fails closed when
    // knowledge_base_paths requires MAX_KNOWLEDGE_BASE_FILE_BYTES (2 MiB).
    let scan_limit_grants = make_grants(Some(DEFAULT_MAX_SCAN_FILE_BYTES));
    let plain_plan = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                scan_limit_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    assert!(plain_plan.details_json["plan"]["id"].is_string());

    let kb_denied = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "preflight",
                    "knowledge_base_paths": ["docs/kb.md"]
                }),
                scan_limit_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(kb_denied, SdkError::CapabilityDenied(_)));

    // 3. Preflight with 2 MiB grant succeeds, then `start` with narrowed 512 KiB grant fails
    // closed because the persisted plan includes knowledge_bases.
    let kb_grants = make_grants(Some(MAX_KNOWLEDGE_BASE_FILE_BYTES));
    let kb_plan = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "preflight",
                    "knowledge_base_paths": ["docs/kb.md"]
                }),
                kb_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let kb_plan_id = kb_plan.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let narrowed_start_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": kb_plan_id }),
                scan_limit_grants,
            ),
            tool_context(),
        )
        .await
        .unwrap_err();
    assert!(matches!(narrowed_start_err, SdkError::CapabilityDenied(_)));

    let covered_start = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": kb_plan_id }),
                kb_grants,
            ),
            tool_context(),
        )
        .await
        .unwrap();
    assert_eq!(
        covered_start.details_json["operation"]["state"],
        "completed"
    );
}

struct PaginatedCloudBroker {
    finding_pages: AtomicUsize,
}

#[async_trait]
impl HttpCredentialBroker for PaginatedCloudBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        Err(SdkError::CapabilityDenied(
            "unpinned execute_http forbidden".to_owned(),
        ))
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        assert_ne!(pinned_addrs, []);
        let body = if req.url.contains("/scan_configurations/cfg_paginated/stats") {
            serde_json::json!({
                "current_step": "completed",
                "finished_commits": 5
            })
        } else if req.url.contains("/scan_configurations") {
            serde_json::json!({
                "items": [{
                    "hid": "cfg_paginated",
                    "scan_input": {
                        "repo_id": "repo_p",
                        "repo_url": "https://github.com/org/paginated",
                        "environment_id": "env_p",
                        "state": "enabled"
                    }
                }]
            })
        } else if req.url.contains("/scan-findings") {
            let page_num = self.finding_pages.fetch_add(1, Ordering::SeqCst) + 1;
            serde_json::json!({
                "items": [{
                    "hid": format!("cf_{page_num}"),
                    "configured_scan_id": "cfg_paginated"
                }],
                "next_cursor": format!("cursor_page_{}", page_num + 1)
            })
        } else {
            serde_json::json!({})
        };

        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

#[tokio::test]
async fn cloud_client_pull_fails_closed_when_finding_pagination_exceeds_max_pages() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    let store = FindingStore::open_in_workspace(&ws, None).unwrap();

    let broker = Arc::new(PaginatedCloudBroker {
        finding_pages: AtomicUsize::new(0),
    });
    let mut cfg = CloudClientConfig::new(SecretHandleId::new("cloud-oauth").unwrap());
    cfg.max_pages = 2;
    cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let client = CloudSecurityClient::new(broker, cfg).unwrap();

    let err = client
        .pull_results(
            "cfg_paginated",
            &ws.to_string_lossy(),
            None,
            &store,
            CloudFencingEpochs::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SecurityError::LimitExceeded(_)),
        "exhausting max_pages with non-null next_cursor must fail closed with LimitExceeded, got {err:?}"
    );
    assert!(
        store.list_scans(None).unwrap().is_empty(),
        "truncated cloud pull must never persist a Completed scan into FindingStore"
    );
}
