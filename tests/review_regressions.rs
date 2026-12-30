//! Adversarial regression tests for security and correctness invariants (`CS-53`, `CS-84`):
//! - Cap truncation propagation (`Partial` status, deferred coverage, full-inventory stale-plan digest)
//! - Exact `SecretUse.operation` enforcement across all cloud actions
//! - `FsWrite` byte-budget enforcement across all mutating actions and store payload caps
//! - Cloud finding configuration attribution and per-finding location/evidence bounds + `put_bundle`
//!   revalidation (including `finding.validation.evidence_ids`)
//! - Handle-confined SARIF writes and controlled private SQLite/WAL/SHM creation + ancestor swap detection
//! - Host cancellation bridging into scan runner signals and cooperative async static scanning

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    BranchId, CapabilitySpec, FsConstraints, HttpBrokerRequest, HttpBrokerResponse, LogicalCallId,
    NetworkProtocol, RedirectPolicy, ResourceHandleId, SecretHandleId, SessionId, ToolInvocation,
    TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, FixedClock, HttpCredentialBroker, ProgressReporter,
    SdkError, Tool, ToolExecutionContext,
};
use oms_tool_security::{
    CloudClientConfig, CloudFencingEpochs, CloudSecurityClient, ConfinedStaticScanRunner,
    DEFAULT_MAX_SARIF_JSON_BYTES, DEFAULT_MAX_WRITE_BYTES, FindingComparison,
    FindingFingerprintInput, FindingStore, MAX_EVIDENCE_PER_FINDING, MAX_LOCATIONS_PER_OCCURRENCE,
    MAX_STORE_WRITE_BYTES, SECURITY_SCAN_TOOL_ID, SecretScrubber, SecurityConfidence,
    SecurityConfidenceLevel, SecurityCoordinator, SecurityCoordinatorConfig, SecurityCoverage,
    SecurityCoverageCompleteness, SecurityCoverageDeferred, SecurityDisposition,
    SecurityDispositionStatus, SecurityError, SecurityEvidence, SecurityEvidenceKind,
    SecurityFinding, SecurityLocation, SecurityModelRef, SecurityOccurrence,
    SecurityOperationState, SecurityPreflightRequest, SecurityProducer, SecurityProducerKind,
    SecurityProvenance, SecurityScan, SecurityScanBundle, SecurityScanPlan, SecurityScanRunner,
    SecurityScanStatus, SecurityScanTool, SecurityScanToolConfig, SecuritySeverity,
    SecuritySeverityLevel, SecurityStartRequest, SecurityTarget, SecurityTargetKind,
    SecurityTaxonomy, SecurityValidation, SecurityValidationStatus, StaticCloudDnsResolver,
    StaticScanLimits, StaticScanOutput, WORKSPACE_ROOT_HANDLE, WriteByteMeter, create_evidence_id,
    create_finding_fingerprint, create_finding_id, create_occurrence_id, encode_project_key,
};
use tokio::sync::Notify;

fn tool_context_with_cancel(cancel: CancelSignal) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("regression test")),
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel,
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn tool_context() -> ToolExecutionContext {
    tool_context_with_cancel(CancelSignal::never())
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

fn tree_read_grant() -> CapabilitySpec {
    CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap(),
        subpath: None,
        constraints: FsConstraints {
            max_read_bytes: None,
            allow_list_dir: true,
            allow_subdirectories: true,
            allowed_extensions: Vec::new(),
        },
    }
}

fn write_grant(max_write_bytes: Option<u64>) -> CapabilitySpec {
    CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap(),
        subpath: None,
        max_write_bytes,
    }
}

fn coordinator_with_limits(ws: &Path, limits: StaticScanLimits) -> SecurityCoordinator {
    let mut cfg = SecurityCoordinatorConfig::new(ws);
    cfg.scan_limits = limits;
    cfg.runner = Arc::new(ConfinedStaticScanRunner { limits });
    cfg.clock = Arc::new(FixedClock::new(1_766_700_000_000));
    SecurityCoordinator::new_lazy(cfg)
}

fn build_sample_bundle(scan_id: &str, repo_root: &str) -> SecurityScanBundle {
    let loc = SecurityLocation {
        path: "src/app.rs".to_owned(),
        start_line: 10,
        end_line: Some(10),
        start_column: Some(1),
        end_column: None,
        role: Some("primary".to_owned()),
    };
    let fingerprint = create_finding_fingerprint(FindingFingerprintInput {
        rule_id: "oms.sec.command-injection-shell",
        category: "injection",
        anchor: None,
        locations: std::slice::from_ref(&loc),
    });
    let finding_id = create_finding_id(&fingerprint);
    let ev_id = create_evidence_id(&fingerprint, "Matched line", 0);
    let occ_id = create_occurrence_id(&fingerprint, std::slice::from_ref(&loc));
    let producer = SecurityProducer {
        kind: SecurityProducerKind::OmsNative,
        name: "OMS Native Security".to_owned(),
        version: Some("1.0.0".to_owned()),
        vendor: Some("OMS".to_owned()),
        revision: None,
    };

    let finding = SecurityFinding {
        id: finding_id.clone(),
        scan_id: scan_id.to_owned(),
        fingerprint,
        rule_id: "oms.sec.command-injection-shell".to_owned(),
        anchor: None,
        title: "Shell command sink".to_owned(),
        summary: "Shell sink detected".to_owned(),
        severity: SecuritySeverity {
            level: SecuritySeverityLevel::High,
            score: Some(8.0),
            scoring_system: Some("CVSS-3.1".to_owned()),
            vector: None,
            rationale: None,
        },
        confidence: SecurityConfidence {
            level: SecurityConfidenceLevel::High,
            rationale: None,
        },
        taxonomy: SecurityTaxonomy {
            category: "injection".to_owned(),
            cwe: vec!["CWE-78".to_owned()],
            tags: Vec::new(),
        },
        occurrences: vec![SecurityOccurrence {
            id: occ_id,
            locations: vec![loc.clone()],
            evidence_ids: vec![ev_id.clone()],
        }],
        evidence: vec![SecurityEvidence {
            id: ev_id,
            kind: SecurityEvidenceKind::Code,
            label: "Matched line".to_owned(),
            explanation: "Detected command sink".to_owned(),
            location: Some(loc),
            excerpt: Some("Command::new(\"sh\")".to_owned()),
        }],
        remediation: None,
        validation: SecurityValidation {
            status: SecurityValidationStatus::Unvalidated,
            summary: None,
            evidence_ids: Vec::new(),
            validated_at: None,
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
            metadata: BTreeMap::new(),
        },
        extensions: BTreeMap::new(),
    };

    SecurityScanBundle {
        scan: SecurityScan {
            id: scan_id.to_owned(),
            project_key: encode_project_key(repo_root),
            status: SecurityScanStatus::Completed,
            created_at: "2026-12-26T00:00:00.000Z".to_owned(),
            started_at: Some("2026-12-26T00:00:00.000Z".to_owned()),
            completed_at: Some("2026-12-26T00:00:01.000Z".to_owned()),
            plan_id: None,
            target: SecurityTarget {
                kind: SecurityTargetKind::Repository,
                repository_root: repo_root.to_owned(),
                display_name: "repo".to_owned(),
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

// ============================================================================
// Blocker 1: Truncation propagation & full-inventory stale-plan digests
// ============================================================================

#[tokio::test]
async fn static_scan_exceeding_max_files_persists_partial_status_deferred_coverage_and_blocks_lineage()
 {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/a.rs"), "pub fn a() {}\n").unwrap();
    std::fs::write(ws.join("src/b.rs"), "pub fn b() {}\n").unwrap();
    std::fs::write(ws.join("src/c.rs"), "pub fn c() {}\n").unwrap();
    std::fs::write(
        ws.join("src/d.rs"),
        "let _ = std::process::Command::new(\"sh\");\n",
    )
    .unwrap();

    // Baseline full scan finds the vulnerability in `src/d.rs`.
    let full_coord = coordinator_with_limits(
        &ws,
        StaticScanLimits {
            max_files: 10,
            max_file_bytes: 64 * 1024,
            max_findings: 100,
        },
    );
    let full_plan = full_coord
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    let full_op = full_coord
        .start(
            &SecurityStartRequest::foreground(full_plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(full_op.state, SecurityOperationState::Completed);
    assert_eq!(full_op.finding_count, 1);
    let baseline_bundle = full_coord
        .store()
        .unwrap()
        .get_bundle(&full_op.scan_id)
        .unwrap()
        .unwrap();

    // Capped scan (`max_files = 2`) omits `src/c.rs` and `src/d.rs` and MUST record Partial.
    let capped_coord = coordinator_with_limits(
        &ws,
        StaticScanLimits {
            max_files: 2,
            max_file_bytes: 64 * 1024,
            max_findings: 100,
        },
    );
    let capped_plan = capped_coord
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    let capped_op = capped_coord
        .start(
            &SecurityStartRequest::foreground(capped_plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(capped_op.state, SecurityOperationState::Partial);
    assert_eq!(capped_op.finding_count, 0);
    assert!(capped_op.error.is_some());

    let partial_bundle = capped_coord
        .store()
        .unwrap()
        .get_bundle(&capped_op.scan_id)
        .unwrap()
        .unwrap();
    assert_eq!(partial_bundle.scan.status, SecurityScanStatus::Partial);
    assert_eq!(
        partial_bundle.scan.coverage.completeness,
        SecurityCoverageCompleteness::Partial
    );
    let deferred = &partial_bundle.scan.coverage.deferred;
    assert!(
        deferred.iter().any(|entry| {
            entry.id == "file-limit-exceeded" && entry.paths.iter().any(|path| path == "src/d.rs")
        }),
        "expected file-limit-exceeded deferred entry citing src/d.rs, got {deferred:?}"
    );

    // Lineage comparison MUST refuse the partial after-scan so omitted findings cannot look resolved.
    let cmp_err =
        FindingComparison::compare_lineage(&baseline_bundle, &partial_bundle).unwrap_err();
    assert!(matches!(cmp_err, SecurityError::InvalidArgument(_)));
}

#[tokio::test]
async fn static_scan_exceeding_max_file_bytes_persists_partial_status_and_records_truncated_file() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    let mut big_source = "let ok = 1;\n".repeat(32);
    big_source.push_str("let _ = std::process::Command::new(\"sh\");\n");
    std::fs::write(ws.join("src/large.rs"), &big_source).unwrap();

    let coord = coordinator_with_limits(
        &ws,
        StaticScanLimits {
            max_files: 10,
            max_file_bytes: 128,
            max_findings: 100,
        },
    );
    let plan = coord
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    let op = coord
        .start(
            &SecurityStartRequest::foreground(plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(op.state, SecurityOperationState::Partial);
    assert_eq!(op.finding_count, 0);

    let bundle = coord
        .store()
        .unwrap()
        .get_bundle(&op.scan_id)
        .unwrap()
        .unwrap();
    assert_eq!(bundle.scan.status, SecurityScanStatus::Partial);
    assert_eq!(
        bundle.scan.coverage.completeness,
        SecurityCoverageCompleteness::Partial
    );
    assert!(
        bundle.scan.coverage.deferred.iter().any(|entry| {
            entry.id == "file-size-limit-exceeded"
                && entry.paths.iter().any(|path| path == "src/large.rs")
        }),
        "expected file-size-limit-exceeded deferred entry for src/large.rs, got {:?}",
        bundle.scan.coverage.deferred
    );
}

#[tokio::test]
async fn static_scan_exceeding_max_findings_persists_partial_status_while_exact_cap_completes() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("src/vulns.rs"),
        "let a = std::process::Command::new(\"sh\");\nlet b = builder.danger_accept_invalid_certs(true);\n",
    )
    .unwrap();

    let limits = StaticScanLimits {
        max_files: 10,
        max_file_bytes: 64 * 1024,
        max_findings: 2,
    };
    let coord = coordinator_with_limits(&ws, limits);

    // Exactly 2 findings with max_findings = 2 must complete cleanly (zero false-positive truncation).
    let exact_plan = coord
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    let exact_op = coord
        .start(
            &SecurityStartRequest::foreground(exact_plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(exact_op.state, SecurityOperationState::Completed);
    assert_eq!(exact_op.finding_count, 2);
    let exact_bundle = coord
        .store()
        .unwrap()
        .get_bundle(&exact_op.scan_id)
        .unwrap()
        .unwrap();
    assert_eq!(exact_bundle.scan.status, SecurityScanStatus::Completed);
    assert_eq!(
        exact_bundle.scan.coverage.completeness,
        SecurityCoverageCompleteness::Complete
    );
    assert_eq!(exact_bundle.scan.coverage.deferred.len(), 0);

    // Adding a 3rd finding overflows max_findings = 2 and MUST mark the scan Partial.
    std::fs::write(
        ws.join("src/vulns.rs"),
        "let a = std::process::Command::new(\"sh\");\nlet b = builder.danger_accept_invalid_certs(true);\nlet c = eval(user_input);\n",
    )
    .unwrap();
    let overflow_plan = coord
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    let overflow_op = coord
        .start(
            &SecurityStartRequest::foreground(overflow_plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(overflow_op.state, SecurityOperationState::Partial);
    assert_eq!(overflow_op.finding_count, 2);
    let overflow_bundle = coord
        .store()
        .unwrap()
        .get_bundle(&overflow_op.scan_id)
        .unwrap()
        .unwrap();
    assert_eq!(overflow_bundle.scan.status, SecurityScanStatus::Partial);
    assert_eq!(
        overflow_bundle.scan.coverage.completeness,
        SecurityCoverageCompleteness::Partial
    );
    assert!(
        overflow_bundle
            .scan
            .coverage
            .deferred
            .iter()
            .any(|entry| entry.id == "finding-limit-exceeded"),
        "expected finding-limit-exceeded deferred entry, got {:?}",
        overflow_bundle.scan.coverage.deferred
    );
}

#[tokio::test]
async fn stale_plan_tree_digest_detects_modifications_beyond_max_files_and_max_file_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();

    let mut tail_a = vec![b'a'; 256];
    std::fs::write(ws.join("src/a.rs"), &tail_a).unwrap();
    std::fs::write(ws.join("src/b.rs"), "pub fn b() {}\n").unwrap();
    std::fs::write(ws.join("src/c.rs"), "pub fn c() {}\n").unwrap();

    let coord = coordinator_with_limits(
        &ws,
        StaticScanLimits {
            max_files: 1,
            max_file_bytes: 64,
            max_findings: 10,
        },
    );

    // 1. Modify bytes past `max_file_bytes` (keeping exact file length) -> must be StalePlan.
    let plan1 = coord
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    tail_a[200] = b'Z';
    std::fs::write(ws.join("src/a.rs"), &tail_a).unwrap();
    let stale_byte_err = coord
        .start(
            &SecurityStartRequest::foreground(plan1.id),
            CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(stale_byte_err, SecurityError::StalePlan { .. }),
        "edit past max_file_bytes must invalidate plan, got {stale_byte_err:?}"
    );

    // 2. Re-plan, then modify file #3 (`src/c.rs`, past `max_files = 1`) -> must be StalePlan.
    let plan2 = coord
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    std::fs::write(ws.join("src/c.rs"), "pub fn c_modified() {}\n").unwrap();
    let stale_file_err = coord
        .start(
            &SecurityStartRequest::foreground(plan2.id),
            CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(stale_file_err, SecurityError::StalePlan { .. }),
        "edit to file past max_files must invalidate plan, got {stale_file_err:?}"
    );
}

// ============================================================================
// Blocker 2: Exact `SecretUse.operation` enforcement across all cloud actions
// ============================================================================

struct CountingCloudBroker {
    pinned_calls: AtomicUsize,
}

impl CountingCloudBroker {
    fn new() -> Self {
        Self {
            pinned_calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.pinned_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HttpCredentialBroker for CountingCloudBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        Err(SdkError::CapabilityDenied("unpinned forbidden".to_owned()))
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        assert_ne!(pinned_addrs, []);
        self.pinned_calls.fetch_add(1, Ordering::SeqCst);
        let body = if req.method == "POST" && req.url.ends_with("/scan_configurations") {
            serde_json::json!({
                "hid": "cfg_op_1",
                "scan_input": {
                    "repo_id": "r1",
                    "repo_url": "https://github.com/org/repo",
                    "environment_id": "env1",
                    "state": "enabled"
                }
            })
        } else if req.url.contains("/scan_configurations/cfg_op_1/stats") {
            serde_json::json!({ "current_step": "completed", "finished_commits": 1 })
        } else if req.url.contains("/scan_configurations") {
            serde_json::json!({
                "items": [{
                    "hid": "cfg_op_1",
                    "scan_input": {
                        "repo_id": "r1",
                        "repo_url": "https://github.com/org/repo",
                        "environment_id": "env1",
                        "state": "enabled"
                    }
                }]
            })
        } else if req.url.contains("/scan-findings") {
            serde_json::json!({ "items": [] })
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
async fn cloud_actions_reject_cross_operation_and_wildcard_secret_use_grants_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();

    let secret_handle = SecretHandleId::new("cloud-oauth").unwrap();
    let broker = Arc::new(CountingCloudBroker::new());
    let mut cloud_cfg = CloudClientConfig::new(secret_handle.clone());
    cloud_cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let client = Arc::new(
        CloudSecurityClient::new(
            Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>,
            cloud_cfg,
        )
        .unwrap(),
    );
    let tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws).with_cloud_client(client));

    let action_cases = [
        (
            "cloud_scans",
            serde_json::json!({ "action": "cloud_scans" }),
        ),
        (
            "cloud_start",
            serde_json::json!({
                "action": "cloud_start",
                "repository_id": "r1",
                "repository_url": "https://github.com/org/repo",
                "environment_id": "env1"
            }),
        ),
        (
            "cloud_status",
            serde_json::json!({
                "action": "cloud_status",
                "cloud_configuration_id": "cfg_op_1"
            }),
        ),
        (
            "cloud_pull",
            serde_json::json!({
                "action": "cloud_pull",
                "cloud_configuration_id": "cfg_op_1"
            }),
        ),
    ];

    let all_ops = [
        "cloud_scans",
        "cloud_start",
        "cloud_status",
        "cloud_pull",
        "cloud",
        "*",
        "",
        "CLOUD_SCANS",
    ];

    let grants_for_op = |op: &str| {
        vec![
            tree_read_grant(),
            write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
            CapabilitySpec::NetworkConnect {
                origin: "https://chatgpt.com".to_owned(),
                protocol: NetworkProtocol::Https,
                redirect_policy: RedirectPolicy::DenyAll,
            },
            CapabilitySpec::SecretUse {
                secret_handle: secret_handle.clone(),
                destination_origin: "https://chatgpt.com".to_owned(),
                operation: op.to_owned(),
            },
        ]
    };

    for (expected_op, payload) in &action_cases {
        for granted_op in &all_ops {
            if granted_op == expected_op {
                continue;
            }
            let err = tool
                .execute(
                    invocation_with_grants(payload.clone(), grants_for_op(granted_op)),
                    tool_context(),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "action `{expected_op}` must reject SecretUse operation `{granted_op}`, got {err:?}"
            );
        }
    }
    assert_eq!(
        broker.call_count(),
        0,
        "denied cross-operation calls must never reach HttpCredentialBroker"
    );

    // Every action succeeds once granted its exact matching SecretUse operation.
    for (expected_op, payload) in action_cases {
        let out = tool
            .execute(
                invocation_with_grants(payload, grants_for_op(expected_op)),
                tool_context(),
            )
            .await
            .unwrap();
        assert_eq!(out.details_json["action"], expected_op);
    }
    assert!(broker.call_count() >= 4);
}

// ============================================================================
// Blocker 3: Accurate `FsWrite` byte-budget enforcement on all mutating actions
// ============================================================================

#[tokio::test]
async fn every_mutating_action_rejects_one_byte_and_below_budget_fs_write_grants_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("src/vuln.rs"),
        "let _ = std::process::Command::new(\"sh\");\n",
    )
    .unwrap();

    let secret_handle = SecretHandleId::new("cloud-oauth").unwrap();
    let broker = Arc::new(CountingCloudBroker::new());
    let mut cloud_cfg = CloudClientConfig::new(secret_handle.clone());
    cloud_cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let client = Arc::new(
        CloudSecurityClient::new(
            Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>,
            cloud_cfg,
        )
        .unwrap(),
    );
    let tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws).with_cloud_client(client));

    // Seed a real plan, operation, scan, and finding using full grants so every mutating action
    // targets genuine persisted records (non-vacuous denial check).
    let full_grants = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
    ];
    let plan_out = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                full_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let plan_id = plan_out.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let start_out = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": plan_id }),
                full_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let op_id = start_out.details_json["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan_id = start_out.details_json["operation"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let list_out = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "list", "scan_id": scan_id }),
                vec![tree_read_grant()],
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let finding_id = list_out.details_json["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let sarif_budget = u64::try_from(DEFAULT_MAX_SARIF_JSON_BYTES).unwrap();
    let mutating_cases = [
        (
            "preflight",
            serde_json::json!({ "action": "preflight" }),
            DEFAULT_MAX_WRITE_BYTES,
            false,
        ),
        (
            "start",
            serde_json::json!({ "action": "start", "plan_id": plan_id }),
            DEFAULT_MAX_WRITE_BYTES,
            false,
        ),
        (
            "cancel",
            serde_json::json!({ "action": "cancel", "operation_id": op_id }),
            DEFAULT_MAX_WRITE_BYTES,
            false,
        ),
        (
            "validate",
            serde_json::json!({
                "action": "validate",
                "scan_id": scan_id,
                "finding_id": finding_id,
                "validation_status": "validated",
                "validation_summary": "confirmed"
            }),
            DEFAULT_MAX_WRITE_BYTES,
            false,
        ),
        (
            "cloud_pull",
            serde_json::json!({
                "action": "cloud_pull",
                "cloud_configuration_id": "cfg_op_1"
            }),
            DEFAULT_MAX_WRITE_BYTES,
            true,
        ),
        (
            "export_sarif",
            serde_json::json!({
                "action": "export_sarif",
                "scan_id": scan_id,
                "output_path": "reports/narrow.sarif"
            }),
            sarif_budget,
            false,
        ),
    ];

    for (label, payload, required_budget, needs_cloud) in mutating_cases {
        // Confirm invocation_capabilities advertises the exact required write budget.
        let req_caps = tool.invocation_capabilities(&payload).unwrap();
        assert!(
            req_caps.iter().any(|cap| matches!(
                cap,
                CapabilitySpec::FsWrite {
                    max_write_bytes: Some(limit),
                    ..
                } if *limit == required_budget
            )),
            "action `{label}` must declare FsWrite max_write_bytes={required_budget}, got {req_caps:?}"
        );

        for narrow_bytes in [0_u64, 1_u64, required_budget - 1] {
            let mut grants = vec![tree_read_grant(), write_grant(Some(narrow_bytes))];
            if needs_cloud {
                grants.push(CapabilitySpec::NetworkConnect {
                    origin: "https://chatgpt.com".to_owned(),
                    protocol: NetworkProtocol::Https,
                    redirect_policy: RedirectPolicy::DenyAll,
                });
                grants.push(CapabilitySpec::SecretUse {
                    secret_handle: secret_handle.clone(),
                    destination_origin: "https://chatgpt.com".to_owned(),
                    operation: "cloud_pull".to_owned(),
                });
            }
            let err = tool
                .execute(
                    invocation_with_grants(payload.clone(), grants),
                    tool_context(),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, SdkError::CapabilityDenied(_)),
                "action `{label}` must reject narrow FsWrite={narrow_bytes} (needs {required_budget}), got {err:?}"
            );
        }
    }

    assert!(!ws.join("reports/narrow.sarif").exists());
    assert_eq!(broker.call_count(), 0);

    // Read-only inline export_sarif (without output_path) still succeeds with FsRead only.
    let inline_sarif = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "export_sarif", "scan_id": scan_id }),
                vec![tree_read_grant()],
            ),
            tool_context(),
        )
        .await
        .unwrap();
    assert!(inline_sarif.details_json["sarif"].is_string());
}

#[test]
fn finding_store_enforces_write_payload_budget_on_oversized_bundles() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    let store = FindingStore::open_in_workspace(&ws, None).unwrap();

    let mut bundle = build_sample_bundle("secscan_budget_overflow_01", &ws.to_string_lossy());
    bundle.report = Some("x".repeat(MAX_STORE_WRITE_BYTES + 1));

    let err = store.put_bundle(&bundle).unwrap_err();
    assert!(
        matches!(err, SecurityError::LimitExceeded(_)),
        "oversized bundle write must fail closed with LimitExceeded, got {err:?}"
    );
    assert_eq!(store.list_scans(None).unwrap().len(), 0);
}

// ============================================================================
// Blocker 4 + `evidence_ids`: Cloud attribution, domain caps, `put_bundle` checks
// ============================================================================

struct ScriptedCloudBroker {
    summary_items: serde_json::Value,
    details_by_id: BTreeMap<String, serde_json::Value>,
    detail_fetches: AtomicUsize,
}

#[async_trait]
impl HttpCredentialBroker for ScriptedCloudBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        Err(SdkError::CapabilityDenied("unpinned forbidden".to_owned()))
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        assert_ne!(pinned_addrs, []);
        let body = if req.url.contains("/scan_configurations/cfg_target/stats") {
            serde_json::json!({ "current_step": "completed", "finished_commits": 2 })
        } else if req.url.contains("/scan_configurations") {
            serde_json::json!({
                "items": [{
                    "hid": "cfg_target",
                    "id": "src_cfg_target",
                    "scan_input": {
                        "repo_id": "repo_1",
                        "repo_url": "https://github.com/org/repo",
                        "environment_id": "env_1",
                        "state": "enabled"
                    }
                }]
            })
        } else if let Some((_, raw_id)) = req.url.split_once("/scan-findings/") {
            self.detail_fetches.fetch_add(1, Ordering::SeqCst);
            self.details_by_id
                .get(raw_id)
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}))
        } else if req.url.contains("/scan-findings") {
            serde_json::json!({ "items": self.summary_items })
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

fn make_cloud_client(broker: Arc<dyn HttpCredentialBroker>) -> CloudSecurityClient {
    let mut cfg = CloudClientConfig::new(SecretHandleId::new("cloud-oauth").unwrap());
    cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    cfg.clock = Arc::new(FixedClock::new(1_766_700_000_000));
    CloudSecurityClient::new(broker, cfg).unwrap()
}

#[tokio::test]
async fn cloud_pull_rejects_missing_or_mismatched_configuration_attribution_and_skips_other_configs()
 {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    let store = FindingStore::open_in_workspace(&ws, None).unwrap();

    // 1. Summary missing `configured_scan_id` must fail closed.
    let missing_summary_broker = Arc::new(ScriptedCloudBroker {
        summary_items: serde_json::json!([{ "hid": "cf_unattributed" }]),
        details_by_id: BTreeMap::new(),
        detail_fetches: AtomicUsize::new(0),
    });
    let err1 =
        make_cloud_client(Arc::clone(&missing_summary_broker) as Arc<dyn HttpCredentialBroker>)
            .pull_results(
                "cfg_target",
                &ws.to_string_lossy(),
                None,
                &store,
                CloudFencingEpochs::default(),
            )
            .await
            .unwrap_err();
    assert!(matches!(err1, SecurityError::CloudApi { .. }));
    assert_eq!(
        missing_summary_broker.detail_fetches.load(Ordering::SeqCst),
        0
    );
    assert_eq!(store.list_scans(None).unwrap().len(), 0);

    // 2. Summary matches, but detail omits `configured_scan_id` -> must fail closed.
    let mut missing_detail_map = BTreeMap::new();
    missing_detail_map.insert(
        "cf_no_detail_attr".to_owned(),
        serde_json::json!({
            "hid": "cf_no_detail_attr",
            "commit_analysis": {
                "title": "SQLi",
                "relevant_lines": [{ "path": "src/a.rs", "start_line_number": 1 }]
            }
        }),
    );
    let missing_detail_broker = Arc::new(ScriptedCloudBroker {
        summary_items: serde_json::json!([{
            "hid": "cf_no_detail_attr",
            "configured_scan_id": "cfg_target"
        }]),
        details_by_id: missing_detail_map,
        detail_fetches: AtomicUsize::new(0),
    });
    let err2 = make_cloud_client(missing_detail_broker)
        .pull_results(
            "cfg_target",
            &ws.to_string_lossy(),
            None,
            &store,
            CloudFencingEpochs::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err2, SecurityError::CloudApi { .. }));
    assert_eq!(store.list_scans(None).unwrap().len(), 0);

    // 3. Summary matches, but detail has mismatched `configured_scan_id` -> must fail closed.
    let mut mismatch_detail_map = BTreeMap::new();
    mismatch_detail_map.insert(
        "cf_spoofed".to_owned(),
        serde_json::json!({
            "hid": "cf_spoofed",
            "configured_scan_id": "cfg_other",
            "commit_analysis": {
                "title": "Spoofed finding",
                "relevant_lines": [{ "path": "src/a.rs", "start_line_number": 1 }]
            }
        }),
    );
    let mismatch_detail_broker = Arc::new(ScriptedCloudBroker {
        summary_items: serde_json::json!([{
            "hid": "cf_spoofed",
            "configured_scan_id": "cfg_target"
        }]),
        details_by_id: mismatch_detail_map,
        detail_fetches: AtomicUsize::new(0),
    });
    let err3 = make_cloud_client(mismatch_detail_broker)
        .pull_results(
            "cfg_target",
            &ws.to_string_lossy(),
            None,
            &store,
            CloudFencingEpochs::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err3, SecurityError::CloudApi { .. }));
    assert_eq!(store.list_scans(None).unwrap().len(), 0);

    // 4. Summary belonging to another configuration is skipped while source_id match succeeds.
    let mut valid_detail_map = BTreeMap::new();
    valid_detail_map.insert(
        "cf_mine".to_owned(),
        serde_json::json!({
            "hid": "cf_mine",
            "configured_scan_id": "src_cfg_target",
            "commit_analysis": {
                "title": "Valid finding",
                "relevant_lines": [{ "path": "src/a.rs", "start_line_number": 4 }]
            }
        }),
    );
    let mixed_broker = Arc::new(ScriptedCloudBroker {
        summary_items: serde_json::json!([
            { "hid": "cf_other_cfg", "configured_scan_id": "cfg_unrelated" },
            { "hid": "cf_mine", "configured_scan_id": "src_cfg_target" }
        ]),
        details_by_id: valid_detail_map,
        detail_fetches: AtomicUsize::new(0),
    });
    let bundle = make_cloud_client(Arc::clone(&mixed_broker) as Arc<dyn HttpCredentialBroker>)
        .pull_results(
            "cfg_target",
            &ws.to_string_lossy(),
            None,
            &store,
            CloudFencingEpochs::default(),
        )
        .await
        .unwrap();
    assert_eq!(mixed_broker.detail_fetches.load(Ordering::SeqCst), 1);
    assert_eq!(bundle.findings.len(), 1);
    assert_eq!(bundle.findings[0].title, "Valid finding");
}

#[tokio::test]
async fn cloud_pull_rejects_findings_exceeding_location_or_evidence_domain_caps() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    let store = FindingStore::open_in_workspace(&ws, None).unwrap();

    // 1. 65 relevant_lines exceeds MAX_LOCATIONS_PER_OCCURRENCE (64).
    let too_many_lines: Vec<serde_json::Value> = (1..=(MAX_LOCATIONS_PER_OCCURRENCE + 1))
        .map(|idx| {
            serde_json::json!({
                "path": format!("src/f{idx}.rs"),
                "start_line_number": idx
            })
        })
        .collect();
    let mut lines_map = BTreeMap::new();
    lines_map.insert(
        "cf_many_lines".to_owned(),
        serde_json::json!({
            "hid": "cf_many_lines",
            "configured_scan_id": "cfg_target",
            "commit_analysis": {
                "title": "Many lines",
                "relevant_lines": too_many_lines
            }
        }),
    );
    let err_lines = make_cloud_client(Arc::new(ScriptedCloudBroker {
        summary_items: serde_json::json!([{
            "hid": "cf_many_lines",
            "configured_scan_id": "cfg_target"
        }]),
        details_by_id: lines_map,
        detail_fetches: AtomicUsize::new(0),
    }))
    .pull_results(
        "cfg_target",
        &ws.to_string_lossy(),
        None,
        &store,
        CloudFencingEpochs::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_lines, SecurityError::LimitExceeded(_)));

    // 2. 65 files_involved exceeds MAX_LOCATIONS_PER_OCCURRENCE (64).
    let too_many_files: Vec<String> = (1..=(MAX_LOCATIONS_PER_OCCURRENCE + 1))
        .map(|idx| format!("src/file_{idx}.rs"))
        .collect();
    let mut files_map = BTreeMap::new();
    files_map.insert(
        "cf_many_files".to_owned(),
        serde_json::json!({
            "hid": "cf_many_files",
            "configured_scan_id": "cfg_target",
            "commit_analysis": {
                "title": "Many files",
                "files_involved": too_many_files
            }
        }),
    );
    let err_files = make_cloud_client(Arc::new(ScriptedCloudBroker {
        summary_items: serde_json::json!([{
            "hid": "cf_many_files",
            "configured_scan_id": "cfg_target"
        }]),
        details_by_id: files_map,
        detail_fetches: AtomicUsize::new(0),
    }))
    .pull_results(
        "cfg_target",
        &ws.to_string_lossy(),
        None,
        &store,
        CloudFencingEpochs::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_files, SecurityError::LimitExceeded(_)));

    // 3. 64 relevant_lines + validation_report = 65 evidence items (> MAX_EVIDENCE_PER_FINDING).
    let exact_64_lines: Vec<serde_json::Value> = (1..=MAX_EVIDENCE_PER_FINDING)
        .map(|idx| {
            serde_json::json!({
                "path": format!("src/ev{idx}.rs"),
                "start_line_number": idx
            })
        })
        .collect();
    let mut ev_overflow_map = BTreeMap::new();
    ev_overflow_map.insert(
        "cf_ev_overflow".to_owned(),
        serde_json::json!({
            "hid": "cf_ev_overflow",
            "configured_scan_id": "cfg_target",
            "commit_analysis": {
                "title": "Evidence overflow",
                "relevant_lines": exact_64_lines,
                "validation_report": "Extra validation evidence pushes total to 65"
            }
        }),
    );
    let err_ev = make_cloud_client(Arc::new(ScriptedCloudBroker {
        summary_items: serde_json::json!([{
            "hid": "cf_ev_overflow",
            "configured_scan_id": "cfg_target"
        }]),
        details_by_id: ev_overflow_map,
        detail_fetches: AtomicUsize::new(0),
    }))
    .pull_results(
        "cfg_target",
        &ws.to_string_lossy(),
        None,
        &store,
        CloudFencingEpochs::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err_ev, SecurityError::LimitExceeded(_)));
    assert_eq!(store.list_scans(None).unwrap().len(), 0);
}

#[test]
fn finding_store_put_bundle_revalidates_caps_and_rejects_dangling_validation_evidence_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    let store = FindingStore::open_in_workspace(&ws, None).unwrap();

    // 1. Dangling validation.evidence_ids must fail closed.
    let mut dangling_bundle = build_sample_bundle("secscan_dangling_ev_1", &ws.to_string_lossy());
    dangling_bundle.findings[0].validation.evidence_ids =
        vec!["sece_nonexistent_validation_ref".to_owned()];
    let dangling_err = store.put_bundle(&dangling_bundle).unwrap_err();
    assert!(
        matches!(dangling_err, SecurityError::InvalidArgument(_)),
        "dangling validation.evidence_ids must fail closed, got {dangling_err:?}"
    );

    // 2. Duplicate validation.evidence_ids must fail closed.
    let mut dup_val_bundle = build_sample_bundle("secscan_dup_val_ev_1", &ws.to_string_lossy());
    let real_ev_id = dup_val_bundle.findings[0].evidence[0].id.clone();
    dup_val_bundle.findings[0].validation.evidence_ids =
        vec![real_ev_id.clone(), real_ev_id.clone()];
    let dup_err = store.put_bundle(&dup_val_bundle).unwrap_err();
    assert!(matches!(dup_err, SecurityError::InvalidArgument(_)));

    // 3. Too many locations per occurrence (> 64) must fail closed in put_bundle.
    let mut loc_cap_bundle = build_sample_bundle("secscan_loc_cap_1", &ws.to_string_lossy());
    loc_cap_bundle.findings[0].occurrences[0].locations = (1..=(MAX_LOCATIONS_PER_OCCURRENCE + 1))
        .map(|idx| SecurityLocation {
            path: format!("src/f{idx}.rs"),
            start_line: u32::try_from(idx).unwrap(),
            end_line: None,
            start_column: None,
            end_column: None,
            role: None,
        })
        .collect();
    let loc_err = store.put_bundle(&loc_cap_bundle).unwrap_err();
    assert!(matches!(loc_err, SecurityError::LimitExceeded(_)));

    // 4. Too many evidence items per finding (> 64) must fail closed in put_bundle.
    let mut ev_cap_bundle = build_sample_bundle("secscan_ev_cap_1", &ws.to_string_lossy());
    ev_cap_bundle.findings[0].evidence = (0..=MAX_EVIDENCE_PER_FINDING)
        .map(|idx| SecurityEvidence {
            id: format!("sece_item_{idx:04}"),
            kind: SecurityEvidenceKind::Note,
            label: format!("note {idx}"),
            explanation: "detail".to_owned(),
            location: None,
            excerpt: None,
        })
        .collect();
    ev_cap_bundle.findings[0].occurrences[0]
        .evidence_ids
        .clear();
    let ev_err = store.put_bundle(&ev_cap_bundle).unwrap_err();
    assert!(matches!(ev_err, SecurityError::LimitExceeded(_)));

    // 5. Too many occurrences per finding (> 64) must fail closed in put_bundle.
    let mut occ_cap_bundle = build_sample_bundle("secscan_occ_cap_1", &ws.to_string_lossy());
    occ_cap_bundle.findings[0].occurrences = (0..=MAX_LOCATIONS_PER_OCCURRENCE)
        .map(|idx| SecurityOccurrence {
            id: format!("seco_item_{idx:04}"),
            locations: vec![SecurityLocation {
                path: "src/app.rs".to_owned(),
                start_line: u32::try_from(idx + 1).unwrap(),
                end_line: None,
                start_column: None,
                end_column: None,
                role: None,
            }],
            evidence_ids: Vec::new(),
        })
        .collect();
    let occ_err = store.put_bundle(&occ_cap_bundle).unwrap_err();
    assert!(matches!(occ_err, SecurityError::LimitExceeded(_)));

    assert_eq!(store.list_scans(None).unwrap().len(), 0);

    // 6. Valid validation.evidence_ids pointing to existing evidence persists cleanly.
    let mut valid_bundle = build_sample_bundle("secscan_valid_ev_1", &ws.to_string_lossy());
    valid_bundle.findings[0].validation.status = SecurityValidationStatus::Validated;
    valid_bundle.findings[0].validation.evidence_ids = vec![real_ev_id.clone()];
    store.put_bundle(&valid_bundle).unwrap();
    let loaded = store.get_bundle("secscan_valid_ev_1").unwrap().unwrap();
    assert_eq!(loaded.findings[0].validation.evidence_ids, vec![real_ev_id]);
}

// ============================================================================
// Blocker 5: Handle-confined SARIF writes & controlled SQLite/WAL/SHM confinement
// ============================================================================

#[tokio::test]
async fn sarif_export_confines_writes_and_rejects_reserved_metadata_and_symlinked_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("src/app.rs"),
        "let _ = std::process::Command::new(\"sh\");\n",
    )
    .unwrap();

    let tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws));
    let grants = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
    ];
    let plan = tool
        .execute(
            invocation_with_grants(serde_json::json!({ "action": "preflight" }), grants.clone()),
            tool_context(),
        )
        .await
        .unwrap();
    let plan_id = plan.details_json["plan"]["id"].as_str().unwrap().to_owned();
    let started = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": plan_id }),
                grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let scan_id = started.details_json["operation"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Reserved metadata paths (`.oms/...`, `.git/...`) must be rejected by ConfinedRoot.
    for reserved in [".oms/evil.sarif", ".git/evil.sarif"] {
        let err = tool
            .execute(
                invocation_with_grants(
                    serde_json::json!({
                        "action": "export_sarif",
                        "scan_id": scan_id,
                        "output_path": reserved
                    }),
                    grants.clone(),
                ),
                tool_context(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "reserved SARIF output path `{reserved}` must fail closed, got {err:?}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        // 1. Symlinked parent directory inside workspace must fail closed without writing outside.
        symlink(&outside, ws.join("linked_dir")).unwrap();
        let dir_err = tool
            .execute(
                invocation_with_grants(
                    serde_json::json!({
                        "action": "export_sarif",
                        "scan_id": scan_id,
                        "output_path": "linked_dir/report.sarif"
                    }),
                    grants.clone(),
                ),
                tool_context(),
            )
            .await
            .unwrap_err();
        assert!(matches!(dir_err, SdkError::CapabilityDenied(_)));
        assert!(!outside.join("report.sarif").exists());

        // 2. Symlinked leaf inside real workspace directory must fail closed without touching victim.
        std::fs::create_dir_all(ws.join("reports")).unwrap();
        let victim = outside.join("victim.sarif");
        std::fs::write(&victim, "original-untouched").unwrap();
        symlink(&victim, ws.join("reports/out.sarif")).unwrap();
        let leaf_err = tool
            .execute(
                invocation_with_grants(
                    serde_json::json!({
                        "action": "export_sarif",
                        "scan_id": scan_id,
                        "output_path": "reports/out.sarif"
                    }),
                    grants,
                ),
                tool_context(),
            )
            .await
            .unwrap_err();
        assert!(matches!(leaf_err, SdkError::CapabilityDenied(_)));
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "original-untouched"
        );
    }
}

#[test]
fn finding_store_persists_atomically_via_confined_handle_without_sidecars_and_detects_ancestor_replacement()
 {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();

    let store1 = FindingStore::open_in_workspace(&ws, None).unwrap();
    let db_path = store1.db_path().to_path_buf();
    let wal_path = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
    let shm_path = Path::new(&format!("{}-shm", db_path.display())).to_path_buf();
    let journal_path = Path::new(&format!("{}-journal", db_path.display())).to_path_buf();
    let lock_path = Path::new(&format!("{}.lock", db_path.display())).to_path_buf();

    assert!(db_path.exists());
    assert_eq!(
        store1.journal_mode().unwrap().to_ascii_lowercase(),
        "memory"
    );
    assert!(!wal_path.exists(), "must not create ambient -wal sidecar");
    assert!(!shm_path.exists(), "must not create ambient -shm sidecar");
    assert!(
        !journal_path.exists(),
        "must not create ambient -journal sidecar"
    );
    assert!(
        lock_path.is_file(),
        "persistent advisory lock file must remain while OS ownership is handle-confined"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let oms_mode = std::fs::symlink_metadata(ws.join(".oms"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            oms_mode, 0o700,
            "SQLite depth-1 `.oms` root directory must be owner-only 0700"
        );

        let file_mode = std::fs::symlink_metadata(&db_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            file_mode,
            0o600,
            "SQLite file `{}` must preserve owner-only 0600",
            db_path.display()
        );
    }

    // Already-open second store handle observes commits made by the first handle, and concurrent
    // multi-handle writes preserve every scan without lost updates under the handle-pinned lock.
    let store2 = FindingStore::open_in_workspace(&ws, None).unwrap();
    let bundle1 = build_sample_bundle("secscan_atomic_persist_1", &ws.to_string_lossy());
    store1.put_bundle(&bundle1).unwrap();
    assert_eq!(
        store2
            .get_scan("secscan_atomic_persist_1")
            .unwrap()
            .unwrap()
            .id,
        "secscan_atomic_persist_1"
    );

    let bundle2 = build_sample_bundle("secscan_atomic_persist_2", &ws.to_string_lossy());
    store2.put_bundle(&bundle2).unwrap();
    assert_eq!(store1.list_scans(None).unwrap().len(), 2);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let post_commit_mode = std::fs::symlink_metadata(&db_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            post_commit_mode, 0o600,
            "atomic commits must preserve 0600 permissions"
        );
    }
    assert!(!wal_path.exists() && !shm_path.exists() && lock_path.is_file());

    drop(store2);
    drop(store1);

    // Reopening after close reads both persisted scans cleanly.
    let store3 = FindingStore::open_in_workspace(&ws, None).unwrap();
    assert_eq!(store3.list_scans(None).unwrap().len(), 2);

    // Simulate concurrent ancestor replacement while the store handle is open: moving `.oms/security`
    // and symlinking it to an outside directory must fail closed on the next write without writing
    // a single byte outside.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tmp.path().join("outside_store");
        std::fs::create_dir_all(&outside).unwrap();
        let moved_aside = tmp.path().join("moved_security");
        let security_dir = ws.join(".oms").join("security");
        std::fs::rename(&security_dir, &moved_aside).unwrap();
        symlink(&outside, &security_dir).unwrap();

        let next_bundle = build_sample_bundle("secscan_after_swap_1", &ws.to_string_lossy());
        let swap_err = store3.put_bundle(&next_bundle).unwrap_err();
        assert!(
            matches!(swap_err, SecurityError::PathViolation(_)),
            "concurrent ancestor symlink swap must fail closed with PathViolation, got {swap_err:?}"
        );
        assert!(
            std::fs::read_dir(&outside).unwrap().next().is_none(),
            "outside directory must remain untouched after ancestor swap"
        );
    }
}

// ============================================================================
// Blocker 6: Host cancellation bridging & cooperative async static scanning
// ============================================================================

#[derive(Debug)]
struct CancelObservingRunner {
    started: Arc<Notify>,
    runner_saw_cancel: Arc<AtomicBool>,
}

#[async_trait]
impl SecurityScanRunner for CancelObservingRunner {
    async fn run_scan(
        &self,
        _workspace_root: &Path,
        _plan: &SecurityScanPlan,
        _scan_id: &str,
        _created_at: &str,
        _scrubber: &SecretScrubber,
        mut cancel: CancelSignal,
    ) -> Result<StaticScanOutput, SecurityError> {
        self.started.notify_one();
        cancel.cancelled().await;
        self.runner_saw_cancel.store(true, Ordering::SeqCst);
        Err(SecurityError::Cancelled(
            "runner observed bridged host cancellation".to_owned(),
        ))
    }
}

#[tokio::test]
async fn host_cancellation_bridges_into_runner_signal_and_cancels_active_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    let started = Arc::new(Notify::new());
    let runner_saw_cancel = Arc::new(AtomicBool::new(false));
    let mut cfg = SecurityCoordinatorConfig::new(&ws);
    cfg.runner = Arc::new(CancelObservingRunner {
        started: Arc::clone(&started),
        runner_saw_cancel: Arc::clone(&runner_saw_cancel),
    });
    let coordinator = Arc::new(SecurityCoordinator::new_lazy(cfg));
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();

    let (host_cancel_tx, host_cancel_sig) = CancelSignal::channel();
    let coord_task = Arc::clone(&coordinator);
    let plan_id = plan.id.clone();
    let scan_handle = tokio::spawn(async move {
        coord_task
            .start(&SecurityStartRequest::foreground(plan_id), host_cancel_sig)
            .await
    });

    started.notified().await;
    // Trigger ONLY host cancellation (do NOT call coordinator.cancel()).
    let _prev = host_cancel_tx.send_replace(true);

    let snapshot = scan_handle.await.unwrap().unwrap();
    assert_eq!(snapshot.state, SecurityOperationState::Cancelled);
    assert!(
        runner_saw_cancel.load(Ordering::SeqCst),
        "host external_cancel must bridge directly into runner's CancelSignal"
    );
    let persisted = coordinator
        .store()
        .unwrap()
        .get_scan(&snapshot.scan_id)
        .unwrap()
        .unwrap();
    assert_eq!(persisted.status, SecurityScanStatus::Cancelled);
}

#[tokio::test(flavor = "current_thread")]
async fn confined_static_scan_cooperatively_yields_and_honors_host_cancellation_on_single_thread_runtime()
 {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();

    // Create enough multi-line files across multiple async scan batches so a synchronous
    // non-yielding scanner would starve the current_thread executor until full completion.
    let body = "pub fn safe_line_value() -> u32 { 42 }\n".repeat(120);
    for idx in 0..240 {
        std::fs::write(ws.join(format!("src/module_{idx:03}.rs")), &body).unwrap();
    }

    let tool = Arc::new(SecurityScanTool::new(SecurityScanToolConfig::new(&ws)));
    let grants = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
    ];
    let plan_out = tool
        .execute(
            invocation_with_grants(serde_json::json!({ "action": "preflight" }), grants.clone()),
            tool_context(),
        )
        .await
        .unwrap();
    let plan_id = plan_out.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (host_cancel_tx, host_cancel_sig) = CancelSignal::channel();
    let cancel_fired = Arc::new(AtomicBool::new(false));
    let cancel_fired_task = Arc::clone(&cancel_fired);

    // Trigger host cancellation from a sibling task on the SAME single-threaded Tokio executor.
    let cancel_task = tokio::spawn(async move {
        tokio::task::yield_now().await;
        cancel_fired_task.store(true, Ordering::SeqCst);
        let _prev = host_cancel_tx.send_replace(true);
    });

    let start_result = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": plan_id }),
                grants,
            ),
            tool_context_with_cancel(host_cancel_sig),
        )
        .await;
    cancel_task.await.unwrap();
    assert!(
        cancel_fired.load(Ordering::SeqCst),
        "cancellation task must be able to run cooperatively on current_thread runtime"
    );

    match start_result {
        Ok(out) => {
            assert_eq!(
                out.details_json["operation"]["state"], "cancelled",
                "host cancellation must cancel scan instead of completing"
            );
            let scan_id = out.details_json["operation"]["scan_id"].as_str().unwrap();
            let persisted = tool
                .coordinator()
                .store()
                .unwrap()
                .get_scan(scan_id)
                .unwrap()
                .unwrap();
            assert_eq!(persisted.status, SecurityScanStatus::Cancelled);
        }
        Err(SdkError::Cancelled(_)) => {
            // Cancelled during plan freshness verification before execution started — also valid
            // fail-closed cooperative cancellation.
        }
        Err(other) => panic!("expected cancelled scan result, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn confined_static_scan_runner_yields_and_cancels_cooperatively_mid_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();

    let body = "pub fn benign_item() -> usize { 1 }\n".repeat(200);
    for idx in 0..160 {
        std::fs::write(ws.join(format!("src/file_{idx:03}.rs")), &body).unwrap();
    }

    let coordinator = SecurityCoordinator::new_lazy(SecurityCoordinatorConfig::new(&ws));
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();

    let (cancel_tx, cancel_sig) = CancelSignal::channel();
    let cancel_task = tokio::spawn(async move {
        tokio::task::yield_now().await;
        let _prev = cancel_tx.send_replace(true);
    });

    let runner = ConfinedStaticScanRunner::default();
    let err = runner
        .run_scan(
            &ws,
            &plan,
            "secscan_cooperative_cancel_01",
            "2026-12-26T00:00:00.000Z",
            &SecretScrubber::new(),
            cancel_sig,
        )
        .await
        .unwrap_err();
    cancel_task.await.unwrap();

    assert!(
        matches!(err, SecurityError::Cancelled(_)),
        "ConfinedStaticScanRunner must yield and return Cancelled, got {err:?}"
    );
}

#[test]
fn sarif_import_rejects_result_exceeding_max_locations_per_occurrence() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/app.rs"), "fn main() {}\n").unwrap();

    let locations: Vec<serde_json::Value> = (1..=(MAX_LOCATIONS_PER_OCCURRENCE + 1))
        .map(|line| {
            serde_json::json!({
                "physicalLocation": {
                    "artifactLocation": { "uri": "src/app.rs" },
                    "region": { "startLine": line }
                }
            })
        })
        .collect();
    let doc = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "scanner" } },
            "results": [{
                "ruleId": "ext.many-locs",
                "message": { "text": "too many locations" },
                "locations": locations
            }]
        }]
    });

    let err = oms_tool_security::SarifCodec::import_sarif_2_1(
        &serde_json::to_vec(&doc).unwrap(),
        &oms_tool_security::SarifImportOptions::new(&repo),
    )
    .unwrap_err();
    assert!(
        matches!(err, SecurityError::LimitExceeded(_)),
        "SARIF result exceeding MAX_LOCATIONS_PER_OCCURRENCE must fail closed, got {err:?}"
    );
}

#[tokio::test]
async fn cloud_pull_unknown_coverage_and_deferred_items_fail_closed_in_lineage_comparison() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("src/vuln.rs"),
        "let _ = std::process::Command::new(\"sh\");\n",
    )
    .unwrap();

    let secret_handle = SecretHandleId::new("cloud-oauth").unwrap();
    let broker = Arc::new(CountingCloudBroker::new());
    let mut cloud_cfg = CloudClientConfig::new(secret_handle.clone());
    cloud_cfg.dns_resolver = Arc::new(StaticCloudDnsResolver::new().with_record(
        "chatgpt.com",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    cloud_cfg.clock = Arc::new(FixedClock::new(1_766_700_000_000));
    let client = Arc::new(
        CloudSecurityClient::new(
            Arc::clone(&broker) as Arc<dyn HttpCredentialBroker>,
            cloud_cfg,
        )
        .unwrap(),
    );
    let tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws).with_cloud_client(client));

    // 1. Run a complete local baseline scan capturing 1 vulnerability.
    let local_grants = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
    ];
    let plan_out = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                local_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let plan_id = plan_out.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let start_out = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": plan_id }),
                local_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let baseline_scan_id = start_out.details_json["operation"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(start_out.details_json["operation"]["finding_count"], 1);

    // 2. Pull cloud results (returns 0 findings with status=Completed, completeness=Unknown,
    // deferred=["cloud-coverage"]).
    let cloud_pull_grants = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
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
    let pull_out = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "cloud_pull",
                    "cloud_configuration_id": "cfg_op_1"
                }),
                cloud_pull_grants,
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let cloud_scan_id = pull_out.details_json["imported_scan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let store = tool.coordinator().store().unwrap();
    let baseline_bundle = store.get_bundle(&baseline_scan_id).unwrap().unwrap();
    let cloud_bundle = store.get_bundle(&cloud_scan_id).unwrap().unwrap();
    assert_eq!(cloud_bundle.scan.status, SecurityScanStatus::Completed);
    assert_eq!(
        cloud_bundle.scan.coverage.completeness,
        SecurityCoverageCompleteness::Unknown
    );
    assert_ne!(cloud_bundle.scan.coverage.deferred.len(), 0);
    assert_eq!(cloud_bundle.findings.len(), 0);

    // 3. Direct and tool-level lineage comparisons MUST fail closed instead of reporting the
    // absent baseline finding as Resolved.
    let direct_err = FindingComparison::compare_lineage(&baseline_bundle, &cloud_bundle)
        .expect_err("cloud import with Unknown coverage must fail closed in lineage comparison");
    assert!(matches!(direct_err, SecurityError::InvalidArgument(_)));

    let tool_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "compare",
                    "before_scan_id": baseline_scan_id,
                    "after_scan_id": cloud_scan_id,
                    "compare_mode": "lineage"
                }),
                vec![tree_read_grant()],
            ),
            tool_context(),
        )
        .await
        .expect_err("compare action in lineage mode must reject Unknown cloud coverage");
    assert!(matches!(tool_err, SdkError::InvalidArgument(_)));

    // 4. Producer differential comparison remains allowed for cross-producer analysis.
    let diff_out = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "compare",
                    "before_scan_id": baseline_scan_id,
                    "after_scan_id": cloud_scan_id,
                    "compare_mode": "differential"
                }),
                vec![tree_read_grant()],
            ),
            tool_context(),
        )
        .await
        .unwrap();
    assert_eq!(
        diff_out.details_json["differential"]["reference_finding_count"],
        1
    );

    // 5. SARIF imports also persist Completed + Unknown + deferred and must fail closed.
    let empty_sarif = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "external-scanner" } },
            "results": []
        }]
    });
    let sarif_bundle = oms_tool_security::SarifCodec::import_sarif_2_1(
        &serde_json::to_vec(&empty_sarif).unwrap(),
        &oms_tool_security::SarifImportOptions::new(&ws),
    )
    .unwrap();
    assert_eq!(sarif_bundle.scan.status, SecurityScanStatus::Completed);
    assert_eq!(
        sarif_bundle.scan.coverage.completeness,
        SecurityCoverageCompleteness::Unknown
    );
    let sarif_lineage_err = FindingComparison::compare_lineage(&baseline_bundle, &sarif_bundle)
        .expect_err("SARIF import with Unknown coverage must fail closed in lineage comparison");
    assert!(matches!(
        sarif_lineage_err,
        SecurityError::InvalidArgument(_)
    ));
}

#[test]
fn lineage_comparison_requires_complete_coverage_and_zero_deferred_items() {
    let before = build_sample_bundle("secscan_lineage_before_1", "/tmp/demo");

    // 1. Completed + Unknown completeness + empty deferred -> MUST fail closed.
    let mut unknown_empty_deferred = build_sample_bundle("secscan_lineage_unknown_1", "/tmp/demo");
    unknown_empty_deferred.findings.clear();
    unknown_empty_deferred.scan.finding_ids.clear();
    unknown_empty_deferred.scan.coverage.completeness = SecurityCoverageCompleteness::Unknown;
    unknown_empty_deferred.scan.coverage.deferred.clear();
    let unknown_err = FindingComparison::compare_lineage(&before, &unknown_empty_deferred)
        .expect_err("Unknown completeness must fail closed even with empty deferred");
    assert!(matches!(unknown_err, SecurityError::InvalidArgument(_)));

    // 2. Completed + Partial completeness + empty deferred -> MUST fail closed.
    let mut partial_empty_deferred = build_sample_bundle("secscan_lineage_partial_1", "/tmp/demo");
    partial_empty_deferred.findings.clear();
    partial_empty_deferred.scan.finding_ids.clear();
    partial_empty_deferred.scan.coverage.completeness = SecurityCoverageCompleteness::Partial;
    partial_empty_deferred.scan.coverage.deferred.clear();
    let partial_err = FindingComparison::compare_lineage(&before, &partial_empty_deferred)
        .expect_err("Partial completeness must fail closed");
    assert!(matches!(partial_err, SecurityError::InvalidArgument(_)));

    // 3. Completed + Complete completeness + non-empty deferred -> MUST fail closed.
    let mut complete_with_deferred = build_sample_bundle("secscan_lineage_deferred_1", "/tmp/demo");
    complete_with_deferred.findings.clear();
    complete_with_deferred.scan.finding_ids.clear();
    complete_with_deferred.scan.coverage.completeness = SecurityCoverageCompleteness::Complete;
    complete_with_deferred.scan.coverage.deferred = vec![SecurityCoverageDeferred {
        id: "deferred-subtree".to_owned(),
        reason: "Subtree skipped during scan".to_owned(),
        paths: vec!["src/app.rs".to_owned()],
    }];
    let deferred_err = FindingComparison::compare_lineage(&before, &complete_with_deferred)
        .expect_err("Non-empty deferred coverage must fail closed even when Complete");
    assert!(matches!(deferred_err, SecurityError::InvalidArgument(_)));

    // 4. Completed + Complete completeness + empty deferred -> certifies Resolved.
    let mut clean_after = build_sample_bundle("secscan_lineage_complete_1", "/tmp/demo");
    clean_after.findings.clear();
    clean_after.scan.finding_ids.clear();
    clean_after.scan.coverage.completeness = SecurityCoverageCompleteness::Complete;
    clean_after.scan.coverage.deferred.clear();
    let report = FindingComparison::compare_lineage(&before, &clean_after).unwrap();
    assert_eq!(report.resolved, 1);
    assert_eq!(report.unchanged, 0);
    assert_eq!(report.introduced, 0);
}

fn build_multi_finding_bundle(
    scan_id: &str,
    repo_root: &str,
    finding_count: usize,
    summary_pad_bytes: usize,
) -> SecurityScanBundle {
    let producer = SecurityProducer {
        kind: SecurityProducerKind::OmsNative,
        name: "OMS Native Security".to_owned(),
        version: Some("1.0.0".to_owned()),
        vendor: Some("OMS".to_owned()),
        revision: None,
    };
    let pad = "a".repeat(summary_pad_bytes);
    let mut findings = Vec::with_capacity(finding_count);
    let mut finding_ids = Vec::with_capacity(finding_count);
    for idx in 0..finding_count {
        let loc = SecurityLocation {
            path: format!("src/mod_{idx:04}.rs"),
            start_line: u32::try_from(idx + 1).unwrap(),
            end_line: Some(u32::try_from(idx + 1).unwrap()),
            start_column: Some(1),
            end_column: None,
            role: Some("primary".to_owned()),
        };
        let rule_id = format!("oms.sec.rule-{idx:04}");
        let fingerprint = create_finding_fingerprint(FindingFingerprintInput {
            rule_id: &rule_id,
            category: "injection",
            anchor: None,
            locations: std::slice::from_ref(&loc),
        });
        let finding_id = create_finding_id(&fingerprint);
        let ev_id = create_evidence_id(&fingerprint, "Matched line", 0);
        let occ_id = create_occurrence_id(&fingerprint, std::slice::from_ref(&loc));
        finding_ids.push(finding_id.clone());
        findings.push(SecurityFinding {
            id: finding_id,
            scan_id: scan_id.to_owned(),
            fingerprint,
            rule_id,
            anchor: None,
            title: format!("Finding {idx}"),
            summary: format!("Detail {idx}: {pad}"),
            severity: SecuritySeverity {
                level: SecuritySeverityLevel::High,
                score: Some(8.0),
                scoring_system: Some("CVSS-3.1".to_owned()),
                vector: None,
                rationale: None,
            },
            confidence: SecurityConfidence {
                level: SecurityConfidenceLevel::High,
                rationale: None,
            },
            taxonomy: SecurityTaxonomy {
                category: "injection".to_owned(),
                cwe: vec!["CWE-78".to_owned()],
                tags: Vec::new(),
            },
            occurrences: vec![SecurityOccurrence {
                id: occ_id,
                locations: vec![loc.clone()],
                evidence_ids: vec![ev_id.clone()],
            }],
            evidence: vec![SecurityEvidence {
                id: ev_id,
                kind: SecurityEvidenceKind::Code,
                label: "Matched line".to_owned(),
                explanation: "Detected command sink".to_owned(),
                location: Some(loc),
                excerpt: Some("Command::new(\"sh\")".to_owned()),
            }],
            remediation: None,
            validation: SecurityValidation {
                status: SecurityValidationStatus::Unvalidated,
                summary: None,
                evidence_ids: Vec::new(),
                validated_at: None,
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
                metadata: BTreeMap::new(),
            },
            extensions: BTreeMap::new(),
        });
    }

    SecurityScanBundle {
        scan: SecurityScan {
            id: scan_id.to_owned(),
            project_key: encode_project_key(repo_root),
            status: SecurityScanStatus::Completed,
            created_at: "2026-12-26T00:00:00.000Z".to_owned(),
            started_at: Some("2026-12-26T00:00:00.000Z".to_owned()),
            completed_at: Some("2026-12-26T00:00:01.000Z".to_owned()),
            plan_id: None,
            target: SecurityTarget {
                kind: SecurityTargetKind::Repository,
                repository_root: repo_root.to_owned(),
                display_name: "repo".to_owned(),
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
            finding_ids,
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
        findings,
        report: None,
    }
}

#[test]
fn finding_store_meters_actual_sqlite_and_index_bytes_and_fails_closed_before_exceeding_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();

    // 1. Measure real SQLite B-tree + 5-index write amplification on a multi-finding bundle.
    let probe_store =
        FindingStore::open_in_workspace(&ws, Some(Path::new("probe.sqlite"))).unwrap();
    let amplified_bundle =
        build_multi_finding_bundle("secscan_amp_probe_01", &ws.to_string_lossy(), 120, 1_800);
    let raw_json_bytes: u64 = u64::try_from(
        serde_json::to_string(&amplified_bundle.scan).unwrap().len()
            + amplified_bundle
                .findings
                .iter()
                .map(|item| serde_json::to_string(item).unwrap().len())
                .sum::<usize>(),
    )
    .unwrap();
    probe_store.put_bundle(&amplified_bundle).unwrap();
    let actual_sqlite_bytes = probe_store.last_write_bytes();
    let on_disk_bytes = std::fs::metadata(probe_store.db_path()).unwrap().len();
    assert_eq!(actual_sqlite_bytes, on_disk_bytes);
    assert!(
        actual_sqlite_bytes > raw_json_bytes,
        "expected SQLite B-tree + index amplification ({actual_sqlite_bytes} > {raw_json_bytes})"
    );

    // 2. Grant strictly larger than raw JSON payload yet smaller than actual serialized SQLite
    // bytes MUST fail closed with CapabilityDenied BEFORE writing the database file!
    let tight_grant = raw_json_bytes + ((actual_sqlite_bytes - raw_json_bytes) / 2);
    assert!(tight_grant > raw_json_bytes && tight_grant < actual_sqlite_bytes);

    let metered_store =
        FindingStore::open_in_workspace(&ws, Some(Path::new("metered.sqlite"))).unwrap();
    let baseline_disk_bytes = std::fs::read(metered_store.db_path()).unwrap();
    let meter = WriteByteMeter::for_fs_write_grant(Some(tight_grant));
    let err = metered_store
        .put_bundle_metered(&amplified_bundle, Some(&meter))
        .expect_err("SQLite write amplification exceeding FsWrite grant must fail closed");
    assert!(
        matches!(err, SecurityError::CapabilityDenied(_)),
        "expected CapabilityDenied when actual SQLite bytes exceed grant, got {err:?}"
    );
    assert!(
        meter.bytes_written() <= tight_grant,
        "actual bytes written ({}) must never exceed grant ({tight_grant})",
        meter.bytes_written()
    );
    assert_eq!(
        std::fs::read(metered_store.db_path()).unwrap(),
        baseline_disk_bytes,
        "rejected over-budget commit must leave on-disk DB completely unchanged"
    );
    assert!(
        metered_store.list_scans(None).unwrap().is_empty(),
        "rejected over-budget commit must not leak dirty in-memory rows to subsequent reads"
    );

    // 3. Grant covering actual serialized SQLite bytes + lockfile succeeds cleanly and records
    // exact byte accounting <= grant.
    let exact_meter = WriteByteMeter::for_fs_write_grant(Some(actual_sqlite_bytes + 512));
    metered_store
        .put_bundle_metered(&amplified_bundle, Some(&exact_meter))
        .unwrap();
    assert_eq!(metered_store.last_write_bytes(), actual_sqlite_bytes);
    assert!(exact_meter.bytes_written() <= actual_sqlite_bytes + 512);
    assert_eq!(metered_store.list_scans(None).unwrap().len(), 1);
}

#[tokio::test]
async fn tool_start_and_cloud_pull_fail_closed_when_cumulative_actual_sqlite_writes_exceed_16_mib_grant()
 {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("src/vuln.rs"),
        "let _ = std::process::Command::new(\"sh\");\n",
    )
    .unwrap();

    // Seed the workspace store with existing scans so the on-disk SQLite DB is ~9 MiB: a single
    // commit (~9 MiB) fits inside 16 MiB, while a `start` invocation requiring 2 full-DB commits
    // (~18 MiB cumulative) MUST fail closed BEFORE exceeding the 16 MiB FsWrite grant!
    let store = FindingStore::open_in_workspace(&ws, None).unwrap();
    for idx in 0..3 {
        let mut big =
            build_sample_bundle(&format!("secscan_prefill_{idx:02}"), &ws.to_string_lossy());
        big.report = Some("R".repeat(3 * 1024 * 1024));
        store.put_bundle(&big).unwrap();
    }
    let pre_start_size = std::fs::metadata(store.db_path()).unwrap().len();
    assert!(
        pre_start_size > 9 * 1024 * 1024 && pre_start_size < DEFAULT_MAX_WRITE_BYTES,
        "expected ~9 MiB pre-populated DB, got {pre_start_size}"
    );

    let tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws));
    let grants_16_mib = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
    ];

    // Preflight does 1 commit (~9 MiB <= 16 MiB), so it succeeds cleanly.
    let plan_out = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let plan_id = plan_out.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Foreground `start` writes `Reviewing` (~9 MiB) and then attempts `Completed` (~9 MiB),
    // reaching ~18 MiB > 16 MiB grant — MUST fail closed with CapabilityDenied before the 2nd write!
    let start_err = tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": plan_id }),
                grants_16_mib,
            ),
            tool_context(),
        )
        .await
        .expect_err(
            "cumulative actual SQLite writes exceeding 16 MiB FsWrite grant must fail closed",
        );
    assert!(
        matches!(start_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied when cumulative invocation writes exceed 16 MiB, got {start_err:?}"
    );

    // 2. Also verify `cloud_pull` fails closed BEFORE exceeding a 16 MiB FsWrite grant when
    // appending an imported cloud scan pushes the serialized SQLite DB past 16 MiB.
    let ws_cloud = tmp.path().join("repo_cloud");
    std::fs::create_dir_all(&ws_cloud).unwrap();
    let cloud_store = FindingStore::open_in_workspace(&ws_cloud, None).unwrap();
    for idx in 0..4 {
        let mut big = build_sample_bundle(
            &format!("secscan_cloud_prefill_{idx:02}"),
            &ws_cloud.to_string_lossy(),
        );
        big.report = Some("C".repeat(3_800_000));
        cloud_store.put_bundle(&big).unwrap();
    }
    let pre_pull_bytes = std::fs::read(cloud_store.db_path()).unwrap();
    assert!(
        pre_pull_bytes.len() > 14 * 1024 * 1024
            && u64::try_from(pre_pull_bytes.len()).unwrap() < DEFAULT_MAX_WRITE_BYTES,
        "expected ~14.6 MiB pre-populated cloud store, got {}",
        pre_pull_bytes.len()
    );

    let secret_handle = SecretHandleId::new("cloud-oauth").unwrap();
    let mut huge_detail = BTreeMap::new();
    huge_detail.insert(
        "cf_huge_1".to_owned(),
        serde_json::json!({
            "hid": "cf_huge_1",
            "configured_scan_id": "cfg_target",
            "commit_analysis": {
                "title": "Large cloud finding",
                "description": "D".repeat(2_000_000),
                "relevant_lines": [{ "path": "src/a.rs", "start_line_number": 1 }]
            }
        }),
    );
    let broker = Arc::new(ScriptedCloudBroker {
        summary_items: serde_json::json!([{
            "hid": "cf_huge_1",
            "configured_scan_id": "cfg_target"
        }]),
        details_by_id: huge_detail,
        detail_fetches: AtomicUsize::new(0),
    });
    let client = Arc::new(make_cloud_client(broker));
    let cloud_tool =
        SecurityScanTool::new(SecurityScanToolConfig::new(&ws_cloud).with_cloud_client(client));
    let cloud_pull_grants = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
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
    let pull_err = cloud_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "cloud_pull",
                    "cloud_configuration_id": "cfg_target"
                }),
                cloud_pull_grants,
            ),
            tool_context(),
        )
        .await
        .expect_err("cloud_pull pushing serialized SQLite DB over 16 MiB must fail closed");
    assert!(
        matches!(pull_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied on over-budget cloud_pull, got {pull_err:?}"
    );
    assert_eq!(
        std::fs::read(cloud_store.db_path()).unwrap(),
        pre_pull_bytes,
        "over-budget cloud_pull must not modify on-disk SQLite database"
    );
}

#[cfg(unix)]
#[test]
fn finding_store_live_concurrent_ancestor_swap_never_leaks_files_outside_workspace() {
    use std::{os::unix::fs::symlink, sync::Barrier};

    for (swap_rel, db_rel) in [
        ("confined_sub", "confined_sub/findings.sqlite"),
        (".oms/security", ".oms/security/findings.sqlite"),
        (".oms", ".oms/security/findings.sqlite"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        std::fs::create_dir_all(ws.join(".oms/security")).unwrap();
        std::fs::create_dir_all(ws.join("confined_sub")).unwrap();
        let target_dir = ws.join(swap_rel);
        let outside = tmp.path().join("outside_race");
        std::fs::create_dir_all(&outside).unwrap();
        let moved_aside = tmp.path().join("moved_race_dir");

        let iterations = 24;

        for iter in 0..iterations {
            let barrier = Arc::new(Barrier::new(2));
            let swap_barrier = Arc::clone(&barrier);
            let swap_target = target_dir.clone();
            let swap_moved = moved_aside.clone();
            let swap_outside = outside.clone();

            let attacker = std::thread::spawn(move || {
                swap_barrier.wait();
                if std::fs::rename(&swap_target, &swap_moved).is_ok() {
                    drop(symlink(&swap_outside, &swap_target));
                }
            });

            barrier.wait();
            let open_res = FindingStore::open_in_workspace(&ws, Some(Path::new(db_rel)));
            if let Ok(store) = open_res {
                let bundle =
                    build_sample_bundle(&format!("secscan_race_{iter:03}"), &ws.to_string_lossy());
                if let Err(err) = store.put_bundle(&bundle) {
                    assert!(
                        matches!(err, SecurityError::PathViolation(_)),
                        "failed race write must fail closed with PathViolation, got {err:?}"
                    );
                }
            } else if let Err(err) = open_res {
                assert!(
                    matches!(err, SecurityError::PathViolation(_)),
                    "failed race open must fail closed with PathViolation, got {err:?}"
                );
            }

            attacker.join().unwrap();

            assert!(
                std::fs::read_dir(&outside).unwrap().next().is_none(),
                "outside directory must remain 100% empty during live race on `{swap_rel}` (iter {iter})"
            );

            // Restore the real directory before the next iteration.
            if std::fs::symlink_metadata(&target_dir)
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                std::fs::remove_file(&target_dir).unwrap();
                std::fs::rename(&moved_aside, &target_dir).unwrap();
            }
        }
    }
}

#[test]
fn finding_store_observes_cross_handle_update_even_when_sqlite_length_and_header_are_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();

    let store1 = FindingStore::open_in_workspace(&ws, None).unwrap();
    let store2 = FindingStore::open_in_workspace(&ws, None).unwrap();
    let initial_bytes = std::fs::read(store1.db_path()).unwrap();

    let plan1 = SecurityScanPlan {
        id: "secplan_samehdr_01".to_owned(),
        project_key: encode_project_key(&ws.to_string_lossy()),
        created_at: "2026-12-28T00:00:00Z".to_owned(),
        repository_root: ws.to_string_lossy().into_owned(),
        target: SecurityTarget {
            kind: SecurityTargetKind::Repository,
            repository_root: ws.to_string_lossy().into_owned(),
            display_name: "repo".to_owned(),
            revision: None,
            base_revision: None,
            head_revision: None,
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
            tree_digest: "tree_digest_1".to_owned(),
        },
        knowledge_bases: Vec::new(),
        model: SecurityModelRef {
            provider: "test".to_owned(),
            model_id: "test-model".to_owned(),
            thinking_level: None,
        },
        config_fingerprint: "cfg_fp_1".to_owned(),
        workflow_fingerprint: "wf_fp_1".to_owned(),
        fingerprint: "fp_samehdr_01".to_owned(),
    };
    store1.put_plan(&plan1).unwrap();

    // Confirm SQLite's :memory: pager keeps both file length and 100-byte header identical across
    // this small insert so the regression test genuinely exercises full SHA-256 change detection.
    let after_plan1_bytes = std::fs::read(store1.db_path()).unwrap();
    assert_eq!(
        after_plan1_bytes.len(),
        initial_bytes.len(),
        "small insert should fit inside existing SQLite page allocation"
    );
    assert_eq!(
        after_plan1_bytes.get(..100),
        initial_bytes.get(..100),
        "expected :memory: pager to leave 100-byte SQLite header identical"
    );
    assert_ne!(after_plan1_bytes, initial_bytes);

    // Handle 2 must observe handle 1's commit immediately rather than returning a stale cache hit.
    let loaded = store2
        .get_plan("secplan_samehdr_01")
        .unwrap()
        .expect("store2 must observe plan1 even when length and 100-byte header did not change");
    assert_eq!(loaded.fingerprint, "fp_samehdr_01");

    // Subsequent write through handle 2 must preserve plan1 alongside plan2 (zero lost updates).
    let mut plan2 = plan1;
    plan2.id = "secplan_samehdr_02".to_owned();
    plan2.fingerprint = "fp_samehdr_02".to_owned();
    store2.put_plan(&plan2).unwrap();

    assert!(store1.get_plan("secplan_samehdr_01").unwrap().is_some());
    assert!(store1.get_plan("secplan_samehdr_02").unwrap().is_some());
}

#[test]
fn finding_store_rejects_nested_oms_and_reserved_paths_without_creating_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();

    for forbidden in [
        "nested/.oms/findings.sqlite",
        ".oms/.oms/findings.sqlite",
        "a/b/.oms/security/findings.sqlite",
        ".oms/security/.oms/findings.sqlite",
        ".git/findings.sqlite",
        "sub/.git/findings.sqlite",
        ".oms-evil/findings.sqlite",
    ] {
        let err = FindingStore::open_in_workspace(&ws, Some(Path::new(forbidden)))
            .expect_err("nested `.oms` or reserved metadata store path must be rejected");
        assert!(
            matches!(err, SecurityError::PathViolation(_)),
            "expected PathViolation for `{forbidden}`, got {err:?}"
        );
    }

    assert!(
        !ws.join("nested").exists()
            && !ws.join("a").exists()
            && !ws.join(".oms").exists()
            && !ws.join(".git").exists()
            && !ws.join(".oms-evil").exists(),
        "rejected store paths must not create any directories in the workspace"
    );
}

#[tokio::test]
async fn readonly_tool_actions_never_write_chmod_or_migrate_missing_empty_or_unmigrated_stores() {
    let tmp = tempfile::tempdir().unwrap();
    let read_only_grants = vec![tree_read_grant()];

    // Case 1: Fresh workspace with no `.oms` directory at all.
    let ws_fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&ws_fresh).unwrap();
    let fresh_tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws_fresh));
    let list_out = fresh_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "list" }),
                read_only_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    assert_eq!(list_out.details_json["scans"], serde_json::json!([]));
    assert!(
        fresh_tool
            .execute(
                invocation_with_grants(
                    serde_json::json!({ "action": "status", "operation_id": "secop_missing_1" }),
                    read_only_grants.clone(),
                ),
                tool_context(),
            )
            .await
            .is_err()
    );
    assert!(
        !ws_fresh.join(".oms").exists(),
        "read-only actions on fresh workspace must not create `.oms`"
    );

    // Case 2: Pre-existing loose-permission `.oms/security` with a 0-byte `findings.sqlite`.
    let ws_empty = tmp.path().join("empty_db");
    let empty_oms = ws_empty.join(".oms");
    let empty_sec = empty_oms.join("security");
    std::fs::create_dir_all(&empty_sec).unwrap();
    let empty_db = empty_sec.join("findings.sqlite");
    std::fs::write(&empty_db, b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&empty_oms, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&empty_sec, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let empty_tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws_empty));
    let empty_list = empty_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "list" }),
                read_only_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    assert_eq!(empty_list.details_json["scans"], serde_json::json!([]));
    for req in [
        serde_json::json!({ "action": "status", "operation_id": "secop_empty_1" }),
        serde_json::json!({
            "action": "compare",
            "before_scan_id": "secscan_empty_a",
            "after_scan_id": "secscan_empty_b"
        }),
        serde_json::json!({ "action": "export_sarif", "scan_id": "secscan_empty_a" }),
    ] {
        assert!(
            empty_tool
                .execute(
                    invocation_with_grants(req, read_only_grants.clone()),
                    tool_context()
                )
                .await
                .is_err()
        );
    }
    // `export_sarif` with `output_path` and FsWrite grant on a 0-byte DB must also fail NotFound
    // without initializing the DB or creating `output_path`.
    assert!(
        empty_tool
            .execute(
                invocation_with_grants(
                    serde_json::json!({
                        "action": "export_sarif",
                        "scan_id": "secscan_empty_a",
                        "output_path": "reports/empty.sarif"
                    }),
                    vec![
                        tree_read_grant(),
                        write_grant(Some(DEFAULT_MAX_WRITE_BYTES))
                    ],
                ),
                tool_context(),
            )
            .await
            .is_err()
    );
    assert!(
        std::fs::read(&empty_db).unwrap().is_empty(),
        "0-byte findings.sqlite must remain 0 bytes after read-only actions"
    );
    assert!(!empty_sec.join("findings.sqlite.lock").exists());
    assert!(!ws_empty.join("reports/empty.sarif").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&empty_oms)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "read-only actions must not chmod `.oms`"
        );
        assert_eq!(
            std::fs::symlink_metadata(&empty_sec)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "read-only actions must not chmod `.oms/security`"
        );
    }

    // Case 3: Pre-existing valid SQLite file with `PRAGMA user_version = 0`.
    let ws_unmigrated = tmp.path().join("unmigrated_db");
    let unmig_oms = ws_unmigrated.join(".oms");
    let unmig_sec = unmig_oms.join("security");
    std::fs::create_dir_all(&unmig_sec).unwrap();
    let unmig_db = unmig_sec.join("findings.sqlite");
    let mut mem = rusqlite::Connection::open_in_memory().unwrap();
    mem.execute_batch("CREATE TABLE stub(id INTEGER PRIMARY KEY); PRAGMA user_version = 0;")
        .unwrap();
    let unmig_bytes = mem.serialize(rusqlite::MAIN_DB).unwrap().to_vec();
    std::fs::write(&unmig_db, &unmig_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&unmig_oms, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&unmig_sec, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let unmig_tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws_unmigrated));
    let unmig_list = unmig_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "list" }),
                read_only_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    assert_eq!(unmig_list.details_json["scans"], serde_json::json!([]));
    assert!(
        unmig_tool
            .execute(
                invocation_with_grants(
                    serde_json::json!({ "action": "status", "operation_id": "secop_unmig_1" }),
                    read_only_grants.clone(),
                ),
                tool_context(),
            )
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read(&unmig_db).unwrap(),
        unmig_bytes,
        "read-only actions must never migrate or write to a user_version=0 SQLite file"
    );
    assert!(!unmig_sec.join("findings.sqlite.lock").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&unmig_oms)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "read-only actions on user_version=0 DB must not chmod `.oms`"
        );
    }

    // Case 4: Pre-existing migrated DB inside loose `0o755` directories is readable by FsRead
    // actions without modifying file bytes or directory permissions.
    let ws_valid = tmp.path().join("valid_ro");
    std::fs::create_dir_all(&ws_valid).unwrap();
    let seeded = FindingStore::open_in_workspace(&ws_valid, None).unwrap();
    let bundle = build_sample_bundle("secscan_valid_ro_1", &ws_valid.to_string_lossy());
    seeded.put_bundle(&bundle).unwrap();
    let valid_db = seeded.db_path().to_path_buf();
    let valid_bytes = std::fs::read(&valid_db).unwrap();
    drop(seeded);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            ws_valid.join(".oms"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    let valid_tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws_valid));
    let listed = valid_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "list" }),
                read_only_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    assert_eq!(listed.details_json["scans"].as_array().unwrap().len(), 1);
    let sarif_out = valid_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "export_sarif",
                    "scan_id": "secscan_valid_ro_1"
                }),
                read_only_grants,
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let sarif_doc: serde_json::Value =
        serde_json::from_str(sarif_out.details_json["sarif"].as_str().unwrap()).unwrap();
    assert!(sarif_doc["runs"].is_array());
    assert_eq!(
        std::fs::read(&valid_db).unwrap(),
        valid_bytes,
        "read-only actions on migrated DB must leave file bytes untouched"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(ws_valid.join(".oms"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "read-only actions on migrated DB must not chmod `.oms`"
        );
    }
}

#[derive(Debug)]
struct FailingScanRunner;

#[async_trait]
impl SecurityScanRunner for FailingScanRunner {
    async fn run_scan(
        &self,
        _workspace_root: &Path,
        _plan: &SecurityScanPlan,
        _scan_id: &str,
        _created_at: &str,
        _scrubber: &SecretScrubber,
        _cancel: CancelSignal,
    ) -> Result<StaticScanOutput, SecurityError> {
        Err(SecurityError::Store("simulated scanner failure".to_owned()))
    }
}

fn seed_workspace_db_with_padded_scans(
    ws: &Path,
    scan_count: usize,
    report_bytes_each: usize,
) -> u64 {
    let store = FindingStore::open_in_workspace(ws, None).unwrap();
    for idx in 0..scan_count {
        let mut big =
            build_sample_bundle(&format!("secscan_r3_seed_{idx:02}"), &ws.to_string_lossy());
        big.report = Some("Z".repeat(report_bytes_each));
        store.put_bundle(&big).unwrap();
    }
    std::fs::metadata(store.db_path()).unwrap().len()
}

#[tokio::test]
async fn tool_start_over_budget_failure_and_cancellation_propagate_capability_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let grants_16_mib = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
    ];

    // Subcase A: Foreground runner failure after `Running` commit (~9 MiB) cannot afford the
    // terminal `Failed` commit (~18 MiB > 16 MiB). Must propagate CapabilityDenied instead of
    // returning `Ok(Failed)` while disk stays `Running`.
    let ws_fail = tmp.path().join("repo_fg_fail");
    std::fs::create_dir_all(ws_fail.join("src")).unwrap();
    std::fs::write(ws_fail.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let fail_seed_len = seed_workspace_db_with_padded_scans(&ws_fail, 3, 3 * 1024 * 1024);
    assert!(fail_seed_len > 9 * 1024 * 1024 && fail_seed_len < DEFAULT_MAX_WRITE_BYTES);

    let mut fail_cfg = SecurityScanToolConfig::new(&ws_fail);
    fail_cfg.coordinator.runner = Arc::new(FailingScanRunner);
    let fail_tool = SecurityScanTool::new(fail_cfg);
    let fail_plan = fail_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let fail_plan_id = fail_plan.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let fail_err = fail_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": fail_plan_id }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .expect_err("over-budget terminal Failed commit must propagate CapabilityDenied");
    assert!(
        matches!(fail_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied when terminal Failed commit exceeds 16 MiB, got {fail_err:?}"
    );
    assert_eq!(fail_tool.coordinator().active_operation_count(), 0);
    let fail_disk = FindingStore::open_in_workspace(&ws_fail, None).unwrap();
    let fail_ops = fail_disk.list_operations(None).unwrap();
    assert_eq!(fail_ops.len(), 1);
    assert_eq!(fail_ops[0].state, SecurityOperationState::Reviewing);
    let fail_scan = fail_disk.get_scan(&fail_ops[0].scan_id).unwrap().unwrap();
    assert_eq!(fail_scan.status, SecurityScanStatus::Running);

    // Subcase B: Already-cancelled CancelSignal cancels before any `start` disk write occurs
    // during plan freshness verification (returning `Cancelled` cleanly without leaking active ops).
    let ws_precancel = tmp.path().join("repo_fg_precancel");
    std::fs::create_dir_all(ws_precancel.join("src")).unwrap();
    std::fs::write(ws_precancel.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let precancel_seed_len = seed_workspace_db_with_padded_scans(&ws_precancel, 3, 3 * 1024 * 1024);
    assert!(precancel_seed_len > 9 * 1024 * 1024 && precancel_seed_len < DEFAULT_MAX_WRITE_BYTES);

    let precancel_tool = SecurityScanTool::new(SecurityScanToolConfig::new(&ws_precancel));
    let precancel_plan = precancel_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let precancel_plan_id = precancel_plan.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (pre_tx, pre_sig) = CancelSignal::channel();
    let _prev = pre_tx.send_replace(true);
    let precancel_err = precancel_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "start", "plan_id": precancel_plan_id }),
                grants_16_mib.clone(),
            ),
            tool_context_with_cancel(pre_sig),
        )
        .await
        .expect_err("already-cancelled signal must abort start cleanly");
    assert!(
        matches!(precancel_err, SdkError::Cancelled(_)),
        "expected Cancelled before start write, got {precancel_err:?}"
    );
    assert_eq!(precancel_tool.coordinator().active_operation_count(), 0);

    // Subcase C: Foreground mid-scan host cancellation must propagate CapabilityDenied instead
    // of returning `Ok(Cancelled)` while disk remains `Running`.
    let ws_midcancel = tmp.path().join("repo_fg_midcancel");
    std::fs::create_dir_all(ws_midcancel.join("src")).unwrap();
    std::fs::write(ws_midcancel.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let midcancel_seed_len = seed_workspace_db_with_padded_scans(&ws_midcancel, 3, 3 * 1024 * 1024);
    assert!(midcancel_seed_len > 9 * 1024 * 1024 && midcancel_seed_len < DEFAULT_MAX_WRITE_BYTES);

    let started = Arc::new(Notify::new());
    let runner_saw_cancel = Arc::new(AtomicBool::new(false));
    let mut mid_cfg = SecurityScanToolConfig::new(&ws_midcancel);
    mid_cfg.coordinator.runner = Arc::new(CancelObservingRunner {
        started: Arc::clone(&started),
        runner_saw_cancel: Arc::clone(&runner_saw_cancel),
    });
    let mid_tool = Arc::new(SecurityScanTool::new(mid_cfg));
    let mid_plan = mid_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let mid_plan_id = mid_plan.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (mid_tx, mid_sig) = CancelSignal::channel();
    let tool_task = Arc::clone(&mid_tool);
    let grants_task = grants_16_mib;
    let handle = tokio::spawn(async move {
        tool_task
            .execute(
                invocation_with_grants(
                    serde_json::json!({ "action": "start", "plan_id": mid_plan_id }),
                    grants_task,
                ),
                tool_context_with_cancel(mid_sig),
            )
            .await
    });
    started.notified().await;
    let _prev = mid_tx.send_replace(true);

    let mid_err = handle
        .await
        .unwrap()
        .expect_err("over-budget mid-scan Cancelled commit must propagate CapabilityDenied");
    assert!(
        matches!(mid_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied on over-budget mid-scan cancel, got {mid_err:?}"
    );
    assert!(runner_saw_cancel.load(Ordering::SeqCst));
    assert_eq!(mid_tool.coordinator().active_operation_count(), 0);
    let mid_disk = FindingStore::open_in_workspace(&ws_midcancel, None).unwrap();
    let mid_ops = mid_disk.list_operations(None).unwrap();
    assert_eq!(mid_ops.len(), 1);
    assert_eq!(mid_ops[0].state, SecurityOperationState::Reviewing);
    let mid_scan = mid_disk.get_scan(&mid_ops[0].scan_id).unwrap().unwrap();
    assert_eq!(mid_scan.status, SecurityScanStatus::Running);
}

#[tokio::test]
async fn background_start_over_budget_failure_and_cancellation_propagate_through_wait() {
    let tmp = tempfile::tempdir().unwrap();
    let grants_16_mib = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
    ];

    // Seed DB to ~5.6 MiB: `Queued` (~5.6 MiB) + `Running` (~5.6 MiB) = ~11.2 MiB <= 16 MiB,
    // while terminal `Failed` / `Cancelled` (~5.6 MiB) reaches ~16.8 MiB > 16 MiB grant!
    // Subcase A: Background runner failure.
    let ws_bg_fail = tmp.path().join("repo_bg_fail");
    std::fs::create_dir_all(ws_bg_fail.join("src")).unwrap();
    std::fs::write(ws_bg_fail.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let bg_fail_len = seed_workspace_db_with_padded_scans(&ws_bg_fail, 2, 2_800_000);
    assert!(
        bg_fail_len > 5_400_000
            && bg_fail_len * 2 < DEFAULT_MAX_WRITE_BYTES
            && bg_fail_len * 3 > DEFAULT_MAX_WRITE_BYTES,
        "expected ~5.6 MiB seed DB, got {bg_fail_len}"
    );

    let mut bg_fail_cfg = SecurityScanToolConfig::new(&ws_bg_fail);
    bg_fail_cfg.coordinator.runner = Arc::new(FailingScanRunner);
    let bg_fail_tool = SecurityScanTool::new(bg_fail_cfg);
    let bg_fail_plan = bg_fail_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let bg_fail_plan_id = bg_fail_plan.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let bg_fail_start = bg_fail_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "start",
                    "plan_id": bg_fail_plan_id,
                    "background": true
                }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let bg_fail_op_id = bg_fail_start.details_json["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let wait_fail_err = bg_fail_tool
        .coordinator()
        .wait(&bg_fail_op_id)
        .await
        .expect_err("background over-budget terminal Failed commit must propagate via wait()");
    assert!(
        matches!(wait_fail_err, SecurityError::CapabilityDenied(_)),
        "expected CapabilityDenied from wait(), got {wait_fail_err:?}"
    );
    assert_eq!(bg_fail_tool.coordinator().active_operation_count(), 0);

    // Subcase B: Background host cancellation over budget.
    let ws_bg_cancel = tmp.path().join("repo_bg_cancel");
    std::fs::create_dir_all(ws_bg_cancel.join("src")).unwrap();
    std::fs::write(ws_bg_cancel.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let bg_cancel_len = seed_workspace_db_with_padded_scans(&ws_bg_cancel, 2, 2_800_000);
    assert!(
        bg_cancel_len > 5_400_000
            && bg_cancel_len * 2 < DEFAULT_MAX_WRITE_BYTES
            && bg_cancel_len * 3 > DEFAULT_MAX_WRITE_BYTES
    );

    let started = Arc::new(Notify::new());
    let runner_saw_cancel = Arc::new(AtomicBool::new(false));
    let mut bg_cancel_cfg = SecurityScanToolConfig::new(&ws_bg_cancel);
    bg_cancel_cfg.coordinator.runner = Arc::new(CancelObservingRunner {
        started: Arc::clone(&started),
        runner_saw_cancel: Arc::clone(&runner_saw_cancel),
    });
    let bg_cancel_tool = SecurityScanTool::new(bg_cancel_cfg);
    let bg_cancel_plan = bg_cancel_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let bg_cancel_plan_id = bg_cancel_plan.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (cancel_tx, cancel_sig) = CancelSignal::channel();
    let bg_cancel_start = bg_cancel_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "start",
                    "plan_id": bg_cancel_plan_id,
                    "background": true
                }),
                grants_16_mib,
            ),
            tool_context_with_cancel(cancel_sig),
        )
        .await
        .unwrap();
    let bg_cancel_op_id = bg_cancel_start.details_json["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();

    started.notified().await;
    let _prev = cancel_tx.send_replace(true);
    let wait_cancel_err = bg_cancel_tool
        .coordinator()
        .wait(&bg_cancel_op_id)
        .await
        .expect_err("background over-budget terminal Cancelled commit must propagate via wait()");
    assert!(
        matches!(wait_cancel_err, SecurityError::CapabilityDenied(_)),
        "expected CapabilityDenied from wait() on cancel, got {wait_cancel_err:?}"
    );
    assert!(runner_saw_cancel.load(Ordering::SeqCst));
    assert_eq!(bg_cancel_tool.coordinator().active_operation_count(), 0);
}

#[tokio::test]
async fn coordinator_propagates_non_capability_terminal_upsert_and_commit_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo_limit");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    let setup_coord = SecurityCoordinator::new_lazy(SecurityCoordinatorConfig::new(&ws));
    let plan = setup_coord
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    drop(setup_coord);

    // Reopen the store with a 1 KiB ceiling so both the initial `Running` commit and the fallback
    // `update_snapshot_state` upsert fail with `LimitExceeded` (non-CapabilityDenied).
    let tight_store = Arc::new(
        FindingStore::open_in_workspace(&ws, None)
            .unwrap()
            .with_max_write_bytes(1024),
    );
    let coord = SecurityCoordinator::with_store(SecurityCoordinatorConfig::new(&ws), tight_store);
    let err = coord
        .start(
            &SecurityStartRequest::foreground(plan.id),
            CancelSignal::never(),
        )
        .await
        .expect_err(
            "when terminal Failed upsert itself fails, start() must propagate the persistence error",
        );
    assert!(
        matches!(err, SecurityError::LimitExceeded(_)),
        "expected LimitExceeded when fallback terminal upsert fails, got {err:?}"
    );
    assert_eq!(coord.active_operation_count(), 0);

    // Also verify post-`Running` terminal persistence failure (non-CapabilityDenied PathViolation)
    // across all three terminal branches: runner Ok, runner Cancelled, and runner Err.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        #[derive(Debug)]
        enum SwapRunnerOutcome {
            Complete,
            Cancel,
            Fail,
        }

        #[derive(Debug)]
        struct SwapOnRunRunner {
            security_dir: std::path::PathBuf,
            moved_dir: std::path::PathBuf,
            outside_dir: std::path::PathBuf,
            outcome: SwapRunnerOutcome,
        }

        #[async_trait]
        impl SecurityScanRunner for SwapOnRunRunner {
            async fn run_scan(
                &self,
                _workspace_root: &Path,
                _plan: &SecurityScanPlan,
                _scan_id: &str,
                _created_at: &str,
                _scrubber: &SecretScrubber,
                _cancel: CancelSignal,
            ) -> Result<StaticScanOutput, SecurityError> {
                std::fs::rename(&self.security_dir, &self.moved_dir).unwrap();
                symlink(&self.outside_dir, &self.security_dir).unwrap();
                match self.outcome {
                    SwapRunnerOutcome::Complete => Ok(StaticScanOutput::complete(Vec::new(), 1, 8)),
                    SwapRunnerOutcome::Cancel => {
                        Err(SecurityError::Cancelled("cancelled mid-scan".to_owned()))
                    }
                    SwapRunnerOutcome::Fail => {
                        Err(SecurityError::Store("runner failed mid-scan".to_owned()))
                    }
                }
            }
        }

        for (label, outcome) in [
            ("complete", SwapRunnerOutcome::Complete),
            ("cancel", SwapRunnerOutcome::Cancel),
            ("fail", SwapRunnerOutcome::Fail),
        ] {
            let ws_swap = tmp.path().join(format!("repo_post_run_swap_{label}"));
            std::fs::create_dir_all(ws_swap.join("src")).unwrap();
            std::fs::write(ws_swap.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
            let outside = tmp.path().join(format!("outside_post_run_{label}"));
            std::fs::create_dir_all(&outside).unwrap();
            let moved = tmp.path().join(format!("moved_post_run_{label}"));

            let mut cfg = SecurityCoordinatorConfig::new(&ws_swap);
            cfg.runner = Arc::new(SwapOnRunRunner {
                security_dir: ws_swap.join(".oms/security"),
                moved_dir: moved,
                outside_dir: outside.clone(),
                outcome,
            });
            let swap_coord = SecurityCoordinator::new_lazy(cfg);
            let swap_plan = swap_coord
                .preflight(&SecurityPreflightRequest::default())
                .unwrap();
            let swap_err = swap_coord
                .start(
                    &SecurityStartRequest::foreground(swap_plan.id),
                    CancelSignal::never(),
                )
                .await
                .expect_err("post-Running terminal PathViolation must propagate, never return Ok");
            assert!(
                matches!(swap_err, SecurityError::PathViolation(_)),
                "expected PathViolation for post-Running {label} persistence failure, got {swap_err:?}"
            );
            assert_eq!(swap_coord.active_operation_count(), 0);
            assert!(
                std::fs::read_dir(&outside).unwrap().next().is_none(),
                "outside directory must remain empty on post-Running {label} swap"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn finding_store_live_concurrent_workspace_root_swap_during_oms_prep_never_touches_outside() {
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::Barrier,
    };

    for precreate_oms in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        let outside = tmp.path().join("outside_ws_race");
        let moved_aside = tmp.path().join("moved_ws_race");

        let iterations = 24;
        for iter in 0..iterations {
            if ws.exists() || std::fs::symlink_metadata(&ws).is_ok() {
                if std::fs::symlink_metadata(&ws).is_ok_and(|meta| meta.file_type().is_symlink()) {
                    std::fs::remove_file(&ws).unwrap();
                } else {
                    std::fs::remove_dir_all(&ws).unwrap();
                }
            }
            if moved_aside.exists() {
                std::fs::remove_dir_all(&moved_aside).unwrap();
            }
            if outside.exists() {
                std::fs::remove_dir_all(&outside).unwrap();
            }

            std::fs::create_dir_all(&ws).unwrap();
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();

            if precreate_oms {
                let ws_oms = ws.join(".oms");
                std::fs::create_dir_all(&ws_oms).unwrap();
                std::fs::set_permissions(&ws_oms, std::fs::Permissions::from_mode(0o755)).unwrap();
                let outside_oms = outside.join(".oms");
                std::fs::create_dir_all(&outside_oms).unwrap();
                std::fs::set_permissions(&outside_oms, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                std::fs::write(outside_oms.join("sentinel.txt"), b"outside-sentinel").unwrap();
            }

            let barrier = Arc::new(Barrier::new(2));
            let swap_barrier = Arc::clone(&barrier);
            let swap_ws = ws.clone();
            let swap_moved = moved_aside.clone();
            let swap_outside = outside.clone();

            let attacker = std::thread::spawn(move || {
                swap_barrier.wait();
                if std::fs::rename(&swap_ws, &swap_moved).is_ok() {
                    drop(symlink(&swap_outside, &swap_ws));
                }
            });

            barrier.wait();
            if let Err(err) = FindingStore::open_in_workspace(&ws, None) {
                assert!(
                    matches!(err, SecurityError::PathViolation(_) | SecurityError::Io(_)),
                    "failed live workspace-root swap (precreate_oms={precreate_oms}, iter={iter}) must fail closed, got {err:?}"
                );
            }

            attacker.join().unwrap();

            if precreate_oms {
                let outside_oms = outside.join(".oms");
                assert_eq!(
                    std::fs::symlink_metadata(&outside_oms)
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o755,
                    "outside `.oms` must never be chmodded during live workspace swap (iter {iter})"
                );
                assert_eq!(
                    std::fs::read(outside_oms.join("sentinel.txt")).unwrap(),
                    b"outside-sentinel"
                );
                let entries: Vec<_> = std::fs::read_dir(&outside_oms)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                assert_eq!(entries, vec!["sentinel.txt".to_owned()]);
            } else {
                assert!(
                    std::fs::read_dir(&outside).unwrap().next().is_none(),
                    "outside directory must stay empty during live workspace swap (iter {iter})"
                );
                assert_eq!(
                    std::fs::symlink_metadata(&outside)
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o755
                );
            }
        }
    }
}

async fn wait_for_zero_active_ops(coordinator: &SecurityCoordinator) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while coordinator.active_operation_count() > 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for background operation to finish and prune"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_over_budget_failure_and_cancellation_propagate_after_task_exit_on_status_and_wait()
 {
    let tmp = tempfile::tempdir().unwrap();
    let grants_16_mib = vec![
        tree_read_grant(),
        write_grant(Some(DEFAULT_MAX_WRITE_BYTES)),
    ];
    let read_only_grants = vec![tree_read_grant()];

    // Subcase A: Over-budget background failure finishes and prunes on worker thread BEFORE
    // caller invokes `action="status"`, `coordinator.status()`, or `coordinator.wait()`.
    let ws_fail = tmp.path().join("repo_mt_bg_fail");
    std::fs::create_dir_all(ws_fail.join("src")).unwrap();
    std::fs::write(ws_fail.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let fail_seed_len = seed_workspace_db_with_padded_scans(&ws_fail, 2, 2_800_000);
    assert!(
        fail_seed_len > 5_400_000
            && fail_seed_len * 2 < DEFAULT_MAX_WRITE_BYTES
            && fail_seed_len * 3 > DEFAULT_MAX_WRITE_BYTES
    );

    let mut fail_cfg = SecurityScanToolConfig::new(&ws_fail);
    fail_cfg.coordinator.runner = Arc::new(FailingScanRunner);
    let fail_tool = SecurityScanTool::new(fail_cfg);
    let fail_plan = fail_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let fail_plan_id = fail_plan.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let fail_start = fail_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "start",
                    "plan_id": fail_plan_id,
                    "background": true
                }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let fail_op_id = fail_start.details_json["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let fail_scan_id = fail_start.details_json["operation"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Wait until the spawned background task has fully exited and pruned itself from `active_ops`.
    wait_for_zero_active_ops(fail_tool.coordinator()).await;

    let fail_status_tool_err = fail_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "status", "operation_id": fail_op_id }),
                read_only_grants.clone(),
            ),
            tool_context(),
        )
        .await
        .expect_err(
            "post-exit action=status must propagate CapabilityDenied, not fabricate Failed",
        );
    assert!(
        matches!(fail_status_tool_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied from post-exit action=status, got {fail_status_tool_err:?}"
    );
    let fail_status_coord_err = fail_tool
        .coordinator()
        .status(&fail_op_id)
        .expect_err("post-exit coordinator.status() must propagate CapabilityDenied without unmetered disk recovery");
    assert!(matches!(
        fail_status_coord_err,
        SecurityError::CapabilityDenied(_)
    ));
    let fail_wait_err = fail_tool
        .coordinator()
        .wait(&fail_op_id)
        .await
        .expect_err("post-exit coordinator.wait() must propagate CapabilityDenied without unmetered disk recovery");
    assert!(matches!(fail_wait_err, SecurityError::CapabilityDenied(_)));

    // Confirm zero unmetered disk overwrite occurred: disk remains Reviewing / Running.
    let fail_disk = FindingStore::open_in_workspace(&ws_fail, None).unwrap();
    let persisted_fail_op = fail_disk.get_operation(&fail_op_id).unwrap().unwrap();
    assert_eq!(persisted_fail_op.state, SecurityOperationState::Reviewing);
    let persisted_fail_scan = fail_disk.get_scan(&fail_scan_id).unwrap().unwrap();
    assert_eq!(persisted_fail_scan.status, SecurityScanStatus::Running);

    // Subcase B: Over-budget background host cancellation finishes and prunes on worker thread
    // BEFORE caller invokes `action="status"`, `coordinator.status()`, or `coordinator.wait()`.
    let ws_cancel = tmp.path().join("repo_mt_bg_cancel");
    std::fs::create_dir_all(ws_cancel.join("src")).unwrap();
    std::fs::write(ws_cancel.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let cancel_seed_len = seed_workspace_db_with_padded_scans(&ws_cancel, 2, 2_800_000);
    assert!(
        cancel_seed_len > 5_400_000
            && cancel_seed_len * 2 < DEFAULT_MAX_WRITE_BYTES
            && cancel_seed_len * 3 > DEFAULT_MAX_WRITE_BYTES
    );

    let started = Arc::new(Notify::new());
    let runner_saw_cancel = Arc::new(AtomicBool::new(false));
    let mut cancel_cfg = SecurityScanToolConfig::new(&ws_cancel);
    cancel_cfg.coordinator.runner = Arc::new(CancelObservingRunner {
        started: Arc::clone(&started),
        runner_saw_cancel: Arc::clone(&runner_saw_cancel),
    });
    let cancel_tool = SecurityScanTool::new(cancel_cfg);
    let cancel_plan = cancel_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "preflight" }),
                grants_16_mib.clone(),
            ),
            tool_context(),
        )
        .await
        .unwrap();
    let cancel_plan_id = cancel_plan.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (cancel_tx, cancel_sig) = CancelSignal::channel();
    let cancel_start = cancel_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({
                    "action": "start",
                    "plan_id": cancel_plan_id,
                    "background": true
                }),
                grants_16_mib,
            ),
            tool_context_with_cancel(cancel_sig),
        )
        .await
        .unwrap();
    let cancel_op_id = cancel_start.details_json["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cancel_scan_id = cancel_start.details_json["operation"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned();

    started.notified().await;
    let _prev = cancel_tx.send_replace(true);
    wait_for_zero_active_ops(cancel_tool.coordinator()).await;
    assert!(runner_saw_cancel.load(Ordering::SeqCst));

    let cancel_status_tool_err = cancel_tool
        .execute(
            invocation_with_grants(
                serde_json::json!({ "action": "status", "operation_id": cancel_op_id }),
                read_only_grants,
            ),
            tool_context(),
        )
        .await
        .expect_err(
            "post-exit action=status on cancelled op must propagate CapabilityDenied, not fabricate Failed",
        );
    assert!(
        matches!(cancel_status_tool_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied from post-exit action=status on cancel, got {cancel_status_tool_err:?}"
    );
    let cancel_wait_err = cancel_tool
        .coordinator()
        .wait(&cancel_op_id)
        .await
        .expect_err("post-exit wait() on cancelled op must propagate CapabilityDenied");
    assert!(matches!(
        cancel_wait_err,
        SecurityError::CapabilityDenied(_)
    ));

    let cancel_disk = FindingStore::open_in_workspace(&ws_cancel, None).unwrap();
    let persisted_cancel_op = cancel_disk.get_operation(&cancel_op_id).unwrap().unwrap();
    assert_eq!(persisted_cancel_op.state, SecurityOperationState::Reviewing);
    let persisted_cancel_scan = cancel_disk.get_scan(&cancel_scan_id).unwrap().unwrap();
    assert_eq!(persisted_cancel_scan.status, SecurityScanStatus::Running);
}

#[test]
fn incompatible_lineage_scopes_and_identities_fail_closed_while_differential_remains_available() {
    let root = "/workspace/repository";
    let mut before = build_sample_bundle("secscan_lineage_scope_before", root);
    let mut after = build_sample_bundle("secscan_lineage_scope_after", root);
    before.scan.target.include_paths = vec!["src".to_owned()];
    after.scan.target.include_paths = vec!["tests".to_owned()];

    assert!(matches!(
        FindingComparison::compare_lineage(&before, &after),
        Err(SecurityError::InvalidArgument(_))
    ));
    let differential = FindingComparison::compare_producers(&before, &after);
    assert_eq!(differential.reference_scan_id, before.scan.id);

    after.scan.target.include_paths = before.scan.target.include_paths.clone();
    after.scan.project_key = "project_other_repository".to_owned();
    assert!(matches!(
        FindingComparison::compare_lineage(&before, &after),
        Err(SecurityError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn final_configured_scan_limits_drive_the_default_runner() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/a.rs"), "eval(user_input);\n").unwrap();
    std::fs::write(ws.join("src/b.rs"), "eval(other_input);\n").unwrap();

    let mut config = SecurityCoordinatorConfig::new(&ws);
    config.scan_limits.max_files = 1;
    let coordinator = SecurityCoordinator::new_lazy(config);
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    let snapshot = coordinator
        .start(
            &SecurityStartRequest::foreground(plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(snapshot.state, SecurityOperationState::Partial);
    let scan = coordinator
        .store()
        .unwrap()
        .get_scan(&snapshot.scan_id)
        .unwrap()
        .unwrap();
    assert!(
        scan.coverage
            .deferred
            .iter()
            .any(|item| item.id == "file-limit-exceeded")
    );
}

#[tokio::test]
async fn preflight_runs_off_runtime_and_observes_invocation_cancellation() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    let payload = vec![b'a'; 8 * 1024];
    for index in 0..512usize {
        std::fs::write(ws.join(format!("src/file_{index:04}.rs")), &payload).unwrap();
    }

    let coordinator = Arc::new(SecurityCoordinator::new_lazy(
        SecurityCoordinatorConfig::new(&ws),
    ));
    let (cancel_tx, cancel) = CancelSignal::channel();
    let task_coordinator = Arc::clone(&coordinator);
    let task = tokio::spawn(async move {
        task_coordinator
            .preflight_async(&SecurityPreflightRequest::default(), cancel)
            .await
    });
    tokio::task::yield_now().await;
    let _previous = cancel_tx.send_replace(true);
    let error = task.await.unwrap().unwrap_err();
    assert!(matches!(error, SecurityError::Cancelled(_)));
}

#[tokio::test]
async fn custom_database_and_companion_paths_are_excluded_from_plans_and_scan_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("state")).unwrap();
    std::fs::write(ws.join("src.rs"), "fn main() {}\n").unwrap();

    let mut config = SecurityCoordinatorConfig::new(&ws);
    config.db_path = Some(Path::new("state/custom.sqlite").to_path_buf());
    let coordinator = SecurityCoordinator::new_lazy(config);
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    for artifact in [
        "state/custom.sqlite",
        "state/custom.sqlite.lock",
        "state/custom.sqlite-wal",
        "state/custom.sqlite-shm",
        "state/custom.sqlite-journal",
    ] {
        assert!(
            plan.target
                .exclude_paths
                .iter()
                .any(|path| path == artifact)
        );
    }
    let snapshot = coordinator
        .start(
            &SecurityStartRequest::foreground(plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(snapshot.state, SecurityOperationState::Completed);
}

#[tokio::test]
async fn aborted_foreground_start_removes_active_registration() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("lib.rs"), "fn ok() {}\n").unwrap();

    let started = Arc::new(Notify::new());
    let mut config = SecurityCoordinatorConfig::new(&ws);
    config.runner = Arc::new(CancelObservingRunner {
        started: Arc::clone(&started),
        runner_saw_cancel: Arc::new(AtomicBool::new(false)),
    });
    let coordinator = Arc::new(SecurityCoordinator::new_lazy(config));
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    let task_coordinator = Arc::clone(&coordinator);
    let task = tokio::spawn(async move {
        task_coordinator
            .start(
                &SecurityStartRequest::foreground(plan.id),
                CancelSignal::never(),
            )
            .await
    });
    started.notified().await;
    assert_eq!(coordinator.active_operation_count(), 1);
    task.abort();
    let _join_error = task.await.unwrap_err();
    assert_eq!(coordinator.active_operation_count(), 0);
}

#[tokio::test]
async fn non_utf8_source_records_deferred_coverage_and_cannot_complete() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(
        ws.join("invalid.rs"),
        b"eval(user_input);\n\xff\xfe\n".as_slice(),
    )
    .unwrap();

    let coordinator = SecurityCoordinator::new_lazy(SecurityCoordinatorConfig::new(&ws));
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();
    let snapshot = coordinator
        .start(
            &SecurityStartRequest::foreground(plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(snapshot.state, SecurityOperationState::Partial);
    let scan = coordinator
        .store()
        .unwrap()
        .get_scan(&snapshot.scan_id)
        .unwrap()
        .unwrap();
    assert!(
        scan.coverage
            .deferred
            .iter()
            .any(|item| item.id == "unsupported-text-encoding")
    );
}

#[test]
fn process_crash_lock_reacquisition_uses_os_ownership_not_pid_text() {
    const CHILD_ENV: &str = "OMS_SECURITY_CRASH_LOCK_PATH";
    if let Some(lock_path) = std::env::var_os(CHILD_ENV) {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .open(lock_path)
            .unwrap();
        file.lock().unwrap();
        std::process::abort();
    }

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(&ws).unwrap();
    let store = FindingStore::open_in_workspace(&ws, None).unwrap();
    let lock_path = format!("{}.lock", store.db_path().display());
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("process_crash_lock_reacquisition_uses_os_ownership_not_pid_text")
        .env(CHILD_ENV, &lock_path)
        .status()
        .unwrap();
    assert!(
        !status.success(),
        "child must terminate while owning the lock"
    );

    store
        .put_bundle(&build_sample_bundle(
            "secscan_after_lock_owner_crash",
            &ws.to_string_lossy(),
        ))
        .unwrap();
}
