//! End-to-end integration tests for `SecurityScanTool` (all 12 actions), `SecurityCoordinator`,
//! `FindingStore`, `FindingComparison`, `SarifCodec`, and `CloudSecurityClient` (`CS-84`).

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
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
    CloudClientConfig, CloudSecurityClient, FindingComparison, FindingFingerprintInput,
    FindingMatchBasis, FindingMatchStatus, SarifCodec, SarifExportOptions, SarifImportOptions,
    SecretScrubber, SecurityConfidence, SecurityConfidenceLevel, SecurityCoordinator,
    SecurityCoordinatorConfig, SecurityCoverage, SecurityCoverageCompleteness, SecurityDisposition,
    SecurityDispositionStatus, SecurityError, SecurityFinding, SecurityLocation,
    SecurityOccurrence, SecurityOperationState, SecurityPreflightRequest, SecurityProducer,
    SecurityProducerKind, SecurityProvenance, SecurityScan, SecurityScanBundle, SecurityScanPlan,
    SecurityScanRunner, SecurityScanStatus, SecurityScanTool, SecurityScanToolConfig,
    SecuritySeverity, SecuritySeverityLevel, SecurityStartRequest, SecurityTarget,
    SecurityTargetKind, SecurityTaxonomy, SecurityValidation, SecurityValidationStatus,
    StaticCloudDnsResolver, StaticScanOutput, WORKSPACE_ROOT_HANDLE, create_finding_fingerprint,
    create_finding_id, create_occurrence_id, encode_project_key,
};
use tokio::sync::Notify;

fn full_workspace_grants() -> Vec<CapabilitySpec> {
    let root = ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).unwrap();
    vec![
        CapabilitySpec::FsRead {
            root_handle: root.clone(),
            subpath: None,
            constraints: FsConstraints {
                max_read_bytes: None,
                allow_list_dir: true,
                allow_subdirectories: true,
                allowed_extensions: Vec::new(),
            },
        },
        CapabilitySpec::FsWrite {
            root_handle: root,
            subpath: None,
            max_write_bytes: Some(16 * 1024 * 1024),
        },
    ]
}

fn cloud_and_workspace_grants(
    secret_handle: &SecretHandleId,
    operation: &str,
) -> Vec<CapabilitySpec> {
    let mut grants = full_workspace_grants();
    grants.push(CapabilitySpec::NetworkConnect {
        origin: "https://chatgpt.com".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::DenyAll,
    });
    grants.push(CapabilitySpec::SecretUse {
        secret_handle: secret_handle.clone(),
        destination_origin: "https://chatgpt.com".to_owned(),
        operation: operation.to_owned(),
    });
    grants
}

fn tool_ctx() -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("integration test")),
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn invoke_arg(args: serde_json::Value, grants: Vec<CapabilitySpec>) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "security_scan".to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: grants,
    }
}

/// Custom pausable scanner runner for deterministic background cancellation testing.
#[derive(Debug)]
struct BlockingScanRunner {
    started: Arc<Notify>,
}

#[async_trait]
impl SecurityScanRunner for BlockingScanRunner {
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
        Err(SecurityError::Cancelled("cancelled during scan".to_owned()))
    }
}

/// Pinned mock broker routing Codex Security cloud REST endpoints for end-to-end cloud action tests.
struct MockCloudBroker {
    calls: Mutex<Vec<(String, String, Vec<SocketAddr>)>>,
}

impl MockCloudBroker {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl HttpCredentialBroker for MockCloudBroker {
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
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        assert_ne!(pinned_addrs, []);
        self.calls.lock().unwrap().push((
            req.method.clone(),
            req.url.clone(),
            pinned_addrs.to_vec(),
        ));

        let body_json = if req.method == "POST" && req.url.ends_with("/scan_configurations") {
            serde_json::json!({
                "hid": "cfg_cloud_1",
                "current_step": "scanning",
                "scan_input": {
                    "repo_id": "repo_42",
                    "repo_url": "https://github.com/org/demo",
                    "environment_id": "env_prod",
                    "state": "enabled"
                }
            })
        } else if req.url.contains("/scan_configurations/cfg_cloud_1/stats") {
            serde_json::json!({
                "current_step": "completed",
                "pending_commits": 0,
                "finished_commits": 3,
                "failed_commits": 0,
                "critical_findings": 0,
                "high_findings": 1,
                "medium_findings": 0,
                "low_findings": 0,
                "informational_findings": 0,
                "last_scanned_commit_hash": "deadbeef1234"
            })
        } else if req.url.contains("/scan_configurations") {
            serde_json::json!({
                "items": [{
                    "hid": "cfg_cloud_1",
                    "current_step": "completed",
                    "scan_input": {
                        "repo_id": "repo_42",
                        "repo_url": "https://github.com/org/demo",
                        "environment_id": "env_prod",
                        "state": "enabled"
                    }
                }],
                "total_in_account": 1
            })
        } else if req.url.contains("/scan-findings/cf_101") {
            serde_json::json!({
                "hid": "cf_101",
                "configured_scan_id": "cfg_cloud_1",
                "criticality": "high",
                "status": "new",
                "commit_analysis": {
                    "title": "Command injection in deploy helper",
                    "rule_id": "codex.cmd.inject",
                    "category": "injection",
                    "description": "Unsanitized command executed with secret sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv",
                    "validated": true,
                    "validation_confidence": 0.91,
                    "validation_report": "Verified exploitability",
                    "relevant_lines": [{
                        "path": "src/deploy.rs",
                        "start_line_number": 42,
                        "end_line_number": 44,
                        "comment": "Shell sink",
                        "content": "Command::new(\"sh\").arg(user_cmd)"
                    }]
                }
            })
        } else if req.url.contains("/scan-findings") {
            serde_json::json!({
                "items": [{
                    "hid": "cf_101",
                    "configured_scan_id": "cfg_cloud_1"
                }]
            })
        } else {
            return Ok(HttpBrokerResponse {
                status: 404,
                headers: BTreeMap::new(),
                body: b"not found".to_vec(),
                final_url: req.url,
                redirect_count: 0,
            });
        };

        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&body_json).unwrap(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

#[tokio::test]
async fn security_scan_tool_executes_full_local_preflight_start_status_list_validate_compare_export_sarif_flow()
 {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("src/auth.rs"),
        "const KEY: &str = \"sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv\";\nlet client = builder.danger_accept_invalid_certs(true);\n",
    )
    .unwrap();

    let clock = Arc::new(FixedClock::new(1_766_700_000_000));
    let mut cfg = SecurityScanToolConfig::new(&ws);
    cfg.coordinator.clock = clock.clone();
    let tool = SecurityScanTool::new(cfg);
    let grants = full_workspace_grants();

    // 1. Preflight.
    let preflight_out = tool
        .execute(
            invoke_arg(serde_json::json!({ "action": "preflight" }), grants.clone()),
            tool_ctx(),
        )
        .await
        .unwrap();
    let plan_id = preflight_out.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(plan_id.starts_with("secplan_"));

    // 2. Start first scan.
    let start_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({ "action": "start", "plan_id": plan_id }),
                grants.clone(),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    let op_id = start_out.details_json["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scan1_id = start_out.details_json["operation"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(start_out.details_json["operation"]["state"], "completed");
    assert_eq!(start_out.details_json["operation"]["finding_count"], 2);

    // 3. Status.
    let status_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({ "action": "status", "operation_id": op_id }),
                grants.clone(),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(status_out.details_json["operation"]["state"], "completed");

    // 4. List scans and list findings.
    let scans_out = tool
        .execute(
            invoke_arg(serde_json::json!({ "action": "list" }), grants.clone()),
            tool_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(scans_out.details_json["scans"].as_array().unwrap().len(), 1);

    let findings_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({ "action": "list", "scan_id": scan1_id, "severity": "high" }),
                grants.clone(),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    let findings = findings_out.details_json["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    let first_finding_id = findings[0]["id"].as_str().unwrap().to_owned();

    // 5. Validate a finding with evidence.
    let validate_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({
                    "action": "validate",
                    "scan_id": scan1_id,
                    "finding_id": first_finding_id,
                    "validation_status": "validated",
                    "validation_summary": "Confirmed hardcoded key in auth module",
                    "validation_evidence": [{
                        "label": "Line inspection",
                        "explanation": "Literal token assigned directly in source"
                    }]
                }),
                grants.clone(),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        validate_out.details_json["finding"]["validation"]["status"],
        "validated"
    );

    // 6. Export redacted SARIF both inline and to a workspace-confined file.
    let export_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({
                    "action": "export_sarif",
                    "scan_id": scan1_id,
                    "output_path": "reports/security.sarif"
                }),
                grants.clone(),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    let sarif_str = export_out.details_json["sarif"].as_str().unwrap();
    assert!(!sarif_str.contains("sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv"));
    let written_sarif = std::fs::read_to_string(ws.join("reports/security.sarif")).unwrap();
    assert_eq!(written_sarif, sarif_str);

    // 7. Fix one vulnerability, introduce another, re-plan, scan again, and compare lineage + differential.
    clock.advance_ms(5_000);
    std::fs::write(
        ws.join("src/auth.rs"),
        "let client = builder.danger_accept_invalid_certs(true);\nlet cmd = std::process::Command::new(\"sh\");\n",
    )
    .unwrap();
    let second_plan_out = tool
        .execute(
            invoke_arg(serde_json::json!({ "action": "preflight" }), grants.clone()),
            tool_ctx(),
        )
        .await
        .unwrap();
    let second_plan_id = second_plan_out.details_json["plan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let second_run_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({ "action": "start", "plan_id": second_plan_id }),
                grants.clone(),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    let second_scan_id = second_run_out.details_json["operation"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let cmp_lineage = tool
        .execute(
            invoke_arg(
                serde_json::json!({
                    "action": "compare",
                    "before_scan_id": scan1_id,
                    "after_scan_id": second_scan_id,
                    "compare_mode": "lineage"
                }),
                grants.clone(),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(cmp_lineage.details_json["comparison"]["unchanged"], 1);
    assert_eq!(cmp_lineage.details_json["comparison"]["resolved"], 1);
    assert_eq!(cmp_lineage.details_json["comparison"]["introduced"], 1);

    let cmp_diff = tool
        .execute(
            invoke_arg(
                serde_json::json!({
                    "action": "compare",
                    "before_scan_id": scan1_id,
                    "after_scan_id": second_scan_id,
                    "compare_mode": "differential"
                }),
                grants,
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        cmp_diff.details_json["differential"]["matched_finding_count"],
        1
    );
}

#[tokio::test]
async fn coordinator_rejects_stale_plan_when_workspace_changes_after_preflight() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/lib.rs"), "pub fn safe() -> u32 { 1 }\n").unwrap();

    let coordinator = SecurityCoordinator::new_lazy(SecurityCoordinatorConfig::new(&ws));
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();

    // Mutate workspace file after preflight.
    std::fs::write(ws.join("src/lib.rs"), "pub fn changed() -> u32 { 2 }\n").unwrap();

    let err = coordinator
        .start(
            &SecurityStartRequest::foreground(plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SecurityError::StalePlan { .. }),
        "modified workspace must fail closed with StalePlan, got {err:?}"
    );
}

#[tokio::test]
async fn coordinator_supports_background_start_live_status_and_cooperative_cancellation() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();

    let started = Arc::new(Notify::new());
    let mut cfg = SecurityCoordinatorConfig::new(&ws);
    cfg.runner = Arc::new(BlockingScanRunner {
        started: Arc::clone(&started),
    });
    let coordinator = SecurityCoordinator::new_lazy(cfg);
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();

    let op = coordinator
        .start(
            &SecurityStartRequest::background(plan.id),
            CancelSignal::never(),
        )
        .await
        .unwrap();
    started.notified().await;

    let live = coordinator.status(&op.operation_id).unwrap().unwrap();
    assert!(!live.state.is_terminal());

    assert!(coordinator.cancel(&op.operation_id).unwrap());
    let final_snap = coordinator.wait(&op.operation_id).await.unwrap();
    assert_eq!(final_snap.state, SecurityOperationState::Cancelled);

    // Cancelling an already-terminal operation returns false.
    assert!(!coordinator.cancel(&op.operation_id).unwrap());
}

fn synthetic_finding(
    scan_id: &str,
    rule_id: &str,
    category: &str,
    cwe: &str,
    path: &str,
    line: u32,
    anchor: Option<&str>,
) -> SecurityFinding {
    let loc = SecurityLocation {
        path: path.to_owned(),
        start_line: line,
        end_line: Some(line),
        start_column: None,
        end_column: None,
        role: Some("primary".to_owned()),
    };
    let fingerprint = create_finding_fingerprint(FindingFingerprintInput {
        rule_id,
        category,
        anchor,
        locations: std::slice::from_ref(&loc),
    });
    let producer = SecurityProducer {
        kind: SecurityProducerKind::OmsNative,
        name: "synthetic".to_owned(),
        version: None,
        vendor: None,
        revision: None,
    };
    SecurityFinding {
        id: create_finding_id(&fingerprint),
        scan_id: scan_id.to_owned(),
        fingerprint: fingerprint.clone(),
        rule_id: rule_id.to_owned(),
        anchor: anchor.map(ToOwned::to_owned),
        title: rule_id.to_owned(),
        summary: rule_id.to_owned(),
        severity: SecuritySeverity {
            level: SecuritySeverityLevel::High,
            score: None,
            scoring_system: None,
            vector: None,
            rationale: None,
        },
        confidence: SecurityConfidence {
            level: SecurityConfidenceLevel::High,
            rationale: None,
        },
        taxonomy: SecurityTaxonomy {
            category: category.to_owned(),
            cwe: vec![cwe.to_owned()],
            tags: Vec::new(),
        },
        occurrences: vec![SecurityOccurrence {
            id: create_occurrence_id(&fingerprint, std::slice::from_ref(&loc)),
            locations: vec![loc],
            evidence_ids: Vec::new(),
        }],
        evidence: Vec::new(),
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
            producer,
            created_at: "2026-12-26T00:00:00.000Z".to_owned(),
            imported_at: None,
            source_ids: BTreeMap::new(),
            vendor_fingerprints: BTreeMap::new(),
            upstream: None,
            metadata: BTreeMap::new(),
        },
        extensions: BTreeMap::new(),
    }
}

fn synthetic_bundle(
    scan_id: &str,
    status: SecurityScanStatus,
    findings: Vec<SecurityFinding>,
) -> SecurityScanBundle {
    let producer = SecurityProducer {
        kind: SecurityProducerKind::OmsNative,
        name: "synthetic".to_owned(),
        version: None,
        vendor: None,
        revision: None,
    };
    let finding_ids = findings.iter().map(|item| item.id.clone()).collect();
    SecurityScanBundle {
        scan: SecurityScan {
            id: scan_id.to_owned(),
            project_key: encode_project_key("/tmp/demo"),
            status,
            created_at: "2026-12-26T00:00:00.000Z".to_owned(),
            started_at: None,
            completed_at: Some("2026-12-26T00:00:01.000Z".to_owned()),
            plan_id: None,
            target: SecurityTarget {
                kind: SecurityTargetKind::Repository,
                repository_root: "/tmp/demo".to_owned(),
                display_name: "demo".to_owned(),
                revision: None,
                base_revision: None,
                head_revision: None,
                include_paths: Vec::new(),
                exclude_paths: Vec::new(),
                tree_digest: "digest".to_owned(),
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
fn finding_comparison_matches_across_fingerprint_rule_location_and_cwe_taxonomy_and_rejects_incomplete_after_scan()
 {
    let before = synthetic_bundle(
        "secscan_before1",
        SecurityScanStatus::Completed,
        vec![
            synthetic_finding(
                "secscan_before1",
                "rule.exact",
                "cat",
                "CWE-89",
                "src/a.rs",
                10,
                None,
            ),
            synthetic_finding(
                "secscan_before1",
                "rule.same_loc",
                "cat",
                "CWE-78",
                "src/b.rs",
                20,
                Some("anchor-v1"),
            ),
            synthetic_finding(
                "secscan_before1",
                "vendorA.sqli",
                "injection",
                "CWE-89",
                "src/c.rs",
                30,
                None,
            ),
            synthetic_finding(
                "secscan_before1",
                "rule.fixed",
                "cat",
                "CWE-79",
                "src/d.rs",
                40,
                None,
            ),
        ],
    );
    let after = synthetic_bundle(
        "secscan_after1",
        SecurityScanStatus::Completed,
        vec![
            synthetic_finding(
                "secscan_after1",
                "rule.exact",
                "cat",
                "CWE-89",
                "src/a.rs",
                10,
                None,
            ),
            synthetic_finding(
                "secscan_after1",
                "rule.same_loc",
                "cat",
                "CWE-78",
                "src/b.rs",
                20,
                Some("anchor-v2"),
            ),
            synthetic_finding(
                "secscan_after1",
                "vendorB.sql_injection",
                "db",
                "CWE-89",
                "src/c.rs",
                32,
                None,
            ),
            synthetic_finding(
                "secscan_after1",
                "rule.added",
                "cat",
                "CWE-295",
                "src/e.rs",
                50,
                None,
            ),
        ],
    );

    let diff = FindingComparison::compare_producers(&before, &after);
    assert_eq!(diff.matched_finding_count, 3);
    assert!(
        diff.matches
            .iter()
            .any(|item| item.basis == FindingMatchBasis::Fingerprint)
    );
    assert!(
        diff.matches
            .iter()
            .any(|item| item.basis == FindingMatchBasis::RuleLocation)
    );
    assert!(
        diff.matches
            .iter()
            .any(|item| item.basis == FindingMatchBasis::TaxonomyLocation)
    );

    let lineage = FindingComparison::compare_lineage(&before, &after).unwrap();
    assert_eq!(lineage.unchanged, 3);
    assert_eq!(lineage.resolved, 1);
    assert_eq!(lineage.introduced, 1);
    assert!(
        lineage
            .matches
            .iter()
            .any(|item| item.status == FindingMatchStatus::Resolved)
    );
    assert!(
        lineage
            .matches
            .iter()
            .any(|item| item.status == FindingMatchStatus::New)
    );

    // Incomplete after-scan must fail closed.
    let partial_after =
        synthetic_bundle("secscan_partial1", SecurityScanStatus::Partial, Vec::new());
    let err = FindingComparison::compare_lineage(&before, &partial_after).unwrap_err();
    assert!(matches!(err, SecurityError::InvalidArgument(_)));
}

#[test]
fn sarif_codec_round_trips_findings_and_preserves_fingerprints_and_cwe_tags() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/query.rs"), "fn q() {}\n").unwrap();

    let mut finding = synthetic_finding(
        "secscan_roundtrip1",
        "oms.sec.sql-string-interpolation",
        "injection",
        "CWE-89",
        "src/query.rs",
        1,
        None,
    );
    finding.validation.status = SecurityValidationStatus::Validated;
    finding.disposition.status = SecurityDispositionStatus::AcceptedRisk;
    finding.severity.score = Some(8.5);
    let mut bundle = synthetic_bundle(
        "secscan_roundtrip1",
        SecurityScanStatus::Completed,
        vec![finding],
    );
    bundle.scan.target.repository_root = repo.to_string_lossy().into_owned();

    let exported = SarifCodec::export_sarif_2_1(&bundle, &SarifExportOptions::default()).unwrap();
    let imported =
        SarifCodec::import_sarif_2_1(exported.as_bytes(), &SarifImportOptions::new(&repo)).unwrap();

    assert_eq!(imported.findings.len(), 1);
    let round_tripped = &imported.findings[0];
    assert_eq!(round_tripped.rule_id, "oms.sec.sql-string-interpolation");
    assert_eq!(round_tripped.taxonomy.cwe, vec!["CWE-89".to_owned()]);
    assert_eq!(round_tripped.severity.level, SecuritySeverityLevel::High);
    assert_eq!(
        round_tripped.validation.status,
        SecurityValidationStatus::Validated
    );
    assert_eq!(
        round_tripped.disposition.status,
        SecurityDispositionStatus::AcceptedRisk
    );
    assert_eq!(
        round_tripped.occurrences[0].locations[0].path,
        "src/query.rs"
    );
}

#[tokio::test]
async fn security_scan_tool_executes_all_four_cloud_actions_over_pinned_broker() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();

    let secret_handle = SecretHandleId::new("cloud-oauth").unwrap();
    let broker = Arc::new(MockCloudBroker::new());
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

    // 1. cloud_scans
    let scans_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({ "action": "cloud_scans" }),
                cloud_and_workspace_grants(&secret_handle, "cloud_scans"),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        scans_out.details_json["cloud_configurations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 2. cloud_start
    let start_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({
                    "action": "cloud_start",
                    "repository_id": "repo_42",
                    "repository_url": "https://github.com/org/demo",
                    "environment_id": "env_prod",
                    "lookback_days": 14
                }),
                cloud_and_workspace_grants(&secret_handle, "cloud_start"),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(start_out.details_json["cloud_scan"]["id"], "cfg_cloud_1");

    // 3. cloud_status
    let status_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({
                    "action": "cloud_status",
                    "cloud_configuration_id": "cfg_cloud_1"
                }),
                cloud_and_workspace_grants(&secret_handle, "cloud_status"),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        status_out.details_json["cloud_stats"]["finished_commits"],
        3
    );
    assert_eq!(
        status_out.details_json["cloud_stats"]["finding_counts"]["high"],
        1
    );

    // 4. cloud_pull (persists scrubbed findings into SQLite FindingStore)
    let pull_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({
                    "action": "cloud_pull",
                    "cloud_configuration_id": "cfg_cloud_1",
                    "expected_repo_url": "git@github.com:org/demo.git"
                }),
                cloud_and_workspace_grants(&secret_handle, "cloud_pull"),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    let imported_scan_id = pull_out.details_json["imported_scan"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(pull_out.details_json["imported_scan"]["finding_count"], 1);

    // Verify pulled finding is persisted and scrubbed of secrets via oms-redaction-kernel.
    let list_out = tool
        .execute(
            invoke_arg(
                serde_json::json!({ "action": "list", "scan_id": imported_scan_id }),
                full_workspace_grants(),
            ),
            tool_ctx(),
        )
        .await
        .unwrap();
    let summary = list_out.details_json["findings"][0]["summary"]
        .as_str()
        .unwrap();
    assert!(!summary.contains("sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv"));
    assert!(summary.contains("[REDACTED]"));
}

/// Immediate zero-yield scanner runner used to stress-test background start completion races.
#[derive(Debug)]
struct ImmediateScanRunner;

#[async_trait]
impl SecurityScanRunner for ImmediateScanRunner {
    async fn run_scan(
        &self,
        _workspace_root: &Path,
        _plan: &SecurityScanPlan,
        _scan_id: &str,
        _created_at: &str,
        _scrubber: &SecretScrubber,
        _cancel: CancelSignal,
    ) -> Result<StaticScanOutput, SecurityError> {
        Ok(StaticScanOutput::complete(Vec::new(), 1, 16))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn background_start_completing_immediately_reports_completed_status_and_prunes_active_ops() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("repo");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/lib.rs"), "pub fn fast() -> u8 { 1 }\n").unwrap();

    let mut cfg = SecurityCoordinatorConfig::new(&ws);
    cfg.runner = Arc::new(ImmediateScanRunner);
    let coordinator = SecurityCoordinator::new_lazy(cfg);
    let plan = coordinator
        .preflight(&SecurityPreflightRequest::default())
        .unwrap();

    for _ in 0..16 {
        let started = coordinator
            .start(
                &SecurityStartRequest::background(plan.id.clone()),
                CancelSignal::never(),
            )
            .await
            .unwrap();
        let waited = coordinator.wait(&started.operation_id).await.unwrap();
        assert_eq!(waited.state, SecurityOperationState::Completed);

        let polled = coordinator
            .status(&started.operation_id)
            .unwrap()
            .expect("completed operation must remain queryable from SQLite");
        assert_eq!(
            polled.state,
            SecurityOperationState::Completed,
            "fast-completing background operation must never remain stuck in Queued"
        );
    }

    assert_eq!(
        coordinator.active_operation_count(),
        0,
        "terminal background operations must be pruned from active_ops"
    );
}
