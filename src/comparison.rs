//! Three-tier security finding comparison (`FindingComparison`) for scan lineage and producer
//! differential analysis.
//!
//! Matching tiers applied in strict priority order:
//! 1. Exact SHA-256 `fingerprint` match.
//! 2. Normalized `(rule_id, primary_location)` fallback match.
//! 3. Unique 1-to-1 CWE taxonomy overlap at the same normalized file path within overlapping line
//!    ranges or `±3` lines.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    error::SecurityError,
    types::{
        SecurityConfidenceLevel, SecurityCoverage, SecurityCoverageCompleteness,
        SecurityDispositionStatus, SecurityFinding, SecurityLocation, SecurityProducer,
        SecurityScanBundle, SecurityScanMetrics, SecurityScanStatus, SecuritySeverityLevel,
        SecurityValidationStatus,
    },
};

/// Maximum line-number distance tolerated for tier-3 CWE taxonomy + location matching.
const TAXONOMY_LINE_PROXIMITY: u32 = 3;

/// Tier by which two findings across scans were matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingMatchBasis {
    Fingerprint,
    RuleLocation,
    TaxonomyLocation,
}

/// Lineage status of a finding between `before` and `after` scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingMatchStatus {
    Unchanged,
    New,
    Resolved,
}

/// One finding entry in a [`FindingComparisonReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_finding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_finding_id: Option<String>,
    pub fingerprint: String,
    pub status: FindingMatchStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_basis: Option<FindingMatchBasis>,
}

/// Scan lineage comparison report showing unchanged, introduced (`new`), and resolved findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingComparisonReport {
    pub before_scan_id: String,
    pub after_scan_id: String,
    pub matches: Vec<FindingMatch>,
    pub unchanged: usize,
    pub introduced: usize,
    pub resolved: usize,
}

/// Matched finding pair in a producer [`DifferentialReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialMatch {
    pub reference_finding_id: String,
    pub candidate_finding_id: String,
    pub basis: FindingMatchBasis,
}

/// Compact location summary used inside [`DifferentialFindingSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrimaryLocationSummary {
    pub path: String,
    pub start_line: u32,
}

/// Compact summary of an unmatched finding in a [`DifferentialReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialFindingSummary {
    pub finding_id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: SecuritySeverityLevel,
    pub confidence: SecurityConfidenceLevel,
    pub validation_status: SecurityValidationStatus,
    pub disposition_status: SecurityDispositionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_location: Option<PrimaryLocationSummary>,
}

/// Scan-level statistics inside a [`DifferentialReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialScanSummary {
    pub scan_id: String,
    pub producer: SecurityProducer,
    pub status: SecurityScanStatus,
    pub finding_count: usize,
    pub actionable_finding_count: usize,
    pub validated_finding_count: usize,
    pub rejected_finding_count: usize,
    pub coverage: SecurityCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<SecurityScanMetrics>,
}

/// Producer-to-producer differential comparison report including precision, recall, and Jaccard
/// overlap metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DifferentialReport {
    pub reference_scan_id: String,
    pub candidate_scan_id: String,
    pub matches: Vec<DifferentialMatch>,
    pub reference_only_finding_ids: Vec<String>,
    pub candidate_only_finding_ids: Vec<String>,
    pub reference: DifferentialScanSummary,
    pub candidate: DifferentialScanSummary,
    pub reference_only_findings: Vec<DifferentialFindingSummary>,
    pub candidate_only_findings: Vec<DifferentialFindingSummary>,
    pub reference_finding_count: usize,
    pub candidate_finding_count: usize,
    pub matched_finding_count: usize,
    pub recall_against_reference: f64,
    pub precision_against_reference: f64,
    pub jaccard_overlap: f64,
}

/// Stateless finding comparison engine implementing lineage and producer differential matching.
#[derive(Debug, Clone, Copy, Default)]
pub struct FindingComparison;

impl FindingComparison {
    /// Compare two scans produced by potentially different producers or configurations.
    pub fn compare_producers(
        reference: &SecurityScanBundle,
        candidate: &SecurityScanBundle,
    ) -> DifferentialReport {
        let mut candidate_by_fp: BTreeMap<&str, &SecurityFinding> = BTreeMap::new();
        let mut candidate_by_fallback: BTreeMap<String, Vec<&SecurityFinding>> = BTreeMap::new();
        for finding in &candidate.findings {
            candidate_by_fp
                .entry(finding.fingerprint.as_str())
                .or_insert(finding);
            if let Some(key) = fallback_key(finding) {
                candidate_by_fallback.entry(key).or_default().push(finding);
            }
        }

        let mut used_candidates: BTreeSet<&str> = BTreeSet::new();
        let mut matched_references: BTreeSet<&str> = BTreeSet::new();
        let mut matches: Vec<DifferentialMatch> = Vec::new();

        // Tier 1: exact SHA-256 fingerprint match.
        for ref_finding in &reference.findings {
            if let Some(exact) = candidate_by_fp.get(ref_finding.fingerprint.as_str()) {
                if !used_candidates.contains(exact.id.as_str()) {
                    matched_references.insert(ref_finding.id.as_str());
                    used_candidates.insert(exact.id.as_str());
                    matches.push(DifferentialMatch {
                        reference_finding_id: ref_finding.id.clone(),
                        candidate_finding_id: exact.id.clone(),
                        basis: FindingMatchBasis::Fingerprint,
                    });
                }
            }
        }

        // Tier 2: normalized (rule_id, primary_location) match.
        for ref_finding in &reference.findings {
            if matched_references.contains(ref_finding.id.as_str()) {
                continue;
            }
            if let Some(key) = fallback_key(ref_finding) {
                if let Some(bucket) = candidate_by_fallback.get(&key) {
                    if let Some(found) = bucket
                        .iter()
                        .copied()
                        .find(|cand| !used_candidates.contains(cand.id.as_str()))
                    {
                        matched_references.insert(ref_finding.id.as_str());
                        used_candidates.insert(found.id.as_str());
                        matches.push(DifferentialMatch {
                            reference_finding_id: ref_finding.id.clone(),
                            candidate_finding_id: found.id.clone(),
                            basis: FindingMatchBasis::RuleLocation,
                        });
                    }
                }
            }
        }

        // Tier 3: unique 1-to-1 CWE taxonomy + location proximity match.
        let unmatched_refs: Vec<&SecurityFinding> = reference
            .findings
            .iter()
            .filter(|item| !matched_references.contains(item.id.as_str()))
            .collect();
        for ref_finding in &unmatched_refs {
            if matched_references.contains(ref_finding.id.as_str()) {
                continue;
            }
            let compat_candidates: Vec<&SecurityFinding> = candidate
                .findings
                .iter()
                .filter(|cand| {
                    !used_candidates.contains(cand.id.as_str())
                        && taxonomy_location_match(ref_finding, cand)
                })
                .collect();
            if compat_candidates.len() != 1 {
                continue;
            }
            let Some(chosen_cand) = compat_candidates.first().copied() else {
                continue;
            };
            let compat_ref_count = unmatched_refs
                .iter()
                .filter(|other_ref| {
                    !matched_references.contains(other_ref.id.as_str())
                        && taxonomy_location_match(other_ref, chosen_cand)
                })
                .count();
            if compat_ref_count != 1 {
                continue;
            }
            matched_references.insert(ref_finding.id.as_str());
            used_candidates.insert(chosen_cand.id.as_str());
            matches.push(DifferentialMatch {
                reference_finding_id: ref_finding.id.clone(),
                candidate_finding_id: chosen_cand.id.clone(),
                basis: FindingMatchBasis::TaxonomyLocation,
            });
        }

        let reference_only: Vec<&SecurityFinding> = reference
            .findings
            .iter()
            .filter(|item| !matched_references.contains(item.id.as_str()))
            .collect();
        let candidate_only: Vec<&SecurityFinding> = candidate
            .findings
            .iter()
            .filter(|item| !used_candidates.contains(item.id.as_str()))
            .collect();

        let matched_count = matches.len();
        let ref_count = reference.findings.len();
        let cand_count = candidate.findings.len();
        let union_size = ref_count
            .saturating_add(cand_count)
            .saturating_sub(matched_count);

        DifferentialReport {
            reference_scan_id: reference.scan.id.clone(),
            candidate_scan_id: candidate.scan.id.clone(),
            matches,
            reference_only_finding_ids: reference_only.iter().map(|item| item.id.clone()).collect(),
            candidate_only_finding_ids: candidate_only.iter().map(|item| item.id.clone()).collect(),
            reference: summarize_scan(reference),
            candidate: summarize_scan(candidate),
            reference_only_findings: reference_only
                .iter()
                .map(|item| summarize_finding(item))
                .collect(),
            candidate_only_findings: candidate_only
                .iter()
                .map(|item| summarize_finding(item))
                .collect(),
            reference_finding_count: ref_count,
            candidate_finding_count: cand_count,
            matched_finding_count: matched_count,
            recall_against_reference: ratio(matched_count, ref_count),
            precision_against_reference: ratio(matched_count, cand_count),
            jaccard_overlap: ratio(matched_count, union_size),
        }
    }

    /// Compare two scans chronologically (`before` -> `after`).
    ///
    /// Fails closed unless `after.scan.status == SecurityScanStatus::Completed`,
    /// `after.scan.coverage.completeness == SecurityCoverageCompleteness::Complete`, and
    /// `after.scan.coverage.deferred.is_empty()` because an incomplete, partial, unknown-coverage
    /// (including cloud or SARIF imports), deferred, cancelled, or failed scan cannot prove
    /// earlier findings were resolved.
    pub fn compare_lineage(
        before: &SecurityScanBundle,
        after: &SecurityScanBundle,
    ) -> Result<FindingComparisonReport, SecurityError> {
        if after.scan.status != SecurityScanStatus::Completed {
            return Err(SecurityError::InvalidArgument(format!(
                "lineage comparison requires a completed after-scan; `{}` has status `{}`",
                after.scan.id,
                after.scan.status.as_str()
            )));
        }
        if after.scan.coverage.completeness != SecurityCoverageCompleteness::Complete {
            return Err(SecurityError::InvalidArgument(format!(
                "lineage comparison requires complete coverage; `{}` has `{}` coverage",
                after.scan.id,
                after.scan.coverage.completeness.as_str()
            )));
        }
        if !after.scan.coverage.deferred.is_empty() {
            return Err(SecurityError::InvalidArgument(format!(
                "lineage comparison requires zero deferred coverage; `{}` has {} deferred coverage item(s)",
                after.scan.id,
                after.scan.coverage.deferred.len()
            )));
        }
        validate_lineage_identity_and_scope(before, after)?;

        let differential = Self::compare_producers(before, after);
        let before_by_id: BTreeMap<&str, &SecurityFinding> = before
            .findings
            .iter()
            .map(|item| (item.id.as_str(), item))
            .collect();
        let after_by_id: BTreeMap<&str, &SecurityFinding> = after
            .findings
            .iter()
            .map(|item| (item.id.as_str(), item))
            .collect();

        let mut matches = Vec::with_capacity(
            differential
                .matches
                .len()
                .saturating_add(differential.reference_only_finding_ids.len())
                .saturating_add(differential.candidate_only_finding_ids.len()),
        );

        for pair in &differential.matches {
            let Some(before_finding) = before_by_id.get(pair.reference_finding_id.as_str()) else {
                continue;
            };
            let Some(after_finding) = after_by_id.get(pair.candidate_finding_id.as_str()) else {
                continue;
            };
            matches.push(FindingMatch {
                before_finding_id: Some(before_finding.id.clone()),
                after_finding_id: Some(after_finding.id.clone()),
                fingerprint: before_finding.fingerprint.clone(),
                status: FindingMatchStatus::Unchanged,
                match_basis: Some(pair.basis),
            });
        }

        for resolved_id in &differential.reference_only_finding_ids {
            if let Some(before_finding) = before_by_id.get(resolved_id.as_str()) {
                matches.push(FindingMatch {
                    before_finding_id: Some(before_finding.id.clone()),
                    after_finding_id: None,
                    fingerprint: before_finding.fingerprint.clone(),
                    status: FindingMatchStatus::Resolved,
                    match_basis: None,
                });
            }
        }

        for introduced_id in &differential.candidate_only_finding_ids {
            if let Some(after_finding) = after_by_id.get(introduced_id.as_str()) {
                matches.push(FindingMatch {
                    before_finding_id: None,
                    after_finding_id: Some(after_finding.id.clone()),
                    fingerprint: after_finding.fingerprint.clone(),
                    status: FindingMatchStatus::New,
                    match_basis: None,
                });
            }
        }

        matches.sort_by(|lhs, rhs| lhs.fingerprint.cmp(&rhs.fingerprint));

        let unchanged = matches
            .iter()
            .filter(|item| item.status == FindingMatchStatus::Unchanged)
            .count();
        let introduced = matches
            .iter()
            .filter(|item| item.status == FindingMatchStatus::New)
            .count();
        let resolved = matches
            .iter()
            .filter(|item| item.status == FindingMatchStatus::Resolved)
            .count();

        Ok(FindingComparisonReport {
            before_scan_id: before.scan.id.clone(),
            after_scan_id: after.scan.id.clone(),
            matches,
            unchanged,
            introduced,
            resolved,
        })
    }
}

fn validate_lineage_identity_and_scope(
    before: &SecurityScanBundle,
    after: &SecurityScanBundle,
) -> Result<(), SecurityError> {
    if before.scan.project_key != after.scan.project_key
        || before.scan.target.repository_root != after.scan.target.repository_root
    {
        return Err(SecurityError::InvalidArgument(format!(
            "lineage comparison requires matching repository/project identity; `{}` and `{}` are incompatible",
            before.scan.id, after.scan.id
        )));
    }
    if !scope_is_equal_or_superset(
        &before.scan.target.include_paths,
        &before.scan.target.exclude_paths,
        &after.scan.target.include_paths,
        &after.scan.target.exclude_paths,
    ) {
        return Err(SecurityError::InvalidArgument(format!(
            "lineage comparison requires equal scope or a proven after-scan superset; `{}` does not cover `{}`",
            after.scan.id, before.scan.id
        )));
    }
    Ok(())
}

fn scope_is_equal_or_superset(
    before_includes: &[String],
    before_excludes: &[String],
    after_includes: &[String],
    after_excludes: &[String],
) -> bool {
    if before_includes == after_includes && before_excludes == after_excludes {
        return true;
    }

    let includes_cover_before = after_includes.is_empty()
        || (!before_includes.is_empty()
            && before_includes.iter().all(|before_path| {
                after_includes
                    .iter()
                    .any(|after_path| scope_path_contains(after_path, before_path))
            }));
    if !includes_cover_before {
        return false;
    }

    after_excludes.iter().all(|after_excluded| {
        let intersects_before = before_includes.is_empty()
            || before_includes.iter().any(|before_included| {
                scope_path_contains(before_included, after_excluded)
                    || scope_path_contains(after_excluded, before_included)
            });
        !intersects_before
            || before_excludes
                .iter()
                .any(|before_excluded| scope_path_contains(before_excluded, after_excluded))
    })
}

fn scope_path_contains(prefix: &str, candidate: &str) -> bool {
    prefix.is_empty()
        || prefix == "."
        || candidate == prefix
        || candidate
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn normalized_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    replaced
        .strip_prefix("./")
        .unwrap_or(&replaced)
        .to_ascii_lowercase()
}

fn primary_location(finding: &SecurityFinding) -> Option<&SecurityLocation> {
    finding
        .occurrences
        .iter()
        .flat_map(|occ| occ.locations.iter())
        .next()
}

fn fallback_key(finding: &SecurityFinding) -> Option<String> {
    let loc = primary_location(finding)?;
    Some(format!(
        "{}\0{}:{}",
        finding.rule_id.trim().to_ascii_lowercase(),
        normalized_path(&loc.path),
        loc.start_line
    ))
}

fn taxonomy_location_match(reference: &SecurityFinding, candidate: &SecurityFinding) -> bool {
    let ref_cwes: BTreeSet<String> = reference
        .taxonomy
        .cwe
        .iter()
        .map(|val| val.trim().to_ascii_uppercase())
        .filter(|val| !val.is_empty())
        .collect();
    if ref_cwes.is_empty() {
        return false;
    }
    let has_shared_cwe = candidate
        .taxonomy
        .cwe
        .iter()
        .any(|val| ref_cwes.contains(&val.trim().to_ascii_uppercase()));
    if !has_shared_cwe {
        return false;
    }

    for ref_loc in reference
        .occurrences
        .iter()
        .flat_map(|occ| occ.locations.iter())
    {
        let ref_path = normalized_path(&ref_loc.path);
        let ref_end = ref_loc.end_line.unwrap_or(ref_loc.start_line);
        for cand_loc in candidate
            .occurrences
            .iter()
            .flat_map(|occ| occ.locations.iter())
        {
            if ref_path != normalized_path(&cand_loc.path) {
                continue;
            }
            let cand_end = cand_loc.end_line.unwrap_or(cand_loc.start_line);
            let overlaps = ref_loc.start_line.max(cand_loc.start_line) <= ref_end.min(cand_end);
            let close_start =
                ref_loc.start_line.abs_diff(cand_loc.start_line) <= TAXONOMY_LINE_PROXIMITY;
            if overlaps || close_start {
                return true;
            }
        }
    }
    false
}

fn summarize_finding(finding: &SecurityFinding) -> DifferentialFindingSummary {
    let loc = primary_location(finding).map(|item| PrimaryLocationSummary {
        path: item.path.clone(),
        start_line: item.start_line,
    });
    DifferentialFindingSummary {
        finding_id: finding.id.clone(),
        rule_id: finding.rule_id.clone(),
        title: finding.title.clone(),
        severity: finding.severity.level,
        confidence: finding.confidence.level,
        validation_status: finding.validation.status,
        disposition_status: finding.disposition.status,
        primary_location: loc,
    }
}

fn summarize_scan(bundle: &SecurityScanBundle) -> DifferentialScanSummary {
    let actionable = bundle
        .findings
        .iter()
        .filter(|item| item.disposition.status == SecurityDispositionStatus::Open)
        .count();
    let validated = bundle
        .findings
        .iter()
        .filter(|item| item.validation.status == SecurityValidationStatus::Validated)
        .count();
    let rejected = bundle
        .findings
        .iter()
        .filter(|item| item.validation.status == SecurityValidationStatus::Rejected)
        .count();
    DifferentialScanSummary {
        scan_id: bundle.scan.id.clone(),
        producer: bundle.scan.producer.clone(),
        status: bundle.scan.status,
        finding_count: bundle.findings.len(),
        actionable_finding_count: actionable,
        validated_finding_count: validated,
        rejected_finding_count: rejected,
        coverage: bundle.scan.coverage.clone(),
        metrics: bundle.scan.metrics.clone(),
    }
}

fn ratio(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        return if numerator == 0 { 1.0 } else { 0.0 };
    }
    let num = u32::try_from(numerator).unwrap_or(u32::MAX);
    let den = u32::try_from(denominator).unwrap_or(u32::MAX);
    f64::from(num) / f64::from(den)
}
