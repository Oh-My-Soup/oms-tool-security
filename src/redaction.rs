//! Mandatory secret redaction and private-metadata scrubbing (`CS-55`) using a merged span union
//! for combined explicit/detected secrets and the Verus-verified [`oms_redaction_kernel`] for
//! explicit-only redaction (`redact_multi_whole_exec`).
//!
//! All SARIF 2.1.0 exports, cloud API request payloads, and error excerpts pass through
//! [`SecretScrubber`] before emission so registered secret literals, credential tokens, private
//! keys, and private provenance metadata never leak.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
};

use oms_redaction_kernel::{LiteralRule, redact_multi_whole_exec};

use crate::{
    error::SecurityError,
    types::{SecurityEvidence, SecurityFinding, SecurityProvenance, SecurityScanBundle},
};

/// Canonical replacement token emitted for scrubbed secrets.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Maximum byte length of a single registered literal secret pattern (`16 KiB`, `CS-37`).
pub const MAX_SECRET_PATTERN_BYTES: usize = 16 * 1024;

/// Maximum number of explicit literal secret rules registered on a [`SecretScrubber`] (`CS-37`).
pub const MAX_REGISTERED_SECRETS: usize = 512;

/// Hard ceiling on total detected rules per single payload before failing closed (`CS-37`).
const MAX_DETECTED_RULES_TOTAL: usize = 8_192;

/// Minimum length of an automatically detected secret token candidate.
const MIN_DETECTED_SECRET_BYTES: usize = 12;

/// Private provenance/metadata keys stripped recursively before public export (`CS-55`).
const PRIVATE_METADATA_KEYS: &[&str] = &[
    "account",
    "accountid",
    "accesstoken",
    "apikey",
    "authorization",
    "clientsecret",
    "cookie",
    "credential",
    "credentialid",
    "email",
    "organizationid",
    "organizationname",
    "orgid",
    "orgname",
    "password",
    "privatekey",
    "refreshtoken",
    "secret",
    "sessionid",
    "setcookie",
    "token",
];

/// Well-known credential token prefixes detected deterministically in untrusted text.
const SECRET_PREFIXES: &[&str] = &[
    "sk-proj-",
    "sk-ant-",
    "sk-live-",
    "sk-test-",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AIza",
    "AKIA",
    "ASIA",
    "eyJ",
];

/// HTTP auth scheme keywords introducing `<scheme><spaces/tabs><credential>` spans.
const AUTH_SCHEMES: &[&str] = &["bearer", "basic"];

/// Prefix keywords introducing `key=value` / `"key": "value"` credential assignments.
const ASSIGNMENT_KEYS: &[&str] = &[
    "authorization",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "api_key",
    "api-key",
    "apikey",
    "client_secret",
    "client-secret",
    "password",
    "passwd",
    "secret_key",
    "secret-key",
    "private_key",
    "private-key",
    "token",
    "secret",
];

/// Verus-kernel-backed secret scrubber enforcing mandatory pre-egress redaction (`CS-55`).
#[derive(Clone, Default)]
pub struct SecretScrubber {
    explicit_rules: Vec<LiteralRule>,
}

impl fmt::Debug for SecretScrubber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretScrubber")
            .field("explicit_rule_count", &self.explicit_rules.len())
            .finish()
    }
}

impl SecretScrubber {
    /// Create a scrubber with built-in secret pattern detection and no extra explicit literals.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an explicit secret literal to scrub via `oms-redaction-kernel`.
    pub fn with_secret(mut self, literal: impl AsRef<[u8]>) -> Result<Self, SecurityError> {
        self.register_secret(literal.as_ref())?;
        Ok(self)
    }

    /// Register an explicit secret literal in place.
    pub fn register_secret(&mut self, literal: &[u8]) -> Result<(), SecurityError> {
        if literal.is_empty() {
            return Err(SecurityError::Redaction(
                "registered secret literal must not be empty".to_owned(),
            ));
        }
        if literal.len() > MAX_SECRET_PATTERN_BYTES {
            return Err(SecurityError::Redaction(format!(
                "registered secret literal length {} exceeds maximum {MAX_SECRET_PATTERN_BYTES}",
                literal.len()
            )));
        }
        if self.explicit_rules.len() >= MAX_REGISTERED_SECRETS {
            return Err(SecurityError::LimitExceeded(format!(
                "registered secret rule count exceeds maximum {MAX_REGISTERED_SECRETS}"
            )));
        }
        if !self
            .explicit_rules
            .iter()
            .any(|rule| rule.pattern.as_slice() == literal)
        {
            self.explicit_rules.push(LiteralRule::new(
                literal.to_vec(),
                REDACTED_MARKER.as_bytes().to_vec(),
            ));
        }
        Ok(())
    }

    /// Scrub `input` bytes by collecting explicit and detected secret spans against the original
    /// bytes, merging their union, and replacing each merged span exactly once. Detecting before
    /// mutation prevents a shorter explicit literal from exposing the suffix of an overlapping
    /// automatically detected credential.
    pub fn scrub_bytes(&self, input: &[u8]) -> Result<Vec<u8>, SecurityError> {
        let mut detected_rules = Vec::new();
        collect_detected_secret_rules(input, &mut detected_rules)?;
        let mut rules = self.explicit_rules.clone();
        rules.extend(detected_rules);
        redact_rule_union(input, &rules)
    }

    /// Scrub UTF-8 text via [`Self::scrub_bytes`].
    pub fn scrub_text(&self, input: &str) -> Result<String, SecurityError> {
        let bytes = self.scrub_bytes(input.as_bytes())?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Scrub explicit literals deterministically in one whole-buffer kernel pass.
    pub fn scrub_explicit_only(&self, input: &[u8]) -> Result<Vec<u8>, SecurityError> {
        if self.explicit_rules.is_empty() {
            return Ok(input.to_vec());
        }
        Ok(redact_multi_whole_exec(&self.explicit_rules, input)?)
    }

    /// Recursively scrub all string values, sanitize terminal control sequences, and strip private
    /// metadata keys from a JSON value (`CS-55`).
    pub fn scrub_and_sanitize_json_value(
        &self,
        value: &serde_json::Value,
    ) -> Result<serde_json::Value, SecurityError> {
        match value {
            serde_json::Value::String(text) => {
                let sanitized = oms_sdk::sanitize_terminal_text(text);
                let scrubbed = self.scrub_text(&sanitized)?;
                Ok(serde_json::Value::String(oms_sdk::sanitize_terminal_text(
                    &scrubbed,
                )))
            }
            serde_json::Value::Array(items) => {
                let mut scrubbed = Vec::with_capacity(items.len());
                for item in items {
                    scrubbed.push(self.scrub_and_sanitize_json_value(item)?);
                }
                Ok(serde_json::Value::Array(scrubbed))
            }
            serde_json::Value::Object(map) => {
                let mut scrubbed = serde_json::Map::with_capacity(map.len());
                for (key, item) in map {
                    if is_private_metadata_key(key) {
                        continue;
                    }
                    let sanitized_key = oms_sdk::sanitize_terminal_text(key);
                    let clean_key =
                        oms_sdk::sanitize_terminal_text(&self.scrub_text(&sanitized_key)?);
                    scrubbed.insert(clean_key, self.scrub_and_sanitize_json_value(item)?);
                }
                Ok(serde_json::Value::Object(scrubbed))
            }
            other => Ok(other.clone()),
        }
    }

    /// Recursively scrub all string values and strip private metadata keys from a JSON value.
    pub fn scrub_json_value(
        &self,
        value: &serde_json::Value,
    ) -> Result<serde_json::Value, SecurityError> {
        match value {
            serde_json::Value::String(text) => {
                Ok(serde_json::Value::String(self.scrub_text(text)?))
            }
            serde_json::Value::Array(items) => {
                let mut scrubbed = Vec::with_capacity(items.len());
                for item in items {
                    scrubbed.push(self.scrub_json_value(item)?);
                }
                Ok(serde_json::Value::Array(scrubbed))
            }
            serde_json::Value::Object(map) => {
                let mut scrubbed = serde_json::Map::with_capacity(map.len());
                for (key, item) in map {
                    if is_private_metadata_key(key) {
                        continue;
                    }
                    scrubbed.insert(key.clone(), self.scrub_json_value(item)?);
                }
                Ok(serde_json::Value::Object(scrubbed))
            }
            other => Ok(other.clone()),
        }
    }

    /// Scrub a [`SecurityProvenance`] structure, removing private metadata keys and scrubbing all
    /// remaining text fields.
    pub fn scrub_provenance(
        &self,
        provenance: &SecurityProvenance,
    ) -> Result<SecurityProvenance, SecurityError> {
        let mut clean = provenance.clone();
        clean.producer.name = self.scrub_text(&clean.producer.name)?;
        if let Some(ref version) = clean.producer.version {
            clean.producer.version = Some(self.scrub_text(version)?);
        }
        if let Some(ref vendor) = clean.producer.vendor {
            clean.producer.vendor = Some(self.scrub_text(vendor)?);
        }
        if let Some(ref mut upstream) = clean.upstream {
            if let Some(ref repo) = upstream.repository {
                upstream.repository = Some(self.scrub_text(repo)?);
            }
        }
        clean.source_ids = scrub_string_map(self, &clean.source_ids)?;
        clean.vendor_fingerprints = scrub_string_map(self, &clean.vendor_fingerprints)?;
        clean.metadata = scrub_json_map(self, &clean.metadata)?;
        Ok(clean)
    }

    /// Return a scrubbed clone of `finding` with all text, excerpts, remediation, and metadata
    /// passed through `oms-redaction-kernel`.
    pub fn scrub_finding(
        &self,
        finding: &SecurityFinding,
    ) -> Result<SecurityFinding, SecurityError> {
        let mut clean = finding.clone();
        clean.rule_id = self.scrub_text(&clean.rule_id)?;
        if let Some(ref anchor) = clean.anchor {
            clean.anchor = Some(self.scrub_text(anchor)?);
        }
        clean.title = self.scrub_text(&clean.title)?;
        clean.summary = self.scrub_text(&clean.summary)?;
        clean.taxonomy.category = self.scrub_text(&clean.taxonomy.category)?;
        for tag in &mut clean.taxonomy.tags {
            *tag = self.scrub_text(tag)?;
        }
        if let Some(ref rationale) = clean.severity.rationale {
            clean.severity.rationale = Some(self.scrub_text(rationale)?);
        }
        if let Some(ref rationale) = clean.confidence.rationale {
            clean.confidence.rationale = Some(self.scrub_text(rationale)?);
        }
        if let Some(ref remediation) = clean.remediation {
            clean.remediation = Some(self.scrub_text(remediation)?);
        }
        if let Some(ref summary) = clean.validation.summary {
            clean.validation.summary = Some(self.scrub_text(summary)?);
        }
        if let Some(ref rationale) = clean.disposition.rationale {
            clean.disposition.rationale = Some(self.scrub_text(rationale)?);
        }
        let mut scrubbed_evidence = Vec::with_capacity(clean.evidence.len());
        for item in &clean.evidence {
            scrubbed_evidence.push(self.scrub_evidence(item)?);
        }
        clean.evidence = scrubbed_evidence;
        clean.provenance = self.scrub_provenance(&clean.provenance)?;
        clean.extensions = scrub_json_map(self, &clean.extensions)?;
        Ok(clean)
    }

    /// Return a scrubbed clone of `bundle` suitable for SARIF export or external publication.
    pub fn scrub_bundle(
        &self,
        bundle: &SecurityScanBundle,
    ) -> Result<SecurityScanBundle, SecurityError> {
        let mut clean = bundle.clone();
        clean.scan.producer.name = self.scrub_text(&clean.scan.producer.name)?;
        if let Some(ref version) = clean.scan.producer.version {
            clean.scan.producer.version = Some(self.scrub_text(version)?);
        }
        if let Some(ref vendor) = clean.scan.producer.vendor {
            clean.scan.producer.vendor = Some(self.scrub_text(vendor)?);
        }
        clean.scan.provenance = self.scrub_provenance(&clean.scan.provenance)?;
        clean.scan.target.display_name = self.scrub_text(&clean.scan.target.display_name)?;
        if let Some(ref err_msg) = clean.scan.error {
            clean.scan.error = Some(self.scrub_text(err_msg)?);
        }
        let mut scrubbed_findings = Vec::with_capacity(clean.findings.len());
        for finding in &clean.findings {
            scrubbed_findings.push(self.scrub_finding(finding)?);
        }
        clean.findings = scrubbed_findings;
        if let Some(ref report) = clean.report {
            clean.report = Some(self.scrub_text(report)?);
        }
        Ok(clean)
    }

    fn scrub_evidence(&self, item: &SecurityEvidence) -> Result<SecurityEvidence, SecurityError> {
        let mut clean = item.clone();
        clean.label = self.scrub_text(&clean.label)?;
        clean.explanation = self.scrub_text(&clean.explanation)?;
        if let Some(ref excerpt) = clean.excerpt {
            clean.excerpt = Some(self.scrub_text(excerpt)?);
        }
        Ok(clean)
    }
}

/// Returns `true` when `key` (normalized lowercase alphanumeric) names a private metadata field.
pub fn is_private_metadata_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    PRIVATE_METADATA_KEYS.contains(&normalized.as_str())
}

#[derive(Default)]
struct RedactionMatcherNode {
    transitions: BTreeMap<u8, usize>,
    failure: usize,
    matched_lengths: Vec<usize>,
}

fn redact_rule_union(input: &[u8], rules: &[LiteralRule]) -> Result<Vec<u8>, SecurityError> {
    if rules.is_empty() {
        return Ok(input.to_vec());
    }
    let mut nodes = vec![RedactionMatcherNode::default()];
    for rule in rules {
        if rule.pattern.is_empty() {
            continue;
        }
        let mut state = 0usize;
        for byte in &rule.pattern {
            let next = nodes
                .get(state)
                .and_then(|node| node.transitions.get(byte))
                .copied();
            state = if let Some(existing) = next {
                existing
            } else {
                let created = nodes.len();
                nodes.push(RedactionMatcherNode::default());
                nodes
                    .get_mut(state)
                    .ok_or_else(|| {
                        SecurityError::Redaction("invalid redaction matcher state".to_owned())
                    })?
                    .transitions
                    .insert(*byte, created);
                created
            };
        }
        let matched_lengths = &mut nodes
            .get_mut(state)
            .ok_or_else(|| SecurityError::Redaction("invalid redaction matcher state".to_owned()))?
            .matched_lengths;
        if !matched_lengths.contains(&rule.pattern.len()) {
            matched_lengths.push(rule.pattern.len());
        }
    }

    let mut pending = VecDeque::new();
    let root_children: Vec<usize> = nodes
        .first()
        .map(|root| root.transitions.values().copied().collect())
        .unwrap_or_default();
    pending.extend(root_children);
    while let Some(state) = pending.pop_front() {
        let transitions: Vec<(u8, usize)> = nodes
            .get(state)
            .map(|node| {
                node.transitions
                    .iter()
                    .map(|(byte, target)| (*byte, *target))
                    .collect()
            })
            .unwrap_or_default();
        for (byte, target) in transitions {
            pending.push_back(target);
            let mut fallback = nodes.get(state).map_or(0, |node| node.failure);
            while fallback != 0
                && nodes
                    .get(fallback)
                    .and_then(|node| node.transitions.get(&byte))
                    .is_none()
            {
                fallback = nodes.get(fallback).map_or(0, |node| node.failure);
            }
            let failure = nodes
                .get(fallback)
                .and_then(|node| node.transitions.get(&byte))
                .copied()
                .unwrap_or(0);
            let inherited = nodes
                .get(failure)
                .map(|node| node.matched_lengths.clone())
                .unwrap_or_default();
            if let Some(node) = nodes.get_mut(target) {
                node.failure = failure;
                for matched_len in inherited {
                    if !node.matched_lengths.contains(&matched_len) {
                        node.matched_lengths.push(matched_len);
                    }
                }
            }
        }
    }

    let mut spans = Vec::new();
    let mut state = 0usize;
    for (index, byte) in input.iter().copied().enumerate() {
        while state != 0
            && nodes
                .get(state)
                .and_then(|node| node.transitions.get(&byte))
                .is_none()
        {
            state = nodes.get(state).map_or(0, |node| node.failure);
        }
        state = nodes
            .get(state)
            .and_then(|node| node.transitions.get(&byte))
            .copied()
            .unwrap_or(0);
        let end = index.saturating_add(1);
        if let Some(node) = nodes.get(state) {
            for matched_len in &node.matched_lengths {
                if let Some(start) = end.checked_sub(*matched_len) {
                    spans.push((start, end));
                }
            }
        }
    }
    if spans.is_empty() {
        return Ok(input.to_vec());
    }
    spans.sort_unstable();

    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some((_, merged_end)) if start <= *merged_end => {
                *merged_end = (*merged_end).max(end);
            }
            _ => merged.push((start, end)),
        }
    }

    let marker = REDACTED_MARKER.as_bytes();
    let mut output = Vec::with_capacity(input.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        let prefix = input
            .get(cursor..start)
            .ok_or_else(|| SecurityError::Redaction("invalid merged redaction span".to_owned()))?;
        output.extend_from_slice(prefix);
        output.extend_from_slice(marker);
        cursor = end;
    }
    output.extend_from_slice(input.get(cursor..).ok_or_else(|| {
        SecurityError::Redaction("invalid final redaction span".to_owned())
    })?);
    Ok(output)
}

fn scrub_string_map(
    scrubber: &SecretScrubber,
    map: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, SecurityError> {
    let mut out = BTreeMap::new();
    for (key, val) in map {
        if is_private_metadata_key(key) {
            continue;
        }
        out.insert(key.clone(), scrubber.scrub_text(val)?);
    }
    Ok(out)
}

fn scrub_json_map(
    scrubber: &SecretScrubber,
    map: &BTreeMap<String, serde_json::Value>,
) -> Result<BTreeMap<String, serde_json::Value>, SecurityError> {
    let mut out = BTreeMap::new();
    for (key, val) in map {
        if is_private_metadata_key(key) {
            continue;
        }
        out.insert(key.clone(), scrubber.scrub_json_value(val)?);
    }
    Ok(out)
}

fn collect_detected_secret_rules(
    input: &[u8],
    rules: &mut Vec<LiteralRule>,
) -> Result<(), SecurityError> {
    // Scan every valid UTF-8 chunk independently so invalid UTF-8 bytes can NEVER disable built-in
    // secret detection on surrounding text (`CS-55`).
    for chunk in input.utf8_chunks() {
        let text = chunk.valid();
        if text.is_empty() {
            continue;
        }
        collect_pem_blocks(text, rules)?;
        collect_prefixed_tokens(text, rules)?;
        collect_url_userinfo(text, rules)?;
        collect_auth_scheme_tokens(text, rules)?;
        collect_assignment_secrets(text, rules)?;
    }
    Ok(())
}

fn push_detected_rule(rules: &mut Vec<LiteralRule>, secret: &str) -> Result<(), SecurityError> {
    let bytes = secret.as_bytes();
    if bytes.is_empty() || secret == REDACTED_MARKER {
        return Ok(());
    }
    for chunk in bytes.chunks(MAX_SECRET_PATTERN_BYTES) {
        if rules.len() >= MAX_DETECTED_RULES_TOTAL {
            return Err(SecurityError::LimitExceeded(format!(
                "detected secret count exceeds fail-closed redaction ceiling ({MAX_DETECTED_RULES_TOTAL})"
            )));
        }
        rules.push(LiteralRule::new(
            chunk.to_vec(),
            REDACTED_MARKER.as_bytes().to_vec(),
        ));
    }
    Ok(())
}

fn collect_pem_blocks(text: &str, rules: &mut Vec<LiteralRule>) -> Result<(), SecurityError> {
    let begin_marker = "-----BEGIN ";
    let private_key_marker = "PRIVATE KEY-----";
    let mut cursor = 0usize;
    while let Some(rel_start) = text.get(cursor..).and_then(|rest| rest.find(begin_marker)) {
        let start = cursor.saturating_add(rel_start);
        let Some(after_begin) = text.get(start..) else {
            break;
        };
        let header_end = after_begin.find('\n').unwrap_or(after_begin.len());
        let is_private_key_header = after_begin
            .get(..header_end)
            .is_some_and(|line| line.contains(private_key_marker));
        if !is_private_key_header {
            cursor = start.saturating_add(begin_marker.len());
            continue;
        }

        let mut block_end = start.saturating_add(header_end);
        let mut next_cursor = block_end.max(start.saturating_add(begin_marker.len()));
        let mut line_start = block_end;
        while let Some(rest) = text.get(line_start..) {
            let Some(after_nl) = rest.strip_prefix('\n') else {
                break;
            };
            let line_len = after_nl.find('\n').unwrap_or(after_nl.len());
            let line = after_nl.get(..line_len).unwrap_or("");
            let trimmed = line.trim();
            let absolute_line_start = line_start.saturating_add(1);
            let absolute_line_end = absolute_line_start.saturating_add(line_len);

            if trimmed.starts_with("-----END ") && trimmed.contains(private_key_marker) {
                block_end = absolute_line_end;
                next_cursor = block_end;
                break;
            }
            if trimmed.starts_with(begin_marker) {
                next_cursor = absolute_line_start;
                break;
            }
            if trimmed.is_empty()
                || !trimmed.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-')
                })
            {
                next_cursor = absolute_line_start;
                break;
            }
            block_end = absolute_line_end;
            next_cursor = block_end;
            if line_len == after_nl.len() {
                break;
            }
            line_start = absolute_line_end;
        }
        if let Some(block) = text.get(start..block_end) {
            push_detected_rule(rules, block)?;
        }
        cursor = next_cursor.max(start.saturating_add(begin_marker.len()));
    }
    Ok(())
}

fn collect_prefixed_tokens(text: &str, rules: &mut Vec<LiteralRule>) -> Result<(), SecurityError> {
    let bytes = text.as_bytes();
    for prefix in SECRET_PREFIXES {
        let mut cursor = 0usize;
        while let Some(rel_pos) = text.get(cursor..).and_then(|rest| rest.find(prefix)) {
            let start = cursor.saturating_add(rel_pos);
            let boundary_ok = is_boundary_before(bytes, start);
            let mut end = start.saturating_add(prefix.len());
            while bytes.get(end).is_some_and(|byte| is_token_char(*byte)) {
                end = end.saturating_add(1);
            }
            if boundary_ok {
                if let Some(candidate) = text.get(start..end) {
                    if is_plausible_prefixed_secret(prefix, candidate) {
                        push_detected_rule(rules, candidate)?;
                    }
                }
            }
            cursor = end.max(start.saturating_add(prefix.len()));
        }
    }
    Ok(())
}

fn is_plausible_prefixed_secret(prefix: &str, candidate: &str) -> bool {
    match prefix {
        "eyJ" => candidate.len() >= 24 && candidate.matches('.').count() == 2,
        "AKIA" | "ASIA" => {
            candidate.len() == 20 && candidate.bytes().all(|byte| byte.is_ascii_alphanumeric())
        }
        "AIza" => candidate.len() >= 30,
        "sk-" => candidate.len() >= 20,
        _ => candidate.len() >= MIN_DETECTED_SECRET_BYTES,
    }
}

fn collect_url_userinfo(text: &str, rules: &mut Vec<LiteralRule>) -> Result<(), SecurityError> {
    let mut cursor = 0usize;
    while let Some(rel_pos) = text.get(cursor..).and_then(|rest| rest.find("://")) {
        let after_scheme = cursor.saturating_add(rel_pos).saturating_add(3);
        let Some(rest) = text.get(after_scheme..) else {
            break;
        };
        let authority_end = rest
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(rest.len());
        if let Some(authority) = rest.get(..authority_end) {
            if let Some(at_pos) = authority.rfind('@') {
                if let Some(userinfo) = authority.get(..at_pos) {
                    if userinfo.contains(':') && userinfo.len() >= 3 {
                        push_detected_rule(rules, userinfo)?;
                    }
                }
            }
        }
        cursor = after_scheme.saturating_add(authority_end);
    }
    Ok(())
}

fn collect_auth_scheme_tokens(
    text: &str,
    rules: &mut Vec<LiteralRule>,
) -> Result<(), SecurityError> {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    for scheme in AUTH_SCHEMES {
        let mut cursor = 0usize;
        while let Some(rel_pos) = lower.get(cursor..).and_then(|rest| rest.find(scheme)) {
            let start = cursor.saturating_add(rel_pos);
            let boundary_ok = is_boundary_before(bytes, start);
            let after = start.saturating_add(scheme.len());
            if boundary_ok
                && bytes
                    .get(after)
                    .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
            {
                let mut pos = after;
                while bytes
                    .get(pos)
                    .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
                {
                    pos = pos.saturating_add(1);
                }
                if let Some((val_start, val_end)) = extract_secret_value_span(text, pos) {
                    if let Some(secret) = text.get(val_start..val_end) {
                        if secret.len() >= 8 {
                            push_detected_rule(rules, secret)?;
                        }
                    }
                    cursor = val_end.max(after);
                    continue;
                }
            }
            cursor = after;
        }
    }
    Ok(())
}

fn collect_assignment_secrets(
    text: &str,
    rules: &mut Vec<LiteralRule>,
) -> Result<(), SecurityError> {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    for key in ASSIGNMENT_KEYS {
        let mut cursor = 0usize;
        while let Some(rel_pos) = lower.get(cursor..).and_then(|rest| rest.find(key)) {
            let start = cursor.saturating_add(rel_pos);
            let boundary_ok = is_boundary_before(bytes, start);
            let after = start.saturating_add(key.len());
            if !boundary_ok {
                cursor = after;
                continue;
            }
            let pos = skip_assignment_separators(text, after);
            let Some((val_start, val_end)) = extract_secret_value_span(text, pos) else {
                cursor = after;
                continue;
            };
            if let Some(secret) = text.get(val_start..val_end) {
                if secret.len() >= 8 {
                    push_detected_rule(rules, secret)?;
                }
            }
            cursor = val_end.max(after);
        }
    }
    Ok(())
}

fn skip_assignment_separators(text: &str, mut pos: usize) -> usize {
    let bytes = text.as_bytes();
    while bytes
        .get(pos)
        .is_some_and(|byte| matches!(*byte, b' ' | b'\t' | b'"' | b'\''))
    {
        pos = pos.saturating_add(1);
    }
    if bytes
        .get(pos)
        .is_some_and(|byte| matches!(*byte, b'=' | b':'))
    {
        pos = pos.saturating_add(1);
    } else {
        return text.len();
    }
    while bytes
        .get(pos)
        .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
    {
        pos = pos.saturating_add(1);
    }
    // Also skip optional `"Bearer   "` or `"Basic\t"` prefix right after `=` or `:`.
    let quote_opt = bytes
        .get(pos)
        .copied()
        .filter(|byte| *byte == b'"' || *byte == b'\'');
    let check_pos = if quote_opt.is_some() {
        pos.saturating_add(1)
    } else {
        pos
    };
    for scheme in AUTH_SCHEMES {
        if let Some(rest) = text.get(check_pos..) {
            let slen = scheme.len();
            if rest
                .get(..slen)
                .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
                && rest
                    .as_bytes()
                    .get(slen)
                    .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
            {
                let mut next_pos = check_pos.saturating_add(slen);
                while bytes
                    .get(next_pos)
                    .is_some_and(|byte| matches!(*byte, b' ' | b'\t'))
                {
                    next_pos = next_pos.saturating_add(1);
                }
                return next_pos;
            }
        }
    }
    pos
}

fn extract_secret_value_span(text: &str, mut pos: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let quote = bytes
        .get(pos)
        .copied()
        .filter(|byte| *byte == b'"' || *byte == b'\'');
    if quote.is_some() {
        pos = pos.saturating_add(1);
    }
    let start = pos;
    while let Some(&byte) = bytes.get(pos) {
        if let Some(delim) = quote {
            if byte == delim {
                break;
            }
        } else if !is_token_char(byte) {
            break;
        }
        pos = pos.saturating_add(1);
    }
    (pos > start).then_some((start, pos))
}

const fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+' | b'/' | b'=' | b'~')
}

fn is_boundary_before(bytes: &[u8], start: usize) -> bool {
    let Some(&prev) = start.checked_sub(1).and_then(|idx| bytes.get(idx)) else {
        return true;
    };
    if !prev.is_ascii_alphanumeric() && prev != b'_' {
        return true;
    }
    // Treat an immediately preceding ANSI CSI escape sequence (`\x1b[...<final>`) as a token
    // boundary so ANSI-wrapped credentials (e.g. `\x1b[31mBearer ...`) cannot bypass redaction.
    if (0x40..=0x7E).contains(&prev) {
        let mut idx = start.saturating_sub(1);
        while idx > 0 {
            idx = idx.saturating_sub(1);
            let Some(&byte) = bytes.get(idx) else {
                break;
            };
            if (0x20..=0x3F).contains(&byte) {
                continue;
            }
            return byte == b'['
                && idx
                    .checked_sub(1)
                    .and_then(|esc_idx| bytes.get(esc_idx))
                    .is_some_and(|esc| *esc == 0x1B);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubber_redacts_secrets_straddling_streaming_chunk_boundaries() {
        let secret = "BOUNDARY_SPLIT_SECRET_TOKEN_2026";
        let scrubber = SecretScrubber::new().with_secret(secret).unwrap();

        let mut payload = "a".repeat(4085);
        payload.push_str(secret);
        payload.push_str("tail");

        let output = scrubber.scrub_text(&payload).unwrap();
        assert!(!output.contains(secret));
        assert!(output.contains(REDACTED_MARKER));
        assert!(output.ends_with("tail"));
    }

    #[test]
    fn scrubber_handles_double_space_tab_bearer_basic_hyphenated_json_and_oversized_pem() {
        let scrubber = SecretScrubber::new();
        let big_pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
            "A".repeat(MAX_SECRET_PATTERN_BYTES + 256)
        );
        let input = format!(
            "Authorization: Bearer  double_space_secret_12345\n\
             Authorization: Bearer\ttab_secret_value_67890\n\
             Authorization: Basic   dXNlcjpwYXNzd29yZA==\n\
             {{\"api-key\":\"hyphenated_key_99999\",\"token\":\"inline_json_tok_7777\"}}\n\
             -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n\
             {big_pem}"
        );
        let output = scrubber.scrub_text(&input).unwrap();
        for leaked in [
            "double_space_secret_12345",
            "tab_secret_value_67890",
            "dXNlcjpwYXNzd29yZA==",
            "hyphenated_key_99999",
            "inline_json_tok_7777",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj",
            "AAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(!output.contains(leaked), "leaked `{leaked}` in output");
        }
        assert!(output.contains(REDACTED_MARKER));
    }

    #[test]
    fn scrubber_batches_more_than_256_distinct_detected_secrets_without_dropping_tail_secrets() {
        let scrubber = SecretScrubber::new();
        let mut lines = Vec::new();
        for idx in 0..300usize {
            lines.push(format!("Authorization: Bearer token_secret_entry_{idx:04}"));
        }
        lines.push("final=ghp_1234567890abcdefghijklmnopqrstuv1234".to_owned());
        lines.push("Authorization: Bearer tail_bearer_secret_99999".to_owned());
        let input = lines.join("\n");
        let output = scrubber.scrub_text(&input).unwrap();
        assert!(!output.contains("token_secret_entry_0000"));
        assert!(!output.contains("token_secret_entry_0299"));
        assert!(!output.contains("ghp_1234567890abcdefghijklmnopqrstuv1234"));
        assert!(!output.contains("tail_bearer_secret_99999"));
    }

    #[test]
    fn scrubber_detects_secrets_even_when_payload_contains_invalid_utf8_bytes() {
        let scrubber = SecretScrubber::new();
        let mut payload = vec![0xFF, 0xFE];
        payload.extend_from_slice(b"Authorization: Bearer  non_utf8_adjacent_secret_12345\n");
        payload.push(0x80);
        payload.extend_from_slice(b"token=ghp_1234567890abcdefghijklmnopqrstuv1234");
        payload.push(0xC3);

        let output = scrubber.scrub_bytes(&payload).unwrap();
        let lossy = String::from_utf8_lossy(&output);
        assert!(!lossy.contains("non_utf8_adjacent_secret_12345"));
        assert!(!lossy.contains("ghp_1234567890abcdefghijklmnopqrstuv1234"));
        assert!(lossy.contains(REDACTED_MARKER));
    }

    #[test]
    fn scrubber_rejects_empty_and_oversized_explicit_literals() {
        assert!(SecretScrubber::new().with_secret("").is_err());
        let oversized = vec![b'X'; MAX_SECRET_PATTERN_BYTES + 1];
        assert!(SecretScrubber::new().with_secret(oversized).is_err());
    }

    #[test]
    fn overlapping_explicit_assignment_redacts_the_original_union_without_suffix_leak() {
        let full_secret = "overlapping_assignment_secret_123456";
        let scrubber = SecretScrubber::new()
            .with_secret("overlapping_assignment")
            .unwrap();
        let output = scrubber
            .scrub_text(&format!("password={full_secret}"))
            .unwrap();
        assert_eq!(output, format!("password={REDACTED_MARKER}"));
        assert!(!output.contains("_secret_123456"));
    }

    #[test]
    fn repeated_truncated_pem_scanning_advances_monotonically() {
        let mut input = String::new();
        for idx in 0..4_000usize {
            input.push_str(&format!(
                "-----BEGIN PRIVATE KEY-----\nKEYBODY{idx:08}\n"
            ));
        }
        let output = SecretScrubber::new().scrub_text(&input).unwrap();
        assert!(!output.contains("KEYBODY"));
        assert_eq!(output.matches(REDACTED_MARKER).count(), 4_000);
    }
}
