//! Single-resolve DNS pinning, URL validation, IPv4/IPv6 SSRF classification, and
//! `RedirectPolicy::DenyAll` response verification for [`crate::cloud::CloudSecurityClient`]
//! (`CS-34`, `CS-37`, `B5`, `R19`).

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::HttpBrokerResponse;
use oms_sdk::is_bidi_control;
use url::{Host, Url};

use crate::error::SecurityError;

/// Maximum accepted cloud endpoint URL length in bytes (`CS-37`).
pub const MAX_CLOUD_URL_BYTES: usize = 4096;

/// Hard upper bound on DNS socket addresses accepted per lookup (`CS-37`).
pub const MAX_CLOUD_RESOLVED_ADDRS: usize = 32;

/// Default bounded DNS resolution timeout (`CS-37`).
pub const DEFAULT_CLOUD_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard upper bound on DNS resolution timeout (`CS-37`).
pub const HARD_MAX_CLOUD_DNS_TIMEOUT: Duration = Duration::from_secs(30);

/// Async DNS resolver abstraction enabling deterministic offline SSRF and DNS-rebinding tests
/// alongside live OS resolution ([`TokioCloudDnsResolver`]).
#[async_trait]
pub trait CloudDnsResolver: Send + Sync + fmt::Debug {
    /// Resolve `host:port` to a bounded, non-empty list of socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, SecurityError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] under a strict timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokioCloudDnsResolver {
    timeout: Duration,
}

impl Default for TokioCloudDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_CLOUD_DNS_TIMEOUT,
        }
    }
}

impl TokioCloudDnsResolver {
    /// Construct a resolver with a custom timeout clamped to [`HARD_MAX_CLOUD_DNS_TIMEOUT`].
    pub fn with_timeout(timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_CLOUD_DNS_TIMEOUT
        } else {
            timeout.min(HARD_MAX_CLOUD_DNS_TIMEOUT)
        };
        Self { timeout: clamped }
    }

    /// Configured DNS resolution timeout.
    pub const fn timeout(self) -> Duration {
        self.timeout
    }
}

#[async_trait]
impl CloudDnsResolver for TokioCloudDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, SecurityError> {
        let iter = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_elapsed| {
                SecurityError::TimedOut(format!(
                    "cloud DNS resolution timed out for `{host}` after {}ms",
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|err| {
                SecurityError::TransportSecurity(format!(
                    "cloud DNS resolution failed for `{host}`: {err}"
                ))
            })?;
        let addrs: Vec<SocketAddr> = iter.take(MAX_CLOUD_RESOLVED_ADDRS).collect();
        if addrs.is_empty() {
            return Err(SecurityError::TransportSecurity(format!(
                "cloud DNS resolution returned zero addresses for `{host}`"
            )));
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory [`CloudDnsResolver`] mapping normalized hostnames to fixed IP
/// addresses for offline tests and static pinning.
#[derive(Debug, Default, Clone)]
pub struct StaticCloudDnsResolver {
    records: BTreeMap<String, Vec<IpAddr>>,
}

impl StaticCloudDnsResolver {
    /// Construct an empty static DNS table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map `host` (ASCII case-insensitive, trailing dot trimmed) to one or more IP addresses.
    pub fn with_record(mut self, host: impl AsRef<str>, addrs: Vec<IpAddr>) -> Self {
        let key = normalize_hostname(host.as_ref());
        self.records.insert(key, addrs);
        self
    }
}

#[async_trait]
impl CloudDnsResolver for StaticCloudDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, SecurityError> {
        let key = normalize_hostname(host);
        let Some(ips) = self.records.get(&key) else {
            return Err(SecurityError::TransportSecurity(format!(
                "static DNS resolver has no record for `{host}`"
            )));
        };
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .take(MAX_CLOUD_RESOLVED_ADDRS)
            .map(|ip_addr| SocketAddr::new(*ip_addr, port))
            .collect();
        if addrs.is_empty() {
            return Err(SecurityError::TransportSecurity(format!(
                "static DNS record for `{host}` is empty"
            )));
        }
        Ok(addrs)
    }
}

/// Validated cloud endpoint URL paired with its single-resolved, SSRF-classified pinned socket
/// addresses for [`oms_sdk::HttpCredentialBroker::execute_http_pinned`].
#[derive(Debug, Clone)]
pub(crate) struct PinnedCloudEndpoint {
    pub(crate) url: Url,
    pub(crate) pinned_addrs: Vec<SocketAddr>,
}

/// Parse and validate a cloud base URL fail-closed (`https://` required unless explicit
/// `allow_loopback_for_tests` permits a direct loopback mock endpoint; rejects userinfo, query
/// parameters, fragments, bidi control characters, path traversal, port `0`, and SSRF hosts).
pub(crate) fn validate_cloud_base_url(
    raw: &str,
    allow_loopback_for_tests: bool,
) -> Result<Url, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CLOUD_URL_BYTES {
        return Err(SecurityError::TransportSecurity(format!(
            "cloud base URL must be 1..={MAX_CLOUD_URL_BYTES} bytes"
        )));
    }
    if raw.chars().any(is_bidi_control) || raw.bytes().any(|byte| byte == 0) {
        return Err(SecurityError::TransportSecurity(
            "cloud base URL must not contain bidi control or NUL characters".to_owned(),
        ));
    }
    validate_raw_url_path_no_traversal(trimmed)?;
    let parsed = Url::parse(trimmed).map_err(|err| {
        SecurityError::TransportSecurity(format!("invalid cloud base URL: {err}"))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecurityError::TransportSecurity(
            "cloud base URL must not contain embedded userinfo".to_owned(),
        ));
    }
    if parsed.query().is_some() {
        return Err(SecurityError::TransportSecurity(
            "cloud base URL must not contain query parameters".to_owned(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(SecurityError::TransportSecurity(
            "cloud base URL must not contain a fragment".to_owned(),
        ));
    }
    if parsed.port() == Some(0) {
        return Err(SecurityError::TransportSecurity(
            "cloud base URL must not specify port 0".to_owned(),
        ));
    }
    validate_endpoint_syntax(&parsed, allow_loopback_for_tests)?;
    Ok(parsed)
}

/// Resolve and SSRF-classify a validated cloud request URL **once**, returning pinned socket
/// addresses for [`oms_sdk::HttpCredentialBroker::execute_http_pinned`].
pub(crate) async fn resolve_cloud_endpoint(
    url: &Url,
    allow_loopback_for_tests: bool,
    resolver: &dyn CloudDnsResolver,
    timeout: Duration,
) -> Result<PinnedCloudEndpoint, SecurityError> {
    validate_endpoint_syntax(url, allow_loopback_for_tests)?;
    let port = url
        .port_or_known_default()
        .filter(|val| *val > 0)
        .ok_or_else(|| {
            SecurityError::TransportSecurity("cloud URL is missing a valid port".to_owned())
        })?;
    let host = url.host().ok_or_else(|| {
        SecurityError::TransportSecurity("cloud URL is missing a host".to_owned())
    })?;

    match host {
        Host::Ipv4(v4_addr) => Ok(PinnedCloudEndpoint {
            url: url.clone(),
            pinned_addrs: vec![SocketAddr::new(IpAddr::V4(v4_addr), port)],
        }),
        Host::Ipv6(v6_addr) => Ok(PinnedCloudEndpoint {
            url: url.clone(),
            pinned_addrs: vec![SocketAddr::new(IpAddr::V6(v6_addr), port)],
        }),
        Host::Domain(domain) => {
            let normalized = normalize_hostname(domain);
            let pinned_addrs = tokio::time::timeout(timeout, resolver.resolve(domain, port))
                .await
                .map_err(|_elapsed| {
                    SecurityError::TimedOut(format!(
                        "cloud DNS resolution timed out after {}ms",
                        timeout.as_millis()
                    ))
                })??;
            if pinned_addrs.is_empty() {
                return Err(SecurityError::TransportSecurity(format!(
                    "cloud DNS resolution returned zero addresses for `{normalized}`"
                )));
            }
            if pinned_addrs.len() > MAX_CLOUD_RESOLVED_ADDRS {
                return Err(SecurityError::TransportSecurity(format!(
                    "cloud DNS resolution returned {} addresses for `{normalized}`, exceeding limit {MAX_CLOUD_RESOLVED_ADDRS}",
                    pinned_addrs.len()
                )));
            }

            // Only explicit `localhost` may resolve to loopback when test loopback is enabled;
            // public-looking domains resolving to loopback or private/metadata IPs ALWAYS fail.
            let allow_loopback_answer = allow_loopback_for_tests && normalized == "localhost";
            for addr in &pinned_addrs {
                if addr.port() != port {
                    return Err(SecurityError::TransportSecurity(format!(
                        "cloud DNS resolver returned mismatched port {} for `{normalized}` (expected {port})",
                        addr.port()
                    )));
                }
                validate_ssrf_ip(addr.ip(), allow_loopback_answer)?;
            }

            if url.scheme() == "http" && !pinned_addrs.iter().all(|addr| addr.ip().is_loopback()) {
                return Err(SecurityError::TransportSecurity(format!(
                    "plaintext http is permitted only when `{normalized}` resolves exclusively to loopback"
                )));
            }

            Ok(PinnedCloudEndpoint {
                url: url.clone(),
                pinned_addrs,
            })
        }
    }
}

/// Belt-and-suspenders verification ensuring a brokered cloud response honored
/// [`oms_contracts::RedirectPolicy::DenyAll`] and never followed a redirect or shifted origin.
pub(crate) fn verify_deny_all_redirect_response(
    requested_url: &Url,
    response: &HttpBrokerResponse,
) -> Result<(), SecurityError> {
    if response.redirect_count > 0 || (300..400).contains(&response.status) {
        return Err(SecurityError::TransportSecurity(format!(
            "cloud client refused HTTP redirect under RedirectPolicy::DenyAll (status={}, redirects={})",
            response.status, response.redirect_count
        )));
    }
    let final_trimmed = response.final_url.trim();
    if !final_trimmed.is_empty() {
        let final_parsed = Url::parse(final_trimmed).map_err(|err| {
            SecurityError::TransportSecurity(format!(
                "cloud response returned unparseable final_url under RedirectPolicy::DenyAll: {err}"
            ))
        })?;
        if final_parsed.origin() != requested_url.origin() {
            return Err(SecurityError::TransportSecurity(
                "cloud response origin mismatch refused under RedirectPolicy::DenyAll".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Canonical `scheme://host[:port]` origin string for a validated URL.
pub(crate) fn canonical_origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

fn validate_raw_url_path_no_traversal(raw: &str) -> Result<(), SecurityError> {
    let lower = raw.to_ascii_lowercase();
    if raw.contains('\\')
        || lower.contains("%2e%2e")
        || lower.contains("%2f..")
        || lower.contains("..%2f")
        || lower.contains("%5c")
    {
        return Err(SecurityError::TransportSecurity(
            "cloud URL contains forbidden traversal or backslash sequence".to_owned(),
        ));
    }
    if let Some(scheme_pos) = raw.find("://") {
        if let Some(after_scheme) = raw.get(scheme_pos.saturating_add(3)..) {
            if let Some(path_pos) = after_scheme.find('/') {
                if let Some(path_part) = after_scheme.get(path_pos..) {
                    let path_only = path_part.split(['?', '#']).next().unwrap_or(path_part);
                    if path_only.split('/').any(|seg| seg == "..") {
                        return Err(SecurityError::TransportSecurity(
                            "cloud URL path must not contain `..` traversal segments".to_owned(),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_endpoint_syntax(
    parsed: &Url,
    allow_loopback_for_tests: bool,
) -> Result<(), SecurityError> {
    let port = parsed
        .port_or_known_default()
        .filter(|val| *val > 0)
        .ok_or_else(|| {
            SecurityError::TransportSecurity(
                "cloud URL must specify a valid non-zero port".to_owned(),
            )
        })?;
    let host = parsed.host().ok_or_else(|| {
        SecurityError::TransportSecurity("cloud URL must contain a host".to_owned())
    })?;
    let is_loopback = is_direct_loopback_host(&host);

    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback_for_tests && is_loopback => {}
        other => {
            return Err(SecurityError::TransportSecurity(format!(
                "cloud URL scheme `{other}` refused by SSRF transport policy (port {port})"
            )));
        }
    }

    match host {
        Host::Ipv4(v4_addr) => {
            let allow_loopback = allow_loopback_for_tests && v4_addr.is_loopback();
            validate_ssrf_ipv4(v4_addr, allow_loopback)
        }
        Host::Ipv6(v6_addr) => {
            let allow_loopback = allow_loopback_for_tests && v6_addr.is_loopback();
            validate_ssrf_ipv6(v6_addr, allow_loopback)
        }
        Host::Domain(domain) => {
            let normalized = normalize_hostname(domain);
            validate_ssrf_hostname(&normalized, allow_loopback_for_tests)
        }
    }
}

fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_direct_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => normalize_hostname(domain) == "localhost",
        Host::Ipv4(v4_addr) => v4_addr.is_loopback(),
        Host::Ipv6(v6_addr) => v6_addr.is_loopback(),
    }
}

fn validate_ssrf_hostname(
    normalized: &str,
    allow_loopback_for_tests: bool,
) -> Result<(), SecurityError> {
    if normalized.is_empty() {
        return Err(SecurityError::TransportSecurity(
            "cloud hostname must not be empty".to_owned(),
        ));
    }
    if normalized
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7F || matches!(byte, b'/' | b'\\' | b'@' | b':'))
    {
        return Err(SecurityError::TransportSecurity(format!(
            "cloud hostname `{normalized}` contains forbidden characters"
        )));
    }
    if let Ok(ip_addr) = normalized.parse::<IpAddr>() {
        let allow_loopback = allow_loopback_for_tests && ip_addr.is_loopback();
        return validate_ssrf_ip(ip_addr, allow_loopback);
    }
    if normalized == "localhost" {
        if allow_loopback_for_tests {
            return Ok(());
        }
        return Err(SecurityError::TransportSecurity(
            "loopback hostname `localhost` refused by SSRF policy".to_owned(),
        ));
    }
    if normalized.ends_with(".localhost") {
        return Err(SecurityError::TransportSecurity(format!(
            "loopback hostname `{normalized}` refused by SSRF policy"
        )));
    }
    let tld = normalized.rsplit('.').next().unwrap_or_default();
    if matches!(
        normalized,
        "localhost.localdomain"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || matches!(tld, "local" | "localdomain" | "internal")
    {
        return Err(SecurityError::TransportSecurity(format!(
            "internal or metadata hostname `{normalized}` refused by SSRF policy"
        )));
    }
    Ok(())
}

/// Classify an IP address against strict SSRF policy (refusing private, loopback, link-local,
/// metadata, CGNAT, ULA, IPv4-mapped/tunneled IPv6, multicast, and reserved ranges).
pub(crate) fn validate_ssrf_ip(ip_addr: IpAddr, allow_loopback: bool) -> Result<(), SecurityError> {
    match ip_addr {
        IpAddr::V4(v4_addr) => validate_ssrf_ipv4(v4_addr, allow_loopback),
        IpAddr::V6(v6_addr) => validate_ssrf_ipv6(v6_addr, allow_loopback),
    }
}

fn validate_ssrf_ipv4(addr: Ipv4Addr, allow_loopback: bool) -> Result<(), SecurityError> {
    let [oct0, oct1, oct2, oct3] = addr.octets();
    if oct0 == 0 || addr.is_unspecified() {
        return Err(SecurityError::TransportSecurity(format!(
            "unspecified IPv4 address `{addr}` refused by SSRF policy"
        )));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(SecurityError::TransportSecurity(format!(
            "loopback IPv4 address `{addr}` refused by SSRF policy"
        )));
    }
    if addr.is_link_local() || (oct0 == 100 && oct1 == 100 && oct2 == 100 && oct3 == 200) {
        return Err(SecurityError::TransportSecurity(format!(
            "link-local or cloud metadata IPv4 address `{addr}` refused by SSRF policy"
        )));
    }
    if addr.is_private() {
        return Err(SecurityError::TransportSecurity(format!(
            "private RFC 1918 IPv4 address `{addr}` refused by SSRF policy"
        )));
    }
    if oct0 == 100 && (oct1 & 0b1100_0000) == 64 {
        return Err(SecurityError::TransportSecurity(format!(
            "CGNAT IPv4 address `{addr}` refused by SSRF policy"
        )));
    }
    if addr.is_multicast() {
        return Err(SecurityError::TransportSecurity(format!(
            "multicast IPv4 address `{addr}` refused by SSRF policy"
        )));
    }
    let is_ietf_protocol = oct0 == 192 && oct1 == 0 && oct2 == 0;
    let is_benchmarking = oct0 == 198 && (oct1 == 18 || oct1 == 19);
    let is_future_reserved = oct0 >= 240;
    if addr.is_broadcast()
        || addr.is_documentation()
        || is_ietf_protocol
        || is_benchmarking
        || is_future_reserved
    {
        return Err(SecurityError::TransportSecurity(format!(
            "reserved IPv4 address `{addr}` refused by SSRF policy"
        )));
    }
    Ok(())
}

fn validate_ssrf_ipv6(addr: Ipv6Addr, allow_loopback: bool) -> Result<(), SecurityError> {
    let [seg0, seg1, seg2, seg3, seg4, seg5, _seg6, _seg7] = addr.segments();
    if addr.is_unspecified() {
        return Err(SecurityError::TransportSecurity(
            "unspecified IPv6 address `::` refused by SSRF policy".to_owned(),
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(SecurityError::TransportSecurity(
            "loopback IPv6 address `::1` refused by SSRF policy".to_owned(),
        ));
    }
    if addr.to_ipv4_mapped().is_some() {
        return Err(SecurityError::TransportSecurity(format!(
            "IPv4-mapped IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    if seg0 == 0
        && seg1 == 0
        && seg2 == 0
        && seg3 == 0
        && (seg4 == 0xFFFF || seg4 == 0)
        && seg5 == 0
    {
        return Err(SecurityError::TransportSecurity(format!(
            "embedded IPv4-in-IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    if seg0 == 0x0064 && seg1 == 0xFF9B {
        return Err(SecurityError::TransportSecurity(format!(
            "NAT64 IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    if seg0 == 0x2002 || (seg0 == 0x2001 && seg1 == 0x0000) {
        return Err(SecurityError::TransportSecurity(format!(
            "tunneled IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    if addr.is_multicast() {
        return Err(SecurityError::TransportSecurity(format!(
            "multicast IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    if (seg0 & 0xFFC0) == 0xFE80 || (seg0 & 0xFFC0) == 0xFEC0 {
        return Err(SecurityError::TransportSecurity(format!(
            "link-local or site-local IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    if (seg0 & 0xFE00) == 0xFC00 {
        return Err(SecurityError::TransportSecurity(format!(
            "unique-local IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    if (seg0 & 0xE000) != 0x2000 {
        return Err(SecurityError::TransportSecurity(format!(
            "non-global IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    let is_ietf_protocol = seg0 == 0x2001 && (seg1 & 0xFE00) == 0x0000;
    let is_doc_rfc3849 = seg0 == 0x2001 && seg1 == 0x0DB8;
    let is_doc_rfc9637 = seg0 == 0x3FFF && (seg1 & 0xF000) == 0x0000;
    if is_ietf_protocol || is_doc_rfc3849 || is_doc_rfc9637 {
        return Err(SecurityError::TransportSecurity(format!(
            "reserved IPv6 address `{addr}` refused by SSRF policy"
        )));
    }
    Ok(())
}
