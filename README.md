# oms-tool-security

Automated security review, vulnerability finding store, SARIF 2.1.0 codec, and brokered cloud scan tool for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Capabilities & Architecture

The tool is named `security_scan` and runs as an opt-in confined native module (`trust_class = "confined_native"`).

Supported `action` values:

- `preflight` — compute a workspace-confined scan plan (`SecurityScanPlan`) with deterministic tree, configuration, and workflow fingerprints.
- `start` — verify plan freshness and execute a bounded workspace security scan (`SecurityCoordinator`).
- `status` — retrieve current or persisted scan operation status (`SecurityOperationSnapshot`).
- `cancel` — cancel an active scan operation cooperatively.
- `validate` — record validation status, summary, and supporting evidence for a finding.
- `list` — list persisted scans or filter findings for a specific scan.
- `compare` — run lineage or differential comparison (`FindingComparison`) across two scans using fingerprint, rule+location, and CWE taxonomy+location matching.
- `export_sarif` — export bounded SARIF 2.1.0 JSON scrubbed through `oms-redaction-kernel`.
- `cloud_scans` — list remote Codex Security cloud scan configurations through a DNS-pinned `HttpCredentialBroker`.
- `cloud_start` — start a remote cloud scan with pre-egress redaction of request payloads.
- `cloud_status` — fetch remote cloud scan statistics and finding counts.
- `cloud_pull` — pull, normalize, scrub, and persist remote cloud findings into the local `FindingStore`.

## Security Invariants

- `#![forbid(unsafe_code)]` across library and binary targets; descriptor-relative OS FFI is owned by the reviewed `oms-platform-private-dir` platform TCB crate.
- **Fail-closed capability enforcement**: every action rejects empty or insufficient `granted_capabilities` with `CapabilityDenied`.
- **Handle-confined SQLite persistence**: `FindingStore` runs SQLite strictly in memory and persists complete serialized database images atomically through a pinned `ConfinedRoot` directory handle (preserving macOS `/var -> /private/var` compatibility, enforcing Unix `0o600` private-seed permissions, rejecting symlinked workspace subdirectories, database files, and `-wal`/`-shm`/`-journal` sidecars, eliminating ambient SQLite opens and `-wal`/`-shm` sidecars, and metering exact serialized disk bytes against `FsWrite` grants before writing).
- **Mandatory redaction**: all SARIF 2.1.0 exports and outbound cloud payloads pass through `oms-redaction-kernel`.
- **Pinned brokered HTTP**: `CloudSecurityClient` resolves DNS once, rejects non-public and SSRF IPv4/IPv6 targets, dispatches exclusively through `HttpCredentialBroker::execute_http_pinned` with `RedirectPolicy::DenyAll`, and fails closed if pinning is unavailable.
- **Bounded inputs and outputs**: hard caps guard SARIF JSON bytes, finding counts, file counts, per-file read sizes, cloud response sizes, and pagination.

## Permissions

- Files: read and list the workspace, including subdirectories
- Files: write to the workspace, up to 16 MiB per write
- Network: `https://chatgpt.com` with `redirect_policy = { mode = "deny_all" }` (required only for `cloud_*` actions alongside an explicit `SecretUse` grant)

## Development

Requires Rust 1.100.1. Clone `oms-contracts`, `oms-platform`, and `oms-engine` next to this repo.

```bash
cargo test --workspace --all-features
```

## License

[MIT](LICENSE)
