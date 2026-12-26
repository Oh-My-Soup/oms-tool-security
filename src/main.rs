//! `oms-tool-security` — Standalone confined Protobuf stdio RPC server binary hosting
//! `security_scan` ([`oms_tool_security::SecurityScanTool`]) (`RFC-0001 §4.2, §4.4 Slot 3`).

#![forbid(unsafe_code)]

use std::{
    env,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use oms_contracts::ConnectionEpoch;
use oms_sdk::{parse_connection_epoch, run_stdio_server};
use oms_tool_security::{SecurityScanToolConfig, serve_tool_stdio};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    db_path: Option<PathBuf>,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut db_path: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_connection_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_connection_epoch(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--db-path" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --db-path".to_owned())?;
            db_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--db-path=") {
            db_path = Some(PathBuf::from(val));
        } else if arg == "--confined" {
            // Accepted for explicit OS-confined launch compatibility.
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    let workspace_dir =
        workspace_dir.unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        db_path,
    })
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(parsed) => parsed,
        Err(msg) => {
            drop(writeln!(io::stderr(), "oms-tool-security: {msg}"));
            return ExitCode::from(2);
        }
    };

    let mut config = SecurityScanToolConfig::new(opts.workspace_dir);
    if let Some(path) = opts.db_path {
        config = config.with_db_path(path);
    }

    // Lazy SQLite initialization ensures zero-capability OS-confined handshake probes
    // (`Hello` + `tool.list`) succeed without filesystem writes.
    run_stdio_server(
        "oms-tool-security",
        serve_tool_stdio(config, opts.connection_epoch),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn cli_arg_parsing_handles_epochs_paths_and_unknown_flags() {
        let opts = parse_cli_args(args(&[
            "oms-tool-security",
            "--connection-epoch=7",
            "--workspace-dir",
            "/tmp/ws",
            "--db-path=.oms/security/custom.sqlite",
            "--confined",
        ]))
        .expect("valid CLI args");

        assert_eq!(opts.connection_epoch, ConnectionEpoch::new(7));
        assert_eq!(opts.workspace_dir, PathBuf::from("/tmp/ws"));
        assert_eq!(
            opts.db_path,
            Some(PathBuf::from(".oms/security/custom.sqlite"))
        );

        assert!(parse_cli_args(args(&["oms-tool-security", "--connection-epoch", "0"])).is_err());
        assert!(parse_cli_args(args(&["oms-tool-security", "--bad-flag"])).is_err());
    }
}
