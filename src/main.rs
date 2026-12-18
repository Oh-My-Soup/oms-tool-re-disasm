//! `oms-tool-re-disasm` — Standalone confined Protobuf stdio RPC server binary
//! (RFC-0001 v5 §4.2, §4.4 Slot 3, Phase 3).

#![forbid(unsafe_code)]

use oms_contracts::ConnectionEpoch;
use oms_tool_re_disasm::{serve_tool_stdio, DisasmBackendKind, DisasmToolConfig};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    default_backend: DisasmBackendKind,
    max_query_rows: Option<usize>,
    confined: bool,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut default_backend = DisasmBackendKind::NativeBinary;
    let mut max_query_rows: Option<usize> = None;
    let mut confined = false;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_epoch(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--default-backend" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --default-backend".to_owned())?;
            default_backend = DisasmBackendKind::parse(&val).map_err(|e| e.to_string())?;
        } else if let Some(val) = arg.strip_prefix("--default-backend=") {
            default_backend = DisasmBackendKind::parse(val).map_err(|e| e.to_string())?;
        } else if arg == "--max-query-rows" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-query-rows".to_owned())?;
            max_query_rows = Some(
                val.parse::<usize>()
                    .map_err(|e| format!("invalid --max-query-rows `{val}`: {e}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-query-rows=") {
            max_query_rows = Some(
                val.parse::<usize>()
                    .map_err(|e| format!("invalid --max-query-rows `{val}`: {e}"))?,
            );
        } else if arg == "--confined" {
            confined = true;
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    let workspace_dir = match workspace_dir {
        Some(dir) => dir,
        None => env::current_dir()
            .map_err(|e| format!("failed to determine current directory: {e}"))?,
    };

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        default_backend,
        max_query_rows,
        confined,
    })
}

fn parse_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|e| format!("invalid --connection-epoch `{raw}`: {e}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("oms-tool-re-disasm: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut config = DisasmToolConfig::new(opts.workspace_dir)
        .with_default_backend(opts.default_backend)
        .with_require_script_exec_capability(true);
    if let Some(rows) = opts.max_query_rows {
        config = config.with_max_query_rows(rows);
    }
    let _confined_mode = opts.confined;

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oms-tool-re-disasm: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(serve_tool_stdio(config, opts.connection_epoch));
    rt.shutdown_timeout(Duration::from_millis(250));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oms-tool-re-disasm: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}
