//! `oms-tool-re-disasm` — Standalone confined Protobuf stdio RPC server binary
//! (RFC-0001 v5 §4.2, §4.4 Slot 3, Phase 3).

#![forbid(unsafe_code)]
#![expect(clippy::print_stderr, reason = "command line output")]

use std::{env, path::PathBuf, process::ExitCode};

use oms_contracts::ConnectionEpoch;
use oms_sdk::{parse_connection_epoch, run_stdio_server};
use oms_tool_re_disasm::{DisasmBackendKind, DisasmToolConfig, serve_tool_stdio};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    workspace_dir: PathBuf,
    default_backend: DisasmBackendKind,
    max_query_rows: Option<usize>,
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
        } else if arg == "--default-backend" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --default-backend".to_owned())?;
            default_backend = DisasmBackendKind::parse(&val).map_err(|error| error.to_string())?;
        } else if let Some(val) = arg.strip_prefix("--default-backend=") {
            default_backend = DisasmBackendKind::parse(val).map_err(|error| error.to_string())?;
        } else if arg == "--max-query-rows" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-query-rows".to_owned())?;
            max_query_rows = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-query-rows `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--max-query-rows=") {
            max_query_rows = Some(
                val.parse::<usize>()
                    .map_err(|error| format!("invalid --max-query-rows `{val}`: {error}"))?,
            );
        } else if arg != "--confined" {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    let workspace_dir = match workspace_dir {
        Some(dir) => dir,
        None => env::current_dir()
            .map_err(|error| format!("failed to determine current directory: {error}"))?,
    };

    Ok(CliOptions {
        connection_epoch,
        workspace_dir,
        default_backend,
        max_query_rows,
    })
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(parsed) => parsed,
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

    run_stdio_server(
        "oms-tool-re-disasm",
        serve_tool_stdio(config, opts.connection_epoch),
    )
}
