//! Text form of results.

use crate::types::{
    BackendSummary, DisassemblerExecutionResult, DisassemblerQueryResult, DisassemblerTarget,
};

pub(super) fn format_backends(backends: &[BackendSummary]) -> String {
    if backends.is_empty() {
        return "(no disassembler backends registered)".to_owned();
    }
    backends
        .iter()
        .map(|backend| format!("{}\t{}", backend.id, backend.label))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_targets(backend: &str, targets: &[DisassemblerTarget]) -> String {
    if targets.is_empty() {
        return format!("(no {backend} targets connected)");
    }
    targets
        .iter()
        .map(|target| {
            let mut details = Vec::new();
            if let Some(db) = &target.database_path {
                details.push(format!("database={db}"));
            }
            if let Some(inp) = &target.input_path {
                details.push(format!("input={inp}"));
            }
            if let Some(rt) = &target.runtime {
                details.push(format!("runtime={rt}"));
            }
            if let Some(ver) = &target.version {
                details.push(format!("version={ver}"));
            }
            if let Some(proc_name) = &target.processor {
                if let Some(bits) = target.bits {
                    details.push(format!("processor={proc_name}/{bits}"));
                } else {
                    details.push(format!("processor={proc_name}"));
                }
            }
            if let Some(pid) = target.pid {
                details.push(format!("pid={pid}"));
            }
            if let Some(sess) = &target.session_id {
                details.push(format!("session={sess}"));
            }
            if details.is_empty() {
                target.id.clone()
            } else {
                format!("{}\n  {}", target.id, details.join("\n  "))
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn format_query(query: &DisassemblerQueryResult) -> String {
    let count = query.rows.len();
    let suffix = if count == 1 { "" } else { "s" };
    let pretty = serde_json::to_string_pretty(query).unwrap_or_else(|_| "{}".to_owned());
    format!("{count} row{suffix}\n{pretty}")
}

pub(super) fn format_execution(exec: &DisassemblerExecutionResult) -> String {
    let mut sections = Vec::new();
    if let Some(res) = &exec.result {
        let pretty = serde_json::to_string_pretty(res).unwrap_or_else(|_| res.to_string());
        sections.push(format!("Result:\n{pretty}"));
    }
    if let Some(out) = &exec.stdout {
        if !out.is_empty() {
            sections.push(format!("stdout:\n{out}"));
        }
    }
    if let Some(err) = &exec.stderr {
        if !err.is_empty() {
            sections.push(format!("stderr:\n{err}"));
        }
    }
    if exec.truncated == Some(true) {
        sections.push("[backend execution output truncated]".to_owned());
    }
    if sections.is_empty() {
        "Execution completed without output.".to_owned()
    } else {
        sections.join("\n")
    }
}
