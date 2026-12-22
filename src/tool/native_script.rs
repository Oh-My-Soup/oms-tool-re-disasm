//! The small expression language that `execute` accepts on the native backend.

use std::{collections::BTreeMap, time::Duration};

use crate::{
    tool::session_ownership::NativeTargetEntry,
    types::{DisasmError, DisassemblerExecutionResult},
};

pub(super) fn evaluate_native_script(
    entry: &mut NativeTargetEntry,
    code: &str,
    stateful: bool,
    timeout: Duration,
) -> Result<DisassemblerExecutionResult, DisasmError> {
    let mut ephemeral_vars = BTreeMap::new();
    let mut stdout_lines = Vec::new();
    let mut last_result = serde_json::Value::Null;

    for raw_line in code.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(rest) = line.strip_prefix("set ") {
            let Some((name, value)) = rest.split_once('=') else {
                return Err(DisasmError::InvalidArgument(
                    "native `set` syntax: `set <name> = <json_or_text>`".to_owned(),
                ));
            };
            let key = name.trim().to_owned();
            if key.is_empty() {
                return Err(DisasmError::InvalidArgument(
                    "variable name in `set` must not be empty".to_owned(),
                ));
            }
            let raw_val = value.trim();
            let parsed_val = serde_json::from_str::<serde_json::Value>(raw_val)
                .unwrap_or_else(|_| serde_json::Value::String(raw_val.to_owned()));
            if stateful {
                entry.stateful_vars.insert(key, parsed_val.clone());
            } else {
                ephemeral_vars.insert(key, parsed_val.clone());
            }
            last_result = parsed_val;
        } else if let Some(rest) = line.strip_prefix("get ") {
            let key = rest.trim();
            let val = if stateful {
                entry.stateful_vars.get(key).cloned()
            } else {
                ephemeral_vars
                    .get(key)
                    .cloned()
                    .or_else(|| entry.stateful_vars.get(key).cloned())
            }
            .unwrap_or(serde_json::Value::Null);
            stdout_lines.push(format!("{key} = {val}"));
            last_result = val;
        } else if line == "vars" {
            let snapshot = serde_json::to_value(&entry.stateful_vars)
                .unwrap_or(serde_json::Value::Object(serde_json::Map::default()));
            last_result = snapshot;
        } else if line == "summary" {
            let info_q = entry.db.query_readonly_with_timeout(
                "SELECT key, value FROM binary_info ORDER BY key",
                timeout,
            )?;
            let fn_q = entry
                .db
                .query_readonly_with_timeout("SELECT COUNT(*) AS count FROM functions", timeout)?;
            let fn_count = fn_q
                .rows
                .first()
                .and_then(|row| row.get("count"))
                .cloned()
                .unwrap_or(serde_json::json!(0));
            last_result = serde_json::json!({
                "target": entry.info.id,
                "processor": entry.info.processor,
                "bits": entry.info.bits,
                "function_count": fn_count,
                "info": info_q.rows,
            });
            stdout_lines.push(format!("target={} functions={}", entry.info.id, fn_count));
        } else if let Some(sql) = line.strip_prefix("sql ") {
            let qr = entry.db.query_readonly_with_timeout(sql, timeout)?;
            stdout_lines.push(format!("{} rows", qr.rows.len()));
            last_result = serde_json::to_value(qr).unwrap_or(serde_json::Value::Null);
        } else {
            return Err(DisasmError::InvalidArgument(format!(
                "unsupported native-binary script command `{line}`; supported: `summary`, `set <k> = <v>`, `get <k>`, `vars`, `sql <SELECT ...>`"
            )));
        }
    }

    Ok(DisassemblerExecutionResult {
        result: Some(last_result),
        stdout: (!stdout_lines.is_empty()).then(|| stdout_lines.join("\n")),
        stderr: None,
        truncated: Some(false),
    })
}
