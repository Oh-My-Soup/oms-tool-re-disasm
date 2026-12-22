//! `DisasmTool` (`oms_sdk::Tool`) implementation for reverse-engineering binary analysis,
//! SQLite relational querying, writable annotations, stateful session ownership fencing,
//! and high-privilege `DisasmScriptExec` / external headless bridge capability gating.

mod action;
mod executor;
mod external_backend;
mod native_backend;
mod native_script;
mod render;
mod session_ownership;
mod workspace_path;

pub use action::{analyze_disasm_action, list_disassembler_backends};
pub use executor::{DisasmTool, DisasmToolConfig};
pub use native_backend::MAX_INPUT_BINARY_BYTES;
pub use workspace_path::{resolve_workspace_input_path, resolve_workspace_output_db_path};
