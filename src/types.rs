//! Core domain types, action schema, error definitions, and capability analysis for
//! `oms-tool-re-disasm` (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, R13, B5, Phase 3).

use std::collections::BTreeMap;

use oms_contracts::{ApprovalSeverity, SchedulingClass};
use oms_sdk::SdkError;
use oms_wire::WireError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical tool identifier advertised by [`crate::DisasmTool`].
pub const DISASM_TOOL_ID: &str = "disasm";

/// Opaque resource handle representing the authorized workspace root directory.
pub const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// High-privilege program/capability handle required for `action = "execute"` (`DisasmScriptExec`).
pub const DISASM_SCRIPT_EXEC_HANDLE: &str = "disasm-script-exec";

/// Program handle required for spawning a headless IDA worker.
pub const IDA_WORKER_HANDLE: &str = "disasm-ida";

/// Program handle required for spawning a headless Ghidra worker.
pub const GHIDRA_WORKER_HANDLE: &str = "disasm-ghidra";

/// Program handle required for spawning a headless Binary Ninja worker.
pub const BINJA_WORKER_HANDLE: &str = "disasm-binaryninja";

/// Default per-operation timeout in seconds (matching upstream `disasm.ts`).
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// Minimum per-operation timeout in seconds.
pub const MIN_TIMEOUT_SECS: u64 = 5;

/// Maximum per-operation timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 600;

/// Maximum rows returned by a single SQL `query` before setting `truncated = true`.
pub const DEFAULT_MAX_QUERY_ROWS: usize = 2_000;

/// Supported disassembler actions matching upstream `disasm.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DisasmAction {
    Backends,
    Open,
    List,
    Query,
    Execute,
    Reset,
    Save,
    Close,
}

impl DisasmAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Backends => "backends",
            Self::Open => "open",
            Self::List => "list",
            Self::Query => "query",
            Self::Execute => "execute",
            Self::Reset => "reset",
            Self::Save => "save",
            Self::Close => "close",
        }
    }
}

/// Supported disassembler backend identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DisasmBackendKind {
    #[serde(rename = "native-binary")]
    NativeBinary,
    #[serde(rename = "ida")]
    Ida,
    #[serde(rename = "ghidra")]
    Ghidra,
    #[serde(rename = "binaryninja", alias = "binja")]
    BinaryNinja,
}

impl DisasmBackendKind {
    /// Parse a backend ID (case-insensitive; supports `"binja"` alias for `"binaryninja"`).
    pub fn parse(raw: &str) -> Result<Self, DisasmError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "native-binary" | "native" => Ok(Self::NativeBinary),
            "ida" => Ok(Self::Ida),
            "ghidra" => Ok(Self::Ghidra),
            "binaryninja" | "binja" => Ok(Self::BinaryNinja),
            other => Err(DisasmError::InvalidArgument(format!(
                "unsupported disassembler backend `{other}`; expected one of: native-binary, ida, ghidra, binaryninja"
            ))),
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::NativeBinary => "native-binary",
            Self::Ida => "ida",
            Self::Ghidra => "ghidra",
            Self::BinaryNinja => "binaryninja",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::NativeBinary => "OMS Pure-Rust Native Binary Analyzer (ELF64/PE32+/Mach-O 64)",
            Self::Ida => "IDA Pro Headless Bridge",
            Self::Ghidra => "Ghidra Headless Bridge",
            Self::BinaryNinja => "Binary Ninja Headless Bridge",
        }
    }

    pub const fn worker_program_handle(self) -> Option<&'static str> {
        match self {
            Self::NativeBinary => None,
            Self::Ida => Some(IDA_WORKER_HANDLE),
            Self::Ghidra => Some(GHIDRA_WORKER_HANDLE),
            Self::BinaryNinja => Some(BINJA_WORKER_HANDLE),
        }
    }

    pub fn capabilities(self) -> DisassemblerAdapterCapabilities {
        match self {
            Self::NativeBinary => DisassemblerAdapterCapabilities {
                execution_language: "oms-disasm-expr".to_owned(),
                stateful_execution: true,
                open: true,
                reset: true,
                save: true,
                close: true,
            },
            Self::Ida => DisassemblerAdapterCapabilities {
                execution_language: "IDAPython".to_owned(),
                stateful_execution: true,
                open: true,
                reset: true,
                save: true,
                close: true,
            },
            Self::Ghidra => DisassemblerAdapterCapabilities {
                execution_language: "Ghidra Python/Java".to_owned(),
                stateful_execution: true,
                open: true,
                reset: true,
                save: true,
                close: true,
            },
            Self::BinaryNinja => DisassemblerAdapterCapabilities {
                execution_language: "Binary Ninja Python".to_owned(),
                stateful_execution: true,
                open: true,
                reset: true,
                save: true,
                close: true,
            },
        }
    }
}

/// Static backend summary returned by `action = "backends"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendSummary {
    pub id: String,
    pub label: String,
}

/// Capabilities advertised by a disassembler backend adapter (matching upstream `types.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "public serialized capability flags matching upstream types.ts"
)]
pub struct DisassemblerAdapterCapabilities {
    pub execution_language: String,
    pub stateful_execution: bool,
    pub open: bool,
    pub reset: bool,
    pub save: bool,
    pub close: bool,
}

/// Opened disassembler target metadata (matching upstream `DisassemblerTarget`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisassemblerTarget {
    pub id: String,
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bits: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, serde_json::Value>,
}

/// Backend-neutral SQL query result (matching upstream `DisassemblerQueryResult`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisassemblerQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<BTreeMap<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_affected: Option<usize>,
}

/// Backend-native execution or save result (matching upstream `DisassemblerExecutionResult`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisassemblerExecutionResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

/// Input arguments accepted by [`crate::DisasmTool`] (matching upstream `disasmSchema`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DisasmInput {
    pub action: DisasmAction,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub output_db: Option<String>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub python: Option<String>,
    #[serde(default)]
    pub ida_dir: Option<String>,
    #[serde(default)]
    pub java_home: Option<String>,
    #[serde(default)]
    pub ghidra_dir: Option<String>,
    #[serde(default)]
    pub binaryninja_dir: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub sql: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub stateful: Option<bool>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub takeover: Option<bool>,
    #[serde(default)]
    pub release: Option<bool>,
    #[serde(default)]
    pub timeout: Option<u64>,
}

/// SQL statement classification produced by the SQL safety policy validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SqlAccessKind {
    /// Pure read-only `SELECT` query (`SchedulingClass::Read`).
    ReadOnlySelect,
    /// Controlled `INSERT`/`UPDATE`/`DELETE` targeting an authorized annotation table (`comments` or `function_renames`).
    AnnotationWrite { table: String },
}

/// Dynamic scheduling and approval classification for a disassembler request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisasmActionAnalysis {
    pub action: DisasmAction,
    pub scheduling_class: SchedulingClass,
    pub approval_severity: ApprovalSeverity,
    pub requires_script_exec_approval: bool,
    pub requires_takeover_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql_access: Option<SqlAccessKind>,
}

/// Typed errors produced inside `oms-tool-re-disasm`.
#[derive(Debug, Error)]
pub enum DisasmError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("target not found: {0}")]
    NotFound(String),

    #[error("workspace confinement violation: {0}")]
    WorkspaceViolation(String),

    #[error("SQL safety policy violation: {0}")]
    SqlPolicyViolation(String),

    #[error(
        "ForeignOwnerConflict: target `{target}` stateful namespace is owned by session `{owner}`; foreign session `{attempted}` is denied without explicit takeover=true"
    )]
    ForeignOwnerConflict {
        target: String,
        owner: String,
        attempted: String,
    },

    #[error("DisasmScriptExec capability denied: {0}")]
    ScriptExecDenied(String),

    #[error("external bridge capability denied: {0}")]
    ExternalCapabilityDenied(String),

    #[error("cancelled: {0}")]
    Cancelled(String),

    #[error("binary parse error: {0}")]
    BinaryParse(String),

    #[error("SQLite error: {0}")]
    Sqlite(String),

    #[error("external bridge error: {0}")]
    Bridge(String),

    /// The bridge did not answer in time. It may have carried out the request.
    #[error("external bridge timed out: {0}")]
    BridgeTimeout(String),

    /// The connection ended, or the answer was unusable, after the request was sent. The bridge
    /// may have carried it out.
    #[error("external bridge connection lost: {0}")]
    BridgeConnectionLost(String),
}

impl From<rusqlite::Error> for DisasmError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err.to_string())
    }
}

impl From<DisasmError> for SdkError {
    fn from(err: DisasmError) -> Self {
        match err {
            DisasmError::InvalidArgument(msg) | DisasmError::BinaryParse(msg) => {
                SdkError::InvalidArgument(msg)
            }
            DisasmError::NotFound(msg) => SdkError::NotFound(msg),
            DisasmError::Cancelled(msg) => SdkError::Cancelled(msg),
            DisasmError::WorkspaceViolation(msg)
            | DisasmError::SqlPolicyViolation(msg)
            | DisasmError::ScriptExecDenied(msg)
            | DisasmError::ExternalCapabilityDenied(msg) => SdkError::CapabilityDenied(msg),
            conflict @ DisasmError::ForeignOwnerConflict { .. } => {
                SdkError::CapabilityDenied(conflict.to_string())
            }
            DisasmError::Sqlite(msg) | DisasmError::Bridge(msg) => SdkError::Internal(msg),
            DisasmError::BridgeTimeout(msg) => SdkError::TimedOut(msg),
            DisasmError::BridgeConnectionLost(msg) => {
                SdkError::ConnectionLost(WireError::ConnectionClosed(msg))
            }
        }
    }
}
