//! `oms-tool-re-disasm` — Reverse-engineering binary analyzer (`native-binary`) and headless
//! disassembler bridge (`ida`, `ghidra`, `binaryninja`) with SQLite relational query interface,
//! SQL safety policy enforcement, stateful `session_id` ownership fencing, and standalone
//! Protobuf stdio RPC server for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, R13, B5, Phase 3).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Pure-Rust zero-unsafe ELF64, PE32+/PE32, and Mach-O 64 binary parsing + x86_64 instruction
//!   and cross-reference decoding.
//! - Multi-layered SQL safety policy: read-only `SELECT` runs under `PRAGMA query_only = ON` +
//!   `stmt.readonly()`; mutations are strictly restricted to writable annotation relations
//!   (`comments`, `function_renames`), rejecting `ATTACH DATABASE`, `PRAGMA`, `DROP`, `ALTER`,
//!   `LOAD_EXTENSION`, and multi-statement queries fail-closed.
//! - Stateful session ownership fencing (`session_id`, `takeover`, `release`) rejects foreign
//!   session interference fail-closed (`ForeignOwnerConflict`).
//! - Workspace path confinement rejects binary inputs and `output_db` targets outside
//!   `workspace_dir` (including `..` traversal and escaping symlinks).

#![forbid(unsafe_code)]

pub mod external_bridge;
pub mod native_analyzer;
pub mod sql_store;
pub mod tool;
pub mod types;

pub use external_bridge::{
    verify_external_bridge_capabilities, BridgeRpcError, BridgeRpcRequest, BridgeRpcResponse,
    ExternalBridgeTransport, ExternalDisasmBridge, MockExternalBridgeTransport,
    TcpNdjsonBridgeTransport, MAX_BRIDGE_FRAME_BYTES,
};
pub use native_analyzer::{
    analyze_binary_bytes, AnalyzedFunction, AnalyzedInstruction, AnalyzedSection, AnalyzedString,
    AnalyzedSymbol, AnalyzedXref, BinaryAnalysis, BinaryFormat, Endian, MAX_DECODED_INSTRUCTIONS,
    MAX_EXTRACTED_STRINGS, MIN_EXTRACTED_STRING_LEN,
};
pub use oms_sdk::Tool as ToolExecutor;
pub use sql_store::{classify_and_validate_sql, SqlAnalysisDb, WRITABLE_ANNOTATION_TABLES};
pub use tool::{
    analyze_disasm_action, list_disassembler_backends, resolve_workspace_input_path,
    resolve_workspace_output_db_path, DisasmTool, DisasmToolConfig, MAX_INPUT_BINARY_BYTES,
};
pub use types::{
    BackendSummary, DisasmAction, DisasmActionAnalysis, DisasmBackendKind, DisasmError,
    DisasmInput, DisassemblerAdapterCapabilities, DisassemblerExecutionResult,
    DisassemblerQueryResult, DisassemblerTarget, SqlAccessKind, BINJA_WORKER_HANDLE,
    DEFAULT_MAX_QUERY_ROWS, DEFAULT_TIMEOUT_SECS, DISASM_SCRIPT_EXEC_HANDLE, DISASM_TOOL_ID,
    GHIDRA_WORKER_HANDLE, IDA_WORKER_HANDLE, MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS,
    WORKSPACE_ROOT_HANDLE,
};

use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
use oms_sdk::{default_handshake_info, RpcToolServer, SdkError};
use oms_wire::proto::HandshakeInfo;
use oms_wire::WireLimits;
use std::sync::Arc;

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-re-disasm";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-re-disasm`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-re-disasm`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`DisasmTool`] for `config`.
pub fn build_rpc_server(config: DisasmToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(DisasmTool::new(config)))
}

/// Serve [`DisasmTool`] over confined Protobuf stdio RPC for `connection_epoch`.
pub async fn serve_tool_stdio(
    config: DisasmToolConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
