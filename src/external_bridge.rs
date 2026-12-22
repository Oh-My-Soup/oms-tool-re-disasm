//! External headless JSON-RPC 2.0 / NDJSON disassembler bridge adapter (`ExternalDisasmBridge`)
//! for `ida`, `ghidra`, and `binaryninja` backends, gated behind explicit
//! [`oms_contracts::CapabilitySpec::ProcessSpawn`] and
//! [`oms_contracts::CapabilitySpec::NetworkConnect`] capabilities (RFC-0001 v5 §4.3, Phase 3).

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};

use crate::types::{
    DisasmBackendKind, DisasmError, DisassemblerExecutionResult, DisassemblerQueryResult,
    DisassemblerTarget,
};

/// Maximum NDJSON response line bytes accepted from an external headless bridge worker (4 MiB).
pub const MAX_BRIDGE_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// JSON-RPC 2.0 request frame sent to a headless disassembler worker (`ida`, `ghidra`, `binaryninja`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeRpcRequest {
    pub jsonrpc: String,
    pub id: u64,
    pub backend: String,
    pub method: String,
    pub params: serde_json::Value,
}

impl BridgeRpcRequest {
    pub fn new(
        id: u64,
        backend: DisasmBackendKind,
        method: impl Into<String>,
        params: serde_json::Value,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            backend: backend.id().to_owned(),
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 error object returned by a headless disassembler worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeRpcError {
    pub code: i64,
    pub message: String,
}

/// JSON-RPC 2.0 response frame returned by a headless disassembler worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeRpcResponse {
    pub jsonrpc: String,
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<BridgeRpcError>,
}

/// Pluggable async transport for [`ExternalDisasmBridge`].
#[async_trait]
pub trait ExternalBridgeTransport: Send + Sync {
    async fn send_rpc(
        &self,
        endpoint: Option<&str>,
        request: BridgeRpcRequest,
        timeout: Duration,
    ) -> Result<BridgeRpcResponse, DisasmError>;
}

/// Real async TCP NDJSON JSON-RPC 2.0 transport connecting to an authorized `host:port` bridge.
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpNdjsonBridgeTransport;

#[async_trait]
impl ExternalBridgeTransport for TcpNdjsonBridgeTransport {
    async fn send_rpc(
        &self,
        endpoint: Option<&str>,
        request: BridgeRpcRequest,
        timeout: Duration,
    ) -> Result<BridgeRpcResponse, DisasmError> {
        let raw_ep = endpoint.ok_or_else(|| {
            DisasmError::Bridge(
                "external headless bridge requires a configured endpoint or attached worker transport"
                    .to_owned(),
            )
        })?;
        let host_port = normalize_tcp_host_port(raw_ep)?;
        let payload = serde_json::to_string(&request).map_err(|error| {
            DisasmError::Bridge(format!("failed serializing bridge request: {error}"))
        })?;

        let deadline = tokio::time::Instant::now() + timeout;
        let stream = tokio::time::timeout_at(deadline, TcpStream::connect(&host_port))
            .await
            .map_err(|_| {
                DisasmError::Bridge(format!(
                    "no connection to headless bridge at `{host_port}` within {}s",
                    timeout.as_secs()
                ))
            })?
            .map_err(|error| {
                DisasmError::Bridge(format!(
                    "failed connecting to headless bridge at `{host_port}`: {error}"
                ))
            })?;

        // From here on the bridge may have carried out the request, whatever goes wrong.
        tokio::time::timeout_at(deadline, async move {
            let (read_half, mut write_half) = stream.into_split();
            write_half
                .write_all(payload.as_bytes())
                .await
                .map_err(|error| lost_connection(format!("bridge write error: {error}")))?;
            write_half
                .write_all(b"\n")
                .await
                .map_err(|error| lost_connection(format!("bridge newline flush error: {error}")))?;
            write_half
                .flush()
                .await
                .map_err(|error| lost_connection(format!("bridge flush error: {error}")))?;

            let limited = read_half.take((MAX_BRIDGE_FRAME_BYTES + 1) as u64);
            let mut reader = BufReader::new(limited);
            let mut buf = Vec::new();
            let n = reader
                .read_until(b'\n', &mut buf)
                .await
                .map_err(|error| lost_connection(format!("bridge read error: {error}")))?;
            if n == 0 {
                return Err(lost_connection(
                    "headless bridge closed connection before replying".to_owned(),
                ));
            }
            if buf.len() > MAX_BRIDGE_FRAME_BYTES {
                return Err(lost_connection(format!(
                    "headless bridge response exceeded {MAX_BRIDGE_FRAME_BYTES} byte cap"
                )));
            }
            let resp: BridgeRpcResponse = serde_json::from_slice(&buf).map_err(|error| {
                lost_connection(format!("malformed JSON-RPC response from bridge: {error}"))
            })?;
            Ok(resp)
        })
        .await
        .map_err(|_| {
            DisasmError::BridgeTimeout(format!(
                "external bridge request timed out after {}s",
                timeout.as_secs()
            ))
        })?
    }
}

const fn lost_connection(reason: String) -> DisasmError {
    DisasmError::BridgeConnectionLost(reason)
}

/// Deterministic in-memory mock transport for unit testing external `ida` / `ghidra` / `binaryninja`
/// JSON-RPC bridge protocol framing and capability gating without commercial disassemblers installed.
#[derive(Default)]
pub struct MockExternalBridgeTransport {
    requests: Mutex<Vec<BridgeRpcRequest>>,
    canned_targets: Mutex<Vec<DisassemblerTarget>>,
}

impl MockExternalBridgeTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_requests(&self) -> Vec<BridgeRpcRequest> {
        self.lock_requests().clone()
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned by an earlier panic"
    )]
    fn lock_requests(&self) -> MutexGuard<'_, Vec<BridgeRpcRequest>> {
        self.requests.lock().expect("mutex not poisoned")
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned by an earlier panic"
    )]
    fn lock_targets(&self) -> MutexGuard<'_, Vec<DisassemblerTarget>> {
        self.canned_targets.lock().expect("mutex not poisoned")
    }
}

#[async_trait]
impl ExternalBridgeTransport for MockExternalBridgeTransport {
    async fn send_rpc(
        &self,
        _endpoint: Option<&str>,
        request: BridgeRpcRequest,
        _timeout: Duration,
    ) -> Result<BridgeRpcResponse, DisasmError> {
        self.lock_requests().push(request.clone());

        let result_val = match request.method.as_str() {
            "open" => {
                let file = request
                    .params
                    .get("file")
                    .and_then(|value| value.as_str())
                    .unwrap_or("binary");
                let target = DisassemblerTarget {
                    id: format!("{}-1", request.backend),
                    backend: request.backend.clone(),
                    label: Some(format!("{} headless target", request.backend)),
                    database_path: request
                        .params
                        .get("output_db")
                        .and_then(|value| value.as_str())
                        .map(str::to_owned),
                    input_path: Some(file.to_owned()),
                    runtime: Some("headless-jsonrpc".to_owned()),
                    version: Some("mock-1.0".to_owned()),
                    processor: Some("x86_64".to_owned()),
                    bits: Some(64),
                    pid: None,
                    session_id: request
                        .params
                        .get("session_id")
                        .and_then(|value| value.as_str())
                        .map(str::to_owned),
                    metadata: BTreeMap::new(),
                };
                self.lock_targets().push(target.clone());
                serde_json::to_value(target).map_err(mock_encode_error)?
            }
            "list" => {
                let list = self.lock_targets().clone();
                serde_json::to_value(list).map_err(mock_encode_error)?
            }
            "query" => {
                let query_result = DisassemblerQueryResult {
                    columns: vec!["name".to_owned(), "addr".to_owned()],
                    rows: vec![BTreeMap::from([
                        ("name".to_owned(), serde_json::json!("bridge_main")),
                        ("addr".to_owned(), serde_json::json!(0x0040_1000)),
                    ])],
                    truncated: Some(false),
                    rows_affected: None,
                };
                serde_json::to_value(query_result).map_err(mock_encode_error)?
            }
            "execute" => {
                let ex = DisassemblerExecutionResult {
                    result: Some(serde_json::json!({"ok": true})),
                    stdout: Some("headless bridge script executed".to_owned()),
                    stderr: None,
                    truncated: Some(false),
                };
                serde_json::to_value(ex).map_err(mock_encode_error)?
            }
            "save" => {
                let ex = DisassemblerExecutionResult {
                    result: Some(serde_json::json!({"saved": true})),
                    stdout: None,
                    stderr: None,
                    truncated: Some(false),
                };
                serde_json::to_value(ex).map_err(mock_encode_error)?
            }
            "reset" | "close" => serde_json::json!({"ok": true}),
            other => {
                return Ok(BridgeRpcResponse {
                    jsonrpc: "2.0".to_owned(),
                    id: request.id,
                    result: None,
                    error: Some(BridgeRpcError {
                        code: -32601,
                        message: format!("unsupported bridge method `{other}`"),
                    }),
                });
            }
        };

        Ok(BridgeRpcResponse {
            jsonrpc: "2.0".to_owned(),
            id: request.id,
            result: Some(result_val),
            error: None,
        })
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed by name to map_err, which hands over the error by value"
)]
fn mock_encode_error(error: serde_json::Error) -> DisasmError {
    DisasmError::Bridge(format!("failed serializing mock bridge result: {error}"))
}

fn normalize_tcp_host_port(endpoint: &str) -> Result<String, DisasmError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        || trimmed.starts_with('-')
    {
        return Err(DisasmError::InvalidArgument(
            "invalid external bridge endpoint".to_owned(),
        ));
    }
    let stripped = trimmed
        .strip_prefix("tcp://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    if !host_port.contains(':') {
        return Err(DisasmError::InvalidArgument(format!(
            "external bridge endpoint `{endpoint}` must include explicit host:port"
        )));
    }
    Ok(host_port.to_owned())
}

fn normalize_origin_for_match(endpoint: &str) -> Result<(String, String), DisasmError> {
    let hp = normalize_tcp_host_port(endpoint)?;
    let canonical_tcp = format!("tcp://{hp}");
    Ok((hp, canonical_tcp))
}

/// Verify that calling an external headless backend (`ida`, `ghidra`, `binaryninja`) is
/// explicitly authorized by `granted_capabilities` (RFC-0001 §4.3 fail-closed capability gating).
pub fn verify_external_bridge_capabilities(
    backend: DisasmBackendKind,
    endpoint: Option<&str>,
    granted_capabilities: &[CapabilitySpec],
) -> Result<(), DisasmError> {
    if backend == DisasmBackendKind::NativeBinary {
        return Ok(());
    }

    if let Some(ep) = endpoint {
        let (host_port, tcp_origin) = normalize_origin_for_match(ep)?;
        let has_net = granted_capabilities.iter().any(|cap| match cap {
            CapabilitySpec::NetworkConnect { origin, .. } => {
                origin == ep
                    || origin == &host_port
                    || origin == &tcp_origin
                    || origin == &format!("http://{host_port}")
                    || origin == &format!("https://{host_port}")
            }
            _ => false,
        });
        if !has_net {
            return Err(DisasmError::ExternalCapabilityDenied(format!(
                "external `{}` bridge endpoint `{ep}` requires explicit NetworkConnect capability grant for `{tcp_origin}`",
                backend.id()
            )));
        }
        return Ok(());
    }

    let Some(required_handle) = backend.worker_program_handle() else {
        return Err(DisasmError::ExternalCapabilityDenied(format!(
            "external `{}` backend has no headless worker program handle",
            backend.id()
        )));
    };
    let has_spawn = granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles
            .iter()
            .any(|handle| handle.as_str() == required_handle),
        _ => false,
    });
    if !has_spawn {
        return Err(DisasmError::ExternalCapabilityDenied(format!(
            "external `{}` headless worker requires explicit ProcessSpawn capability grant for handle `{required_handle}`",
            backend.id()
        )));
    }
    Ok(())
}

/// Headless JSON-RPC bridge client adapter for `ida`, `ghidra`, and `binaryninja`.
pub struct ExternalDisasmBridge {
    next_id: AtomicU64,
    transport: Arc<dyn ExternalBridgeTransport>,
}

impl ExternalDisasmBridge {
    pub fn new(transport: Arc<dyn ExternalBridgeTransport>) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            transport,
        }
    }

    pub fn tcp_default() -> Self {
        Self::new(Arc::new(TcpNdjsonBridgeTransport))
    }

    async fn rpc_value(
        &self,
        backend: DisasmBackendKind,
        endpoint: Option<&str>,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, DisasmError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = BridgeRpcRequest::new(id, backend, method, params);
        let resp = self.transport.send_rpc(endpoint, req, timeout).await?;
        if resp.id != id {
            return Err(lost_connection(format!(
                "JSON-RPC response ID mismatch: expected {id}, got {}",
                resp.id
            )));
        }
        if let Some(err) = resp.error {
            return Err(DisasmError::Bridge(format!(
                "{} bridge error ({}): {}",
                backend.id(),
                err.code,
                err.message
            )));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    pub async fn open(
        &self,
        backend: DisasmBackendKind,
        endpoint: Option<&str>,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<DisassemblerTarget, DisasmError> {
        let val = self
            .rpc_value(backend, endpoint, "open", params, timeout)
            .await?;
        serde_json::from_value(val).map_err(|error| {
            DisasmError::Bridge(format!("invalid target response from bridge: {error}"))
        })
    }

    pub async fn list(
        &self,
        backend: DisasmBackendKind,
        endpoint: Option<&str>,
        timeout: Duration,
    ) -> Result<Vec<DisassemblerTarget>, DisasmError> {
        let val = self
            .rpc_value(backend, endpoint, "list", serde_json::json!({}), timeout)
            .await?;
        serde_json::from_value(val).map_err(|error| {
            DisasmError::Bridge(format!("invalid target list response from bridge: {error}"))
        })
    }

    pub async fn query(
        &self,
        backend: DisasmBackendKind,
        endpoint: Option<&str>,
        target: &str,
        sql: &str,
        timeout: Duration,
    ) -> Result<DisassemblerQueryResult, DisasmError> {
        let val = self
            .rpc_value(
                backend,
                endpoint,
                "query",
                serde_json::json!({ "target": target, "sql": sql }),
                timeout,
            )
            .await?;
        serde_json::from_value(val).map_err(|error| {
            DisasmError::Bridge(format!("invalid query response from bridge: {error}"))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "public signature, mirrors the fields of the bridge request"
    )]
    pub async fn execute(
        &self,
        backend: DisasmBackendKind,
        endpoint: Option<&str>,
        target: &str,
        code: &str,
        session_id: Option<&str>,
        stateful: bool,
        timeout: Duration,
    ) -> Result<DisassemblerExecutionResult, DisasmError> {
        let val = self
            .rpc_value(
                backend,
                endpoint,
                "execute",
                serde_json::json!({
                    "target": target,
                    "code": code,
                    "session_id": session_id,
                    "stateful": stateful,
                }),
                timeout,
            )
            .await?;
        serde_json::from_value(val).map_err(|error| {
            DisasmError::Bridge(format!("invalid execution response from bridge: {error}"))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "public signature, mirrors the fields of the bridge request"
    )]
    pub async fn reset(
        &self,
        backend: DisasmBackendKind,
        endpoint: Option<&str>,
        target: &str,
        session_id: &str,
        takeover: bool,
        release: bool,
        timeout: Duration,
    ) -> Result<(), DisasmError> {
        let _ = self
            .rpc_value(
                backend,
                endpoint,
                "reset",
                serde_json::json!({
                    "target": target,
                    "session_id": session_id,
                    "takeover": takeover,
                    "release": release,
                }),
                timeout,
            )
            .await?;
        Ok(())
    }

    pub async fn save(
        &self,
        backend: DisasmBackendKind,
        endpoint: Option<&str>,
        target: &str,
        timeout: Duration,
    ) -> Result<DisassemblerExecutionResult, DisasmError> {
        let val = self
            .rpc_value(
                backend,
                endpoint,
                "save",
                serde_json::json!({ "target": target }),
                timeout,
            )
            .await?;
        serde_json::from_value(val).map_err(|error| {
            DisasmError::Bridge(format!("invalid save response from bridge: {error}"))
        })
    }

    pub async fn close(
        &self,
        backend: DisasmBackendKind,
        endpoint: Option<&str>,
        target: &str,
        timeout: Duration,
    ) -> Result<(), DisasmError> {
        let _ = self
            .rpc_value(
                backend,
                endpoint,
                "close",
                serde_json::json!({ "target": target }),
                timeout,
            )
            .await?;
        Ok(())
    }
}
