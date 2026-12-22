//! The `disasm` tool: configuration, descriptor and dispatch to a backend.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, atomic::AtomicU64},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, FsConstraints, MountMode, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize as _;

use crate::{
    external_bridge::{ExternalDisasmBridge, verify_external_bridge_capabilities},
    sql_store::QueryGuard,
    tool::{
        action::{
            analyze_disasm_action, clamp_timeout_secs, list_disassembler_backends,
            validate_backend_parameters,
        },
        render::format_backends,
        session_ownership::DisasmTargetRegistry,
        workspace_path::WorkspaceNames,
    },
    types::{
        DEFAULT_MAX_QUERY_ROWS, DISASM_SCRIPT_EXEC_HANDLE, DISASM_TOOL_ID, DisasmAction,
        DisasmBackendKind, DisasmError, DisasmInput, MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS,
        WORKSPACE_ROOT_HANDLE,
    },
};

/// Configuration for [`DisasmTool`].
#[derive(Clone)]
pub struct DisasmToolConfig {
    /// Authorized workspace root directory; all binary inputs and `output_db` paths must stay inside.
    pub workspace_dir: PathBuf,
    /// Default backend used when `backend` is omitted (defaults to [`DisasmBackendKind::NativeBinary`]).
    pub default_backend: DisasmBackendKind,
    /// Maximum rows returned per SQL `SELECT` query (defaults to 2,000).
    pub max_query_rows: usize,
    /// Whether `action = "execute"` requires an explicit `DisasmScriptExec` capability grant
    /// on `ToolInvocation::granted_capabilities` (defaults to `true`, fail-closed).
    pub require_script_exec_capability: bool,
    /// External headless JSON-RPC bridge client for `ida`, `ghidra`, and `binaryninja`.
    pub external_bridge: Arc<ExternalDisasmBridge>,
}

impl std::fmt::Debug for DisasmToolConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisasmToolConfig")
            .field("workspace_dir", &self.workspace_dir)
            .field("default_backend", &self.default_backend)
            .field("max_query_rows", &self.max_query_rows)
            .field(
                "require_script_exec_capability",
                &self.require_script_exec_capability,
            )
            .finish_non_exhaustive()
    }
}

impl DisasmToolConfig {
    /// Create a new fail-closed [`DisasmToolConfig`] anchored at `workspace_dir`.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            default_backend: DisasmBackendKind::NativeBinary,
            max_query_rows: DEFAULT_MAX_QUERY_ROWS,
            require_script_exec_capability: true,
            external_bridge: Arc::new(ExternalDisasmBridge::tcp_default()),
        }
    }

    pub fn with_default_backend(mut self, backend: DisasmBackendKind) -> Self {
        self.default_backend = backend;
        self
    }

    pub fn with_max_query_rows(mut self, max_rows: usize) -> Self {
        self.max_query_rows = max_rows.max(1);
        self
    }

    pub fn with_require_script_exec_capability(mut self, require: bool) -> Self {
        self.require_script_exec_capability = require;
        self
    }

    pub fn with_external_bridge(mut self, bridge: Arc<ExternalDisasmBridge>) -> Self {
        self.external_bridge = bridge;
        self
    }
}

fn verify_script_exec_capability(
    require_cap: bool,
    granted_capabilities: &[CapabilitySpec],
) -> Result<(), DisasmError> {
    if !require_cap {
        return Ok(());
    }
    let granted = granted_capabilities.iter().any(|cap| match cap {
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles,
            ..
        } => allowed_program_handles
            .iter()
            .any(|handle| handle.as_str() == DISASM_SCRIPT_EXEC_HANDLE),
        _ => false,
    });
    if !granted {
        return Err(DisasmError::ScriptExecDenied(format!(
            "`execute` requires explicit high-privilege DisasmScriptExec approval (ProcessSpawn handle `{DISASM_SCRIPT_EXEC_HANDLE}`, ApprovalSeverity::Critical)"
        )));
    }
    Ok(())
}

/// Slot 3 Reverse-Engineering Disassembler & Binary Analyzer tool (`oms_sdk::Tool`).
#[derive(Clone)]
pub struct DisasmTool {
    pub(super) config: DisasmToolConfig,
    pub(super) next_target_seq: Arc<AtomicU64>,
    registry: Arc<Mutex<DisasmTargetRegistry>>,
    workspace: WorkspaceNames,
}

impl std::fmt::Debug for DisasmTool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisasmTool")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DisasmTool {
    /// Construct a new [`DisasmTool`] with the supplied [`DisasmToolConfig`].
    pub fn new(config: DisasmToolConfig) -> Self {
        Self {
            workspace: WorkspaceNames::new(&config.workspace_dir),
            config,
            next_target_seq: Arc::new(AtomicU64::new(1)),
            registry: Arc::new(Mutex::new(DisasmTargetRegistry::default())),
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned by an earlier panic"
    )]
    pub(super) fn lock_registry(&self) -> MutexGuard<'_, DisasmTargetRegistry> {
        self.registry.lock().expect("registry mutex not poisoned")
    }

    /// Borrow the tool's configuration.
    pub fn config(&self) -> &DisasmToolConfig {
        &self.config
    }
}

#[async_trait]
impl Tool for DisasmTool {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "the handle is a non-empty constant that always validates"
        )]
        let root_handle =
            ResourceHandleId::new(WORKSPACE_ROOT_HANDLE).expect("static handle valid");

        ToolDescriptor {
            tool_id: DISASM_TOOL_ID.to_owned(),
            description: "Open and analyze ELF64/PE32+/Mach-O 64 binaries via the pure-Rust native analyzer or headless IDA/Ghidra/Binary Ninja bridges, query relational analysis tables over SQLite, annotate comments, and manage stateful session ownership."
                .to_owned(),
            input_schema_json: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["backends", "open", "list", "query", "execute", "reset", "save", "close"],
                        "description": "Disassembler operation to run."
                    },
                    "backend": {
                        "type": "string",
                        "description": "Disassembler backend id (`native-binary`, `ida`, `ghidra`, `binaryninja`)."
                    },
                    "endpoint": {
                        "type": "string",
                        "description": "Optional external headless bridge TCP/HTTP endpoint (`host:port`)."
                    },
                    "file": {
                        "type": "string",
                        "description": "open only: workspace-relative or workspace-contained binary or database file."
                    },
                    "output_db": {
                        "type": "string",
                        "description": "open only: persistent SQLite/backend database path inside the workspace."
                    },
                    "program": {
                        "type": "string",
                        "description": "open only: domain path inside a Ghidra project."
                    },
                    "python": {
                        "type": "string",
                        "description": "open only: Python interpreter path override for IDA or Binary Ninja."
                    },
                    "ida_dir": { "type": "string" },
                    "java_home": { "type": "string" },
                    "ghidra_dir": { "type": "string" },
                    "binaryninja_dir": { "type": "string" },
                    "target": {
                        "type": "string",
                        "description": "Opened target identifier returned by `open` or `list`."
                    },
                    "sql": {
                        "type": "string",
                        "description": "query only: SQL SELECT query or INSERT/UPDATE/DELETE on `comments` or `function_renames`."
                    },
                    "code": {
                        "type": "string",
                        "description": "execute only: backend-native script (requires DisasmScriptExec approval)."
                    },
                    "stateful": {
                        "type": "boolean",
                        "description": "Persist and fence the target's stateful execution namespace under `session_id`."
                    },
                    "session_id": {
                        "type": "string",
                        "description": "Stateful namespace owner session identifier. `execute` and `close` need it once a session owns the target."
                    },
                    "takeover": {
                        "type": "boolean",
                        "description": "reset only: explicitly replace a foreign stateful session owner."
                    },
                    "release": {
                        "type": "boolean",
                        "description": "reset only: clear stateful session ownership after resetting."
                    },
                    "timeout": {
                        "type": "integer",
                        "minimum": MIN_TIMEOUT_SECS,
                        "maximum": MAX_TIMEOUT_SECS,
                        "description": "Operation timeout in seconds (default 60, range 5-600)."
                    }
                },
                "required": ["action"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: vec![
                CapabilitySpec::FsRead {
                    root_handle: root_handle.clone(),
                    subpath: None,
                    constraints: FsConstraints {
                        max_read_bytes: None,
                        allow_list_dir: true,
                        allow_subdirectories: true,
                        allowed_extensions: Vec::new(),
                    },
                },
                CapabilitySpec::FsWrite {
                    root_handle,
                    subpath: None,
                    max_write_bytes: Some(64 * 1024 * 1024),
                },
            ],
        }
    }

    /// Reports `file` and `output_db`, so that the host can apply rules for paths.
    fn invocation_capabilities(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input = DisasmInput::deserialize(arguments).map_err(|error| {
            SdkError::InvalidArgument(format!("invalid disasm tool arguments: {error}"))
        })?;
        let relative = |raw: &Option<String>| {
            raw.as_deref()
                .map(|raw| self.workspace.relative(raw))
                .transpose()
        };
        let file = relative(&input.file)?;
        let output_db = relative(&input.output_db)?;

        let mut capabilities = self.descriptor().required_capabilities;
        for capability in &mut capabilities {
            match capability {
                CapabilitySpec::FsRead { subpath, .. } => subpath.clone_from(&file),
                CapabilitySpec::FsWrite { subpath, .. } => subpath.clone_from(&output_db),
                _ => {}
            }
        }
        Ok(capabilities)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        mut ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "disasm invocation cancelled before execution".into(),
            ));
        }

        let input: DisasmInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid disasm tool arguments: {error}"))
            })?;

        let analysis = analyze_disasm_action(&input)?;

        if input.action == DisasmAction::Backends {
            let backends = list_disassembler_backends();
            let text = format_backends(&backends);
            let details_json = serde_json::json!({
                "action": "backends",
                "success": true,
                "scheduling_class": analysis.scheduling_class,
                "approval_severity": analysis.approval_severity,
                "backends": backends,
            });
            return Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json,
                is_error: false,
                artifacts: Vec::new(),
            });
        }

        let backend = match input
            .backend
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(raw) => DisasmBackendKind::parse(raw)?,
            None => self.config.default_backend,
        };
        validate_backend_parameters(&input, backend)?;
        let timeout = clamp_timeout_secs(input.timeout);

        // Enforce high-privilege DisasmScriptExec approval gate on `execute`.
        if input.action == DisasmAction::Execute {
            verify_script_exec_capability(
                self.config.require_script_exec_capability,
                &invocation.granted_capabilities,
            )?;
        }

        // Enforce ProcessSpawn / NetworkConnect capability gating on external headless bridges.
        // Resolve any target-stored TCP endpoint BEFORE checking capabilities so omitting `endpoint`
        // on follow-up `query`/`execute`/`reset`/`save`/`close` calls NEVER bypasses `NetworkConnect`!
        if backend != DisasmBackendKind::NativeBinary {
            let stored_ep: Option<String> = input
                .target
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .and_then(|target_id| {
                    let guard = self.lock_registry();
                    guard
                        .external_targets
                        .get(target_id)
                        .and_then(|ext| ext.endpoint.clone())
                });
            let effective_endpoint = input.endpoint.as_deref().or(stored_ep.as_deref());
            verify_external_bridge_capabilities(
                backend,
                effective_endpoint,
                &invocation.granted_capabilities,
            )?;
            let mut cancel = ctx.cancel.clone();
            return tokio::select! {
                biased;
                () = cancel.cancelled() => Err(cancelled_while_running()),
                result =
                    self.execute_external_backend(backend, &input, &analysis, timeout, &ctx) => result,
            };
        }

        ctx.progress
            .emit(
                format!("disasm {} on {}", input.action.as_str(), backend.id()),
                None,
                None,
            )
            .await?;

        // Analyzing a file and long queries need seconds of processor time. On a thread of their own
        // they do not hold up other calls, and a cancel is seen.
        let tool = self.clone();
        let cancel = ctx.cancel.clone();
        let running = tokio::task::spawn_blocking(move || {
            let guard = QueryGuard::new(timeout, cancel);
            guard.check_not_cancelled()?;
            tool.execute_native_backend(&input, &analysis, &guard)
        });
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => Err(cancelled_while_running()),
            result = running => result.unwrap_or_else(|error| {
                Err(SdkError::Internal(format!("disasm call failed: {error}")))
            }),
        }
    }
}

fn cancelled_while_running() -> SdkError {
    SdkError::Cancelled(
        "disasm call cancelled while it was running; a change that it made can be kept".to_owned(),
    )
}
