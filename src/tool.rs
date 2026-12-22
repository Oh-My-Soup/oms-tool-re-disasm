//! `DisasmTool` (`oms_sdk::Tool`) implementation for reverse-engineering binary analysis,
//! SQLite relational querying, writable annotations, stateful session ownership fencing,
//! and high-privilege `DisasmScriptExec` / external headless bridge capability gating.

use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, FsConstraints, MountMode, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};

use crate::{
    external_bridge::{ExternalDisasmBridge, verify_external_bridge_capabilities},
    native_analyzer::analyze_binary_bytes,
    sql_store::{SqlAnalysisDb, classify_and_validate_sql},
    types::{
        BackendSummary, DEFAULT_MAX_QUERY_ROWS, DEFAULT_TIMEOUT_SECS, DISASM_SCRIPT_EXEC_HANDLE,
        DISASM_TOOL_ID, DisasmAction, DisasmActionAnalysis, DisasmBackendKind, DisasmError,
        DisasmInput, DisassemblerExecutionResult, DisassemblerQueryResult, DisassemblerTarget,
        MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS, SqlAccessKind, WORKSPACE_ROOT_HANDLE,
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

/// List all registered disassembler backends.
pub fn list_disassembler_backends() -> Vec<BackendSummary> {
    [
        DisasmBackendKind::NativeBinary,
        DisasmBackendKind::Ida,
        DisasmBackendKind::Ghidra,
        DisasmBackendKind::BinaryNinja,
    ]
    .into_iter()
    .map(|kind| BackendSummary {
        id: kind.id().to_owned(),
        label: kind.label().to_owned(),
    })
    .collect()
}

/// Validate action parameters and classify dynamic [`SchedulingClass`], [`ApprovalSeverity`],
/// SQL access level, and high-privilege `DisasmScriptExec` / takeover requirements.
pub fn analyze_disasm_action(input: &DisasmInput) -> Result<DisasmActionAnalysis, DisasmError> {
    validate_action_parameters(input)?;

    match input.action {
        DisasmAction::Backends | DisasmAction::List => Ok(DisasmActionAnalysis {
            action: input.action,
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            requires_script_exec_approval: false,
            requires_takeover_approval: false,
            sql_access: None,
        }),
        DisasmAction::Open | DisasmAction::Save | DisasmAction::Close => Ok(DisasmActionAnalysis {
            action: input.action,
            scheduling_class: SchedulingClass::Write,
            approval_severity: ApprovalSeverity::Medium,
            requires_script_exec_approval: false,
            requires_takeover_approval: false,
            sql_access: None,
        }),
        DisasmAction::Query => {
            let sql = input.sql.as_deref().unwrap_or("");
            let access = classify_and_validate_sql(sql)?;
            let (scheduling_class, approval_severity) = match &access {
                SqlAccessKind::ReadOnlySelect => (SchedulingClass::Read, ApprovalSeverity::Low),
                SqlAccessKind::AnnotationWrite { .. } => {
                    (SchedulingClass::Write, ApprovalSeverity::Medium)
                }
            };
            Ok(DisasmActionAnalysis {
                action: DisasmAction::Query,
                scheduling_class,
                approval_severity,
                requires_script_exec_approval: false,
                requires_takeover_approval: false,
                sql_access: Some(access),
            })
        }
        DisasmAction::Execute => Ok(DisasmActionAnalysis {
            action: DisasmAction::Execute,
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::Critical,
            requires_script_exec_approval: true,
            requires_takeover_approval: false,
            sql_access: None,
        }),
        DisasmAction::Reset => {
            let takeover = input.takeover.unwrap_or(false);
            Ok(DisasmActionAnalysis {
                action: DisasmAction::Reset,
                scheduling_class: SchedulingClass::Write,
                approval_severity: if takeover {
                    ApprovalSeverity::High
                } else {
                    ApprovalSeverity::Medium
                },
                requires_script_exec_approval: false,
                requires_takeover_approval: takeover,
                sql_access: None,
            })
        }
    }
}

fn validate_action_parameters(params: &DisasmInput) -> Result<(), DisasmError> {
    let open_only: [(&str, bool); 8] = [
        ("file", params.file.is_some()),
        ("output_db", params.output_db.is_some()),
        ("program", params.program.is_some()),
        ("python", params.python.is_some()),
        ("ida_dir", params.ida_dir.is_some()),
        ("java_home", params.java_home.is_some()),
        ("ghidra_dir", params.ghidra_dir.is_some()),
        ("binaryninja_dir", params.binaryninja_dir.is_some()),
    ];

    if params.action == DisasmAction::Open {
        if params.file.as_deref().map_or("", str::trim).is_empty() {
            return Err(DisasmError::InvalidArgument(
                "file is required for open".to_owned(),
            ));
        }
    } else if let Some((name, _)) = open_only.iter().find(|(_, present)| *present) {
        return Err(DisasmError::InvalidArgument(format!(
            "`{name}` is only valid for open"
        )));
    }

    let supports_stateful = matches!(
        params.action,
        DisasmAction::Open | DisasmAction::Query | DisasmAction::Execute | DisasmAction::Save
    );
    if !supports_stateful && params.stateful.is_some() {
        return Err(DisasmError::InvalidArgument(format!(
            "`stateful` is not valid for {}",
            params.action.as_str()
        )));
    }
    let accepts_session_id =
        supports_stateful || matches!(params.action, DisasmAction::Reset | DisasmAction::Close);
    if !accepts_session_id && params.session_id.is_some() {
        return Err(DisasmError::InvalidArgument(format!(
            "`session_id` is not valid for {}",
            params.action.as_str()
        )));
    }
    if params.action != DisasmAction::Reset
        && (params.takeover.is_some() || params.release.is_some())
    {
        return Err(DisasmError::InvalidArgument(
            "`takeover` and `release` are only valid for reset".to_owned(),
        ));
    }
    if params.action == DisasmAction::Reset {
        if params
            .session_id
            .as_deref()
            .map_or("", str::trim)
            .is_empty()
        {
            return Err(DisasmError::InvalidArgument(
                "`session_id` is required for reset".to_owned(),
            ));
        }
        if params.takeover.unwrap_or(false) && params.release.unwrap_or(false) {
            return Err(DisasmError::InvalidArgument(
                "`takeover` and `release` are mutually exclusive".to_owned(),
            ));
        }
    }

    if params.stateful == Some(true)
        && params
            .session_id
            .as_deref()
            .map_or("", str::trim)
            .is_empty()
    {
        return Err(DisasmError::InvalidArgument(
            "`session_id` is required when stateful=true".to_owned(),
        ));
    }

    if params.action != DisasmAction::Query && params.sql.is_some() {
        return Err(DisasmError::InvalidArgument(
            "`sql` is only valid for query".to_owned(),
        ));
    }
    if params.action == DisasmAction::Query
        && params.sql.as_deref().map_or("", str::trim).is_empty()
    {
        return Err(DisasmError::InvalidArgument(
            "`sql` is required for query".to_owned(),
        ));
    }

    if params.action != DisasmAction::Execute && params.code.is_some() {
        return Err(DisasmError::InvalidArgument(
            "`code` is only valid for execute".to_owned(),
        ));
    }
    if params.action == DisasmAction::Execute
        && params.code.as_deref().map_or("", str::trim).is_empty()
    {
        return Err(DisasmError::InvalidArgument(
            "`code` is required for execute".to_owned(),
        ));
    }

    if matches!(
        params.action,
        DisasmAction::Query
            | DisasmAction::Execute
            | DisasmAction::Reset
            | DisasmAction::Save
            | DisasmAction::Close
    ) && params.target.as_deref().map_or("", str::trim).is_empty()
    {
        return Err(DisasmError::InvalidArgument(format!(
            "`target` is required for {}; run open or list first",
            params.action.as_str()
        )));
    }

    Ok(())
}

fn required<'a>(value: Option<&'a str>, message: &str) -> Result<&'a str, DisasmError> {
    value.ok_or_else(|| DisasmError::InvalidArgument(message.to_owned()))
}

fn required_target(input: &DisasmInput) -> Result<&str, DisasmError> {
    input.target.as_deref().map(str::trim).ok_or_else(|| {
        DisasmError::InvalidArgument(format!(
            "`target` is required for {}; run open or list first",
            input.action.as_str()
        ))
    })
}

fn validate_backend_parameters(
    params: &DisasmInput,
    backend: DisasmBackendKind,
) -> Result<(), DisasmError> {
    if params.ida_dir.is_some() && backend != DisasmBackendKind::Ida {
        return Err(DisasmError::InvalidArgument(format!(
            "`ida_dir` is not valid for the {} backend",
            backend.id()
        )));
    }
    if params.ghidra_dir.is_some() && backend != DisasmBackendKind::Ghidra {
        return Err(DisasmError::InvalidArgument(format!(
            "`ghidra_dir` is not valid for the {} backend",
            backend.id()
        )));
    }
    if params.java_home.is_some() && backend != DisasmBackendKind::Ghidra {
        return Err(DisasmError::InvalidArgument(format!(
            "`java_home` is not valid for the {} backend",
            backend.id()
        )));
    }
    if params.program.is_some() && backend != DisasmBackendKind::Ghidra {
        return Err(DisasmError::InvalidArgument(format!(
            "`program` is not valid for the {} backend",
            backend.id()
        )));
    }
    if params.binaryninja_dir.is_some() && backend != DisasmBackendKind::BinaryNinja {
        return Err(DisasmError::InvalidArgument(format!(
            "`binaryninja_dir` is not valid for the {} backend",
            backend.id()
        )));
    }
    if params.python.is_some()
        && !matches!(
            backend,
            DisasmBackendKind::Ida | DisasmBackendKind::BinaryNinja
        )
    {
        return Err(DisasmError::InvalidArgument(format!(
            "`python` is not valid for the {} backend",
            backend.id()
        )));
    }
    if params.endpoint.is_some() && backend == DisasmBackendKind::NativeBinary {
        return Err(DisasmError::InvalidArgument(
            "`endpoint` is not valid for the native-binary backend".to_owned(),
        ));
    }
    Ok(())
}

fn clamp_timeout_secs(raw: Option<u64>) -> Duration {
    let secs = raw
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

// ============================================================================
// Internal Target State & Ownership Fencing
// ============================================================================

struct NativeTargetEntry {
    info: DisassemblerTarget,
    db: SqlAnalysisDb,
    owner_session_id: Option<String>,
    stateful_vars: BTreeMap<String, serde_json::Value>,
}

struct ExternalTargetOwnership {
    backend: DisasmBackendKind,
    endpoint: Option<String>,
    owner_session_id: Option<String>,
}

#[derive(Default)]
struct DisasmTargetRegistry {
    native_targets: BTreeMap<String, NativeTargetEntry>,
    external_targets: BTreeMap<String, ExternalTargetOwnership>,
}

fn enforce_session_ownership_for_access(
    target_id: &str,
    owner_session_id: &mut Option<String>,
    stateful: Option<bool>,
    caller_session_id: Option<&str>,
    is_execute: bool,
) -> Result<(), DisasmError> {
    let caller = caller_session_id
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if let Some(current_owner) = owner_session_id.as_deref() {
        match caller {
            Some(owner) if owner == current_owner => {
                // Authorized current stateful owner.
                return Ok(());
            }
            Some(foreign) => {
                return Err(DisasmError::ForeignOwnerConflict {
                    target: target_id.to_owned(),
                    owner: current_owner.to_owned(),
                    attempted: foreign.to_owned(),
                });
            }
            None => {
                if is_execute || stateful == Some(true) {
                    return Err(DisasmError::ForeignOwnerConflict {
                        target: target_id.to_owned(),
                        owner: current_owner.to_owned(),
                        attempted: "<anonymous>".to_owned(),
                    });
                }
                return Ok(());
            }
        }
    }

    // Target is currently unowned.
    match (stateful, caller) {
        (Some(true), Some(session)) => {
            *owner_session_id = Some(session.to_owned());
            Ok(())
        }
        (Some(true), None) => Err(DisasmError::InvalidArgument(
            "`session_id` is required when stateful=true".to_owned(),
        )),
        (_, Some(_)) => Err(DisasmError::InvalidArgument(
            "`session_id` is only valid when stateful=true (or on an already-owned target / reset)"
                .to_owned(),
        )),
        _ => Ok(()),
    }
}

fn apply_session_reset(
    target_id: &str,
    owner_session_id: &mut Option<String>,
    stateful_vars: Option<&mut BTreeMap<String, serde_json::Value>>,
    caller_session_id: &str,
    takeover: bool,
    release: bool,
) -> Result<(), DisasmError> {
    let caller = caller_session_id.trim();
    if let Some(current_owner) = owner_session_id.as_deref() {
        if current_owner != caller && !takeover {
            return Err(DisasmError::ForeignOwnerConflict {
                target: target_id.to_owned(),
                owner: current_owner.to_owned(),
                attempted: caller.to_owned(),
            });
        }
    }

    if let Some(vars) = stateful_vars {
        vars.clear();
    }

    if release {
        *owner_session_id = None;
    } else {
        *owner_session_id = Some(caller.to_owned());
    }
    Ok(())
}

// ============================================================================
// Workspace Path Confinement Helpers
// ============================================================================

fn canonical_workspace_root(workspace_dir: &Path) -> Result<PathBuf, DisasmError> {
    if !workspace_dir.is_dir() {
        return Err(DisasmError::WorkspaceViolation(format!(
            "configured workspace_dir `{}` does not exist or is not a directory",
            workspace_dir.display()
        )));
    }
    std::fs::canonicalize(workspace_dir).map_err(|error| {
        DisasmError::WorkspaceViolation(format!(
            "failed to canonicalize workspace_dir `{}`: {error}",
            workspace_dir.display()
        ))
    })
}

fn validate_path_chars(raw: &str) -> Result<(), DisasmError> {
    if raw.trim().is_empty() {
        return Err(DisasmError::InvalidArgument(
            "path must not be empty".into(),
        ));
    }
    if raw
        .bytes()
        .any(|byte| byte == 0 || byte == 0x1b || byte < 0x20)
    {
        return Err(DisasmError::WorkspaceViolation(
            "path contains forbidden NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Resolve an existing input binary or database file strictly inside `workspace_dir`.
pub fn resolve_workspace_input_path(
    workspace_dir: &Path,
    raw_file: &str,
) -> Result<PathBuf, DisasmError> {
    validate_path_chars(raw_file)?;
    let ws_canon = canonical_workspace_root(workspace_dir)?;
    let candidate = {
        let path = Path::new(raw_file);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            ws_canon.join(path)
        }
    };

    let resolved = std::fs::canonicalize(&candidate).map_err(|error| {
        // Distinguish outside-workspace escape attempts from missing workspace files.
        if !candidate.starts_with(&ws_canon)
            || Path::new(raw_file)
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        {
            DisasmError::WorkspaceViolation(format!(
                "binary path `{raw_file}` escapes authorized workspace `{}`",
                ws_canon.display()
            ))
        } else {
            DisasmError::NotFound(format!("input file `{raw_file}` not found: {error}"))
        }
    })?;

    if !resolved.starts_with(&ws_canon) {
        return Err(DisasmError::WorkspaceViolation(format!(
            "resolved binary path `{}` is outside authorized workspace `{}`",
            resolved.display(),
            ws_canon.display()
        )));
    }
    if !resolved.is_file() {
        return Err(DisasmError::InvalidArgument(format!(
            "resolved input path `{}` is not a regular file",
            resolved.display()
        )));
    }
    Ok(resolved)
}

/// Resolve a new or existing `output_db` path strictly inside `workspace_dir`.
pub fn resolve_workspace_output_db_path(
    workspace_dir: &Path,
    raw_output_db: &str,
) -> Result<PathBuf, DisasmError> {
    validate_path_chars(raw_output_db)?;
    let ws_canon = canonical_workspace_root(workspace_dir)?;
    let raw_path = Path::new(raw_output_db);

    // Lexically normalize while forbidding climbing above workspace root.
    let mut normalized = if raw_path.is_absolute() {
        PathBuf::new()
    } else {
        ws_canon.clone()
    };

    for comp in raw_path.components() {
        match comp {
            Component::RootDir => normalized.push("/"),
            Component::CurDir => {}
            Component::Normal(seg) => normalized.push(seg),
            Component::ParentDir => {
                if !normalized.pop()
                    || (!raw_path.is_absolute() && !normalized.starts_with(&ws_canon))
                {
                    return Err(DisasmError::WorkspaceViolation(format!(
                        "output_db path `{raw_output_db}` escapes authorized workspace `{}`",
                        ws_canon.display()
                    )));
                }
            }
            Component::Prefix(_) => {
                return Err(DisasmError::WorkspaceViolation(
                    "unsupported path prefix in output_db".to_owned(),
                ));
            }
        }
    }

    if !normalized.starts_with(&ws_canon) {
        return Err(DisasmError::WorkspaceViolation(format!(
            "output_db path `{raw_output_db}` is outside authorized workspace `{}`",
            ws_canon.display()
        )));
    }

    let file_name = normalized
        .file_name()
        .ok_or_else(|| {
            DisasmError::InvalidArgument("output_db must specify a database filename".to_owned())
        })?
        .to_os_string();
    let parent = normalized.parent().unwrap_or(&ws_canon);

    // Find the deepest existing ancestor to ensure no intermediate symlink escapes workspace.
    let mut existing_ancestor = parent;
    let mut missing_tail = Vec::new();
    while !existing_ancestor.exists() {
        if let Some(name) = existing_ancestor.file_name() {
            missing_tail.push(name.to_os_string());
        }
        existing_ancestor = existing_ancestor.parent().ok_or_else(|| {
            DisasmError::WorkspaceViolation(
                "output_db has no valid ancestor inside workspace".into(),
            )
        })?;
    }

    let canon_ancestor = std::fs::canonicalize(existing_ancestor).map_err(|error| {
        DisasmError::WorkspaceViolation(format!(
            "failed to canonicalize output_db ancestor: {error}"
        ))
    })?;
    if !canon_ancestor.starts_with(&ws_canon) {
        return Err(DisasmError::WorkspaceViolation(format!(
            "output_db ancestor `{}` escapes authorized workspace `{}`",
            canon_ancestor.display(),
            ws_canon.display()
        )));
    }

    let mut safe_parent = canon_ancestor;
    for seg in missing_tail.into_iter().rev() {
        safe_parent.push(seg);
    }
    std::fs::create_dir_all(&safe_parent).map_err(|error| {
        DisasmError::Sqlite(format!(
            "failed creating output_db parent directory: {error}"
        ))
    })?;

    let final_path = safe_parent.join(file_name);
    if let Ok(meta) = std::fs::symlink_metadata(&final_path) {
        if meta.file_type().is_symlink() {
            let link_target = std::fs::canonicalize(&final_path).map_err(|error| {
                DisasmError::WorkspaceViolation(format!(
                    "dangling or unreadable symlink at output_db `{}`: {error}",
                    final_path.display()
                ))
            })?;
            if !link_target.starts_with(&ws_canon) {
                return Err(DisasmError::WorkspaceViolation(format!(
                    "output_db symlink `{}` points outside authorized workspace",
                    final_path.display()
                )));
            }
        }
    }

    Ok(final_path)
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

/// Maximum input binary or SQLite file size permitted by `open` before reading into RAM (64 MiB).
pub const MAX_INPUT_BINARY_BYTES: u64 = 64 * 1024 * 1024;

// ============================================================================
// Sandboxed Native-Binary Expression Evaluator (`execute` action)
// ============================================================================

fn evaluate_native_script(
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

// ============================================================================
// Output Formatting (Faithful to Upstream `disasm.ts`)
// ============================================================================

fn format_backends(backends: &[BackendSummary]) -> String {
    if backends.is_empty() {
        return "(no disassembler backends registered)".to_owned();
    }
    backends
        .iter()
        .map(|backend| format!("{}\t{}", backend.id, backend.label))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_targets(backend: &str, targets: &[DisassemblerTarget]) -> String {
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

fn format_query(query: &DisassemblerQueryResult) -> String {
    let count = query.rows.len();
    let suffix = if count == 1 { "" } else { "s" };
    let pretty = serde_json::to_string_pretty(query).unwrap_or_else(|_| "{}".to_owned());
    format!("{count} row{suffix}\n{pretty}")
}

fn format_execution(exec: &DisassemblerExecutionResult) -> String {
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

// ============================================================================
// Slot 3 `DisasmTool` Implementation
// ============================================================================

/// Slot 3 Reverse-Engineering Disassembler & Binary Analyzer tool (`oms_sdk::Tool`).
#[derive(Clone)]
pub struct DisasmTool {
    config: DisasmToolConfig,
    next_target_seq: Arc<AtomicU64>,
    registry: Arc<Mutex<DisasmTargetRegistry>>,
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
            config,
            next_target_seq: Arc::new(AtomicU64::new(1)),
            registry: Arc::new(Mutex::new(DisasmTargetRegistry::default())),
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "the lock is only poisoned by an earlier panic"
    )]
    fn lock_registry(&self) -> MutexGuard<'_, DisasmTargetRegistry> {
        self.registry.lock().expect("registry mutex not poisoned")
    }

    /// Borrow the tool's configuration.
    pub fn config(&self) -> &DisasmToolConfig {
        &self.config
    }

    fn open_native_target(&self, input: &DisasmInput) -> Result<DisassemblerTarget, DisasmError> {
        let raw_file = required(input.file.as_deref(), "file is required for open")?;
        let resolved_input = resolve_workspace_input_path(&self.config.workspace_dir, raw_file)?;
        let resolved_output_db = match &input.output_db {
            Some(raw_db) => Some(resolve_workspace_output_db_path(
                &self.config.workspace_dir,
                raw_db,
            )?),
            None => None,
        };

        let meta = std::fs::metadata(&resolved_input).map_err(|error| {
            DisasmError::BinaryParse(format!(
                "failed reading metadata for `{}`: {error}",
                resolved_input.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(DisasmError::InvalidArgument(format!(
                "input path `{}` must be a regular file",
                resolved_input.display()
            )));
        }
        if meta.len() > MAX_INPUT_BINARY_BYTES {
            return Err(DisasmError::InvalidArgument(format!(
                "input file `{}` is {} bytes, exceeding maximum allowed size of {} bytes",
                resolved_input.display(),
                meta.len(),
                MAX_INPUT_BINARY_BYTES
            )));
        }

        let bytes = std::fs::read(&resolved_input).map_err(|error| {
            DisasmError::BinaryParse(format!(
                "failed reading binary `{}`: {error}",
                resolved_input.display()
            ))
        })?;

        let seq = self.next_target_seq.fetch_add(1, Ordering::Relaxed);
        let target_id = format!("native-{seq}");

        let (mut target_info, sql_db) = if bytes.starts_with(b"SQLite format 3\0") {
            let db = SqlAnalysisDb::from_existing_sqlite_db(&resolved_input, resolved_output_db)?;
            let db_path_str = db
                .output_db_path()
                .map(|path| path.to_string_lossy().into_owned());
            let info = DisassemblerTarget {
                id: target_id.clone(),
                backend: DisasmBackendKind::NativeBinary.id().to_owned(),
                label: Some(
                    resolved_input
                        .file_name()
                        .map_or_else(|| target_id.clone(), |n| n.to_string_lossy().into_owned()),
                ),
                database_path: db_path_str,
                input_path: Some(resolved_input.to_string_lossy().into_owned()),
                runtime: Some("oms-native-sqlite".to_owned()),
                version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                processor: None,
                bits: None,
                pid: None,
                session_id: None,
                metadata: BTreeMap::new(),
            };
            (info, db)
        } else {
            let analysis = analyze_binary_bytes(&bytes)?;
            let input_display = resolved_input.to_string_lossy().into_owned();
            let db = SqlAnalysisDb::from_analysis(&input_display, &analysis, resolved_output_db)?;
            let db_path_str = db
                .output_db_path()
                .map(|path| path.to_string_lossy().into_owned());

            let mut metadata = BTreeMap::new();
            metadata.insert(
                "format".to_owned(),
                serde_json::json!(analysis.format.as_str()),
            );
            metadata.insert(
                "entry_addr".to_owned(),
                serde_json::json!(format!("0x{:x}", analysis.entry_addr)),
            );
            metadata.insert(
                "section_count".to_owned(),
                serde_json::json!(analysis.sections.len()),
            );
            metadata.insert(
                "symbol_count".to_owned(),
                serde_json::json!(analysis.symbols.len()),
            );
            metadata.insert(
                "function_count".to_owned(),
                serde_json::json!(analysis.functions.len()),
            );
            metadata.insert(
                "instruction_count".to_owned(),
                serde_json::json!(analysis.instructions.len()),
            );
            metadata.insert(
                "string_count".to_owned(),
                serde_json::json!(analysis.strings.len()),
            );
            metadata.insert(
                "xref_count".to_owned(),
                serde_json::json!(analysis.xrefs.len()),
            );

            let info = DisassemblerTarget {
                id: target_id.clone(),
                backend: DisasmBackendKind::NativeBinary.id().to_owned(),
                label: Some(
                    resolved_input
                        .file_name()
                        .map_or_else(|| target_id.clone(), |n| n.to_string_lossy().into_owned()),
                ),
                database_path: db_path_str,
                input_path: Some(input_display),
                runtime: Some("oms-native-rust".to_owned()),
                version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                processor: Some(analysis.arch),
                bits: Some(analysis.bits),
                pid: None,
                session_id: None,
                metadata,
            };
            (info, db)
        };

        let mut owner_session_id = None;
        if input.stateful == Some(true) {
            let sid = input
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    DisasmError::InvalidArgument(
                        "`session_id` is required when stateful=true".to_owned(),
                    )
                })?;
            owner_session_id = Some(sid.to_owned());
            target_info.session_id.clone_from(&owner_session_id);
        } else if input.session_id.is_some() {
            return Err(DisasmError::InvalidArgument(
                "`session_id` on open requires stateful=true".to_owned(),
            ));
        }

        let mut guard = self.lock_registry();
        guard.native_targets.insert(
            target_id,
            NativeTargetEntry {
                info: target_info.clone(),
                db: sql_db,
                owner_session_id,
                stateful_vars: BTreeMap::new(),
            },
        );
        Ok(target_info)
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

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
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
            return self
                .execute_external_backend(backend, &input, &analysis, timeout, &ctx)
                .await;
        }

        ctx.progress
            .emit(
                format!("disasm {} on {}", input.action.as_str(), backend.id()),
                None,
                None,
            )
            .await?;

        self.execute_native_backend(&input, &analysis, timeout)
    }
}

impl DisasmTool {
    fn execute_native_backend(
        &self,
        input: &DisasmInput,
        analysis: &DisasmActionAnalysis,
        timeout: Duration,
    ) -> Result<ToolOutput, SdkError> {
        let backend = DisasmBackendKind::NativeBinary;
        let caps = backend.capabilities();

        match input.action {
            DisasmAction::Open => {
                let opened = self.open_native_target(input)?;
                let text = format!(
                    "Opened and analyzed {}.\n{}",
                    opened.id,
                    format_targets(backend.id(), std::slice::from_ref(&opened))
                );
                let details_json = serde_json::json!({
                    "action": "open",
                    "success": true,
                    "backend": backend.id(),
                    "backendLabel": backend.label(),
                    "capabilities": caps,
                    "scheduling_class": analysis.scheduling_class,
                    "approval_severity": analysis.approval_severity,
                    "target": opened.id,
                    "opened": opened,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::List => {
                let targets: Vec<DisassemblerTarget> = {
                    let guard = self.lock_registry();
                    guard
                        .native_targets
                        .values()
                        .map(|entry| {
                            let mut info = entry.info.clone();
                            info.session_id.clone_from(&entry.owner_session_id);
                            info
                        })
                        .collect()
                };
                let text = format_targets(backend.id(), &targets);
                let details_json = serde_json::json!({
                    "action": "list",
                    "success": true,
                    "backend": backend.id(),
                    "backendLabel": backend.label(),
                    "capabilities": caps,
                    "scheduling_class": analysis.scheduling_class,
                    "approval_severity": analysis.approval_severity,
                    "targets": targets,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Query => {
                let target_id = required_target(input)?;
                let sql = required(input.sql.as_deref(), "`sql` is required for query")?.trim();
                let access = analysis.sql_access.as_ref().ok_or_else(|| {
                    DisasmError::SqlPolicyViolation("query has no classified SQL access".to_owned())
                })?;

                let query_res = {
                    let mut guard = self.lock_registry();
                    let entry = guard.native_targets.get_mut(target_id).ok_or_else(|| {
                        DisasmError::NotFound(format!("unknown native target `{target_id}`"))
                    })?;
                    enforce_session_ownership_for_access(
                        target_id,
                        &mut entry.owner_session_id,
                        input.stateful,
                        input.session_id.as_deref(),
                        false,
                    )?;
                    entry.info.session_id = entry.owner_session_id.clone();
                    entry.db.execute_validated_sql_with_timeout(
                        sql,
                        access,
                        self.config.max_query_rows,
                        timeout,
                    )?
                };

                let text = format_query(&query_res);
                let details_json = serde_json::json!({
                    "action": "query",
                    "success": true,
                    "backend": backend.id(),
                    "backendLabel": backend.label(),
                    "capabilities": caps,
                    "scheduling_class": analysis.scheduling_class,
                    "approval_severity": analysis.approval_severity,
                    "sql_access": access,
                    "target": target_id,
                    "query": query_res,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Execute => {
                let target_id = required_target(input)?;
                let code = required(input.code.as_deref(), "`code` is required for execute")?;
                let exec_res = {
                    let mut guard = self.lock_registry();
                    let entry = guard.native_targets.get_mut(target_id).ok_or_else(|| {
                        DisasmError::NotFound(format!("unknown native target `{target_id}`"))
                    })?;
                    enforce_session_ownership_for_access(
                        target_id,
                        &mut entry.owner_session_id,
                        input.stateful,
                        input.session_id.as_deref(),
                        true,
                    )?;
                    entry.info.session_id = entry.owner_session_id.clone();
                    let is_stateful =
                        input.stateful.unwrap_or(false) || entry.owner_session_id.is_some();
                    evaluate_native_script(entry, code, is_stateful, timeout)?
                };

                let text = format_execution(&exec_res);
                let details_json = serde_json::json!({
                    "action": "execute",
                    "success": true,
                    "backend": backend.id(),
                    "backendLabel": backend.label(),
                    "capabilities": caps,
                    "scheduling_class": analysis.scheduling_class,
                    "approval_severity": analysis.approval_severity,
                    "target": target_id,
                    "execution": exec_res,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Reset => {
                let target_id = required_target(input)?;
                let session_id = required(
                    input.session_id.as_deref(),
                    "`session_id` is required for reset",
                )?
                .trim();
                let takeover = input.takeover.unwrap_or(false);
                let release = input.release.unwrap_or(false);

                let new_owner = {
                    let mut guard = self.lock_registry();
                    let entry = guard.native_targets.get_mut(target_id).ok_or_else(|| {
                        DisasmError::NotFound(format!("unknown native target `{target_id}`"))
                    })?;
                    apply_session_reset(
                        target_id,
                        &mut entry.owner_session_id,
                        Some(&mut entry.stateful_vars),
                        session_id,
                        takeover,
                        release,
                    )?;
                    entry.info.session_id = entry.owner_session_id.clone();
                    entry.owner_session_id.clone()
                };

                let text = if release {
                    "Execution namespace reset and released.".to_owned()
                } else {
                    "Execution namespace reset.".to_owned()
                };
                let details_json = serde_json::json!({
                    "action": "reset",
                    "success": true,
                    "backend": backend.id(),
                    "backendLabel": backend.label(),
                    "capabilities": caps,
                    "scheduling_class": analysis.scheduling_class,
                    "approval_severity": analysis.approval_severity,
                    "target": target_id,
                    "owner_session_id": new_owner,
                    "takeover": takeover,
                    "release": release,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Save => {
                let target_id = required_target(input)?;
                let ws_canon = canonical_workspace_root(&self.config.workspace_dir)?;
                let fallback_path = ws_canon
                    .join(".oms-disasm")
                    .join(format!("{target_id}.sqlite"));

                let saved_path = {
                    let mut guard = self.lock_registry();
                    let entry = guard.native_targets.get_mut(target_id).ok_or_else(|| {
                        DisasmError::NotFound(format!("unknown native target `{target_id}`"))
                    })?;
                    enforce_session_ownership_for_access(
                        target_id,
                        &mut entry.owner_session_id,
                        input.stateful,
                        input.session_id.as_deref(),
                        false,
                    )?;
                    entry.info.session_id = entry.owner_session_id.clone();
                    let saved = entry.db.save(&fallback_path)?;
                    entry.info.database_path = Some(saved.to_string_lossy().into_owned());
                    saved
                };

                let exec_res = DisassemblerExecutionResult {
                    result: Some(serde_json::json!({
                        "saved": true,
                        "database_path": saved_path.to_string_lossy(),
                    })),
                    stdout: None,
                    stderr: None,
                    truncated: Some(false),
                };
                let text = format!("Database saved.\n{}", format_execution(&exec_res));
                let details_json = serde_json::json!({
                    "action": "save",
                    "success": true,
                    "backend": backend.id(),
                    "backendLabel": backend.label(),
                    "capabilities": caps,
                    "scheduling_class": analysis.scheduling_class,
                    "approval_severity": analysis.approval_severity,
                    "target": target_id,
                    "execution": exec_res,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Close => {
                let target_id = required_target(input)?;
                {
                    let mut guard = self.lock_registry();
                    let entry = guard.native_targets.get_mut(target_id).ok_or_else(|| {
                        DisasmError::NotFound(format!("unknown native target `{target_id}`"))
                    })?;
                    // Closing destroys the owner's namespace, so it is fenced like `execute`.
                    enforce_session_ownership_for_access(
                        target_id,
                        &mut entry.owner_session_id,
                        input.stateful,
                        input.session_id.as_deref(),
                        true,
                    )?;
                    guard.native_targets.remove(target_id);
                }
                let text = format!("Closed disassembler target {target_id}.");
                let details_json = serde_json::json!({
                    "action": "close",
                    "success": true,
                    "backend": backend.id(),
                    "backendLabel": backend.label(),
                    "capabilities": caps,
                    "scheduling_class": analysis.scheduling_class,
                    "approval_severity": analysis.approval_severity,
                    "target": target_id,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Backends => Err(DisasmError::InvalidArgument(
                "`backends` is handled prior to backend dispatch".to_owned(),
            )
            .into()),
        }
    }

    async fn execute_external_backend(
        &self,
        backend: DisasmBackendKind,
        input: &DisasmInput,
        analysis: &DisasmActionAnalysis,
        timeout: Duration,
        ctx: &ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        let caps = backend.capabilities();
        let endpoint = input.endpoint.as_deref();

        ctx.progress
            .emit(
                format!(
                    "disasm {} via external {} bridge",
                    input.action.as_str(),
                    backend.id()
                ),
                None,
                None,
            )
            .await?;

        match input.action {
            DisasmAction::Open => {
                let raw_file = required(input.file.as_deref(), "file is required for open")?;
                let resolved_input =
                    resolve_workspace_input_path(&self.config.workspace_dir, raw_file)?;
                let resolved_output_db = match &input.output_db {
                    Some(raw_db) => Some(resolve_workspace_output_db_path(
                        &self.config.workspace_dir,
                        raw_db,
                    )?),
                    None => None,
                };
                let owner_session_id = if input.stateful == Some(true) {
                    let session_id = required(
                        input.session_id.as_deref(),
                        "`session_id` is required when stateful=true",
                    )?;
                    Some(session_id.trim().to_owned())
                } else {
                    None
                };

                let mut opened = self
                    .config
                    .external_bridge
                    .open(
                        backend,
                        endpoint,
                        serde_json::json!({
                            "file": resolved_input.to_string_lossy(),
                            "output_db": resolved_output_db.as_ref().map(|path| path.to_string_lossy()),
                            "program": input.program,
                            "session_id": owner_session_id,
                        }),
                        timeout,
                    )
                    .await?;
                opened.session_id.clone_from(&owner_session_id);

                {
                    let mut guard = self.lock_registry();
                    guard.external_targets.insert(
                        opened.id.clone(),
                        ExternalTargetOwnership {
                            backend,
                            endpoint: endpoint.map(str::to_owned),
                            owner_session_id,
                        },
                    );
                }

                let text = format!(
                    "Opened and analyzed {}.\n{}",
                    opened.id,
                    format_targets(backend.id(), std::slice::from_ref(&opened))
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::json!({
                        "action": "open",
                        "success": true,
                        "backend": backend.id(),
                        "backendLabel": backend.label(),
                        "capabilities": caps,
                        "scheduling_class": analysis.scheduling_class,
                        "approval_severity": analysis.approval_severity,
                        "target": opened.id,
                        "opened": opened,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::List => {
                let targets = self
                    .config
                    .external_bridge
                    .list(backend, endpoint, timeout)
                    .await?;
                let text = format_targets(backend.id(), &targets);
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::json!({
                        "action": "list",
                        "success": true,
                        "backend": backend.id(),
                        "backendLabel": backend.label(),
                        "capabilities": caps,
                        "scheduling_class": analysis.scheduling_class,
                        "approval_severity": analysis.approval_severity,
                        "targets": targets,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Query => {
                let target_id = required_target(input)?;
                let sql = required(input.sql.as_deref(), "`sql` is required for query")?.trim();
                let stored_ep = {
                    let mut guard = self.lock_registry();
                    if let Some(ext) = guard.external_targets.get_mut(target_id) {
                        enforce_session_ownership_for_access(
                            target_id,
                            &mut ext.owner_session_id,
                            input.stateful,
                            input.session_id.as_deref(),
                            false,
                        )?;
                        ext.endpoint.clone()
                    } else {
                        None
                    }
                };
                let query_res = self
                    .config
                    .external_bridge
                    .query(
                        backend,
                        endpoint.or(stored_ep.as_deref()),
                        target_id,
                        sql,
                        timeout,
                    )
                    .await?;
                let text = format_query(&query_res);
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::json!({
                        "action": "query",
                        "success": true,
                        "backend": backend.id(),
                        "backendLabel": backend.label(),
                        "capabilities": caps,
                        "scheduling_class": analysis.scheduling_class,
                        "approval_severity": analysis.approval_severity,
                        "target": target_id,
                        "query": query_res,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Execute => {
                let target_id = required_target(input)?;
                let code = required(input.code.as_deref(), "`code` is required for execute")?;
                let (stored_ep, active_owner) = {
                    let mut guard = self.lock_registry();
                    if let Some(ext) = guard.external_targets.get_mut(target_id) {
                        enforce_session_ownership_for_access(
                            target_id,
                            &mut ext.owner_session_id,
                            input.stateful,
                            input.session_id.as_deref(),
                            true,
                        )?;
                        (ext.endpoint.clone(), ext.owner_session_id.clone())
                    } else {
                        (None, input.session_id.clone())
                    }
                };
                let exec_res = self
                    .config
                    .external_bridge
                    .execute(
                        backend,
                        endpoint.or(stored_ep.as_deref()),
                        target_id,
                        code,
                        active_owner.as_deref(),
                        input.stateful.unwrap_or(false) || active_owner.is_some(),
                        timeout,
                    )
                    .await?;
                let text = format_execution(&exec_res);
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::json!({
                        "action": "execute",
                        "success": true,
                        "backend": backend.id(),
                        "backendLabel": backend.label(),
                        "capabilities": caps,
                        "scheduling_class": analysis.scheduling_class,
                        "approval_severity": analysis.approval_severity,
                        "target": target_id,
                        "execution": exec_res,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Reset => {
                let target_id = required_target(input)?;
                let session_id = required(
                    input.session_id.as_deref(),
                    "`session_id` is required for reset",
                )?
                .trim();
                let takeover = input.takeover.unwrap_or(false);
                let release = input.release.unwrap_or(false);

                let stored_ep = {
                    let mut guard = self.lock_registry();
                    if let Some(ext) = guard.external_targets.get_mut(target_id) {
                        apply_session_reset(
                            target_id,
                            &mut ext.owner_session_id,
                            None,
                            session_id,
                            takeover,
                            release,
                        )?;
                        ext.endpoint.clone()
                    } else {
                        None
                    }
                };
                self.config
                    .external_bridge
                    .reset(
                        backend,
                        endpoint.or(stored_ep.as_deref()),
                        target_id,
                        session_id,
                        takeover,
                        release,
                        timeout,
                    )
                    .await?;
                let text = if release {
                    "Execution namespace reset and released.".to_owned()
                } else {
                    "Execution namespace reset.".to_owned()
                };
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::json!({
                        "action": "reset",
                        "success": true,
                        "backend": backend.id(),
                        "backendLabel": backend.label(),
                        "capabilities": caps,
                        "scheduling_class": analysis.scheduling_class,
                        "approval_severity": analysis.approval_severity,
                        "target": target_id,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Save => {
                let target_id = required_target(input)?;
                let stored_ep = {
                    let mut guard = self.lock_registry();
                    if let Some(ext) = guard.external_targets.get_mut(target_id) {
                        enforce_session_ownership_for_access(
                            target_id,
                            &mut ext.owner_session_id,
                            input.stateful,
                            input.session_id.as_deref(),
                            false,
                        )?;
                        ext.endpoint.clone()
                    } else {
                        None
                    }
                };
                let exec_res = self
                    .config
                    .external_bridge
                    .save(
                        backend,
                        endpoint.or(stored_ep.as_deref()),
                        target_id,
                        timeout,
                    )
                    .await?;
                let text = format!("Database saved.\n{}", format_execution(&exec_res));
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::json!({
                        "action": "save",
                        "success": true,
                        "backend": backend.id(),
                        "backendLabel": backend.label(),
                        "capabilities": caps,
                        "scheduling_class": analysis.scheduling_class,
                        "approval_severity": analysis.approval_severity,
                        "target": target_id,
                        "execution": exec_res,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Close => {
                let target_id = required_target(input)?;
                let stored_ep = {
                    let mut guard = self.lock_registry();
                    if let Some(ext) = guard.external_targets.get_mut(target_id) {
                        enforce_session_ownership_for_access(
                            target_id,
                            &mut ext.owner_session_id,
                            input.stateful,
                            input.session_id.as_deref(),
                            true,
                        )?;
                        ext.endpoint.clone().filter(|_| ext.backend == backend)
                    } else {
                        None
                    }
                };
                self.config
                    .external_bridge
                    .close(
                        backend,
                        endpoint.or(stored_ep.as_deref()),
                        target_id,
                        timeout,
                    )
                    .await?;
                {
                    // Only now is the target gone. Until then its owner record must stay.
                    let mut guard = self.lock_registry();
                    if guard
                        .external_targets
                        .get(target_id)
                        .is_some_and(|ext| ext.backend == backend)
                    {
                        guard.external_targets.remove(target_id);
                    }
                }
                let text = format!("Closed disassembler target {target_id}.");
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::json!({
                        "action": "close",
                        "success": true,
                        "backend": backend.id(),
                        "backendLabel": backend.label(),
                        "capabilities": caps,
                        "scheduling_class": analysis.scheduling_class,
                        "approval_severity": analysis.approval_severity,
                        "target": target_id,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            DisasmAction::Backends => Err(DisasmError::InvalidArgument(
                "`backends` is handled prior to backend dispatch".to_owned(),
            )
            .into()),
        }
    }
}
