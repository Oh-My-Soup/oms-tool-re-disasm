//! Actions on targets of the native analyzer.

use std::{
    collections::BTreeMap,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, atomic::Ordering},
};

use oms_contracts::{ContentBlock, ToolOutput};
use oms_platform_fs_safe::{ConfinedRoot, slash_text};
use oms_sdk::SdkError;

use crate::{
    native_analyzer::analyze_binary_bytes,
    sql_store::{QueryGuard, SqlAnalysisDb},
    tool::{
        action::{required, required_target},
        executor::DisasmTool,
        native_script::evaluate_native_script,
        render::{format_execution, format_query, format_targets},
        session_ownership::{
            MAX_NATIVE_TARGETS, NativeTargetEntry, apply_session_reset,
            enforce_session_ownership_for_access,
        },
        workspace_path::{
            canonical_workspace_root, resolve_workspace_input_path,
            resolve_workspace_output_db_path,
        },
    },
    types::{
        DisasmAction, DisasmActionAnalysis, DisasmBackendKind, DisasmError, DisasmInput,
        DisassemblerExecutionResult, DisassemblerTarget,
    },
};

/// Maximum input binary or SQLite file size permitted by `open` before reading into RAM (64 MiB).
pub const MAX_INPUT_BINARY_BYTES: u64 = 64 * 1024 * 1024;

impl DisasmTool {
    fn open_native_target(
        &self,
        input: &DisasmInput,
        query_guard: &QueryGuard,
    ) -> Result<DisassemblerTarget, DisasmError> {
        let raw_file = required(input.file.as_deref(), "file is required for open")?;
        let resolved_input = resolve_workspace_input_path(&self.config.workspace_dir, raw_file)?;
        let resolved_output_db = match &input.output_db {
            Some(raw_db) => Some(resolve_workspace_output_db_path(
                &self.config.workspace_dir,
                raw_db,
            )?),
            None => None,
        };

        self.check_free_target()?;
        let bytes = read_input(&self.config.workspace_dir, &resolved_input)?;

        let seq = self.next_target_seq.fetch_add(1, Ordering::Relaxed);
        let target_id = format!("native-{seq}");

        let (mut target_info, sql_db) = if bytes.starts_with(b"SQLite format 3\0") {
            let db = SqlAnalysisDb::from_existing_sqlite_db_guarded(
                &resolved_input,
                resolved_output_db,
                query_guard,
            )?;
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
            let db = SqlAnalysisDb::from_analysis_guarded(
                &input_display,
                &analysis,
                resolved_output_db,
                query_guard,
            )?;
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

        // The caller would not learn the id of the target, and nobody would close it.
        query_guard.check_not_cancelled()?;
        let entry = NativeTargetEntry {
            info: target_info.clone(),
            db: sql_db,
            owner_session_id,
            stateful_vars: BTreeMap::new(),
        };
        self.lock_registry()
            .native_targets
            .insert(target_id, Arc::new(Mutex::new(entry)));
        Ok(target_info)
    }

    fn check_free_target(&self) -> Result<(), DisasmError> {
        if self.lock_registry().native_targets.len() >= MAX_NATIVE_TARGETS {
            return Err(DisasmError::InvalidArgument(format!(
                "{MAX_NATIVE_TARGETS} targets are open, which is the limit; close one first"
            )));
        }
        Ok(())
    }

    fn native_target(&self, target_id: &str) -> Result<Arc<Mutex<NativeTargetEntry>>, DisasmError> {
        self.lock_registry()
            .native_targets
            .get(target_id)
            .cloned()
            .ok_or_else(|| DisasmError::NotFound(format!("unknown native target `{target_id}`")))
    }

    /// A path in the workspace for a target without `output_db`. Ids start again with every start
    /// of the tool, so the file of an earlier target can have the same name.
    fn free_save_path(&self, target_id: &str) -> Result<PathBuf, DisasmError> {
        for number in 1..=1000 {
            let name = match number {
                1 => format!(".oms-disasm/{target_id}.sqlite"),
                _ => format!(".oms-disasm/{target_id}-{number}.sqlite"),
            };
            let path = resolve_workspace_output_db_path(&self.config.workspace_dir, &name)?;
            match std::fs::symlink_metadata(&path) {
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(path),
                Err(error) => {
                    return Err(DisasmError::Sqlite(format!(
                        "failed checking `{}`: {error}",
                        path.display()
                    )));
                }
                Ok(_) => {}
            }
        }
        Err(DisasmError::Sqlite(
            "no free file name is left in `.oms-disasm`".to_owned(),
        ))
    }
}

/// Lock a target whose state does not matter, because it is only listed or closed.
fn lock_entry_in_any_state(entry: &Mutex<NativeTargetEntry>) -> MutexGuard<'_, NativeTargetEntry> {
    entry.lock().unwrap_or_else(PoisonError::into_inner)
}

fn lock_entry(
    entry: &Mutex<NativeTargetEntry>,
) -> Result<MutexGuard<'_, NativeTargetEntry>, DisasmError> {
    entry.lock().map_err(|error| {
        DisasmError::Sqlite(format!(
            "an earlier call on this target failed unexpectedly ({error}); close it and open it again"
        ))
    })
}

/// Read the input, but no more than the limit, whatever its metadata says.
///
/// The input can be a database that another call works on. On Linux and macOS a process loses all
/// its locks on a file when it closes any handle of it, so this read ends the locks of that call.
/// Another program can then write at the same time. A lock around the read would not help without
/// holding it for every query too, and an open would then wait for the longest of them.
fn read_input(workspace_dir: &Path, resolved_input: &Path) -> Result<Vec<u8>, DisasmError> {
    let failed = |reason: String| {
        DisasmError::BinaryParse(format!(
            "failed reading binary `{}`: {reason}",
            resolved_input.display()
        ))
    };
    let root = canonical_workspace_root(workspace_dir)?;
    let relative = resolved_input
        .strip_prefix(&root)
        .ok()
        .and_then(slash_text)
        .ok_or_else(|| failed("its path is not valid UTF-8".to_owned()))?;
    let max_bytes = usize::try_from(MAX_INPUT_BINARY_BYTES).unwrap_or(usize::MAX);
    let read = ConfinedRoot::open(&root)
        .and_then(|root| root.read_file_bounded(&relative, max_bytes))
        .map_err(|error| failed(error.to_string()))?;
    if read.truncated {
        return Err(DisasmError::InvalidArgument(format!(
            "input file `{}` is {} bytes, exceeding maximum allowed size of {MAX_INPUT_BINARY_BYTES} bytes",
            resolved_input.display(),
            read.total_size_bytes,
        )));
    }
    Ok(read.bytes)
}

impl DisasmTool {
    pub(super) fn execute_native_backend(
        &self,
        input: &DisasmInput,
        analysis: &DisasmActionAnalysis,
        query_guard: &QueryGuard,
    ) -> Result<ToolOutput, SdkError> {
        let backend = DisasmBackendKind::NativeBinary;
        let caps = backend.capabilities();

        match input.action {
            DisasmAction::Open => {
                let opened = self.open_native_target(input, query_guard)?;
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
                let entries: Vec<_> = self
                    .lock_registry()
                    .native_targets
                    .values()
                    .cloned()
                    .collect();
                let targets = entries
                    .iter()
                    .map(|entry| {
                        let entry = lock_entry_in_any_state(entry);
                        let mut info = entry.info.clone();
                        info.session_id.clone_from(&entry.owner_session_id);
                        info
                    })
                    .collect::<Vec<DisassemblerTarget>>();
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
                    let entry = self.native_target(target_id)?;
                    let mut entry = lock_entry(&entry)?;
                    let entry = &mut *entry;
                    enforce_session_ownership_for_access(
                        target_id,
                        &mut entry.owner_session_id,
                        input.stateful,
                        input.session_id.as_deref(),
                        false,
                    )?;
                    entry.info.session_id = entry.owner_session_id.clone();
                    entry.db.execute_guarded_sql(
                        sql,
                        access,
                        self.config.max_query_rows,
                        query_guard,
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
                    let entry = self.native_target(target_id)?;
                    let mut entry = lock_entry(&entry)?;
                    let entry = &mut *entry;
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
                    evaluate_native_script(entry, code, is_stateful, query_guard)?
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
                    let entry = self.native_target(target_id)?;
                    let mut entry = lock_entry(&entry)?;
                    let entry = &mut *entry;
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
                let saved_path = {
                    let entry = self.native_target(target_id)?;
                    let mut entry = lock_entry(&entry)?;
                    let entry = &mut *entry;
                    enforce_session_ownership_for_access(
                        target_id,
                        &mut entry.owner_session_id,
                        input.stateful,
                        input.session_id.as_deref(),
                        false,
                    )?;
                    entry.info.session_id = entry.owner_session_id.clone();
                    let path = match entry.db.output_db_path() {
                        Some(path) => path.to_path_buf(),
                        None => self.free_save_path(target_id)?,
                    };
                    let saved = entry.db.save_guarded(&path, query_guard)?;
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
                    let entry = self.native_target(target_id)?;
                    let mut entry = lock_entry_in_any_state(&entry);
                    let entry = &mut *entry;
                    // Closing destroys the owner's namespace, so it is fenced like `execute`.
                    enforce_session_ownership_for_access(
                        target_id,
                        &mut entry.owner_session_id,
                        input.stateful,
                        input.session_id.as_deref(),
                        true,
                    )?;
                    self.lock_registry().native_targets.remove(target_id);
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
}
