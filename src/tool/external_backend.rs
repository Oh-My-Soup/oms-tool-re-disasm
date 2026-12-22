//! Actions on targets of an external headless bridge.

use std::time::Duration;

use oms_contracts::{ContentBlock, ToolOutput};
use oms_sdk::{SdkError, ToolExecutionContext};

use crate::{
    tool::{
        action::{required, required_target},
        executor::DisasmTool,
        render::{format_execution, format_query, format_targets},
        session_ownership::{
            ExternalTargetOwnership, apply_session_reset, enforce_session_ownership_for_access,
        },
        workspace_path::{resolve_workspace_input_path, resolve_workspace_output_db_path},
    },
    types::{DisasmAction, DisasmActionAnalysis, DisasmBackendKind, DisasmError, DisasmInput},
};

impl DisasmTool {
    pub(super) async fn execute_external_backend(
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
                    // The bridge chooses the id. It must not replace the record of a target that
                    // another bridge or session uses.
                    if let Some(known) = guard.external_targets.get(&opened.id) {
                        let is_same_bridge =
                            known.backend == backend && known.endpoint.as_deref() == endpoint;
                        let is_same_owner = known.owner_session_id.is_none()
                            || known.owner_session_id == owner_session_id;
                        if !is_same_bridge || !is_same_owner {
                            return Err(DisasmError::Bridge(format!(
                                "the {} bridge opened the file as target `{}`, but that id is already used by a target of another bridge or session",
                                backend.id(),
                                opened.id
                            ))
                            .into());
                        }
                    }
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

                let (stored_ep, new_owner) = {
                    let guard = self.lock_registry();
                    if let Some(ext) = guard.external_targets.get(target_id) {
                        let mut owner = ext.owner_session_id.clone();
                        apply_session_reset(
                            target_id, &mut owner, None, session_id, takeover, release,
                        )?;
                        (ext.endpoint.clone(), Some(owner))
                    } else {
                        (None, None)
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
                // Only now has the bridge reset the namespace, so only now does it change hands.
                if let Some(new_owner) = new_owner {
                    let mut guard = self.lock_registry();
                    if let Some(ext) = guard.external_targets.get_mut(target_id) {
                        ext.owner_session_id = new_owner;
                    }
                }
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
