//! Open targets and the session that owns each of them.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use crate::{
    sql_store::SqlAnalysisDb,
    types::{DisasmBackendKind, DisasmError, DisassemblerTarget},
};

pub(super) struct NativeTargetEntry {
    pub(super) info: DisassemblerTarget,
    pub(super) db: SqlAnalysisDb,
    pub(super) owner_session_id: Option<String>,
    pub(super) stateful_vars: BTreeMap<String, serde_json::Value>,
}

pub(super) struct ExternalTargetOwnership {
    pub(super) backend: DisasmBackendKind,
    pub(super) endpoint: Option<String>,
    pub(super) owner_session_id: Option<String>,
}

/// Most native targets that are open at the same time. Each keeps its analysis in memory.
pub(super) const MAX_NATIVE_TARGETS: usize = 32;

#[derive(Default)]
pub(super) struct DisasmTargetRegistry {
    /// Each target has a lock of its own, so that a long query on one does not block the others.
    pub(super) native_targets: BTreeMap<String, Arc<Mutex<NativeTargetEntry>>>,
    pub(super) external_targets: BTreeMap<String, ExternalTargetOwnership>,
}

pub(super) fn enforce_session_ownership_for_access(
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

pub(super) fn apply_session_reset(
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
