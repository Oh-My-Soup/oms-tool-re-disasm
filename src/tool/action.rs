//! Action parameters: validation, access level and approval level.

use std::time::Duration;

use oms_contracts::{ApprovalSeverity, SchedulingClass};

use crate::{
    sql_store::classify_and_validate_sql,
    types::{
        BackendSummary, DEFAULT_TIMEOUT_SECS, DisasmAction, DisasmActionAnalysis,
        DisasmBackendKind, DisasmError, DisasmInput, MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS,
        SqlAccessKind,
    },
};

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

pub(super) fn required<'a>(value: Option<&'a str>, message: &str) -> Result<&'a str, DisasmError> {
    value.ok_or_else(|| DisasmError::InvalidArgument(message.to_owned()))
}

pub(super) fn required_target(input: &DisasmInput) -> Result<&str, DisasmError> {
    input.target.as_deref().map(str::trim).ok_or_else(|| {
        DisasmError::InvalidArgument(format!(
            "`target` is required for {}; run open or list first",
            input.action.as_str()
        ))
    })
}

pub(super) fn validate_backend_parameters(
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

pub(super) fn clamp_timeout_secs(raw: Option<u64>) -> Duration {
    let secs = raw
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS);
    Duration::from_secs(secs)
}
