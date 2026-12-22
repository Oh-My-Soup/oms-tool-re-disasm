//! Paths of inputs and outputs inside the workspace.

use std::path::{Component, Path, PathBuf};

use oms_contracts::RelativeResourcePath;

use crate::types::DisasmError;

pub(super) fn canonical_workspace_root(workspace_dir: &Path) -> Result<PathBuf, DisasmError> {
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

/// The workspace directory in the spellings that an absolute path can use.
#[derive(Debug, Clone)]
pub(super) struct WorkspaceNames {
    configured: PathBuf,
    canonical: Option<PathBuf>,
}

impl WorkspaceNames {
    pub(super) fn new(workspace_dir: &Path) -> Self {
        Self {
            configured: workspace_dir.to_path_buf(),
            canonical: std::fs::canonicalize(workspace_dir).ok(),
        }
    }

    /// `raw` relative to the workspace, from its text alone.
    pub(super) fn relative(&self, raw: &str) -> Result<RelativeResourcePath, DisasmError> {
        validate_path_chars(raw)?;
        let outside = || {
            DisasmError::WorkspaceViolation(format!(
                "path `{raw}` is outside authorized workspace `{}`",
                self.configured.display()
            ))
        };
        let mut path = PathBuf::new();
        for component in Path::new(raw).components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    if !path.pop() {
                        return Err(outside());
                    }
                }
                Component::RootDir | Component::Normal(_) | Component::Prefix(_) => {
                    path.push(component);
                }
            }
        }
        let relative = if path.is_absolute() {
            std::iter::once(&self.configured)
                .chain(&self.canonical)
                .find_map(|root| path.strip_prefix(root).ok())
                .ok_or_else(outside)?
        } else {
            &path
        };
        RelativeResourcePath::parse(relative.to_str().ok_or_else(outside)?)
            .map_err(|error| DisasmError::WorkspaceViolation(error.to_string()))
    }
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
