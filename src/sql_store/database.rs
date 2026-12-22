//! The analysis database of one target: limits, query execution and saving.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use oms_sdk::CancelSignal;
use rusqlite::{
    Connection, ErrorCode, OpenFlags,
    backup::Backup,
    config::DbConfig,
    hooks::{AuthContext, Authorization},
    limits::Limit,
    params,
    types::ValueRef,
};

use crate::{
    native_analyzer::BinaryAnalysis,
    sql_store::{
        policy::{authorize_sqlite_action, classify_and_validate_sql},
        schema::{init_schema, populate_from_analysis},
    },
    types::{DEFAULT_MAX_QUERY_ROWS, DisasmError, DisassemblerQueryResult, SqlAccessKind},
};

/// Maximum string/blob/row size enforced via `SQLITE_LIMIT_LENGTH` (4 MiB).
pub const SQLITE_MAX_LENGTH_BYTES: i32 = 4 * 1024 * 1024;

/// Maximum SQL text length enforced via `SQLITE_LIMIT_SQL_LENGTH` (64 KiB).
pub const SQLITE_MAX_SQL_LENGTH_BYTES: i32 = 64 * 1024;

/// Maximum compound SELECT terms enforced via `SQLITE_LIMIT_COMPOUND_SELECT`.
pub const SQLITE_MAX_COMPOUND_SELECT: i32 = 16;

/// Maximum expression tree depth enforced via `SQLITE_LIMIT_EXPR_DEPTH`.
pub const SQLITE_MAX_EXPR_DEPTH: i32 = 64;

/// Default SQL execution deadline when caller does not specify an explicit timeout.
const DEFAULT_SQL_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Most bytes of values in one result. The number of rows is limited too, but a value can have 4 MiB
/// and a row many values.
const MAX_RESULT_BYTES: usize = 512 * 1024;

/// When a query stops before it is finished.
#[derive(Clone)]
pub(crate) struct QueryGuard {
    timeout: Duration,
    deadline: Instant,
    cancel: CancelSignal,
}

impl QueryGuard {
    /// Starts the time now. Several queries can share it.
    pub(crate) fn new(timeout: Duration, cancel: CancelSignal) -> Self {
        Self {
            timeout,
            deadline: Instant::now() + timeout,
            cancel,
        }
    }

    pub(crate) fn check_not_cancelled(&self) -> Result<(), DisasmError> {
        if self.cancel.is_cancelled() {
            return Err(DisasmError::Cancelled(
                "disasm call cancelled while it was running".to_owned(),
            ));
        }
        Ok(())
    }
}

/// SQLite-backed relational database for an opened binary target.
pub struct SqlAnalysisDb {
    conn: Connection,
    output_db_path: Option<PathBuf>,
    dirty: bool,
}

impl SqlAnalysisDb {
    /// Open or create a SQLite analysis database (in-memory, or persisted at `output_db_path`)
    /// and populate it from `analysis`.
    pub fn from_analysis(
        input_path_display: &str,
        analysis: &BinaryAnalysis,
        output_db_path: Option<PathBuf>,
    ) -> Result<Self, DisasmError> {
        let conn = match &output_db_path {
            Some(path) => open_replaceable(path)?,
            None => Connection::open_in_memory()?,
        };
        harden_sqlite_connection(&conn)?;
        init_schema(&conn)?;
        populate_from_analysis(&conn, input_path_display, analysis)?;
        Ok(Self {
            conn,
            output_db_path,
            dirty: false,
        })
    }

    /// Open an existing OMS SQLite analysis database file directly.
    pub fn from_existing_sqlite_db(
        existing_path: &Path,
        output_db_path: Option<PathBuf>,
    ) -> Result<Self, DisasmError> {
        let target_path = output_db_path.unwrap_or_else(|| existing_path.to_path_buf());
        let conn = if target_path == existing_path {
            let conn = Connection::open(existing_path)?;
            check_is_analysis_connection(existing_path, &conn)?;
            conn
        } else {
            let source =
                Connection::open_with_flags(existing_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            check_is_analysis_connection(existing_path, &source)?;
            let mut target = open_replaceable(&target_path)?;
            {
                let backup = Backup::new(&source, &mut target)?;
                backup.run_to_completion(64, Duration::from_millis(1), None)?;
            }
            target
        };
        harden_sqlite_connection(&conn)?;
        init_schema(&conn)?;
        Ok(Self {
            conn,
            output_db_path: Some(target_path),
            dirty: false,
        })
    }

    pub fn output_db_path(&self) -> Option<&Path> {
        self.output_db_path.as_deref()
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Execute a pre-validated SQL query (`SELECT` or writable annotation `INSERT`/`UPDATE`/`DELETE`)
    /// using the default SQL execution deadline.
    pub fn execute_validated_sql(
        &mut self,
        sql: &str,
        access: &SqlAccessKind,
        max_rows: usize,
    ) -> Result<DisassemblerQueryResult, DisasmError> {
        self.execute_validated_sql_with_timeout(sql, access, max_rows, DEFAULT_SQL_QUERY_TIMEOUT)
    }

    /// Execute a pre-validated SQL query (`SELECT` or writable annotation `INSERT`/`UPDATE`/`DELETE`)
    /// protected by a strict SQLite authorizer (blocking triggers and unauthorized tables) and a
    /// `progress_handler` deadline guard (`timeout`).
    pub fn execute_validated_sql_with_timeout(
        &mut self,
        sql: &str,
        access: &SqlAccessKind,
        max_rows: usize,
        timeout: Duration,
    ) -> Result<DisassemblerQueryResult, DisasmError> {
        let guard = QueryGuard::new(timeout, CancelSignal::never());
        self.execute_guarded_sql(sql, access, max_rows, &guard)
    }

    /// Like [`Self::execute_validated_sql_with_timeout`], and stops when the call is cancelled.
    pub(crate) fn execute_guarded_sql(
        &mut self,
        sql: &str,
        access: &SqlAccessKind,
        max_rows: usize,
        guard: &QueryGuard,
    ) -> Result<DisassemblerQueryResult, DisasmError> {
        let row_cap = max_rows.max(1);
        let allow_annotation_write = matches!(access, SqlAccessKind::AnnotationWrite { .. });

        match access {
            SqlAccessKind::ReadOnlySelect => {
                self.conn.execute_batch("PRAGMA query_only = ON;")?;
            }
            SqlAccessKind::AnnotationWrite { .. } => {
                self.conn.execute_batch("PRAGMA query_only = OFF;")?;
            }
        }

        // Install strict SQLite authorizer & progress_handler deadline guard BEFORE prepare/step.
        let timed_out = Arc::new(AtomicBool::new(false));
        let timed_out_flag = Arc::clone(&timed_out);
        let QueryGuard {
            deadline, cancel, ..
        } = guard.clone();
        self.conn.progress_handler(
            4_096,
            Some(move || {
                if Instant::now() >= deadline {
                    timed_out_flag.store(true, Ordering::SeqCst);
                    true
                } else {
                    cancel.is_cancelled()
                }
            }),
        )?;

        if let Err(err) = self.conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            authorize_sqlite_action(ctx, allow_annotation_write)
        })) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "returning the primary authorizer installation error"
            )]
            let _ = self.conn.progress_handler(0, None::<fn() -> bool>);
            return Err(err.into());
        }

        let exec_res: Result<DisassemblerQueryResult, rusqlite::Error> = match access {
            SqlAccessKind::ReadOnlySelect => run_readonly_select_raw(&self.conn, sql, row_cap),
            SqlAccessKind::AnnotationWrite { .. } => self.conn.prepare(sql).and_then(|mut stmt| {
                stmt.execute([]).map(|affected| DisassemblerQueryResult {
                    columns: vec!["rows_affected".to_owned()],
                    rows: vec![BTreeMap::from([(
                        "rows_affected".to_owned(),
                        serde_json::json!(affected),
                    )])],
                    truncated: Some(false),
                    rows_affected: Some(affected),
                })
            }),
        };

        // Always remove hooks before running internal PRAGMAs or returning!
        let clear_authorizer = self
            .conn
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        let clear_progress = self.conn.progress_handler(0, None::<fn() -> bool>);

        if matches!(access, SqlAccessKind::ReadOnlySelect) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort restore; every later write path sets query_only itself"
            )]
            let _ = self.conn.execute_batch("PRAGMA query_only = OFF;");
        }

        match exec_res {
            Ok(qr) => {
                clear_authorizer?;
                clear_progress?;
                if allow_annotation_write {
                    self.dirty = true;
                }
                Ok(qr)
            }
            Err(error) => Err(map_sqlite_exec_error(&error, &timed_out, guard)),
        }
    }

    /// Write the database to `fallback_dest`, which must not exist yet, unless it is kept in a file
    /// already. From then on it is kept in that file.
    pub fn save(&mut self, fallback_dest: &Path) -> Result<PathBuf, DisasmError> {
        self.conn.execute_batch("PRAGMA query_only = OFF;")?;
        if let Some(existing_path) = &self.output_db_path {
            // Connection is already backed by `existing_path` in DELETE journal mode;
            // force a checkpoint/shrink so all pages are synced cleanly on disk.
            self.conn.execute_batch("PRAGMA shrink_memory;")?;
            self.dirty = false;
            return Ok(existing_path.clone());
        }

        if let Some(parent) = fallback_dest.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                DisasmError::Sqlite(format!(
                    "failed to create output database parent directory: {error}"
                ))
            })?;
        }
        let dest_str = fallback_dest.to_str().ok_or_else(|| {
            DisasmError::InvalidArgument("output_db path must be valid UTF-8".to_owned())
        })?;
        // SQLite attaches the new file while it copies. Queries may never attach one.
        self.conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 1)?;
        let copied = self.conn.execute("VACUUM INTO ?1", params![dest_str]);
        self.conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
        copied?;
        let conn = Connection::open(fallback_dest)?;
        harden_sqlite_connection(&conn)?;
        self.conn = conn;
        let saved = fallback_dest.to_path_buf();
        self.output_db_path = Some(saved.clone());
        self.dirty = false;
        Ok(saved)
    }

    /// Convenience read helper used by the sandboxed `native-binary` expression evaluator.
    pub fn query_readonly(&mut self, sql: &str) -> Result<DisassemblerQueryResult, DisasmError> {
        self.query_readonly_with_timeout(sql, DEFAULT_SQL_QUERY_TIMEOUT)
    }

    /// Read-only SELECT helper enforcing an explicit execution deadline.
    pub fn query_readonly_with_timeout(
        &mut self,
        sql: &str,
        timeout: Duration,
    ) -> Result<DisassemblerQueryResult, DisasmError> {
        self.query_readonly_guarded(sql, &QueryGuard::new(timeout, CancelSignal::never()))
    }

    pub(crate) fn query_readonly_guarded(
        &mut self,
        sql: &str,
        guard: &QueryGuard,
    ) -> Result<DisassemblerQueryResult, DisasmError> {
        let access = classify_and_validate_sql(sql)?;
        if !matches!(access, SqlAccessKind::ReadOnlySelect) {
            return Err(DisasmError::SqlPolicyViolation(
                "expected read-only SELECT query".to_owned(),
            ));
        }
        self.execute_guarded_sql(sql, &access, DEFAULT_MAX_QUERY_ROWS, guard)
    }
}

fn map_sqlite_exec_error(
    err: &rusqlite::Error,
    timed_out: &AtomicBool,
    guard: &QueryGuard,
) -> DisasmError {
    if timed_out.load(Ordering::SeqCst) {
        return DisasmError::Sqlite(format!(
            "SQL query timed out after {}ms",
            guard.timeout.as_millis()
        ));
    }
    if let rusqlite::Error::SqliteFailure(failure, _) = err {
        if failure.code == ErrorCode::OperationInterrupted {
            return DisasmError::Cancelled("SQL query cancelled while it was running".to_owned());
        }
        if failure.code == ErrorCode::AuthorizationForStatementDenied {
            return DisasmError::SqlPolicyViolation(format!(
                "SQLite authorizer denied statement or trigger execution: {err}"
            ));
        }
    }
    DisasmError::Sqlite(err.to_string())
}

/// Tables that only an analysis database has all of.
const ANALYSIS_TABLES: &str =
    "'binary_info', 'sections', 'symbols', 'functions', 'instructions', 'strings', 'xrefs'";
const ANALYSIS_TABLE_COUNT: i64 = 7;

/// Check the already-open database instead of checking its path before another open. On Unix a
/// workspace process can replace a path between those operations.
fn check_is_analysis_connection(path: &Path, conn: &Connection) -> Result<(), DisasmError> {
    let count = count_analysis_tables(conn);
    let reason = match count {
        Ok(ANALYSIS_TABLE_COUNT) => return Ok(()),
        Ok(_) => "its tables are missing".to_owned(),
        Err(error) => error.to_string(),
    };
    Err(DisasmError::InvalidArgument(format!(
        "`{}` is not an analysis database of this tool: {reason}",
        path.display()
    )))
}

fn count_analysis_tables(conn: &Connection) -> Result<i64, rusqlite::Error> {
    conn.query_row(
        &format!(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ({ANALYSIS_TABLES})"
        ),
        [],
        |row| row.get(0),
    )
}

/// Open the exact database handle that will be written, then validate it before the first write.
fn open_replaceable(path: &Path) -> Result<Connection, DisasmError> {
    open_replaceable_after_open(path, || {})
}

fn open_replaceable_after_open(
    path: &Path,
    after_open: impl FnOnce(),
) -> Result<Connection, DisasmError> {
    let conn = Connection::open(path)?;
    after_open();
    let table_count = count_analysis_tables(&conn);
    let page_count = conn.query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0));
    match (table_count, page_count) {
        (Ok(ANALYSIS_TABLE_COUNT), _) | (Ok(0), Ok(0)) => Ok(conn),
        (Err(error), _) | (_, Err(error)) => Err(DisasmError::InvalidArgument(format!(
            "`{}` is not an analysis database of this tool: {error}",
            path.display()
        ))),
        (Ok(_), Ok(_)) => Err(DisasmError::InvalidArgument(format!(
            "`{}` is not an analysis database of this tool: its tables are missing",
            path.display()
        ))),
    }
}

fn harden_sqlite_connection(conn: &Connection) -> Result<(), DisasmError> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, SQLITE_MAX_LENGTH_BYTES)?;
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, SQLITE_MAX_SQL_LENGTH_BYTES)?;
    conn.set_limit(
        Limit::SQLITE_LIMIT_COMPOUND_SELECT,
        SQLITE_MAX_COMPOUND_SELECT,
    )?;
    conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, SQLITE_MAX_EXPR_DEPTH)?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;")?;
    Ok(())
}

fn run_readonly_select_raw(
    conn: &Connection,
    sql: &str,
    max_rows: usize,
) -> Result<DisassemblerQueryResult, rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    if !stmt.readonly() {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_AUTH),
            Some("SQLite VDBE compiler reported statement is not read-only".to_owned()),
        ));
    }

    let columns: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let col_count = columns.len();
    let mut raw_rows = stmt.query([])?;
    let mut rows = Vec::new();
    let mut truncated = false;
    let mut remaining_bytes = MAX_RESULT_BYTES;

    'rows: while let Some(row) = raw_rows.next()? {
        if rows.len() >= max_rows {
            truncated = true;
            break;
        }
        let mut map = BTreeMap::new();
        for (idx, col_name) in columns.iter().enumerate().take(col_count) {
            let val_ref = row.get_ref(idx)?;
            let size = col_name.len()
                + match val_ref {
                    ValueRef::Text(bytes) => bytes.len(),
                    ValueRef::Blob(bytes) => bytes.len().saturating_mul(2),
                    _ => size_of::<u64>(),
                };
            let Some(remaining) = remaining_bytes.checked_sub(size) else {
                if rows.is_empty() {
                    return Err(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_TOOBIG),
                        Some(format!(
                            "one row has more than {MAX_RESULT_BYTES} bytes; select parts of the values with substr()"
                        )),
                    ));
                }
                truncated = true;
                break 'rows;
            };
            remaining_bytes = remaining;
            let json_val = match val_ref {
                ValueRef::Null => serde_json::Value::Null,
                ValueRef::Integer(i) => serde_json::json!(i),
                ValueRef::Real(float) => serde_json::Number::from_f64(float)
                    .map_or(serde_json::Value::Null, serde_json::Value::Number),
                ValueRef::Text(bytes) => {
                    serde_json::Value::String(String::from_utf8_lossy(bytes).into_owned())
                }
                ValueRef::Blob(bytes) => {
                    serde_json::Value::String(format!("0x{}", hex::encode(bytes)))
                }
            };
            map.insert(col_name.clone(), json_val);
        }
        rows.push(map);
    }

    Ok(DisassemblerQueryResult {
        columns,
        rows,
        truncated: Some(truncated),
        rows_affected: None,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn replacing_output_path_after_open_cannot_redirect_database_writes() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("analysis.sqlite");
        let opened = dir.path().join("opened.sqlite");

        let conn = open_replaceable_after_open(&output, || {
            std::fs::rename(&output, &opened).unwrap();
            let replacement = Connection::open(&output).unwrap();
            replacement
                .execute_batch(
                    "CREATE TABLE sentinel(value TEXT); INSERT INTO sentinel VALUES ('kept');",
                )
                .unwrap();
        })
        .unwrap();
        conn.execute_batch("CREATE TABLE analysis_only(value TEXT);")
            .unwrap();
        drop(conn);

        let replacement = Connection::open(&output).unwrap();
        let sentinel: String = replacement
            .query_row("SELECT value FROM sentinel", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sentinel, "kept");
        assert!(
            replacement
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name = 'analysis_only'",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .is_ok_and(|count| count == 0)
        );
    }
}
