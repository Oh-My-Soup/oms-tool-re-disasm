//! The analysis database of one target: limits, query execution and saving.

use std::{
    collections::BTreeMap,
    fs::File,
    io::ErrorKind,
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
    backup::{Backup, StepResult},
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
            Some(path) => {
                check_replaceable(path)?;
                open_output(path)?
            }
            None => Connection::open_in_memory()?,
        };
        harden_sqlite_connection(&conn)?;
        init_schema(&conn)?;
        populate_from_analysis(&conn, input_path_display, analysis)?;
        share_with_others(&conn)?;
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
        let existing = check_is_analysis_db(existing_path)?;
        let target_path = output_db_path.unwrap_or_else(|| existing_path.to_path_buf());
        let conn = if target_path == existing_path {
            drop(existing);
            open_checked(&target_path, false)?
        } else {
            check_replaceable(&target_path)?;
            let mut conn = open_output(&target_path)?;
            let copied = Backup::new(&existing, &mut conn)?.step(ALL_PAGES)?;
            if copied != StepResult::Done {
                return Err(DisasmError::Sqlite(format!(
                    "failed copying `{}`: another program uses it",
                    existing_path.display()
                )));
            }
            conn
        };
        harden_sqlite_connection(&conn)?;
        init_schema(&conn)?;
        share_with_others(&conn)?;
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
        let conn = open_checked(fallback_dest, false)?;
        harden_sqlite_connection(&conn)?;
        share_with_others(&conn)?;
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

/// For [`Backup::step`].
const ALL_PAGES: i32 = -1;

/// Tables that only an analysis database has all of.
const ANALYSIS_TABLES: &str =
    "'binary_info', 'sections', 'symbols', 'functions', 'instructions', 'strings', 'xrefs'";
const ANALYSIS_TABLE_COUNT: i64 = 7;

/// Refuse a file that is no analysis database, before anything in it is changed. Projects often
/// contain other SQLite databases. Returns the connection to read it.
fn check_is_analysis_db(path: &Path) -> Result<Connection, DisasmError> {
    let open = |flags| -> Result<(Connection, i64), rusqlite::Error> {
        let conn = Connection::open_with_flags(path, flags)?;
        let count = count_analysis_tables(&conn)?;
        Ok((conn, count))
    };
    let opened = open(OpenFlags::SQLITE_OPEN_READ_ONLY).or_else(|error| {
        let was_interrupted = error.sqlite_error().is_some_and(|error| {
            error.extended_code.get() == rusqlite::ffi::SQLITE_READONLY_ROLLBACK
        });
        // A program ended in the middle of a change. Nobody can read the file before SQLite has
        // undone that change, and for this it has to write.
        if was_interrupted {
            open(OpenFlags::SQLITE_OPEN_READ_WRITE)
        } else {
            Err(error)
        }
    });
    match opened {
        Ok((conn, ANALYSIS_TABLE_COUNT)) => Ok(conn),
        Ok(_) => Err(not_an_analysis_db(path, "its tables are missing")),
        Err(error) => Err(not_an_analysis_db(path, &error.to_string())),
    }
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

/// Whether nothing was ever stored in the database, as in a new file.
fn is_unused(conn: &Connection) -> Result<bool, rusqlite::Error> {
    for pragma in ["schema_version", "user_version", "application_id"] {
        let value: i64 = conn.pragma_query_value(None, pragma, |row| row.get(0))?;
        if value != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

fn not_an_analysis_db(path: &Path, reason: &str) -> DisasmError {
    DisasmError::InvalidArgument(format!(
        "`{}` is not an analysis database of this tool: {reason}",
        path.display()
    ))
}

/// Open the file for a new analysis, and create it if there is none.
fn open_output(path: &Path) -> Result<Connection, DisasmError> {
    match File::create_new(path) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(DisasmError::Sqlite(format!(
                "failed creating output_db `{}`: {error}",
                path.display()
            )));
        }
    }
    open_checked(path, true)
}

/// Open a database to write in it. Another program can put a file there after every check of the
/// path, so the opened file itself is checked before the first write. Nobody else can change it
/// until [`share_with_others`].
fn open_checked(path: &Path, may_be_unused: bool) -> Result<Connection, DisasmError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let is_accepted = conn
        .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
        .and_then(|()| {
            Ok(count_analysis_tables(&conn)? == ANALYSIS_TABLE_COUNT
                || (may_be_unused && is_unused(&conn)?))
        })
        .map_err(|error| not_an_analysis_db(path, &error.to_string()))?;
    if !is_accepted {
        return Err(not_an_analysis_db(path, "its tables are missing"));
    }
    // The lock stays because of the locking mode.
    conn.execute_batch("COMMIT;")?;
    Ok(conn)
}

/// Give up the lock of [`open_checked`]. SQLite does that when the file is read the next time.
fn share_with_others(conn: &Connection) -> Result<(), DisasmError> {
    conn.execute_batch("PRAGMA locking_mode = NORMAL; SELECT count(*) FROM sqlite_master;")?;
    Ok(())
}

/// Refuse to write a new analysis over a file that is something else.
fn check_replaceable(path: &Path) -> Result<(), DisasmError> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > 0 => check_is_analysis_db(path).map(drop),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(DisasmError::Sqlite(format!(
            "failed checking output_db `{}`: {error}",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_analyzer::{BinaryFormat, Endian};

    fn write_foreign(path: &Path) -> Vec<u8> {
        Connection::open(path)
            .and_then(|conn| {
                conn.execute_batch(
                    "CREATE TABLE functions (id INTEGER, body TEXT); INSERT INTO functions VALUES (1, 'mine');",
                )
            })
            .expect("create a database of another program");
        std::fs::read(path).expect("read")
    }

    fn write_analysis(path: &Path) {
        let analysis = BinaryAnalysis {
            format: BinaryFormat::Elf64,
            arch: "x86_64".to_owned(),
            bits: 64,
            endian: Endian::Little,
            entry_addr: 0,
            image_base: 0,
            sections: Vec::new(),
            symbols: Vec::new(),
            functions: Vec::new(),
            instructions: Vec::new(),
            strings: Vec::new(),
            xrefs: Vec::new(),
        };
        SqlAnalysisDb::from_analysis("a.elf", &analysis, Some(path.to_path_buf())).expect("create");
    }

    #[test]
    fn a_database_that_appears_after_the_check_is_not_changed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("new.sqlite");
        check_replaceable(&path).expect("there is no file yet");
        let before = write_foreign(&path);
        open_output(&path).expect_err("the file belongs to another program");
        assert_eq!(std::fs::read(&path).expect("read"), before);
    }

    #[test]
    fn a_database_that_is_replaced_after_the_check_is_not_changed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("own.sqlite");
        write_analysis(&path);
        check_replaceable(&path).expect("it is an analysis");
        std::fs::remove_file(&path).expect("remove");
        let before = write_foreign(&path);
        open_output(&path).expect_err("the file belongs to another program");
        open_checked(&path, false).expect_err("the file belongs to another program");
        assert_eq!(std::fs::read(&path).expect("read"), before);
    }

    #[test]
    fn a_checked_file_cannot_be_changed_by_others_before_it_is_written() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("new.sqlite");
        let conn = open_output(&path).expect("a new file");
        let other = Connection::open(&path).expect("open");
        other.busy_timeout(Duration::ZERO).expect("busy timeout");
        let change = "CREATE TABLE mine (id INTEGER)";
        other.execute_batch(change).expect_err("it is locked");
        init_schema(&conn).expect("write");
        share_with_others(&conn).expect("unlock");
        other.execute_batch(change).expect("it is free again");
    }

    #[test]
    fn a_copied_analysis_leaves_only_its_own_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let own = tmp.path().join("own.sqlite");
        let copy = tmp.path().join("copy.sqlite");
        write_analysis(&own);
        let read_info = |mut db: SqlAnalysisDb| {
            db.query_readonly("SELECT key, value FROM binary_info ORDER BY key")
                .expect("query")
                .rows
        };
        let copied = SqlAnalysisDb::from_existing_sqlite_db(&own, Some(copy)).expect("copy");
        let original = SqlAnalysisDb::from_existing_sqlite_db(&own, None).expect("open");
        assert_eq!(read_info(copied), read_info(original));
        let files = std::fs::read_dir(tmp.path()).expect("list").count();
        assert_eq!(files, 2, "no journal stays behind");
    }
}
