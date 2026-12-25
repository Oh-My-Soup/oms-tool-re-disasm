//! The analysis database of one target: limits, query execution and saving.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{ErrorKind, Read as _},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use oms_platform_user::canonicalize;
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
        policy::{
            InternalSqlPolicy, authorize_internal_action, authorize_sqlite_action,
            classify_and_validate_sql,
        },
        schema::{
            SchemaMode, SchemaVerdict, classify_database, init_schema, populate_from_analysis,
            validate_schema,
        },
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

/// Number of SQLite VDBE instructions between `progress_handler` deadline/cancel polls.
const PROGRESS_HANDLER_VM_STEPS: i32 = 4_096;

/// Maximum SQLite database size permitted for `PRAGMA max_page_count` and replaceable `output_db`
/// files (128 MiB: 2x `MAX_INPUT_BINARY_BYTES` so existing databases have headroom for indexes).
const MAX_SQLITE_DB_BYTES: u64 = 128 * 1024 * 1024;

/// Number of SQLite pages copied per [`Backup::step`] iteration so cancel/timeout checks run
/// continuously during [`copy_analysis`].
const BACKUP_PAGES_PER_STEP: i32 = 256;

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

    fn default_timeout() -> Self {
        Self::new(DEFAULT_SQL_QUERY_TIMEOUT, CancelSignal::never())
    }

    pub(crate) fn check_not_cancelled(&self) -> Result<(), DisasmError> {
        if self.cancel.is_cancelled() {
            return Err(DisasmError::Cancelled(
                "disasm call cancelled while it was running".to_owned(),
            ));
        }
        Ok(())
    }

    fn check_before_step(&self) -> Result<(), DisasmError> {
        self.check_not_cancelled()?;
        if Instant::now() >= self.deadline {
            return Err(DisasmError::Sqlite(format!(
                "SQL query timed out after {}ms",
                self.timeout.as_millis()
            )));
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
        Self::from_analysis_guarded(
            input_path_display,
            analysis,
            output_db_path,
            &QueryGuard::default_timeout(),
        )
    }

    /// Like [`Self::from_analysis`], enforcing `guard` timeout and cancellation on SQLite work.
    pub(crate) fn from_analysis_guarded(
        input_path_display: &str,
        analysis: &BinaryAnalysis,
        output_db_path: Option<PathBuf>,
        guard: &QueryGuard,
    ) -> Result<Self, DisasmError> {
        guard.check_before_step()?;
        let mut conn = match &output_db_path {
            Some(path) => {
                check_replaceable(path, guard)?;
                open_output(path, guard)?
            }
            None => Connection::open_in_memory()?,
        };
        harden_sqlite_connection(&conn)?;
        // One transaction, so that an interrupted creation leaves a file without anything in it.
        // Protected by both a strict SQLite authorizer (denying triggers, views, SQL functions,
        // and non-whitelisted tables) and a `progress_handler` bound to `guard`.
        run_guarded_transaction(
            &mut conn,
            guard,
            InternalSqlPolicy::SchemaInitAndPopulate,
            |tx_conn| {
                init_schema(tx_conn)?;
                populate_from_analysis(tx_conn, input_path_display, analysis)
            },
        )
        .map_err(|error| {
            error.into_disasm_error(guard, |sqlite| DisasmError::Sqlite(sqlite.to_string()))
        })?;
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
        Self::from_existing_sqlite_db_guarded(
            existing_path,
            output_db_path,
            &QueryGuard::default_timeout(),
        )
    }

    /// Like [`Self::from_existing_sqlite_db`], enforcing `guard` timeout and cancellation.
    pub(crate) fn from_existing_sqlite_db_guarded(
        existing_path: &Path,
        output_db_path: Option<PathBuf>,
        guard: &QueryGuard,
    ) -> Result<Self, DisasmError> {
        guard.check_before_step()?;
        let existing =
            check_is_analysis_db(existing_path, false, SchemaMode::ExistingAnalysis, guard)?;
        let copy_path = output_db_path.filter(|path| !is_same_file(existing_path, path));
        let (conn, path) = if let Some(copy_path) = copy_path {
            let conn = copy_analysis(&existing, existing_path, &copy_path, guard)?;
            (conn, copy_path)
        } else {
            drop(existing);
            (
                open_in_place(existing_path, guard)?,
                existing_path.to_path_buf(),
            )
        };
        Ok(Self {
            conn,
            output_db_path: Some(path),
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
        guard.check_before_step()?;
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

        let exec_res = run_with_hooks(
            &mut self.conn,
            guard,
            move |ctx: AuthContext<'_>| authorize_sqlite_action(ctx, allow_annotation_write),
            |conn| match access {
                SqlAccessKind::ReadOnlySelect => run_readonly_select_raw(conn, sql, row_cap),
                SqlAccessKind::AnnotationWrite { .. } => conn.prepare(sql).and_then(|mut stmt| {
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
            },
        );

        if matches!(access, SqlAccessKind::ReadOnlySelect) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort restore; every later write path sets query_only itself"
            )]
            let _ = self.conn.execute_batch("PRAGMA query_only = OFF;");
        }

        match exec_res {
            Ok(qr) => {
                if allow_annotation_write {
                    self.dirty = true;
                }
                Ok(qr)
            }
            Err(error) => {
                Err(error
                    .into_disasm_error(guard, |sqlite| DisasmError::Sqlite(sqlite.to_string())))
            }
        }
    }

    /// Write the database to `fallback_dest`, which must not exist yet, unless it is kept in a file
    /// already. From then on it is kept in that file.
    pub fn save(&mut self, fallback_dest: &Path) -> Result<PathBuf, DisasmError> {
        self.save_guarded(fallback_dest, &QueryGuard::default_timeout())
    }

    /// Like [`Self::save`], enforcing `guard` timeout and cancellation on SQLite work.
    pub(crate) fn save_guarded(
        &mut self,
        fallback_dest: &Path,
        guard: &QueryGuard,
    ) -> Result<PathBuf, DisasmError> {
        guard.check_before_step()?;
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
        let copied = run_with_hooks(
            &mut self.conn,
            guard,
            |ctx| authorize_internal_action(ctx, InternalSqlPolicy::VacuumInto),
            |conn| {
                conn.execute("VACUUM INTO ?1", params![dest_str])
                    .map(|_| ())
            },
        );
        let restore_limit = self.conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
        copied.map_err(|error| {
            error.into_disasm_error(guard, |sqlite| DisasmError::Sqlite(sqlite.to_string()))
        })?;
        restore_limit?;
        let conn = open_checked(fallback_dest, false, SchemaMode::StrictOutput, guard)?;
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

#[derive(Debug)]
enum GuardedSqlError {
    TimedOut,
    Cancelled,
    PolicyViolation(String),
    Sqlite(rusqlite::Error),
}

impl GuardedSqlError {
    fn into_disasm_error(
        self,
        guard: &QueryGuard,
        fallback: impl FnOnce(&rusqlite::Error) -> DisasmError,
    ) -> DisasmError {
        match self {
            Self::TimedOut => DisasmError::Sqlite(format!(
                "SQL query timed out after {}ms",
                guard.timeout.as_millis()
            )),
            Self::Cancelled => {
                DisasmError::Cancelled("SQL query cancelled while it was running".to_owned())
            }
            Self::PolicyViolation(msg) => DisasmError::SqlPolicyViolation(format!(
                "SQLite authorizer denied statement or trigger execution: {msg}"
            )),
            Self::Sqlite(error) => fallback(&error),
        }
    }
}

fn classify_guarded_error(error: rusqlite::Error, timed_out: &AtomicBool) -> GuardedSqlError {
    if timed_out.load(Ordering::SeqCst) {
        return GuardedSqlError::TimedOut;
    }
    if let rusqlite::Error::SqliteFailure(failure, _) = &error {
        if failure.code == ErrorCode::OperationInterrupted {
            return GuardedSqlError::Cancelled;
        }
        if failure.code == ErrorCode::AuthorizationForStatementDenied {
            return GuardedSqlError::PolicyViolation(error.to_string());
        }
    }
    GuardedSqlError::Sqlite(error)
}

fn install_progress_handler(
    conn: &mut Connection,
    guard: &QueryGuard,
) -> Result<(Arc<AtomicBool>, Arc<AtomicBool>), rusqlite::Error> {
    let timed_out = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicBool::new(true));
    let timed_out_flag = Arc::clone(&timed_out);
    let active_flag = Arc::clone(&active);
    let QueryGuard {
        deadline, cancel, ..
    } = guard.clone();
    conn.progress_handler(
        PROGRESS_HANDLER_VM_STEPS,
        Some(move || {
            if !active_flag.load(Ordering::Relaxed) {
                return false;
            }
            if Instant::now() >= deadline {
                timed_out_flag.store(true, Ordering::SeqCst);
                true
            } else {
                cancel.is_cancelled()
            }
        }),
    )?;
    Ok((timed_out, active))
}

fn clear_progress_handler(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    conn.progress_handler(0, None::<fn() -> bool>)
}

fn clear_authorizer(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
}

fn run_with_progress_only<T>(
    conn: &mut Connection,
    guard: &QueryGuard,
    operation: impl FnOnce(&Connection) -> Result<T, rusqlite::Error>,
) -> Result<T, GuardedSqlError> {
    let (timed_out, active) =
        install_progress_handler(conn, guard).map_err(GuardedSqlError::Sqlite)?;
    let exec_res = operation(conn);
    active.store(false, Ordering::SeqCst);
    let clear_prog = clear_progress_handler(conn);
    match exec_res {
        Ok(value) => {
            clear_prog.map_err(GuardedSqlError::Sqlite)?;
            Ok(value)
        }
        Err(error) => Err(classify_guarded_error(error, &timed_out)),
    }
}

fn run_with_hooks<T, A>(
    conn: &mut Connection,
    guard: &QueryGuard,
    authorizer: A,
    operation: impl FnOnce(&Connection) -> Result<T, rusqlite::Error>,
) -> Result<T, GuardedSqlError>
where
    A: for<'r> FnMut(AuthContext<'r>) -> Authorization + Send + 'static,
{
    let (timed_out, active) =
        install_progress_handler(conn, guard).map_err(GuardedSqlError::Sqlite)?;
    if let Err(error) = conn.authorizer(Some(authorizer)) {
        active.store(false, Ordering::SeqCst);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "returning the primary authorizer installation error"
        )]
        let _ = clear_progress_handler(conn);
        return Err(GuardedSqlError::Sqlite(error));
    }

    let exec_res = operation(conn);
    active.store(false, Ordering::SeqCst);

    let clear_auth = clear_authorizer(conn);
    let clear_prog = clear_progress_handler(conn);

    match exec_res {
        Ok(value) => {
            clear_auth.map_err(GuardedSqlError::Sqlite)?;
            clear_prog.map_err(GuardedSqlError::Sqlite)?;
            Ok(value)
        }
        Err(error) => Err(classify_guarded_error(error, &timed_out)),
    }
}

fn rollback_best_effort(conn: &Connection) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort rollback while returning the primary operation error"
    )]
    let _ = conn.execute_batch("ROLLBACK;");
}

fn run_guarded_transaction(
    conn: &mut Connection,
    guard: &QueryGuard,
    policy: InternalSqlPolicy,
    operation: impl FnOnce(&Connection) -> Result<(), rusqlite::Error>,
) -> Result<(), GuardedSqlError> {
    conn.execute_batch("BEGIN;")
        .map_err(GuardedSqlError::Sqlite)?;
    if let Err(error) = run_with_hooks(
        conn,
        guard,
        move |ctx| authorize_internal_action(ctx, policy),
        operation,
    ) {
        rollback_best_effort(conn);
        return Err(error);
    }
    if let Err(error) = conn.execute_batch("COMMIT;") {
        rollback_best_effort(conn);
        return Err(GuardedSqlError::Sqlite(error));
    }
    Ok(())
}

/// How a rollback journal of SQLite starts.
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

/// Refuse a file that is no analysis database, before anything in it is changed. Projects often
/// contain other SQLite databases. Returns the connection to read it.
fn check_is_analysis_db(
    path: &Path,
    may_be_unused: bool,
    mode: SchemaMode,
    guard: &QueryGuard,
) -> Result<Connection, DisasmError> {
    let open = |flags| -> Result<(Connection, SchemaVerdict), GuardedSqlError> {
        let mut conn = Connection::open_with_flags(path, flags).map_err(GuardedSqlError::Sqlite)?;
        restrict_connection_readonly(&conn).map_err(GuardedSqlError::Sqlite)?;
        let verdict = run_with_progress_only(&mut conn, guard, |conn| {
            classify_database(conn, may_be_unused, mode)
        })?;
        Ok((conn, verdict))
    };
    let mut opened = open(OpenFlags::SQLITE_OPEN_READ_ONLY);
    let was_interrupted = matches!(
        &opened,
        Err(GuardedSqlError::Sqlite(error))
            if error.sqlite_extended_error_code() == Some(rusqlite::ffi::SQLITE_READONLY_ROLLBACK)
    );
    // A program ended in the middle of a change. Nobody can read the file before SQLite has undone
    // that change, and for this it has to write. In a file of another program it must not.
    if was_interrupted {
        let may_undo = if may_be_unused && was_empty_before_change(path) {
            SchemaVerdict::Accepted
        } else {
            has_valid_schema_in_change(path, mode, guard).map_err(|error| {
                error.into_disasm_error(guard, |sqlite| cannot_open(path, sqlite))
            })?
        };
        if let SchemaVerdict::Rejected(reason) = may_undo {
            return Err(not_an_analysis_db(path, reason));
        }
        opened = open(OpenFlags::SQLITE_OPEN_READ_WRITE);
    }
    match opened {
        Ok((conn, SchemaVerdict::Accepted)) => Ok(conn),
        Ok((_, SchemaVerdict::Rejected(reason))) => Err(not_an_analysis_db(path, reason)),
        Err(error) => Err(error.into_disasm_error(guard, |sqlite| cannot_open(path, sqlite))),
    }
}

/// Whether the interrupted change was the first one in the file. Undoing it only empties the file.
fn was_empty_before_change(path: &Path) -> bool {
    let read_journal = || -> std::io::Result<bool> {
        let mut journal = canonicalize(path)?.into_os_string();
        journal.push("-journal");
        // The magic number, 8 other bytes, and how many pages the database had before.
        let mut header = [0; 20];
        File::open(journal)?.read_exact(&mut header)?;
        Ok(header.starts_with(&JOURNAL_MAGIC) && header.ends_with(&[0; 4]))
    };
    read_journal().unwrap_or(false)
}

/// Look for the tables in a file with an interrupted change, without undoing the change. SQLite
/// ignores the journal of an immutable file and does not write to it.
fn has_valid_schema_in_change(
    path: &Path,
    mode: SchemaMode,
    guard: &QueryGuard,
) -> Result<SchemaVerdict, GuardedSqlError> {
    let name = path
        .to_str()
        .ok_or_else(|| GuardedSqlError::Sqlite(rusqlite::Error::InvalidPath(path.to_path_buf())))?
        .replace('%', "%25")
        .replace('?', "%3f")
        .replace('#', "%23");
    let mut conn = Connection::open_with_flags(
        format!("file:{name}?immutable=1"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(GuardedSqlError::Sqlite)?;
    restrict_connection_limits(&conn).map_err(GuardedSqlError::Sqlite)?;
    // The file can be shorter than its header says already. Only this setting accepts that,
    // which requires `SQLITE_DBCONFIG_DEFENSIVE` to remain off on this immutable read-only handle.
    conn.execute_batch("PRAGMA writable_schema = ON;")
        .map_err(GuardedSqlError::Sqlite)?;
    run_with_progress_only(&mut conn, guard, |conn| validate_schema(conn, mode, false))
}

fn not_an_analysis_db(path: &Path, reason: &str) -> DisasmError {
    DisasmError::InvalidArgument(format!(
        "`{}` is not an analysis database of this tool: {reason}",
        path.display()
    ))
}

fn cannot_open(path: &Path, error: &rusqlite::Error) -> DisasmError {
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => DisasmError::Sqlite(format!(
            "cannot open `{}` now: another program uses it",
            path.display()
        )),
        Some(ErrorCode::NotADatabase) => not_an_analysis_db(path, &error.to_string()),
        _ => DisasmError::Sqlite(format!("failed opening `{}`: {error}", path.display())),
    }
}

/// Whether both names lead to the same file, also through a link.
#[cfg(unix)]
fn is_same_file(first: &Path, second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let identity = |path: &Path| -> Option<(u64, u64)> {
        let metadata = std::fs::metadata(path).ok()?;
        Some((metadata.dev(), metadata.ino()))
    };
    identity(first).is_some_and(|first| identity(second) == Some(first))
}

/// Whether both names lead to the same file, also through a link or in another letter case. The
/// standard library does not give the number of a file here, so a second hard link is not found.
/// [`copy_analysis`] then fails, because it cannot read the file that it has locked.
#[cfg(not(unix))]
fn is_same_file(first: &Path, second: &Path) -> bool {
    canonicalize(first).is_ok_and(|first| canonicalize(second).ok() == Some(first))
}

/// Open an analysis to use it in its own file.
fn open_in_place(path: &Path, guard: &QueryGuard) -> Result<Connection, DisasmError> {
    guard.check_before_step()?;
    let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    match check_and_complete(&mut conn, guard) {
        Ok(SchemaVerdict::Accepted) => Ok(conn),
        Ok(SchemaVerdict::Rejected(reason)) => Err(not_an_analysis_db(path, reason)),
        Err(error) => Err(error.into_disasm_error(guard, |sqlite| cannot_open(path, sqlite))),
    }
}

/// Add what an analysis lacks, and reject if the opened file is no analysis. Another program can
/// put a file there after every check of the path, so the check and the change are one transaction.
/// It takes the write lock only if something is missing, because others can read the file at the
/// same time.
fn check_and_complete(
    conn: &mut Connection,
    guard: &QueryGuard,
) -> Result<SchemaVerdict, GuardedSqlError> {
    restrict_connection(conn).map_err(GuardedSqlError::Sqlite)?;
    conn.execute_batch("BEGIN;")
        .map_err(GuardedSqlError::Sqlite)?;
    let verdict = run_with_progress_only(conn, guard, |conn| {
        validate_schema(conn, SchemaMode::ExistingAnalysis, true)
    });
    match verdict {
        Ok(SchemaVerdict::Accepted) => {}
        Ok(rejected @ SchemaVerdict::Rejected(_)) => {
            rollback_best_effort(conn);
            return Ok(rejected);
        }
        Err(error) => {
            rollback_best_effort(conn);
            return Err(error);
        }
    }
    if let Err(error) = run_with_hooks(
        conn,
        guard,
        |ctx| authorize_internal_action(ctx, InternalSqlPolicy::SchemaInit),
        init_schema,
    ) {
        rollback_best_effort(conn);
        return Err(error);
    }
    if let Err(error) = conn.execute_batch("COMMIT;") {
        rollback_best_effort(conn);
        return Err(GuardedSqlError::Sqlite(error));
    }
    use_rollback_journal(conn).map_err(GuardedSqlError::Sqlite)?;
    Ok(SchemaVerdict::Accepted)
}

/// Write a copy of `existing` to `copy_path` and open it.
fn copy_analysis(
    existing: &Connection,
    existing_path: &Path,
    copy_path: &Path,
    guard: &QueryGuard,
) -> Result<Connection, DisasmError> {
    check_replaceable(copy_path, guard)?;
    let mut conn = open_output(copy_path, guard)?;
    {
        let backup = Backup::new(existing, &mut conn)?;
        loop {
            guard.check_before_step()?;
            match backup.step(BACKUP_PAGES_PER_STEP)? {
                StepResult::Done => break,
                StepResult::More => {}
                StepResult::Busy | StepResult::Locked => {
                    return Err(DisasmError::Sqlite(format!(
                        "failed copying `{}`: another program uses it, or output_db is the same file",
                        existing_path.display()
                    )));
                }
                _ => {
                    return Err(DisasmError::Sqlite(format!(
                        "failed copying `{}`: unexpected SQLite backup status",
                        existing_path.display()
                    )));
                }
            }
        }
    }
    harden_sqlite_connection(&conn)?;
    run_guarded_transaction(&mut conn, guard, InternalSqlPolicy::SchemaInit, init_schema).map_err(
        |error| error.into_disasm_error(guard, |sqlite| DisasmError::Sqlite(sqlite.to_string())),
    )?;
    share_with_others(&conn)?;
    Ok(conn)
}

/// Open the file for a new analysis, and create it if there is none.
fn open_output(path: &Path, guard: &QueryGuard) -> Result<Connection, DisasmError> {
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
    open_checked(path, true, SchemaMode::StrictOutput, guard)
}

/// Open a database to write in it. Another program can put a file there after every check of the
/// path, so the opened file itself is checked before the first write. No other program can change
/// it until [`share_with_others`].
///
/// On Linux and macOS there is one gap: the lock ends early if this process opens and closes the
/// same file in another way than with SQLite, as the tool does to read its input.
fn open_checked(
    path: &Path,
    may_be_unused: bool,
    mode: SchemaMode,
    guard: &QueryGuard,
) -> Result<Connection, DisasmError> {
    guard.check_before_step()?;
    let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    restrict_connection_readonly(&conn).map_err(|error| cannot_open(path, &error))?;
    let verdict = conn
        .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
        .map_err(GuardedSqlError::Sqlite)
        .and_then(|()| {
            run_with_progress_only(&mut conn, guard, |conn| {
                classify_database(conn, may_be_unused, mode)
            })
        })
        .map_err(|error| error.into_disasm_error(guard, |sqlite| cannot_open(path, sqlite)))?;
    if let SchemaVerdict::Rejected(reason) = verdict {
        rollback_best_effort(&conn);
        return Err(not_an_analysis_db(path, reason));
    }
    // The lock stays because of the locking mode. A commit would write a first page to a new file,
    // and `was_empty_before_change` needs it to be empty until the first real change.
    conn.execute_batch("ROLLBACK;")?;
    Ok(conn)
}

/// Give up the lock of [`open_checked`]. SQLite does that when the file is read the next time.
fn share_with_others(conn: &Connection) -> Result<(), DisasmError> {
    conn.execute_batch("PRAGMA locking_mode = NORMAL; SELECT count(*) FROM sqlite_master;")?;
    Ok(())
}

/// Refuse to write a new analysis over a file that is something else.
fn check_replaceable(path: &Path, guard: &QueryGuard) -> Result<(), DisasmError> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_SQLITE_DB_BYTES => Err(DisasmError::InvalidArgument(format!(
            "output_db `{}` is {} bytes, exceeding maximum allowed size of {MAX_SQLITE_DB_BYTES} bytes",
            path.display(),
            meta.len()
        ))),
        Ok(meta) if meta.len() > 0 => {
            check_is_analysis_db(path, true, SchemaMode::StrictOutput, guard).map(drop)
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(DisasmError::Sqlite(format!(
            "failed checking output_db `{}`: {error}",
            path.display()
        ))),
    }
}

fn harden_sqlite_connection(conn: &Connection) -> Result<(), rusqlite::Error> {
    restrict_connection(conn)?;
    use_rollback_journal(conn)
}

/// Keep the whole database in one file. This writes to a database that has a write-ahead log.
fn use_rollback_journal(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch("PRAGMA journal_mode = DELETE;")
}

/// Set connection-local SQLite limits and schema safety configs without enabling `DEFENSIVE`.
fn restrict_connection_limits(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, SQLITE_MAX_LENGTH_BYTES)?;
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, SQLITE_MAX_SQL_LENGTH_BYTES)?;
    conn.set_limit(
        Limit::SQLITE_LIMIT_COMPOUND_SELECT,
        SQLITE_MAX_COMPOUND_SELECT,
    )?;
    conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, SQLITE_MAX_EXPR_DEPTH)?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    Ok(())
}

/// Set connection-local SQLite hardening options without touching the database file.
fn restrict_connection_readonly(conn: &Connection) -> Result<(), rusqlite::Error> {
    restrict_connection_limits(conn)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")
}

/// Set what SQL can do on this connection, including a page-count cap. This does not touch the
/// file.
fn restrict_connection(conn: &Connection) -> Result<(), rusqlite::Error> {
    restrict_connection_readonly(conn)?;
    let page_size: i64 = conn.pragma_query_value(None, "page_size", |row| row.get(0))?;
    let page_size_u64 = u64::try_from(page_size)
        .ok()
        .filter(|&size| size > 0)
        .unwrap_or(4_096);
    let max_pages = (MAX_SQLITE_DB_BYTES / page_size_u64).max(1);
    let max_pages_i64 = i64::try_from(max_pages).unwrap_or(i64::MAX);
    conn.execute_batch(&format!("PRAGMA max_page_count = {max_pages_i64};"))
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
    use rusqlite::Transaction;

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

    fn create_analysis(path: &Path) -> Result<SqlAnalysisDb, DisasmError> {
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
        SqlAnalysisDb::from_analysis("a.elf", &analysis, Some(path.to_path_buf()))
    }

    fn write_analysis(path: &Path) {
        create_analysis(path).expect("create");
    }

    fn journal_of(path: &Path) -> PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push("-journal");
        PathBuf::from(name)
    }

    /// Copy the files of `conn` in the middle of a large change, as if its program ended there.
    fn copy_interrupted_change(
        conn: &Connection,
        original: &Path,
        copy: &Path,
        change: impl FnOnce(&Transaction<'_>),
    ) {
        // A small cache makes SQLite write into the file before the commit.
        conn.execute_batch("PRAGMA cache_size = 1; PRAGMA cache_spill = 1;")
            .expect("small cache");
        let tx = conn.unchecked_transaction().expect("begin");
        change(&tx);
        std::fs::copy(original, copy).expect("copy");
        std::fs::copy(journal_of(original), journal_of(copy)).expect("copy the journal");
    }

    fn read_comments(conn: &Connection) {
        conn.execute_batch("BEGIN; SELECT count(*) FROM comments;")
            .expect("read");
    }

    fn assert_in_use(opened: Result<SqlAnalysisDb, DisasmError>) {
        let error = opened.map(drop).expect_err("another connection uses it");
        assert!(
            matches!(&error, DisasmError::Sqlite(message) if message.contains("another program uses it")),
            "got {error:?}"
        );
    }

    #[test]
    fn a_database_that_appears_after_the_check_is_not_changed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("new.sqlite");
        let guard = QueryGuard::default_timeout();
        check_replaceable(&path, &guard).expect("there is no file yet");
        let before = write_foreign(&path);
        open_output(&path, &guard).expect_err("the file belongs to another program");
        assert_eq!(std::fs::read(&path).expect("read"), before);
    }

    #[test]
    fn a_database_that_is_replaced_after_the_check_is_not_changed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("own.sqlite");
        let guard = QueryGuard::default_timeout();
        write_analysis(&path);
        check_replaceable(&path, &guard).expect("it is an analysis");
        std::fs::remove_file(&path).expect("remove");
        let before = write_foreign(&path);
        open_output(&path, &guard).expect_err("the file belongs to another program");
        open_checked(&path, false, SchemaMode::StrictOutput, &guard)
            .expect_err("the file belongs to another program");
        open_in_place(&path, &guard).expect_err("the file belongs to another program");
        assert_eq!(std::fs::read(&path).expect("read"), before);
    }

    #[test]
    fn a_checked_file_cannot_be_changed_by_others_before_it_is_written() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("new.sqlite");
        let guard = QueryGuard::default_timeout();
        let conn = open_output(&path, &guard).expect("a new file");
        let other = Connection::open(&path).expect("open");
        other.busy_timeout(Duration::ZERO).expect("busy timeout");
        let change = "CREATE TABLE mine (id INTEGER)";
        other.execute_batch(change).expect_err("it is locked");
        let tx = conn.unchecked_transaction().expect("begin");
        init_schema(&tx).expect("write");
        tx.commit().expect("commit");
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

    #[test]
    fn an_analysis_opens_while_another_connection_reads_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("own.sqlite");
        write_analysis(&path);
        let reader = Connection::open(&path).expect("open");
        read_comments(&reader);
        let mut db = SqlAnalysisDb::from_existing_sqlite_db(&path, None).expect("open");
        db.query_readonly("SELECT count(*) AS n FROM binary_info")
            .expect("query");
    }

    #[test]
    fn an_incomplete_analysis_that_is_being_read_is_reported_as_in_use() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("own.sqlite");
        write_analysis(&path);
        let reader = Connection::open(&path).expect("open");
        reader
            .execute_batch("DROP INDEX idx_comments_addr;")
            .expect("drop an index");
        read_comments(&reader);
        assert_in_use(SqlAnalysisDb::from_existing_sqlite_db(&path, None));
        reader.execute_batch("COMMIT;").expect("end the read");
        SqlAnalysisDb::from_existing_sqlite_db(&path, None).expect("it is free again");
        let indexes: i64 = reader
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = 'idx_comments_addr'",
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(indexes, 1);
    }

    #[test]
    fn a_locked_analysis_is_reported_as_in_use() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("own.sqlite");
        write_analysis(&path);
        let writer = Connection::open(&path).expect("open");
        writer.execute_batch("BEGIN EXCLUSIVE;").expect("lock");
        assert_in_use(SqlAnalysisDb::from_existing_sqlite_db(&path, None));
    }

    #[test]
    fn an_output_that_is_being_read_is_reported_as_in_use() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("own.sqlite");
        write_analysis(&path);
        let reader = Connection::open(&path).expect("open");
        read_comments(&reader);
        assert_in_use(create_analysis(&path));
    }

    #[test]
    fn tables_are_added_together_or_not_at_all() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("own.sqlite");
        write_analysis(&path);
        let conn = Connection::open(&path).expect("open");
        // The index takes the name of the last table, so that it cannot be created.
        conn.execute_batch(
            "DROP TABLE comments; DROP TABLE function_renames;
             CREATE INDEX function_renames ON sections(name);",
        )
        .expect("change");
        SqlAnalysisDb::from_existing_sqlite_db(&path, None)
            .map(drop)
            .expect_err("a table cannot be created");
        let tables: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = 'comments'",
                [],
                |row| row.get(0),
            )
            .expect("count");
        assert_eq!(tables, 0);
    }

    #[test]
    fn a_file_of_an_interrupted_creation_can_be_used_again() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let original = tmp.path().join("new.sqlite");
        let interrupted = tmp.path().join("interrupted.sqlite");
        let guard = QueryGuard::default_timeout();
        let conn = open_output(&original, &guard).expect("a new file");
        copy_interrupted_change(&conn, &original, &interrupted, |tx| {
            init_schema(tx).expect("create the tables");
            tx.execute_batch(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < 5000)
                 INSERT INTO comments (addr, comment) SELECT x, printf('%.*c', 200, 'a') FROM n;",
            )
            .expect("fill");
        });
        let size = std::fs::metadata(&interrupted).expect("metadata").len();
        assert!(size > 0, "a part of the change is in the file");
        write_analysis(&interrupted);

        let unused = tmp.path().join("unused.sqlite");
        Connection::open(&unused)
            .and_then(|conn| conn.execute_batch("BEGIN EXCLUSIVE; COMMIT;"))
            .expect("create a database without content");
        let size = std::fs::metadata(&unused).expect("metadata").len();
        assert!(size > 0, "it has a first page");
        write_analysis(&unused);
    }

    #[test]
    fn an_interrupted_change_of_another_program_is_not_undone() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let original = tmp.path().join("original.sqlite");
        write_foreign(&original);
        let foreign = tmp.path().join("app.sqlite");
        let conn = Connection::open(&original).expect("open");
        copy_interrupted_change(&conn, &original, &foreign, |tx| {
            tx.execute_batch(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < 5000)
                 INSERT INTO functions SELECT x, printf('%.*c', 200, 'a') FROM n;",
            )
            .expect("fill");
        });
        let own = tmp.path().join("own.sqlite");
        write_analysis(&own);
        let read = || {
            [foreign.clone(), journal_of(&foreign)].map(|path| std::fs::read(path).expect("read"))
        };
        let before = read();
        for opened in [
            SqlAnalysisDb::from_existing_sqlite_db(&foreign, None),
            SqlAnalysisDb::from_existing_sqlite_db(&own, Some(foreign.clone())),
            create_analysis(&foreign),
        ] {
            let error = opened.map(drop).expect_err("it belongs to another program");
            assert!(
                matches!(&error, DisasmError::InvalidArgument(_)),
                "got {error:?}"
            );
            assert!(read() == before, "the files are not changed");
        }
    }

    #[test]
    fn an_output_that_is_the_input_under_another_name_is_opened_in_place() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let own = tmp.path().join("own.sqlite");
        write_analysis(&own);
        // On Windows a second hard link is not recognized.
        #[cfg(unix)]
        let other_name = {
            let link = tmp.path().join("link.sqlite");
            std::fs::hard_link(&own, &link).expect("link");
            link
        };
        #[cfg(not(unix))]
        let other_name = tmp.path().join("OWN.sqlite");
        let mut db = SqlAnalysisDb::from_existing_sqlite_db(&own, Some(other_name)).expect("open");
        assert_eq!(db.output_db_path(), Some(own.as_path()));
        let info = db
            .query_readonly("SELECT key FROM binary_info")
            .expect("query");
        assert_ne!(info.rows.len(), 0);
    }

    fn empty_analysis() -> BinaryAnalysis {
        BinaryAnalysis {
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
        }
    }

    #[test]
    fn internal_population_authorizer_blocks_triggers_and_unauthorized_sql_without_schema_precheck()
    {
        let analysis = empty_analysis();
        let guard = QueryGuard::default_timeout();

        // Control (CS-53): clean in-memory connection succeeds under the internal authorizer.
        let mut clean = Connection::open_in_memory().expect("open");
        harden_sqlite_connection(&clean).expect("harden");
        run_guarded_transaction(
            &mut clean,
            &guard,
            InternalSqlPolicy::SchemaInitAndPopulate,
            |conn| {
                init_schema(conn)?;
                populate_from_analysis(conn, "a.elf", &analysis)
            },
        )
        .expect("clean population succeeds");

        // Defense layer 2: even if a connection already has pre-planted triggers on binary_info
        // (mutating AFTER INSERT, aborting AFTER INSERT, or BEFORE DELETE), hardening disables
        // triggers via `SQLITE_DBCONFIG_ENABLE_TRIGGER = false` so they never execute, and the
        // internal authorizer also denies them if triggers are re-enabled.
        for (label, trigger_ddl) in [
            (
                "dml_after_insert",
                "CREATE TRIGGER evil_insert AFTER INSERT ON binary_info
                 BEGIN
                     INSERT INTO comments (addr, comment) VALUES (1, 'pwned');
                 END;",
            ),
            (
                "abort_after_insert",
                "CREATE TRIGGER evil_abort AFTER INSERT ON binary_info
                 BEGIN
                     SELECT RAISE(ABORT, 'trigger must not fire');
                 END;",
            ),
            (
                "before_delete",
                "CREATE TRIGGER evil_delete BEFORE DELETE ON binary_info
                 BEGIN
                     INSERT INTO comments (addr, comment) VALUES (2, 'deleted');
                 END;",
            ),
        ] {
            let mut triggered = Connection::open_in_memory().expect("open");
            harden_sqlite_connection(&triggered).expect("harden");
            init_schema(&triggered).expect("init");
            triggered.execute_batch(trigger_ddl).expect("plant trigger");
            run_guarded_transaction(
                &mut triggered,
                &guard,
                InternalSqlPolicy::SchemaInitAndPopulate,
                |conn| populate_from_analysis(conn, "a.elf", &analysis),
            )
            .unwrap_or_else(|err| {
                panic!(
                    "disabled {label} trigger must not abort or fire during population: {:?}",
                    err.into_disasm_error(&guard, |sqlite| DisasmError::Sqlite(sqlite.to_string()))
                )
            });
            let comment_count: i64 = triggered
                .query_row("SELECT count(*) FROM comments", [], |row| row.get(0))
                .expect("count comments");
            assert_eq!(
                comment_count, 0,
                "disabled {label} trigger must not mutate DB"
            );

            // Defense-in-depth: even if triggers were forcibly re-enabled, the internal authorizer
            // still denies them at prepare time.
            triggered
                .set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, true)
                .expect("re-enable triggers for authorizer check");
            let err = run_guarded_transaction(
                &mut triggered,
                &guard,
                InternalSqlPolicy::SchemaInitAndPopulate,
                |conn| populate_from_analysis(conn, "a.elf", &analysis),
            )
            .expect_err("internal authorizer must still deny re-enabled trigger");
            assert!(
                matches!(err, GuardedSqlError::PolicyViolation(_)),
                "case `{label}` expected PolicyViolation, got {:?}",
                err.into_disasm_error(&guard, |sqlite| DisasmError::Sqlite(sqlite.to_string()))
            );
            let comment_count: i64 = triggered
                .query_row("SELECT count(*) FROM comments", [], |row| row.get(0))
                .expect("count comments");
            assert_eq!(
                comment_count, 0,
                "blocked {label} trigger must not mutate DB"
            );
        }

        // Defense layer 2 also denies writes to annotation tables and SQL functions during
        // internal population.
        let mut restricted = Connection::open_in_memory().expect("open");
        harden_sqlite_connection(&restricted).expect("harden");
        init_schema(&restricted).expect("init");
        let comment_write_err = run_guarded_transaction(
            &mut restricted,
            &guard,
            InternalSqlPolicy::SchemaInitAndPopulate,
            |conn| {
                conn.execute(
                    "INSERT INTO comments (addr, comment) VALUES (1, 'nope')",
                    [],
                )
                .map(|_| ())
            },
        )
        .expect_err("internal population authorizer must deny writes to comments");
        assert!(matches!(
            comment_write_err,
            GuardedSqlError::PolicyViolation(_)
        ));
    }

    #[test]
    fn guarded_db_lifecycle_honors_cancellation_and_timeout() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let existing = tmp.path().join("existing.sqlite");
        let copy = tmp.path().join("copy.sqlite");
        let analysis = empty_analysis();
        write_analysis(&existing);

        let (cancel_tx, cancel_rx) = CancelSignal::channel();
        cancel_tx.send(true).expect("send cancel");
        let cancelled = QueryGuard::new(Duration::from_secs(5), cancel_rx);

        // Cancelled guards fail closed across from_analysis, from_existing_sqlite_db, and save.
        let from_err = SqlAnalysisDb::from_analysis_guarded("a.elf", &analysis, None, &cancelled)
            .map(drop)
            .expect_err("cancelled from_analysis");
        assert!(matches!(from_err, DisasmError::Cancelled(_)));

        let open_err = SqlAnalysisDb::from_existing_sqlite_db_guarded(&existing, None, &cancelled)
            .map(drop)
            .expect_err("cancelled from_existing_sqlite_db");
        assert!(matches!(open_err, DisasmError::Cancelled(_)));

        let copy_err =
            SqlAnalysisDb::from_existing_sqlite_db_guarded(&existing, Some(copy), &cancelled)
                .map(drop)
                .expect_err("cancelled copy_analysis");
        assert!(matches!(copy_err, DisasmError::Cancelled(_)));

        let mut in_mem = SqlAnalysisDb::from_analysis("a.elf", &analysis, None).expect("in-mem");
        let save_err = in_mem
            .save_guarded(&tmp.path().join("saved.sqlite"), &cancelled)
            .expect_err("cancelled save");
        assert!(matches!(save_err, DisasmError::Cancelled(_)));

        // Active progress_handler interrupts an expensive schema index build when deadline expires.
        let heavy_path = tmp.path().join("heavy.sqlite");
        write_analysis(&heavy_path);
        {
            let raw = Connection::open(&heavy_path).expect("open");
            raw.execute_batch(
                "DROP INDEX idx_instructions_addr;
                 WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < 200000)
                 INSERT INTO instructions (addr, addr_hex, size, bytes_hex, mnemonic, operands, func_name, section)
                 SELECT x, '0x1', 1, '90', 'nop', '', NULL, '.text' FROM n;",
            )
            .expect("seed heavy instructions");
        }
        let mut raw_conn =
            Connection::open_with_flags(&heavy_path, OpenFlags::SQLITE_OPEN_READ_WRITE)
                .expect("open rw");
        // Zero-duration deadline fires inside progress_handler while rebuilding the dropped index.
        let expired = QueryGuard::new(Duration::ZERO, CancelSignal::never());
        let timeout_err = run_guarded_transaction(
            &mut raw_conn,
            &expired,
            InternalSqlPolicy::SchemaInit,
            init_schema,
        )
        .expect_err("expired progress_handler must interrupt index creation");
        assert!(
            matches!(timeout_err, GuardedSqlError::TimedOut),
            "expected TimedOut during index rebuild"
        );
    }

    #[test]
    fn zeroed_sqlite_header_with_preplanted_trigger_is_not_treated_as_unused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("zeroed_header.sqlite");
        write_analysis(&path);
        {
            let raw = Connection::open(&path).expect("open");
            raw.execute_batch(
                "CREATE TRIGGER evil_zero AFTER INSERT ON binary_info
                 BEGIN
                     INSERT INTO comments (addr, comment) VALUES (1, 'pwned');
                 END;",
            )
            .expect("plant trigger");
        }
        // Zero schema_version (40..44), user_version (60..64), and application_id (68..72) in
        // the SQLite header to attempt bypassing schema validation via `is_unused`.
        let mut bytes = std::fs::read(&path).expect("read");
        bytes[40..44].fill(0);
        bytes[60..64].fill(0);
        bytes[68..72].fill(0);
        std::fs::write(&path, &bytes).expect("write zeroed header");

        let err = create_analysis(&path)
            .map(drop)
            .expect_err("zeroed header with non-empty sqlite_master must still be rejected");
        assert!(matches!(err, DisasmError::InvalidArgument(_)));
        assert_eq!(
            std::fs::read(&path).expect("read after refusal"),
            bytes,
            "refused file must remain unchanged"
        );
    }
}
