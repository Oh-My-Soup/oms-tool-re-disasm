//! SQLite relational analysis store and multi-layered SQL safety policy validator
//! (`sections`, `symbols`, `functions`, `instructions`, `strings`, `xrefs`, `comments`,
//! `function_renames`) for `oms-tool-re-disasm` (RFC-0001 v5 §4.3, Phase 3).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use rusqlite::{
    Connection, ErrorCode,
    config::DbConfig,
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    params,
    types::ValueRef,
};

use crate::{
    native_analyzer::BinaryAnalysis,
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

/// SQLite functions forbidden inside the authorizer callback.
const DENIED_SQL_FUNCTIONS: &[&str] = &[
    "load_extension",
    "fts3_tokenizer",
    "writefile",
    "readfile",
    "edit",
];

/// Explicitly writable annotation tables in the shared SQL analysis interface.
pub const WRITABLE_ANNOTATION_TABLES: [&str; 2] = ["comments", "function_renames"];

/// Keywords strictly forbidden anywhere in user-supplied SQL queries.
const FORBIDDEN_SQL_KEYWORDS: &[&str] = &[
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "DROP",
    "ALTER",
    "CREATE",
    "VACUUM",
    "REINDEX",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "ANALYZE",
    "EXPLAIN",
    "LOAD_EXTENSION",
    "FTS3_TOKENIZER",
    "WRITEFILE",
    "READFILE",
    "EDIT",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    Ident(String),
    StringLit,
    Semicolon,
    Dot,
    Other,
}

fn contains_blocked_control_char(sql: &str) -> Option<String> {
    for ch in sql.chars() {
        let cp = ch as u32;
        if ch == '\0' {
            return Some("NUL byte (U+0000)".to_owned());
        }
        if ch == '\x1b' {
            return Some("raw ESC escape character (U+001B)".to_owned());
        }
        if (cp < 0x20 && !matches!(ch, '\t' | '\n' | '\r')) || cp == 0x7f {
            return Some(format!("control character U+{cp:04X}"));
        }
    }
    None
}

fn tokenize_sql(sql: &str) -> Result<Vec<SqlToken>, DisasmError> {
    if let Some(bad) = contains_blocked_control_char(sql) {
        return Err(DisasmError::SqlPolicyViolation(format!(
            "SQL contains forbidden {bad}"
        )));
    }

    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while let Some(&byte) = bytes.get(i) {
        if byte.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comment `-- ...`
        if byte == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while bytes.get(i).is_some_and(|&next| next != b'\n') {
                i += 1;
            }
            continue;
        }

        // Block comment `/* ... */`
        if byte == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut closed = false;
            while let Some(&[first, second]) = bytes.get(i..i + 2) {
                if first == b'*' && second == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(DisasmError::SqlPolicyViolation(
                    "unclosed SQL block comment `/*`".to_owned(),
                ));
            }
            continue;
        }

        // Single-quoted string literal `'...'`
        if byte == b'\'' {
            i += 1;
            let mut closed = false;
            while let Some(&next) = bytes.get(i) {
                if next == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(DisasmError::SqlPolicyViolation(
                    "unclosed single-quoted SQL string literal".to_owned(),
                ));
            }
            tokens.push(SqlToken::StringLit);
            continue;
        }

        // Double-quoted or backticked identifier `"..."` / `` `...` ``
        if byte == b'"' || byte == b'`' {
            let quote = byte;
            i += 1;
            let start = i;
            let mut ident = String::new();
            let mut closed = false;
            while let Some(&next) = bytes.get(i) {
                if next == quote {
                    ident.push_str(&lossy_span(bytes, start, i)?);
                    if bytes.get(i + 1) == Some(&quote) {
                        return Err(DisasmError::SqlPolicyViolation(
                            "escaped quote characters inside SQL identifiers are forbidden"
                                .to_owned(),
                        ));
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(DisasmError::SqlPolicyViolation(
                    "unclosed quoted SQL identifier".to_owned(),
                ));
            }
            tokens.push(SqlToken::Ident(ident));
            continue;
        }

        // Bracketed identifier `[...]`
        if byte == b'[' {
            i += 1;
            let start = i;
            while bytes.get(i).is_some_and(|&next| next != b']') {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(DisasmError::SqlPolicyViolation(
                    "unclosed bracketed SQL identifier `[`".to_owned(),
                ));
            }
            let ident = lossy_span(bytes, start, i)?;
            i += 1;
            tokens.push(SqlToken::Ident(ident));
            continue;
        }

        if byte == b';' {
            tokens.push(SqlToken::Semicolon);
            i += 1;
            continue;
        }

        if byte == b'.' {
            tokens.push(SqlToken::Dot);
            i += 1;
            continue;
        }

        if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = i;
            i += 1;
            while bytes
                .get(i)
                .is_some_and(|&next| next.is_ascii_alphanumeric() || next == b'_')
            {
                i += 1;
            }
            let word = lossy_span(bytes, start, i)?;
            tokens.push(SqlToken::Word(word));
            continue;
        }

        // Numeric literal or operator/punctuation
        if byte.is_ascii_digit() {
            i += 1;
            while bytes
                .get(i)
                .is_some_and(|&next| next.is_ascii_alphanumeric() || next == b'.' || next == b'_')
            {
                i += 1;
            }
            tokens.push(SqlToken::Other);
            continue;
        }

        tokens.push(SqlToken::Other);
        i += 1;
    }

    Ok(tokens)
}

fn lossy_span(bytes: &[u8], start: usize, end: usize) -> Result<String, DisasmError> {
    let span = bytes.get(start..end).ok_or_else(|| {
        DisasmError::SqlPolicyViolation("SQL token span is out of bounds".to_owned())
    })?;
    Ok(String::from_utf8_lossy(span).into_owned())
}

fn token_ident_str(tok: &SqlToken) -> Option<&str> {
    match tok {
        SqlToken::Word(w) | SqlToken::Ident(w) => Some(w.as_str()),
        _ => None,
    }
}

fn is_writable_annotation_table(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if WRITABLE_ANNOTATION_TABLES.contains(&lower.as_str()) {
        Some(lower)
    } else {
        None
    }
}

/// Validate a SQL query against the OMS disassembler SQL safety policy and classify its access level.
///
/// - Read-only `SELECT` / `WITH ... SELECT` queries return [`SqlAccessKind::ReadOnlySelect`].
/// - Single-table `INSERT` / `UPDATE` / `DELETE` targeting `comments` or `function_renames`
///   return [`SqlAccessKind::AnnotationWrite`].
/// - Multi-statement chains (`;`), `ATTACH DATABASE`, `DETACH`, `PRAGMA`, `DROP`, `ALTER`,
///   `CREATE`, `VACUUM`, `LOAD_EXTENSION`, `WRITEFILE`, `READFILE`, or mutations on core
///   analysis tables (`functions`, `sections`, `symbols`, `instructions`, `strings`, `xrefs`)
///   are rejected fail-closed with [`DisasmError::SqlPolicyViolation`].
pub fn classify_and_validate_sql(sql: &str) -> Result<SqlAccessKind, DisasmError> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(DisasmError::InvalidArgument(
            "sql query must not be empty".to_owned(),
        ));
    }

    let mut tokens = tokenize_sql(trimmed)?;
    // Allow at most one trailing semicolon at the very end of the query.
    if matches!(tokens.last(), Some(SqlToken::Semicolon)) {
        tokens.pop();
    }
    if tokens.is_empty() {
        return Err(DisasmError::InvalidArgument(
            "sql query contains no executable statement".to_owned(),
        ));
    }
    if tokens
        .iter()
        .any(|token| matches!(token, SqlToken::Semicolon))
    {
        return Err(DisasmError::SqlPolicyViolation(
            "multi-statement SQL queries (`;`) are forbidden".to_owned(),
        ));
    }

    // Check every word/identifier token against the forbidden DDL/admin/file-I/O denylist.
    for tok in &tokens {
        if let Some(word) = token_ident_str(tok) {
            let upper = word.to_ascii_uppercase();
            if FORBIDDEN_SQL_KEYWORDS.contains(&upper.as_str()) {
                return Err(DisasmError::SqlPolicyViolation(format!(
                    "forbidden SQL keyword or function `{upper}` is denied by disassembler security policy"
                )));
            }
        }
    }

    let Some(SqlToken::Word(first_raw)) = tokens.first() else {
        return Err(DisasmError::SqlPolicyViolation(
            "SQL query must begin with SELECT, WITH, INSERT, UPDATE, or DELETE".to_owned(),
        ));
    };
    let first = first_raw.to_ascii_uppercase();

    match first.as_str() {
        "SELECT" | "WITH" => {
            for tok in tokens.iter().skip(1) {
                if let SqlToken::Word(w) = tok {
                    let up = w.to_ascii_uppercase();
                    if matches!(up.as_str(), "INSERT" | "UPDATE" | "DELETE" | "REPLACE") {
                        return Err(DisasmError::SqlPolicyViolation(format!(
                            "mutating keyword `{up}` is forbidden inside SELECT/WITH query"
                        )));
                    }
                }
            }
            if first == "WITH"
                && !tokens.iter().any(
                    |token| matches!(token, SqlToken::Word(w) if w.eq_ignore_ascii_case("SELECT")),
                )
            {
                return Err(DisasmError::SqlPolicyViolation(
                    "WITH common table expression must terminate in a SELECT query".to_owned(),
                ));
            }
            Ok(SqlAccessKind::ReadOnlySelect)
        }

        "INSERT" => {
            // Accept `INSERT INTO <table> ...` or `INSERT OR IGNORE/REPLACE INTO <table> ...`
            let mut idx = 1usize;
            if matches!(tokens.get(idx), Some(SqlToken::Word(w)) if w.eq_ignore_ascii_case("OR")) {
                idx += 1;
                let Some(SqlToken::Word(conflict_clause)) = tokens.get(idx) else {
                    return Err(DisasmError::SqlPolicyViolation(
                        "malformed INSERT OR clause".to_owned(),
                    ));
                };
                if !matches!(
                    conflict_clause.to_ascii_uppercase().as_str(),
                    "REPLACE" | "IGNORE" | "ABORT" | "FAIL"
                ) {
                    return Err(DisasmError::SqlPolicyViolation(format!(
                        "unsupported INSERT OR `{conflict_clause}` clause"
                    )));
                }
                idx += 1;
            }
            if !matches!(tokens.get(idx), Some(SqlToken::Word(w)) if w.eq_ignore_ascii_case("INTO"))
            {
                return Err(DisasmError::SqlPolicyViolation(
                    "INSERT must be followed by INTO <annotation_table>".to_owned(),
                ));
            }
            idx += 1;
            let table = extract_unqualified_writable_table(&tokens, idx)?;
            reject_nested_dml(&tokens, idx + 1)?;
            Ok(SqlAccessKind::AnnotationWrite { table })
        }

        "UPDATE" => {
            let table = extract_unqualified_writable_table(&tokens, 1)?;
            if !matches!(tokens.get(2), Some(SqlToken::Word(w)) if w.eq_ignore_ascii_case("SET")) {
                return Err(DisasmError::SqlPolicyViolation(
                    "UPDATE <annotation_table> must be followed by SET".to_owned(),
                ));
            }
            reject_nested_dml(&tokens, 3)?;
            Ok(SqlAccessKind::AnnotationWrite { table })
        }

        "DELETE" => {
            if !matches!(tokens.get(1), Some(SqlToken::Word(w)) if w.eq_ignore_ascii_case("FROM")) {
                return Err(DisasmError::SqlPolicyViolation(
                    "DELETE must be followed by FROM <annotation_table>".to_owned(),
                ));
            }
            let table = extract_unqualified_writable_table(&tokens, 2)?;
            reject_nested_dml(&tokens, 3)?;
            Ok(SqlAccessKind::AnnotationWrite { table })
        }

        other => Err(DisasmError::SqlPolicyViolation(format!(
            "SQL statement `{other}` is denied; only SELECT and INSERT/UPDATE/DELETE on `comments` or `function_renames` are permitted"
        ))),
    }
}

fn extract_unqualified_writable_table(
    tokens: &[SqlToken],
    idx: usize,
) -> Result<String, DisasmError> {
    let Some(raw_name) = tokens.get(idx).and_then(token_ident_str) else {
        return Err(DisasmError::SqlPolicyViolation(
            "missing target table identifier in mutating SQL statement".to_owned(),
        ));
    };
    if matches!(tokens.get(idx + 1), Some(SqlToken::Dot)) {
        return Err(DisasmError::SqlPolicyViolation(
            "schema-qualified table names (`db.table`) are forbidden in mutating SQL statements"
                .to_owned(),
        ));
    }
    is_writable_annotation_table(raw_name).ok_or_else(|| {
        DisasmError::SqlPolicyViolation(format!(
            "table `{raw_name}` is read-only; mutations are strictly restricted to `comments` and `function_renames`"
        ))
    })
}

fn reject_nested_dml(tokens: &[SqlToken], start: usize) -> Result<(), DisasmError> {
    for tok in tokens.get(start..).unwrap_or(&[]) {
        if let SqlToken::Word(w) = tok {
            let up = w.to_ascii_uppercase();
            if matches!(up.as_str(), "INSERT" | "UPDATE" | "DELETE" | "REPLACE") {
                return Err(DisasmError::SqlPolicyViolation(format!(
                    "nested mutating keyword `{up}` is forbidden"
                )));
            }
        }
    }
    Ok(())
}

// ============================================================================
// Per-Target SQLite Analysis Database
// ============================================================================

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
            Some(path) => Connection::open(path)?,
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
        if target_path != existing_path {
            std::fs::copy(existing_path, &target_path).map_err(|error| {
                DisasmError::Sqlite(format!("failed copying existing SQLite DB: {error}"))
            })?;
        }
        let conn = Connection::open(&target_path)?;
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
        let deadline = Instant::now() + timeout;
        self.conn.progress_handler(
            4_096,
            Some(move || {
                if Instant::now() >= deadline {
                    timed_out_flag.store(true, Ordering::SeqCst);
                    true
                } else {
                    false
                }
            }),
        );

        self.conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            authorize_sqlite_action(ctx, allow_annotation_write)
        }));

        let exec_res: Result<DisassemblerQueryResult, rusqlite::Error> = match access {
            SqlAccessKind::ReadOnlySelect => run_readonly_select_raw(&self.conn, sql, row_cap),
            SqlAccessKind::AnnotationWrite { .. } => {
                let mut stmt = match self.conn.prepare(sql) {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        self.conn
                            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
                        self.conn.progress_handler(0, None::<fn() -> bool>);
                        return Err(map_sqlite_exec_error(&error, &timed_out, timeout));
                    }
                };
                stmt.execute([]).map(|affected| DisassemblerQueryResult {
                    columns: vec!["rows_affected".to_owned()],
                    rows: vec![BTreeMap::from([(
                        "rows_affected".to_owned(),
                        serde_json::json!(affected),
                    )])],
                    truncated: Some(false),
                    rows_affected: Some(affected),
                })
            }
        };

        // Always remove hooks before running internal PRAGMAs or returning!
        self.conn
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        self.conn.progress_handler(0, None::<fn() -> bool>);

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
            Err(error) => Err(map_sqlite_exec_error(&error, &timed_out, timeout)),
        }
    }

    /// Persist/flush the database to `dest_path` (or its configured `output_db_path`).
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
        if fallback_dest.exists() {
            std::fs::remove_file(fallback_dest).map_err(|error| {
                DisasmError::Sqlite(format!("failed to replace existing output_db: {error}"))
            })?;
        }
        let dest_str = fallback_dest.to_str().ok_or_else(|| {
            DisasmError::InvalidArgument("output_db path must be valid UTF-8".to_owned())
        })?;
        self.conn.execute("VACUUM INTO ?1", params![dest_str])?;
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
        let access = classify_and_validate_sql(sql)?;
        if !matches!(access, SqlAccessKind::ReadOnlySelect) {
            return Err(DisasmError::SqlPolicyViolation(
                "expected read-only SELECT query".to_owned(),
            ));
        }
        self.execute_validated_sql_with_timeout(sql, &access, DEFAULT_MAX_QUERY_ROWS, timeout)
    }
}

fn authorize_sqlite_action(ctx: AuthContext<'_>, allow_annotation_write: bool) -> Authorization {
    let is_main_db = ctx
        .database_name
        .is_none_or(|db| db.eq_ignore_ascii_case("main"));

    match ctx.action {
        AuthAction::Select | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Read { .. } => {
            if is_main_db {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        AuthAction::Function { function_name } => {
            if DENIED_SQL_FUNCTIONS
                .iter()
                .any(|denied| denied.eq_ignore_ascii_case(function_name))
            {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }
        AuthAction::Insert { table_name }
        | AuthAction::Update { table_name, .. }
        | AuthAction::Delete { table_name } => {
            // Strictly deny writes unless this is an explicit top-level AnnotationWrite
            // (ctx.accessor.is_none() blocks all pre-planted SQLite triggers!) targeting
            // an explicitly writable annotation table in `main`.
            if !allow_annotation_write || ctx.accessor.is_some() || !is_main_db {
                return Authorization::Deny;
            }
            if WRITABLE_ANNOTATION_TABLES
                .iter()
                .any(|table| table.eq_ignore_ascii_case(table_name))
            {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        _ => Authorization::Deny,
    }
}

fn map_sqlite_exec_error(
    err: &rusqlite::Error,
    timed_out: &AtomicBool,
    timeout: Duration,
) -> DisasmError {
    if timed_out.load(Ordering::SeqCst) {
        return DisasmError::Sqlite(format!(
            "SQL query timed out after {}ms",
            timeout.as_millis()
        ));
    }
    if let rusqlite::Error::SqliteFailure(failure, _) = err {
        if failure.code == ErrorCode::AuthorizationForStatementDenied {
            return DisasmError::SqlPolicyViolation(format!(
                "SQLite authorizer denied statement or trigger execution: {err}"
            ));
        }
    }
    DisasmError::Sqlite(err.to_string())
}

fn harden_sqlite_connection(conn: &Connection) -> Result<(), DisasmError> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, SQLITE_MAX_LENGTH_BYTES);
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, SQLITE_MAX_SQL_LENGTH_BYTES);
    conn.set_limit(
        Limit::SQLITE_LIMIT_COMPOUND_SELECT,
        SQLITE_MAX_COMPOUND_SELECT,
    );
    conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, SQLITE_MAX_EXPR_DEPTH);
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0);
    conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;")?;
    Ok(())
}

fn init_schema(conn: &Connection) -> Result<(), DisasmError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS binary_info (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sections (
            id       INTEGER PRIMARY KEY,
            name     TEXT NOT NULL,
            addr     INTEGER NOT NULL,
            addr_hex TEXT NOT NULL,
            offset   INTEGER NOT NULL,
            size     INTEGER NOT NULL,
            flags    TEXT NOT NULL,
            kind     TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS symbols (
            id       INTEGER PRIMARY KEY,
            name     TEXT NOT NULL,
            addr     INTEGER NOT NULL,
            addr_hex TEXT NOT NULL,
            size     INTEGER NOT NULL,
            bind     TEXT NOT NULL,
            kind     TEXT NOT NULL,
            section  TEXT NOT NULL,
            source   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS functions (
            id       INTEGER PRIMARY KEY,
            name     TEXT NOT NULL,
            addr     INTEGER NOT NULL,
            addr_hex TEXT NOT NULL,
            size     INTEGER NOT NULL,
            section  TEXT NOT NULL,
            source   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS instructions (
            id        INTEGER PRIMARY KEY,
            addr      INTEGER NOT NULL,
            addr_hex  TEXT NOT NULL,
            size      INTEGER NOT NULL,
            bytes_hex TEXT NOT NULL,
            mnemonic  TEXT NOT NULL,
            operands  TEXT NOT NULL,
            func_name TEXT,
            section   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS strings (
            id       INTEGER PRIMARY KEY,
            addr     INTEGER NOT NULL,
            addr_hex TEXT NOT NULL,
            length   INTEGER NOT NULL,
            encoding TEXT NOT NULL,
            value    TEXT NOT NULL,
            section  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS xrefs (
            id            INTEGER PRIMARY KEY,
            from_addr     INTEGER NOT NULL,
            from_addr_hex TEXT NOT NULL,
            to_addr       INTEGER NOT NULL,
            to_addr_hex   TEXT NOT NULL,
            kind          TEXT NOT NULL,
            from_func     TEXT,
            to_func       TEXT
        );

        CREATE TABLE IF NOT EXISTS comments (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            addr       INTEGER NOT NULL,
            comment    TEXT NOT NULL,
            author     TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS function_renames (
            addr       INTEGER PRIMARY KEY,
            new_name   TEXT NOT NULL,
            author     TEXT NOT NULL DEFAULT '',
            updated_at INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_functions_addr ON functions(addr);
        CREATE INDEX IF NOT EXISTS idx_functions_name ON functions(name);
        CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
        CREATE INDEX IF NOT EXISTS idx_instructions_addr ON instructions(addr);
        CREATE INDEX IF NOT EXISTS idx_instructions_func ON instructions(func_name);
        CREATE INDEX IF NOT EXISTS idx_xrefs_from ON xrefs(from_addr);
        CREATE INDEX IF NOT EXISTS idx_xrefs_to ON xrefs(to_addr);
        CREATE INDEX IF NOT EXISTS idx_comments_addr ON comments(addr);
        ",
    )?;
    Ok(())
}

fn u64_to_sql_i64(val: u64) -> i64 {
    val.cast_signed()
}

fn populate_from_analysis(
    conn: &Connection,
    input_path_display: &str,
    analysis: &BinaryAnalysis,
) -> Result<(), DisasmError> {
    let tx = conn.unchecked_transaction()?;

    tx.execute("DELETE FROM binary_info", [])?;
    tx.execute("DELETE FROM sections", [])?;
    tx.execute("DELETE FROM symbols", [])?;
    tx.execute("DELETE FROM functions", [])?;
    tx.execute("DELETE FROM instructions", [])?;
    tx.execute("DELETE FROM strings", [])?;
    tx.execute("DELETE FROM xrefs", [])?;

    let info_pairs = [
        ("format", analysis.format.as_str().to_owned()),
        ("arch", analysis.arch.clone()),
        ("bits", analysis.bits.to_string()),
        ("endian", analysis.endian.as_str().to_owned()),
        ("entry_addr", format!("0x{:x}", analysis.entry_addr)),
        ("image_base", format!("0x{:x}", analysis.image_base)),
        ("input_path", input_path_display.to_owned()),
    ];
    for (key, value) in info_pairs {
        tx.execute(
            "INSERT INTO binary_info (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    }

    {
        let mut stmt = tx.prepare(
            "INSERT INTO sections (name, addr, addr_hex, offset, size, flags, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for section in &analysis.sections {
            stmt.execute(params![
                section.name,
                u64_to_sql_i64(section.addr),
                format!("0x{:x}", section.addr),
                u64_to_sql_i64(section.offset),
                u64_to_sql_i64(section.size),
                section.flags,
                section.kind,
            ])?;
        }
    }

    {
        let mut stmt = tx.prepare(
            "INSERT INTO symbols (name, addr, addr_hex, size, bind, kind, section, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for sym in &analysis.symbols {
            stmt.execute(params![
                sym.name,
                u64_to_sql_i64(sym.addr),
                format!("0x{:x}", sym.addr),
                u64_to_sql_i64(sym.size),
                sym.bind,
                sym.kind,
                sym.section,
                sym.source,
            ])?;
        }
    }

    {
        let mut stmt = tx.prepare(
            "INSERT INTO functions (name, addr, addr_hex, size, section, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for function in &analysis.functions {
            stmt.execute(params![
                function.name,
                u64_to_sql_i64(function.addr),
                format!("0x{:x}", function.addr),
                u64_to_sql_i64(function.size),
                function.section,
                function.source,
            ])?;
        }
    }

    {
        let mut stmt = tx.prepare(
            "INSERT INTO instructions (addr, addr_hex, size, bytes_hex, mnemonic, operands, func_name, section)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for insn in &analysis.instructions {
            let size = i64::try_from(insn.size).map_err(|error| {
                DisasmError::Sqlite(format!("instruction size out of range: {error}"))
            })?;
            stmt.execute(params![
                u64_to_sql_i64(insn.addr),
                format!("0x{:x}", insn.addr),
                size,
                insn.bytes_hex,
                insn.mnemonic,
                insn.operands,
                insn.func_name,
                insn.section,
            ])?;
        }
    }

    {
        let mut stmt = tx.prepare(
            "INSERT INTO strings (addr, addr_hex, length, encoding, value, section)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for st in &analysis.strings {
            let length = i64::try_from(st.length).map_err(|error| {
                DisasmError::Sqlite(format!("string length out of range: {error}"))
            })?;
            stmt.execute(params![
                u64_to_sql_i64(st.addr),
                format!("0x{:x}", st.addr),
                length,
                st.encoding,
                st.value,
                st.section,
            ])?;
        }
    }

    {
        let mut stmt = tx.prepare(
            "INSERT INTO xrefs (from_addr, from_addr_hex, to_addr, to_addr_hex, kind, from_func, to_func)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for xr in &analysis.xrefs {
            stmt.execute(params![
                u64_to_sql_i64(xr.from_addr),
                format!("0x{:x}", xr.from_addr),
                u64_to_sql_i64(xr.to_addr),
                format!("0x{:x}", xr.to_addr),
                xr.kind,
                xr.from_func,
                xr.to_func,
            ])?;
        }
    }

    tx.commit()?;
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

    let columns: Vec<String> = stmt.column_names().into_iter().map(str::to_owned).collect();
    let col_count = columns.len();
    let mut raw_rows = stmt.query([])?;
    let mut rows = Vec::new();
    let mut truncated = false;

    while let Some(row) = raw_rows.next()? {
        if rows.len() >= max_rows {
            truncated = true;
            break;
        }
        let mut map = BTreeMap::new();
        for (idx, col_name) in columns.iter().enumerate().take(col_count) {
            let val_ref = row.get_ref(idx)?;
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
