//! The SQL policy: tokenizer, statement classification and the SQLite authorizer.

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use crate::{
    sql_store::schema::{
        canonical_analysis_table, is_core_analysis_table, is_schema_index_name, schema_index_spec,
    },
    types::{DisasmError, SqlAccessKind},
};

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
    LParen,
    RParen,
    Comma,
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

        if byte == b'(' {
            tokens.push(SqlToken::LParen);
            i += 1;
            continue;
        }

        if byte == b')' {
            tokens.push(SqlToken::RParen);
            i += 1;
            continue;
        }

        if byte == b',' {
            tokens.push(SqlToken::Comma);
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

/// Forbidden DDL keywords inside an analysis table's stored `CREATE TABLE` statement.
const FORBIDDEN_TABLE_DDL_KEYWORDS: &[&str] = &[
    "VIRTUAL",
    "GENERATED",
    "STORED",
    "AS",
    "FOREIGN",
    "REFERENCES",
    "CHECK",
    "COLLATE",
    "TEMP",
    "TEMPORARY",
    "TRIGGER",
    "VIEW",
];

/// Forbidden DDL keywords inside an analysis index's stored `CREATE INDEX` statement.
const FORBIDDEN_INDEX_DDL_KEYWORDS: &[&str] = &[
    "WHERE",
    "COLLATE",
    "VIRTUAL",
    "TEMP",
    "TEMPORARY",
    "TRIGGER",
    "VIEW",
];

/// Scope of an internal SQLite maintenance operation protected by [`authorize_internal_action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InternalSqlPolicy {
    /// Only schema completion (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`).
    SchemaInit,
    /// Schema completion plus `DELETE`/`INSERT` on the 7 core analysis tables.
    SchemaInitAndPopulate,
    /// `VACUUM INTO ?1` persisting an in-memory analysis DB to a new file.
    VacuumInto,
}

fn is_plain_create_table_tokens(tokens: &[SqlToken], expected_table: &str) -> bool {
    let Some(SqlToken::Word(first)) = tokens.first() else {
        return false;
    };
    let Some(SqlToken::Word(second)) = tokens.get(1) else {
        return false;
    };
    let Some(table_ident) = tokens.get(2).and_then(token_ident_str) else {
        return false;
    };
    if !first.eq_ignore_ascii_case("CREATE")
        || !second.eq_ignore_ascii_case("TABLE")
        || !table_ident.eq_ignore_ascii_case(expected_table)
        || !matches!(tokens.get(3), Some(SqlToken::LParen))
    {
        return false;
    }
    for tok in tokens {
        if matches!(tok, SqlToken::Semicolon) {
            return false;
        }
        if let SqlToken::Word(word) = tok {
            if FORBIDDEN_TABLE_DDL_KEYWORDS
                .iter()
                .any(|forbidden| forbidden.eq_ignore_ascii_case(word))
            {
                return false;
            }
        }
    }
    true
}

/// Validate that a `sqlite_master.sql` table definition is a plain `CREATE TABLE <expected_table>`
/// statement without virtual tables, generated columns, foreign keys, or `CHECK` constraints.
pub(super) fn is_plain_create_table_ddl(sql: &str, expected_table: &str) -> bool {
    let Ok(tokens) = tokenize_sql(sql) else {
        return false;
    };
    is_plain_create_table_tokens(&tokens, expected_table)
}

/// Validate that a `sqlite_master.sql` definition for `sqlite_sequence` is strictly a plain
/// `CREATE TABLE sqlite_sequence(name, seq)` declaration without constraints, defaults,
/// generated columns, virtual table clauses, or extra columns.
pub(super) fn is_plain_sqlite_sequence_ddl(sql: &str) -> bool {
    let Ok(tokens) = tokenize_sql(sql) else {
        return false;
    };
    if !is_plain_create_table_tokens(&tokens, "sqlite_sequence") {
        return false;
    }
    matches!(
        tokens.as_slice(),
        [
            SqlToken::Word(_),
            SqlToken::Word(_),
            SqlToken::Word(_) | SqlToken::Ident(_),
            SqlToken::LParen,
            col_name,
            SqlToken::Comma,
            col_seq,
            SqlToken::RParen,
        ] if token_ident_str(col_name).is_some_and(|col| col.eq_ignore_ascii_case("name"))
            && token_ident_str(col_seq).is_some_and(|col| col.eq_ignore_ascii_case("seq"))
    )
}

/// Validate that a `sqlite_master.sql` index definition is a plain non-partial `CREATE INDEX`
/// without `WHERE` predicates, collations, or expressions.
pub(super) fn is_plain_create_index_ddl(
    sql: &str,
    expected_index: &str,
    expected_table: &str,
    expected_col: Option<&str>,
) -> bool {
    let Ok(tokens) = tokenize_sql(sql) else {
        return false;
    };
    let Some(SqlToken::Word(first)) = tokens.first() else {
        return false;
    };
    if !first.eq_ignore_ascii_case("CREATE") {
        return false;
    }
    for tok in &tokens {
        if matches!(tok, SqlToken::Semicolon) {
            return false;
        }
        if let SqlToken::Word(word) = tok {
            if FORBIDDEN_INDEX_DDL_KEYWORDS
                .iter()
                .any(|forbidden| forbidden.eq_ignore_ascii_case(word))
            {
                return false;
            }
        }
    }

    let mut idx = 1usize;
    if expected_col.is_none()
        && matches!(tokens.get(idx), Some(SqlToken::Word(word)) if word.eq_ignore_ascii_case("UNIQUE"))
    {
        idx += 1;
    }
    let Some(SqlToken::Word(index_kw)) = tokens.get(idx) else {
        return false;
    };
    let Some(index_ident) = tokens.get(idx + 1).and_then(token_ident_str) else {
        return false;
    };
    let Some(SqlToken::Word(on_kw)) = tokens.get(idx + 2) else {
        return false;
    };
    let Some(table_ident) = tokens.get(idx + 3).and_then(token_ident_str) else {
        return false;
    };
    if !index_kw.eq_ignore_ascii_case("INDEX")
        || !index_ident.eq_ignore_ascii_case(expected_index)
        || !on_kw.eq_ignore_ascii_case("ON")
        || !table_ident.eq_ignore_ascii_case(expected_table)
    {
        return false;
    }

    if let Some(col) = expected_col {
        // Strict mode requires exact `CREATE INDEX <name> ON <table>(<col>)`.
        let Some(col_ident) = tokens.get(idx + 5).and_then(token_ident_str) else {
            return false;
        };
        tokens.len() == idx + 7
            && matches!(tokens.get(idx + 4), Some(SqlToken::LParen))
            && col_ident.eq_ignore_ascii_case(col)
            && matches!(tokens.get(idx + 6), Some(SqlToken::RParen))
    } else {
        true
    }
}

fn is_sqlite_schema_table(name: &str) -> bool {
    name.eq_ignore_ascii_case("sqlite_master") || name.eq_ignore_ascii_case("sqlite_schema")
}

fn is_sqlite_catalog_table(name: &str) -> bool {
    is_sqlite_schema_table(name) || name.eq_ignore_ascii_case("sqlite_sequence")
}

fn is_vacuum_db_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("vacuum_db")
        || name.strip_prefix("vacuum_").is_some_and(|hex_suffix| {
            hex_suffix.len() == 16 && hex_suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

pub(super) fn authorize_sqlite_action(
    ctx: AuthContext<'_>,
    allow_annotation_write: bool,
) -> Authorization {
    // On mutating annotation statements, strictly deny ANY action initiated from inside a trigger
    // or view (whether DML or read-only SELECT/CTE). On read-only SELECT queries, SQLite triggers
    // cannot fire and views are rejected on open, while user `WITH` CTEs legitimately populate
    // `ctx.accessor` with the CTE name.
    if allow_annotation_write && ctx.accessor.is_some() {
        return Authorization::Deny;
    }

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
            if !allow_annotation_write || !is_main_db {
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

pub(super) fn authorize_internal_action(
    ctx: AuthContext<'_>,
    policy: InternalSqlPolicy,
) -> Authorization {
    // Never allow any trigger or view to execute during internal schema init, population, or save.
    if ctx.accessor.is_some() {
        return Authorization::Deny;
    }

    match policy {
        InternalSqlPolicy::SchemaInit | InternalSqlPolicy::SchemaInitAndPopulate => {
            let is_main_db = ctx
                .database_name
                .is_none_or(|db| db.eq_ignore_ascii_case("main"));
            if !is_main_db {
                return Authorization::Deny;
            }
            let allow_core_dml = matches!(policy, InternalSqlPolicy::SchemaInitAndPopulate);
            match ctx.action {
                AuthAction::Transaction { .. } | AuthAction::Select => Authorization::Allow,
                AuthAction::CreateTable { table_name } => {
                    if canonical_analysis_table(table_name).is_some()
                        || table_name.eq_ignore_ascii_case("sqlite_sequence")
                    {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::CreateIndex {
                    index_name,
                    table_name,
                } => {
                    if schema_index_spec(index_name, table_name).is_some()
                        || (index_name.starts_with("sqlite_autoindex_")
                            && canonical_analysis_table(table_name).is_some())
                    {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::Reindex { index_name } => {
                    if is_schema_index_name(index_name) {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::Read { table_name, .. } => {
                    if is_sqlite_catalog_table(table_name)
                        || canonical_analysis_table(table_name).is_some()
                    {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::Insert { table_name } | AuthAction::Delete { table_name } => {
                    if is_sqlite_schema_table(table_name)
                        || (allow_core_dml && is_core_analysis_table(table_name))
                    {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::Update { table_name, .. } => {
                    if is_sqlite_schema_table(table_name) {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                // Neither init_schema nor populate_from_analysis calls SQL functions, so denying
                // AuthAction::Function also blocks functions hidden in CHECK/DEFAULT/expression indexes.
                _ => Authorization::Deny,
            }
        }
        InternalSqlPolicy::VacuumInto => {
            let is_vacuum_scope = ctx
                .database_name
                .is_none_or(|db| db.eq_ignore_ascii_case("main") || is_vacuum_db_name(db));
            if !is_vacuum_scope {
                return Authorization::Deny;
            }
            match ctx.action {
                AuthAction::Transaction { .. }
                | AuthAction::Select
                | AuthAction::Read { .. }
                | AuthAction::Attach { .. } => Authorization::Allow,
                AuthAction::Unknown { code, .. } if code == rusqlite::ffi::SQLITE_ATTACH => {
                    Authorization::Allow
                }
                AuthAction::Detach { database_name } => {
                    if is_vacuum_db_name(database_name) {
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
                AuthAction::CreateTable { table_name }
                | AuthAction::Insert { table_name }
                | AuthAction::Update { table_name, .. }
                | AuthAction::Delete { table_name } => {
                    if is_sqlite_catalog_table(table_name)
                        || canonical_analysis_table(table_name).is_some()
                    {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::CreateIndex {
                    index_name,
                    table_name,
                } => {
                    if schema_index_spec(index_name, table_name).is_some()
                        || (index_name.starts_with("sqlite_autoindex_")
                            && canonical_analysis_table(table_name).is_some())
                    {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                AuthAction::Reindex { index_name } => {
                    if is_schema_index_name(index_name) {
                        Authorization::Allow
                    } else {
                        Authorization::Deny
                    }
                }
                _ => Authorization::Deny,
            }
        }
    }
}
