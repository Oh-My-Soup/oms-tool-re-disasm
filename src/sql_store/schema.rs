//! Tables of the analysis database, schema validation, and population.

use std::collections::BTreeSet;

use rusqlite::{Connection, params};

use crate::{
    native_analyzer::BinaryAnalysis,
    sql_store::policy::{
        is_plain_create_index_ddl, is_plain_create_table_ddl, is_plain_sqlite_sequence_ddl,
    },
};

/// Maximum `sqlite_master` entries scanned when validating an analysis database schema.
const MAX_SCHEMA_OBJECTS: usize = 64;

/// SQLite internal sequence table created automatically for `AUTOINCREMENT` columns.
const SQLITE_SEQUENCE_TABLE: &str = "sqlite_sequence";

const TABLES_ARE_MISSING: &str = "its tables are missing";
const UNSAFE_SCHEMA_REASON: &str = "it contains unexpected or unsafe schema objects";

/// How strictly an existing SQLite database's `sqlite_master` schema is validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SchemaMode {
    /// Target database being replaced or freshly persisted (`from_analysis`, `copy_analysis`
    /// destination, or `save`). Rejects triggers, views, virtual tables, generated columns,
    /// foreign keys, `CHECK` constraints, expression indexes, and any unexpected table/index/column.
    StrictOutput,
    /// Existing analysis database opened for reading/annotation (`from_existing_sqlite_db`).
    /// Rejects views, virtual tables, generated columns, foreign keys, `CHECK` constraints,
    /// expression indexes, and unexpected tables. Pre-planted triggers remain blocked fail-closed
    /// at prepare time by the SQLite authorizer on every query and schema step.
    ExistingAnalysis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SchemaVerdict {
    Accepted,
    Rejected(&'static str),
}

/// Core read-only analysis tables required in every OMS analysis database.
const CORE_ANALYSIS_TABLES: [&str; 7] = [
    "binary_info",
    "sections",
    "symbols",
    "functions",
    "instructions",
    "strings",
    "xrefs",
];

/// All tables belonging to the OMS analysis database schema (7 core + 2 annotation tables).
const ALL_ANALYSIS_TABLES: [&str; 9] = [
    "binary_info",
    "sections",
    "symbols",
    "functions",
    "instructions",
    "strings",
    "xrefs",
    "comments",
    "function_renames",
];

/// Named indexes belonging to the OMS analysis database schema: `(index_name, table_name, column)`.
const SCHEMA_INDEXES: [(&str, &str, &str); 8] = [
    ("idx_functions_addr", "functions", "addr"),
    ("idx_functions_name", "functions", "name"),
    ("idx_symbols_name", "symbols", "name"),
    ("idx_instructions_addr", "instructions", "addr"),
    ("idx_instructions_func", "instructions", "func_name"),
    ("idx_xrefs_from", "xrefs", "from_addr"),
    ("idx_xrefs_to", "xrefs", "to_addr"),
    ("idx_comments_addr", "comments", "addr"),
];

pub(super) fn canonical_analysis_table(name: &str) -> Option<&'static str> {
    ALL_ANALYSIS_TABLES
        .iter()
        .copied()
        .find(|table| table.eq_ignore_ascii_case(name))
}

pub(super) fn is_core_analysis_table(name: &str) -> bool {
    CORE_ANALYSIS_TABLES
        .iter()
        .any(|table| table.eq_ignore_ascii_case(name))
}

pub(super) fn schema_index_spec(
    index_name: &str,
    table_name: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    SCHEMA_INDEXES.iter().copied().find(|(idx, tbl, _)| {
        idx.eq_ignore_ascii_case(index_name) && tbl.eq_ignore_ascii_case(table_name)
    })
}

pub(super) fn is_schema_index_name(index_name: &str) -> bool {
    SCHEMA_INDEXES
        .iter()
        .any(|(idx, _, _)| idx.eq_ignore_ascii_case(index_name))
}

fn expected_table_columns(table_name: &str) -> Option<&'static [&'static str]> {
    match table_name {
        "binary_info" => Some(&["key", "value"]),
        "sections" => Some(&[
            "id", "name", "addr", "addr_hex", "offset", "size", "flags", "kind",
        ]),
        "symbols" => Some(&[
            "id", "name", "addr", "addr_hex", "size", "bind", "kind", "section", "source",
        ]),
        "functions" => Some(&[
            "id", "name", "addr", "addr_hex", "size", "section", "source",
        ]),
        "instructions" => Some(&[
            "id",
            "addr",
            "addr_hex",
            "size",
            "bytes_hex",
            "mnemonic",
            "operands",
            "func_name",
            "section",
        ]),
        "strings" => Some(&[
            "id", "addr", "addr_hex", "length", "encoding", "value", "section",
        ]),
        "xrefs" => Some(&[
            "id",
            "from_addr",
            "from_addr_hex",
            "to_addr",
            "to_addr_hex",
            "kind",
            "from_func",
            "to_func",
        ]),
        "comments" => Some(&["id", "addr", "comment", "author", "updated_at"]),
        "function_renames" => Some(&["addr", "new_name", "author", "updated_at"]),
        _ => None,
    }
}

/// Add the tables and indexes that are missing. If none is, this only reads.
pub(super) fn init_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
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
    )
}

fn u64_to_sql_i64(val: u64) -> i64 {
    val.cast_signed()
}

pub(super) fn populate_from_analysis(
    conn: &Connection,
    input_path_display: &str,
    analysis: &BinaryAnalysis,
) -> Result<(), rusqlite::Error> {
    conn.execute("DELETE FROM binary_info", [])?;
    conn.execute("DELETE FROM sections", [])?;
    conn.execute("DELETE FROM symbols", [])?;
    conn.execute("DELETE FROM functions", [])?;
    conn.execute("DELETE FROM instructions", [])?;
    conn.execute("DELETE FROM strings", [])?;
    conn.execute("DELETE FROM xrefs", [])?;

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
        conn.execute(
            "INSERT INTO binary_info (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    }

    {
        let mut stmt = conn.prepare(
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
        let mut stmt = conn.prepare(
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
        let mut stmt = conn.prepare(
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
        let mut stmt = conn.prepare(
            "INSERT INTO instructions (addr, addr_hex, size, bytes_hex, mnemonic, operands, func_name, section)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for insn in &analysis.instructions {
            let size = i64::try_from(insn.size)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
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
        let mut stmt = conn.prepare(
            "INSERT INTO strings (addr, addr_hex, length, encoding, value, section)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for st in &analysis.strings {
            let length = i64::try_from(st.length)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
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
        let mut stmt = conn.prepare(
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

    Ok(())
}

pub(super) fn classify_database(
    conn: &Connection,
    may_be_unused: bool,
    mode: SchemaMode,
) -> Result<SchemaVerdict, rusqlite::Error> {
    if may_be_unused && is_unused(conn)? {
        return Ok(SchemaVerdict::Accepted);
    }
    validate_schema(conn, mode, true)
}

pub(super) fn validate_schema(
    conn: &Connection,
    mode: SchemaMode,
    inspect_pragmas: bool,
) -> Result<SchemaVerdict, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")?;
    let mut rows = stmt.query([])?;

    let mut row_count: usize = 0;
    let mut core_tables_found = BTreeSet::new();
    let mut present_tables: Vec<&'static str> = Vec::new();
    let mut explicit_indexes: Vec<(String, String)> = Vec::new();
    let mut unsafe_reason: Option<&'static str> = None;

    while let Some(row) = rows.next()? {
        row_count = row_count.saturating_add(1);
        if row_count > MAX_SCHEMA_OBJECTS {
            return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
        }

        let obj_type: String = row.get(0)?;
        let name: String = row.get(1)?;
        let tbl_name: String = row.get(2)?;
        let sql: Option<String> = row.get(3)?;

        match obj_type.as_str() {
            "table" => {
                let is_sqlite_sequence = name.eq_ignore_ascii_case(SQLITE_SEQUENCE_TABLE);
                let canonical = if is_sqlite_sequence {
                    SQLITE_SEQUENCE_TABLE
                } else if let Some(canonical) = canonical_analysis_table(&name) {
                    canonical
                } else {
                    unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
                    continue;
                };
                if !tbl_name.eq_ignore_ascii_case(canonical) {
                    return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
                }
                let Some(ddl) = sql.as_deref() else {
                    return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
                };
                let valid_ddl = if is_sqlite_sequence {
                    is_plain_sqlite_sequence_ddl(ddl)
                } else {
                    is_plain_create_table_ddl(ddl, canonical)
                };
                if !valid_ddl {
                    return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
                }
                if present_tables.contains(&canonical) {
                    return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
                }
                present_tables.push(canonical);
                if is_core_analysis_table(canonical) {
                    core_tables_found.insert(canonical);
                }
            }
            "index" => {
                let Some(ddl) = sql.as_deref() else {
                    if !name.starts_with("sqlite_autoindex_")
                        || canonical_analysis_table(&tbl_name).is_none()
                    {
                        unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
                    }
                    continue;
                };
                let expected_col = if matches!(mode, SchemaMode::StrictOutput) {
                    let Some((_, _, col)) = schema_index_spec(&name, &tbl_name) else {
                        unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
                        continue;
                    };
                    Some(col)
                } else {
                    if canonical_analysis_table(&tbl_name).is_none() {
                        unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
                        continue;
                    }
                    None
                };
                if !is_plain_create_index_ddl(ddl, &name, &tbl_name, expected_col) {
                    unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
                    continue;
                }
                explicit_indexes.push((name, tbl_name));
            }
            "trigger" => {
                if matches!(mode, SchemaMode::StrictOutput) {
                    unsafe_reason = Some("it contains triggers");
                }
            }
            "view" => {
                unsafe_reason = Some("it contains views");
            }
            _ => {
                unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
            }
        }
    }
    drop(rows);
    drop(stmt);

    if core_tables_found.len() != CORE_ANALYSIS_TABLES.len() {
        return Ok(SchemaVerdict::Rejected(TABLES_ARE_MISSING));
    }
    if let Some(reason) = unsafe_reason {
        return Ok(SchemaVerdict::Rejected(reason));
    }

    if inspect_pragmas {
        for table_name in &present_tables {
            let verdict = validate_table_pragmas(conn, table_name, mode)?;
            if !matches!(verdict, SchemaVerdict::Accepted) {
                return Ok(verdict);
            }
        }
        for (index_name, tbl_name) in &explicit_indexes {
            let verdict = validate_index_pragmas(conn, index_name, tbl_name, mode)?;
            if !matches!(verdict, SchemaVerdict::Accepted) {
                return Ok(verdict);
            }
        }
    }

    Ok(SchemaVerdict::Accepted)
}

fn is_safe_column_default(default: &str) -> bool {
    let trimmed = default.trim();
    if trimmed.eq_ignore_ascii_case("NULL") || trimmed.parse::<i64>().is_ok() {
        return true;
    }
    // Plain single-quoted string literal (e.g. `''`), with no control characters.
    let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    else {
        return false;
    };
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if (ch as u32) < 0x20 && !matches!(ch, '\t' | '\n' | '\r') {
            return false;
        }
        if ch == '\'' && chars.next() != Some('\'') {
            return false;
        }
    }
    true
}

fn validate_table_pragmas(
    conn: &Connection,
    table_name: &'static str,
    mode: SchemaMode,
) -> Result<SchemaVerdict, rusqlite::Error> {
    let fk_count: i64 = conn.query_row(
        "SELECT count(*) FROM pragma_foreign_key_list(?1)",
        params![table_name],
        |row| row.get(0),
    )?;
    if fk_count > 0 {
        return Ok(SchemaVerdict::Rejected(
            "it contains foreign key constraints",
        ));
    }

    let mut stmt = conn.prepare("SELECT name, dflt_value, hidden FROM pragma_table_xinfo(?1)")?;
    let mut rows = stmt.query(params![table_name])?;
    let mut actual_columns_in_order = Vec::new();
    let mut actual_columns = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let col_name: String = row.get(0)?;
        let dflt_value: Option<String> = row.get(1)?;
        let hidden: i64 = row.get(2)?;
        if hidden != 0 {
            return Ok(SchemaVerdict::Rejected(
                "it contains generated or hidden columns",
            ));
        }
        if let Some(default) = dflt_value.as_deref() {
            if table_name == SQLITE_SEQUENCE_TABLE || !is_safe_column_default(default) {
                return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
            }
        }
        let lower = col_name.to_ascii_lowercase();
        if table_name == SQLITE_SEQUENCE_TABLE {
            actual_columns_in_order.push(lower);
            if actual_columns_in_order.len() > 2 {
                return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
            }
        } else {
            actual_columns.insert(lower);
        }
    }

    if table_name == SQLITE_SEQUENCE_TABLE {
        if actual_columns_in_order.as_slice() != ["name", "seq"] {
            return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
        }
    } else if matches!(mode, SchemaMode::StrictOutput) {
        let Some(expected) = expected_table_columns(table_name) else {
            return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
        };
        let expected_set: BTreeSet<String> = expected.iter().map(|col| (*col).to_owned()).collect();
        if actual_columns != expected_set {
            return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
        }
    }

    Ok(SchemaVerdict::Accepted)
}

fn validate_index_pragmas(
    conn: &Connection,
    index_name: &str,
    tbl_name: &str,
    mode: SchemaMode,
) -> Result<SchemaVerdict, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT cid, name FROM pragma_index_info(?1)")?;
    let mut rows = stmt.query(params![index_name])?;
    let mut cols: Vec<(i64, Option<String>)> = Vec::new();
    while let Some(row) = rows.next()? {
        let cid: i64 = row.get(0)?;
        let col_name: Option<String> = row.get(1)?;
        // SQLite reports cid == -2 for expression indexes and cid == -1 for rowid.
        if cid < 0 {
            return Ok(SchemaVerdict::Rejected("it contains expression indexes"));
        }
        cols.push((cid, col_name));
    }

    if cols.is_empty() {
        return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
    }

    if matches!(mode, SchemaMode::StrictOutput) {
        let Some((_, _, expected_col)) = schema_index_spec(index_name, tbl_name) else {
            return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
        };
        let matches_expected = matches!(
            cols.as_slice(),
            [(_, Some(col))] if col.eq_ignore_ascii_case(expected_col)
        );
        if !matches_expected {
            return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
        }
    }

    Ok(SchemaVerdict::Accepted)
}

/// Whether nothing was ever stored in the database, as in a new file.
fn is_unused(conn: &Connection) -> Result<bool, rusqlite::Error> {
    for pragma in ["schema_version", "user_version", "application_id"] {
        let value: i64 = conn.pragma_query_value(None, pragma, |row| row.get(0))?;
        if value != 0 {
            return Ok(false);
        }
    }
    // Also verify sqlite_master is empty so a crafted file with a zeroed header cannot bypass
    // schema validation.
    let entries: i64 =
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))?;
    Ok(entries == 0)
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, config::DbConfig};

    use super::*;

    fn open_with_tampered_sqlite_sequence(path: &std::path::Path, tamper_sql: &str) -> Connection {
        {
            let setup = Connection::open(path).expect("open setup connection");
            init_schema(&setup).expect("init baseline schema");
            setup
                .execute_batch(&format!(
                    "PRAGMA writable_schema = ON;
                     {tamper_sql}
                     PRAGMA writable_schema = OFF;"
                ))
                .expect("apply writable_schema tamper");
        }
        let conn = Connection::open(path).expect("reopen tampered db");
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
            .expect("set defensive");
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
            .expect("disable trusted schema");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys");
        conn
    }

    #[test]
    fn sqlite_sequence_pragmas_reject_tampered_definitions_without_ddl_precheck() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Control (CS-53): SQLite's own unmodified `sqlite_sequence` passes pragma validation
        // in both schema modes.
        let clean_path = tmp.path().join("clean_seq.sqlite");
        let clean = open_with_tampered_sqlite_sequence(&clean_path, "");
        for mode in [SchemaMode::StrictOutput, SchemaMode::ExistingAnalysis] {
            assert_eq!(
                validate_table_pragmas(&clean, SQLITE_SEQUENCE_TABLE, mode)
                    .expect("clean pragma validation"),
                SchemaVerdict::Accepted,
                "clean sqlite_sequence must pass pragma validation in {mode:?}"
            );
        }

        let cases = [
            (
                "foreign_key_restrict",
                "UPDATE sqlite_master
                 SET sql = 'CREATE TABLE sqlite_sequence(name, seq REFERENCES functions(id) ON DELETE RESTRICT)'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
                SchemaVerdict::Rejected("it contains foreign key constraints"),
            ),
            (
                "foreign_key_cascade",
                "UPDATE sqlite_master
                 SET sql = 'CREATE TABLE sqlite_sequence(name, seq, FOREIGN KEY(seq) REFERENCES functions(id) ON DELETE CASCADE)'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
                SchemaVerdict::Rejected("it contains foreign key constraints"),
            ),
            (
                "generated_column",
                "UPDATE sqlite_master
                 SET sql = 'CREATE TABLE sqlite_sequence(name, seq, evil GENERATED ALWAYS AS (printf(''%.*c'', 100, ''a'')) VIRTUAL)'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
                SchemaVerdict::Rejected("it contains generated or hidden columns"),
            ),
            (
                "expression_default",
                "UPDATE sqlite_master
                 SET sql = 'CREATE TABLE sqlite_sequence(name, seq DEFAULT (printf(''%.*c'', 100, ''a'')))'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
                SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
            ),
            (
                "literal_default",
                "UPDATE sqlite_master
                 SET sql = 'CREATE TABLE sqlite_sequence(name, seq DEFAULT 0)'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
                SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
            ),
            (
                "extra_column",
                "UPDATE sqlite_master
                 SET sql = 'CREATE TABLE sqlite_sequence(name, seq, extra)'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
                SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
            ),
            (
                "swapped_columns",
                "UPDATE sqlite_master
                 SET sql = 'CREATE TABLE sqlite_sequence(seq, name)'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
                SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
            ),
            (
                "missing_column",
                "UPDATE sqlite_master
                 SET sql = 'CREATE TABLE sqlite_sequence(name)'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
                SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
            ),
        ];

        for (label, tamper_sql, expected) in cases {
            let path = tmp.path().join(format!("{label}.sqlite"));
            let conn = open_with_tampered_sqlite_sequence(&path, tamper_sql);
            for mode in [SchemaMode::StrictOutput, SchemaMode::ExistingAnalysis] {
                assert_eq!(
                    validate_table_pragmas(&conn, SQLITE_SEQUENCE_TABLE, mode)
                        .expect("pragma validation must run cleanly"),
                    expected,
                    "case `{label}` in {mode:?}"
                );
                assert_eq!(
                    validate_schema(&conn, mode, true).expect("full schema validation"),
                    SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
                    "full validate_schema must also reject `{label}` at DDL layer in {mode:?}"
                );
                assert_eq!(
                    validate_schema(&conn, mode, false).expect("ddl-only schema validation"),
                    SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
                    "ddl-only validate_schema must reject `{label}` in {mode:?}"
                );
            }
        }
    }

    #[test]
    fn sqlite_sequence_ddl_and_catalog_metadata_tampering_is_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");

        let cases = [
            (
                "null_sql",
                "UPDATE sqlite_master
                 SET sql = NULL
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
            ),
            (
                "mismatched_tbl_name",
                "UPDATE sqlite_master
                 SET tbl_name = 'functions'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
            ),
            (
                "virtual_table",
                "UPDATE sqlite_master
                 SET sql = 'CREATE VIRTUAL TABLE sqlite_sequence USING fts5(name, seq)'
                 WHERE type = 'table' AND name = 'sqlite_sequence';",
            ),
        ];

        for (label, tamper_sql) in cases {
            let path = tmp.path().join(format!("meta_{label}.sqlite"));
            let setup = Connection::open(&path).expect("open setup");
            init_schema(&setup).expect("init baseline");
            setup
                .execute_batch(&format!(
                    "PRAGMA writable_schema = ON;
                     {tamper_sql}"
                ))
                .expect("tamper sqlite_master");
            // Validate with writable_schema = ON (matching `has_valid_schema_in_change`) so
            // `validate_schema` inspects the exact crafted catalog row directly.
            for mode in [SchemaMode::StrictOutput, SchemaMode::ExistingAnalysis] {
                assert_eq!(
                    validate_schema(&setup, mode, false).expect("validate crafted catalog row"),
                    SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
                    "crafted catalog row `{label}` must be rejected in {mode:?}"
                );
            }
        }
    }
}
