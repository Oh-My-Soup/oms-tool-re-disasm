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
const CORRUPT_DATABASE_REASON: &str = "it failed SQLite page integrity verification";

/// How strictly an existing SQLite database's `sqlite_master` schema is validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SchemaMode {
    /// Target database being replaced or freshly persisted (`from_analysis`, `copy_analysis`
    /// destination, or `save`). Compares every `sqlite_master` row against an in-memory database
    /// initialized with [`init_schema`], refusing any row not present in the canonical schema
    /// (such as triggers, views, virtual tables, altered column types, extra constraints like
    /// `UNIQUE`/`ON CONFLICT`, or extra objects) as well as databases missing core tables.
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

/// Add the tables and indexes that are missing. If none is, this only reads.
///
/// NOTE: `SchemaMode::StrictOutput` compares an existing `output_db`'s `sqlite_master.sql` text
/// byte-for-byte against an in-memory database initialized by this function. Do not reformat or
/// re-indent these `CREATE` statements without accounting for existing analysis databases written
/// by previous versions, or those files will be rejected as non-analysis databases.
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
        return check_page_integrity(conn);
    }
    let verdict = validate_schema(conn, mode, true)?;
    if verdict == SchemaVerdict::Accepted && mode == SchemaMode::StrictOutput {
        return check_page_integrity(conn);
    }
    Ok(verdict)
}

fn check_page_integrity(conn: &Connection) -> Result<SchemaVerdict, rusqlite::Error> {
    let mut stmt = conn.prepare("PRAGMA quick_check(1)")?;
    let mut rows = stmt.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(SchemaVerdict::Rejected(CORRUPT_DATABASE_REASON));
    };
    let status: String = row.get(0)?;
    if !status.eq_ignore_ascii_case("ok") || rows.next()?.is_some() {
        return Ok(SchemaVerdict::Rejected(CORRUPT_DATABASE_REASON));
    }
    Ok(SchemaVerdict::Accepted)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SchemaRow {
    obj_type: String,
    name: String,
    tbl_name: String,
    sql: Option<String>,
}

fn read_schema_rows(conn: &Connection) -> Result<Option<Vec<SchemaRow>>, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")?;
    let mut rows = stmt.query([])?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        if entries.len() >= MAX_SCHEMA_OBJECTS {
            return Ok(None);
        }
        entries.push(SchemaRow {
            obj_type: row.get(0)?,
            name: row.get(1)?,
            tbl_name: row.get(2)?,
            sql: row.get(3)?,
        });
    }
    Ok(Some(entries))
}

fn canonical_strict_schema_rows() -> Result<BTreeSet<SchemaRow>, rusqlite::Error> {
    let reference = Connection::open_in_memory()?;
    init_schema(&reference)?;
    let rows = read_schema_rows(&reference)?.unwrap_or_default();
    Ok(rows.into_iter().collect())
}

fn validate_strict_output_schema(conn: &Connection) -> Result<SchemaVerdict, rusqlite::Error> {
    let canonical = canonical_strict_schema_rows()?;
    let Some(actual_rows) = read_schema_rows(conn)? else {
        return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
    };

    let mut core_tables_found = BTreeSet::new();
    let mut seen_rows = BTreeSet::new();

    for row in actual_rows {
        if !canonical.contains(&row) || !seen_rows.insert(row.clone()) {
            let reason = match row.obj_type.as_str() {
                "trigger" => "it contains triggers",
                "view" => "it contains views",
                _ => UNSAFE_SCHEMA_REASON,
            };
            return Ok(SchemaVerdict::Rejected(reason));
        }

        if row.obj_type != "table" {
            continue;
        }

        let Some(canonical_table) = canonical_analysis_table(&row.name) else {
            continue;
        };

        if is_core_analysis_table(canonical_table) {
            core_tables_found.insert(canonical_table);
        }
    }

    if core_tables_found.len() != CORE_ANALYSIS_TABLES.len() {
        return Ok(SchemaVerdict::Rejected(TABLES_ARE_MISSING));
    }

    Ok(SchemaVerdict::Accepted)
}

pub(super) fn validate_schema(
    conn: &Connection,
    mode: SchemaMode,
    inspect_pragmas: bool,
) -> Result<SchemaVerdict, rusqlite::Error> {
    match mode {
        SchemaMode::StrictOutput => validate_strict_output_schema(conn),
        SchemaMode::ExistingAnalysis => validate_existing_analysis_schema(conn, inspect_pragmas),
    }
}

/// What the schema rows of an existing analysis database contain.
#[derive(Default)]
struct SchemaScan {
    core_tables: BTreeSet<&'static str>,
    tables: Vec<&'static str>,
    explicit_indexes: Vec<String>,
    /// Reported only after the whole scan, because missing tables take precedence.
    /// The last unsafe row decides the reason.
    unsafe_reason: Option<&'static str>,
}

impl SchemaScan {
    /// Records a table row. A rejection ends the scan at once, while an unknown table only sets
    /// `unsafe_reason`.
    fn record_table(&mut self, name: &str, tbl_name: &str, sql: Option<&str>) -> SchemaVerdict {
        let is_sqlite_sequence = name.eq_ignore_ascii_case(SQLITE_SEQUENCE_TABLE);
        let canonical = if is_sqlite_sequence {
            Some(SQLITE_SEQUENCE_TABLE)
        } else {
            canonical_analysis_table(name)
        };
        let Some(canonical) = canonical else {
            self.unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
            return SchemaVerdict::Accepted;
        };

        if !tbl_name.eq_ignore_ascii_case(canonical) {
            return SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON);
        }

        let Some(ddl) = sql else {
            return SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON);
        };
        let valid_ddl = if is_sqlite_sequence {
            is_plain_sqlite_sequence_ddl(ddl)
        } else {
            is_plain_create_table_ddl(ddl, canonical)
        };
        if !valid_ddl {
            return SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON);
        }

        if self.tables.contains(&canonical) {
            return SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON);
        }
        self.tables.push(canonical);

        if is_core_analysis_table(canonical) {
            self.core_tables.insert(canonical);
        }

        SchemaVerdict::Accepted
    }

    /// Records an index row. An unsafe index only sets `unsafe_reason`.
    fn record_index(&mut self, name: String, tbl_name: &str, sql: Option<&str>) {
        if canonical_analysis_table(tbl_name).is_none() {
            self.unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
            return;
        }

        let Some(ddl) = sql else {
            if !name.starts_with("sqlite_autoindex_") {
                self.unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
            }
            return;
        };

        if !is_plain_create_index_ddl(ddl, &name, tbl_name) {
            self.unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
            return;
        }

        self.explicit_indexes.push(name);
    }
}

fn validate_existing_analysis_schema(
    conn: &Connection,
    inspect_pragmas: bool,
) -> Result<SchemaVerdict, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")?;
    let mut rows = stmt.query([])?;

    let mut row_count: usize = 0;
    let mut scan = SchemaScan::default();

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
                let verdict = scan.record_table(&name, &tbl_name, sql.as_deref());
                if verdict != SchemaVerdict::Accepted {
                    return Ok(verdict);
                }
            }
            "index" => scan.record_index(name, &tbl_name, sql.as_deref()),
            // Existing analysis databases may contain user triggers; opened connections disable
            // trigger execution via `SQLITE_DBCONFIG_ENABLE_TRIGGER = false`.
            "trigger" => {}
            "view" => {
                scan.unsafe_reason = Some("it contains views");
            }
            _ => {
                scan.unsafe_reason = Some(UNSAFE_SCHEMA_REASON);
            }
        }
    }
    drop(rows);
    drop(stmt);

    if scan.core_tables.len() != CORE_ANALYSIS_TABLES.len() {
        return Ok(SchemaVerdict::Rejected(TABLES_ARE_MISSING));
    }
    if let Some(reason) = scan.unsafe_reason {
        return Ok(SchemaVerdict::Rejected(reason));
    }

    if inspect_pragmas {
        for table_name in &scan.tables {
            let verdict = validate_table_pragmas(conn, table_name)?;
            if !matches!(verdict, SchemaVerdict::Accepted) {
                return Ok(verdict);
            }
        }
        for index_name in &scan.explicit_indexes {
            let verdict = validate_index_pragmas(conn, index_name)?;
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
        if table_name == SQLITE_SEQUENCE_TABLE {
            actual_columns_in_order.push(col_name.to_ascii_lowercase());
            if actual_columns_in_order.len() > 2 {
                return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
            }
        }
    }

    if table_name == SQLITE_SEQUENCE_TABLE && actual_columns_in_order.as_slice() != ["name", "seq"]
    {
        return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
    }

    Ok(SchemaVerdict::Accepted)
}

fn validate_index_pragmas(
    conn: &Connection,
    index_name: &str,
) -> Result<SchemaVerdict, rusqlite::Error> {
    let mut stmt = conn.prepare("SELECT cid, name FROM pragma_index_info(?1)")?;
    let mut rows = stmt.query(params![index_name])?;
    let mut has_columns = false;
    while let Some(row) = rows.next()? {
        let cid: i64 = row.get(0)?;
        // SQLite reports cid == -2 for expression indexes and cid == -1 for rowid.
        if cid < 0 {
            return Ok(SchemaVerdict::Rejected("it contains expression indexes"));
        }
        has_columns = true;
    }

    if !has_columns {
        return Ok(SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON));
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
        // and full schema validation in both schema modes.
        let clean_path = tmp.path().join("clean_seq.sqlite");
        let clean = open_with_tampered_sqlite_sequence(&clean_path, "");
        assert_eq!(
            validate_table_pragmas(&clean, SQLITE_SEQUENCE_TABLE).expect("clean pragma validation"),
            SchemaVerdict::Accepted,
            "clean sqlite_sequence must pass pragma validation"
        );
        for mode in [SchemaMode::StrictOutput, SchemaMode::ExistingAnalysis] {
            assert_eq!(
                validate_schema(&clean, mode, true).expect("clean full schema validation"),
                SchemaVerdict::Accepted,
                "clean sqlite_sequence must pass validate_schema in {mode:?}"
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
            assert_eq!(
                validate_table_pragmas(&conn, SQLITE_SEQUENCE_TABLE)
                    .expect("pragma validation must run cleanly"),
                expected,
                "case `{label}`"
            );
            for mode in [SchemaMode::StrictOutput, SchemaMode::ExistingAnalysis] {
                assert_eq!(
                    validate_schema(&conn, mode, true).expect("full schema validation"),
                    SchemaVerdict::Rejected(UNSAFE_SCHEMA_REASON),
                    "full validate_schema must also reject `{label}` in {mode:?}"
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

    #[test]
    fn strict_output_rejects_planted_freelist_overlap_and_swapped_rootpage() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Control: a clean analysis database passes strict output classification.
        let clean_path = tmp.path().join("clean_output.sqlite");
        {
            let setup = Connection::open(&clean_path).expect("open clean");
            init_schema(&setup).expect("init clean schema");
        }
        let clean = Connection::open(&clean_path).expect("reopen clean");
        assert_eq!(
            classify_database(&clean, false, SchemaMode::StrictOutput).expect("classify clean"),
            SchemaVerdict::Accepted
        );
        drop(clean);

        // 1. Swapped `rootpage` pointing `idx_functions_name` at `idx_symbols_name`.
        let swapped_path = tmp.path().join("swapped_rootpage.sqlite");
        {
            let setup = Connection::open(&swapped_path).expect("open swapped");
            init_schema(&setup).expect("init swapped schema");
            setup
                .execute_batch(
                    "PRAGMA writable_schema = ON;
                     UPDATE sqlite_master
                     SET rootpage = (SELECT rootpage FROM sqlite_master WHERE name = 'idx_symbols_name')
                     WHERE name = 'idx_functions_name';
                     PRAGMA writable_schema = OFF;",
                )
                .expect("swap rootpage");
        }
        let swapped = Connection::open(&swapped_path).expect("reopen swapped");
        assert_eq!(
            classify_database(&swapped, false, SchemaMode::StrictOutput)
                .expect("classify swapped rootpage"),
            SchemaVerdict::Rejected(CORRUPT_DATABASE_REASON),
            "swapped rootpage must be rejected by StrictOutput quick_check"
        );
        drop(swapped);

        // 2. Freelist containing the active `functions` table rootpage.
        let freelist_path = tmp.path().join("freelist_overlap.sqlite");
        let (func_rootpage, page_size): (u32, usize) = {
            let setup = Connection::open(&freelist_path).expect("open freelist");
            init_schema(&setup).expect("init freelist schema");
            // Create and drop a temporary table large enough to leave a freelist trunk + leaf.
            setup
                .execute_batch(
                    "CREATE TABLE tmp_freelist_pad(payload BLOB);
                     INSERT INTO tmp_freelist_pad VALUES (zeroblob(4000));
                     INSERT INTO tmp_freelist_pad VALUES (zeroblob(4000));
                     DROP TABLE tmp_freelist_pad;",
                )
                .expect("populate freelist");
            let rootpage: u32 = setup
                .query_row(
                    "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = 'functions'",
                    [],
                    |row| row.get(0),
                )
                .expect("functions rootpage");
            let page_size: u32 = setup
                .query_row("PRAGMA page_size", [], |row| row.get(0))
                .expect("page_size");
            (
                rootpage,
                usize::try_from(page_size).expect("page_size fits usize"),
            )
        };
        let mut bytes = std::fs::read(&freelist_path).expect("read freelist db bytes");
        let trunk_page = u32::from_be_bytes(bytes[32..36].try_into().expect("trunk bytes"));
        assert!(trunk_page > 0, "expected a freelist trunk page");
        let trunk_off = usize::try_from(trunk_page - 1).expect("trunk page fits usize") * page_size;
        let leaf_count = u32::from_be_bytes(
            bytes[trunk_off + 4..trunk_off + 8]
                .try_into()
                .expect("leaf count bytes"),
        );
        assert!(leaf_count >= 1, "expected at least one freelist leaf entry");
        bytes[trunk_off + 8..trunk_off + 12].copy_from_slice(&func_rootpage.to_be_bytes());
        std::fs::write(&freelist_path, &bytes).expect("write tampered freelist db");

        let freelist = Connection::open(&freelist_path).expect("reopen freelist db");
        assert_eq!(
            classify_database(&freelist, false, SchemaMode::StrictOutput)
                .expect("classify freelist overlap"),
            SchemaVerdict::Rejected(CORRUPT_DATABASE_REASON),
            "freelist overlapping active functions table must be rejected by StrictOutput quick_check"
        );
    }
}
