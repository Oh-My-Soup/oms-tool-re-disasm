//! SQLite relational analysis store and multi-layered SQL safety policy validator
//! (`sections`, `symbols`, `functions`, `instructions`, `strings`, `xrefs`, `comments`,
//! `function_renames`) for `oms-tool-re-disasm` (RFC-0001 v5 §4.3, Phase 3).

mod database;
mod policy;
mod schema;

pub(crate) use database::QueryGuard;
pub use database::{
    SQLITE_MAX_COMPOUND_SELECT, SQLITE_MAX_EXPR_DEPTH, SQLITE_MAX_LENGTH_BYTES,
    SQLITE_MAX_SQL_LENGTH_BYTES, SqlAnalysisDb,
};
pub use policy::{WRITABLE_ANNOTATION_TABLES, classify_and_validate_sql};
