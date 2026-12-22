//! Pure-Rust, `#![forbid(unsafe_code)]` binary parser and `x86_64` disassembler supporting
//! **ELF64**, **PE32+ / PE32**, and **Mach-O 64** binaries (`native-binary` backend).
//!
//! Extracts headers, sections, segments, `.symtab` / `.dynsym` / Mach-O `LC_SYMTAB` symbols,
//! functions, printable ASCII/UTF-8 strings with virtual addresses, `x86_64` instructions, and
//! control/data cross-references (`CALL rel32`, `JMP rel8/rel32`, `Jcc`, RIP-relative `LEA`/`CALL`).

mod analysis;
mod byte_reader;
mod elf;
mod image;
mod macho;
mod pe;
mod x86_64;

pub use analysis::{MAX_EXTRACTED_STRINGS, MIN_EXTRACTED_STRING_LEN, analyze_binary_bytes};
pub use image::{
    AnalyzedFunction, AnalyzedInstruction, AnalyzedSection, AnalyzedString, AnalyzedSymbol,
    AnalyzedXref, BinaryAnalysis, BinaryFormat, Endian,
};
pub use x86_64::MAX_DECODED_INSTRUCTIONS;
