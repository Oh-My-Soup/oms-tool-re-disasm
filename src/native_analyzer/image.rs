//! The analysis result: sections, symbols, functions, instructions, strings and references.

use serde::{Deserialize, Serialize};

/// Detected binary container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryFormat {
    Elf64,
    Pe32Plus,
    Pe32,
    MachO64,
}

impl BinaryFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elf64 => "ELF64",
            Self::Pe32Plus => "PE32+",
            Self::Pe32 => "PE32",
            Self::MachO64 => "Mach-O 64",
        }
    }
}

/// Endianness of a parsed binary container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Little => "little",
            Self::Big => "big",
        }
    }
}

/// Parsed section or loadable segment entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzedSection {
    pub name: String,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    /// Permission summary string such as `"R-X"`, `"R--"`, `"RW-"`.
    pub flags: String,
    pub kind: String,
    pub executable: bool,
    pub allocatable: bool,
    pub nobits: bool,
}

/// Parsed symbol table entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzedSymbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub bind: String,
    pub kind: String,
    pub section: String,
    pub source: String,
}

/// Discovered or symbol-backed function entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzedFunction {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub section: String,
    pub source: String,
}

/// Decoded machine instruction entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzedInstruction {
    pub addr: u64,
    pub size: usize,
    pub bytes_hex: String,
    pub mnemonic: String,
    pub operands: String,
    pub func_name: Option<String>,
    pub section: String,
}

/// Extracted printable ASCII/UTF-8 string literal with virtual address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzedString {
    pub addr: u64,
    pub length: usize,
    pub encoding: String,
    pub value: String,
    pub section: String,
}

/// Control-flow or RIP-relative data cross-reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzedXref {
    pub from_addr: u64,
    pub to_addr: u64,
    pub kind: String,
    pub from_func: Option<String>,
    pub to_func: Option<String>,
}

/// Complete structured static analysis produced by [`analyze_binary_bytes`](super::analyze_binary_bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryAnalysis {
    pub format: BinaryFormat,
    pub arch: String,
    pub bits: u32,
    pub endian: Endian,
    pub entry_addr: u64,
    pub image_base: u64,
    pub sections: Vec<AnalyzedSection>,
    pub symbols: Vec<AnalyzedSymbol>,
    pub functions: Vec<AnalyzedFunction>,
    pub instructions: Vec<AnalyzedInstruction>,
    pub strings: Vec<AnalyzedString>,
    pub xrefs: Vec<AnalyzedXref>,
}
