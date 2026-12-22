//! Pure-Rust, `#![forbid(unsafe_code)]` binary parser and `x86_64` disassembler supporting
//! **ELF64**, **PE32+ / PE32**, and **Mach-O 64** binaries (`native-binary` backend).
//!
//! Extracts headers, sections, segments, `.symtab` / `.dynsym` / Mach-O `LC_SYMTAB` symbols,
//! functions, printable ASCII/UTF-8 strings with virtual addresses, `x86_64` instructions, and
//! control/data cross-references (`CALL rel32`, `JMP rel8/rel32`, `Jcc`, RIP-relative `LEA`/`CALL`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::types::DisasmError;

/// Minimum printable character run length extracted into the `strings` table.
pub const MIN_EXTRACTED_STRING_LEN: usize = 4;

/// Maximum instructions decoded per binary to guarantee bounded memory & latency.
pub const MAX_DECODED_INSTRUCTIONS: usize = 50_000;

/// Maximum strings extracted per binary to guarantee bounded memory.
pub const MAX_EXTRACTED_STRINGS: usize = 25_000;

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

/// Complete structured static analysis produced by [`analyze_binary_bytes`].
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

// ============================================================================
// Safe Checked Endian Readers (Zero Unsafe)
// ============================================================================

fn read_u8(data: &[u8], offset: usize) -> Result<u8, DisasmError> {
    data.get(offset).copied().ok_or_else(|| {
        DisasmError::BinaryParse(format!(
            "unexpected EOF reading u8 at offset 0x{offset:x} (len=0x{:x})",
            data.len()
        ))
    })
}

fn read_u16(data: &[u8], offset: usize, endian: Endian) -> Result<u16, DisasmError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| DisasmError::BinaryParse("offset overflow reading u16".into()))?;
    let arr = data
        .get(offset..end)
        .and_then(|slice| slice.first_chunk().copied())
        .ok_or_else(|| {
            DisasmError::BinaryParse(format!(
                "unexpected EOF reading u16 at offset 0x{offset:x} (len=0x{:x})",
                data.len()
            ))
        })?;
    Ok(match endian {
        Endian::Little => u16::from_le_bytes(arr),
        Endian::Big => u16::from_be_bytes(arr),
    })
}

fn read_u32(data: &[u8], offset: usize, endian: Endian) -> Result<u32, DisasmError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| DisasmError::BinaryParse("offset overflow reading u32".into()))?;
    let arr = data
        .get(offset..end)
        .and_then(|slice| slice.first_chunk().copied())
        .ok_or_else(|| {
            DisasmError::BinaryParse(format!(
                "unexpected EOF reading u32 at offset 0x{offset:x} (len=0x{:x})",
                data.len()
            ))
        })?;
    Ok(match endian {
        Endian::Little => u32::from_le_bytes(arr),
        Endian::Big => u32::from_be_bytes(arr),
    })
}

fn read_u64(data: &[u8], offset: usize, endian: Endian) -> Result<u64, DisasmError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| DisasmError::BinaryParse("offset overflow reading u64".into()))?;
    let arr = data
        .get(offset..end)
        .and_then(|slice| slice.first_chunk().copied())
        .ok_or_else(|| {
            DisasmError::BinaryParse(format!(
                "unexpected EOF reading u64 at offset 0x{offset:x} (len=0x{:x})",
                data.len()
            ))
        })?;
    Ok(match endian {
        Endian::Little => u64::from_le_bytes(arr),
        Endian::Big => u64::from_be_bytes(arr),
    })
}

fn read_cstr(table: &[u8], offset: usize) -> String {
    let Some(tail) = table.get(offset..) else {
        return String::new();
    };
    let nul_pos = tail
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or_else(|| tail.len().min(512));
    String::from_utf8_lossy(tail.get(..nul_pos).unwrap_or(tail)).into_owned()
}

fn read_fixed_ascii(bytes: &[u8]) -> String {
    let text = bytes.split(|&byte| byte == 0).next().unwrap_or(bytes);
    String::from_utf8_lossy(text).trim().to_owned()
}

fn read_name16(data: &[u8], offset: usize) -> Result<String, DisasmError> {
    array_at::<16>(data, offset)
        .map(|name| read_fixed_ascii(&name))
        .ok_or_else(|| {
            DisasmError::BinaryParse(format!(
                "unexpected EOF reading name at offset 0x{offset:x} (len=0x{:x})",
                data.len()
            ))
        })
}

fn array_at<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..)?.first_chunk().copied()
}

/// Analyze a raw binary image (ELF64, PE32+/PE32, or Mach-O 64) entirely in safe Rust.
pub fn analyze_binary_bytes(data: &[u8]) -> Result<BinaryAnalysis, DisasmError> {
    if data.len() < 16 {
        return Err(DisasmError::BinaryParse(format!(
            "file too small to be a supported executable ({} bytes)",
            data.len()
        )));
    }

    if data.starts_with(b"\x7fELF") {
        return parse_elf64(data);
    }

    if data.starts_with(b"MZ") {
        return parse_pe(data);
    }

    if let Some(&magic) = data.first_chunk::<4>() {
        if u32::from_le_bytes(magic) == 0xFEED_FACF {
            return parse_macho64(data, Endian::Little);
        }
        if u32::from_be_bytes(magic) == 0xFEED_FACF {
            return parse_macho64(data, Endian::Big);
        }
    }

    Err(DisasmError::BinaryParse(
        "unrecognized binary magic; expected ELF64 (0x7fELF), PE32+ (MZ/PE), or Mach-O 64 (0xfeedfacf)"
            .to_owned(),
    ))
}

// ============================================================================
// ELF64 Parser
// ============================================================================

fn elf_machine_name(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        8 => "mips",
        20 => "powerpc",
        21 => "powerpc64",
        40 => "arm",
        62 => "x86_64",
        183 => "aarch64",
        243 => "riscv64",
        _ => "unknown",
    }
}

fn elf_sh_type_name(sh_type: u32) -> &'static str {
    match sh_type {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        11 => "DYNSYM",
        14 => "INIT_ARRAY",
        15 => "FINI_ARRAY",
        _ => "OTHER",
    }
}

fn elf_sym_bind_name(bind: u8) -> &'static str {
    match bind {
        0 => "LOCAL",
        1 => "GLOBAL",
        2 => "WEAK",
        _ => "OTHER",
    }
}

fn elf_sym_type_name(sym_type: u8) -> &'static str {
    match sym_type {
        0 => "NOTYPE",
        1 => "OBJECT",
        2 => "FUNC",
        3 => "SECTION",
        4 => "FILE",
        6 => "TLS",
        10 => "IFUNC",
        _ => "OTHER",
    }
}

#[derive(Clone)]
struct RawElfSection {
    name: String,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_entsize: u64,
}

fn parse_elf64(data: &[u8]) -> Result<BinaryAnalysis, DisasmError> {
    if data.len() < 64 {
        return Err(DisasmError::BinaryParse(
            "ELF file truncated before 64-byte ELF64 header".into(),
        ));
    }
    let ei_class = read_u8(data, 4)?;
    if ei_class != 2 {
        return Err(DisasmError::BinaryParse(format!(
            "unsupported ELF class {ei_class}; expected ELFCLASS64 (2)"
        )));
    }
    let endian = match read_u8(data, 5)? {
        1 => Endian::Little,
        2 => Endian::Big,
        other => {
            return Err(DisasmError::BinaryParse(format!(
                "invalid ELF EI_DATA endianness `{other}`"
            )));
        }
    };

    let e_machine = read_u16(data, 18, endian)?;
    let arch = elf_machine_name(e_machine).to_owned();
    let e_entry = read_u64(data, 24, endian)?;
    let e_phoff = read_u64(data, 32, endian)?;
    let section_table_offset = read_u64(data, 40, endian)?;
    let e_phentsize = read_u16(data, 54, endian)? as usize;
    let e_phnum = read_u16(data, 56, endian)? as usize;
    let section_entry_size = read_u16(data, 58, endian)? as usize;
    let section_count = read_u16(data, 60, endian)? as usize;
    let e_shstrndx = read_u16(data, 62, endian)? as usize;

    // Parse program headers for image_base discovery and sectionless ELF fallback.
    let mut image_base: Option<u64> = None;
    let mut load_segments: Vec<AnalyzedSection> = Vec::new();
    if e_phoff > 0 && e_phnum > 0 && e_phentsize >= 56 {
        let ph_base = usize::try_from(e_phoff)
            .map_err(|_| DisasmError::BinaryParse("e_phoff overflows usize".into()))?;
        for i in 0..e_phnum.min(1024) {
            let Some(off) = i
                .checked_mul(e_phentsize)
                .and_then(|relative| ph_base.checked_add(relative))
            else {
                break;
            };
            if off.saturating_add(56) > data.len() {
                break;
            }
            let p_type = read_u32(data, off, endian)?;
            let p_flags = read_u32(data, off + 4, endian)?;
            let p_offset = read_u64(data, off + 8, endian)?;
            let p_vaddr = read_u64(data, off + 16, endian)?;
            let p_filesz = read_u64(data, off + 32, endian)?;
            if p_type == 1 {
                // PT_LOAD
                if image_base.is_none_or(|cur| p_vaddr < cur) {
                    image_base = Some(p_vaddr);
                }
                let read_flag = if (p_flags & 4) != 0 { 'R' } else { '-' };
                let w = if (p_flags & 2) != 0 { 'W' } else { '-' };
                let x = if (p_flags & 1) != 0 { 'X' } else { '-' };
                load_segments.push(AnalyzedSection {
                    name: format!("PT_LOAD_{i}"),
                    addr: p_vaddr,
                    offset: p_offset,
                    size: p_filesz,
                    flags: format!("{read_flag}{w}{x}"),
                    kind: "PT_LOAD".to_owned(),
                    executable: (p_flags & 1) != 0,
                    allocatable: true,
                    nobits: false,
                });
            }
        }
    }

    // Parse section headers.
    let mut raw_sections: Vec<RawElfSection> = Vec::new();
    if section_table_offset > 0 && section_count > 0 && section_entry_size >= 64 {
        let sh_base = usize::try_from(section_table_offset)
            .map_err(|_| DisasmError::BinaryParse("e_shoff overflows usize".into()))?;
        let mut sh_name_offsets = Vec::with_capacity(section_count.min(4096));
        for i in 0..section_count.min(4096) {
            let Some(off) = i
                .checked_mul(section_entry_size)
                .and_then(|relative| sh_base.checked_add(relative))
            else {
                break;
            };
            if off.saturating_add(64) > data.len() {
                break;
            }
            let sh_name = read_u32(data, off, endian)? as usize;
            let sh_type = read_u32(data, off + 4, endian)?;
            let sh_flags = read_u64(data, off + 8, endian)?;
            let sh_addr = read_u64(data, off + 16, endian)?;
            let sh_offset = read_u64(data, off + 24, endian)?;
            let sh_size = read_u64(data, off + 32, endian)?;
            let sh_link = read_u32(data, off + 40, endian)?;
            let sh_entsize = read_u64(data, off + 56, endian)?;
            sh_name_offsets.push(sh_name);
            raw_sections.push(RawElfSection {
                name: String::new(),
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                sh_entsize,
            });
        }

        // Resolve section names via e_shstrndx.
        let strtab = raw_sections
            .get(e_shstrndx)
            .and_then(|str_sec| slice_section_bytes(data, str_sec.sh_offset, str_sec.sh_size));
        if let Some(strtab) = strtab {
            for (sec, name_offset) in raw_sections.iter_mut().zip(sh_name_offsets) {
                sec.name = read_cstr(strtab, name_offset);
            }
        }
    }

    let mut sections: Vec<AnalyzedSection> = Vec::new();
    for (idx, sec) in raw_sections.iter().enumerate() {
        if idx == 0 && sec.sh_type == 0 {
            continue;
        }
        let alloc = (sec.sh_flags & 0x2) != 0;
        let write = (sec.sh_flags & 0x1) != 0;
        let exec = (sec.sh_flags & 0x4) != 0;
        let read_flag = if alloc { 'R' } else { '-' };
        let w = if write { 'W' } else { '-' };
        let x = if exec { 'X' } else { '-' };
        sections.push(AnalyzedSection {
            name: if sec.name.is_empty() {
                format!("sect_{idx}")
            } else {
                sec.name.clone()
            },
            addr: sec.sh_addr,
            offset: sec.sh_offset,
            size: sec.sh_size,
            flags: format!("{read_flag}{w}{x}"),
            kind: elf_sh_type_name(sec.sh_type).to_owned(),
            executable: exec,
            allocatable: alloc,
            nobits: sec.sh_type == 8,
        });
    }
    if sections.is_empty() && !load_segments.is_empty() {
        sections = load_segments;
    }

    // Parse symbol tables (.symtab = 2, .dynsym = 11).
    let mut symbols: Vec<AnalyzedSymbol> = Vec::new();
    for sec in &raw_sections {
        if sec.sh_type != 2 && sec.sh_type != 11 {
            continue;
        }
        let source = if sec.sh_type == 2 { "symtab" } else { "dynsym" };
        let entsize = usize::try_from(sec.sh_entsize)
            .ok()
            .filter(|&n| n >= 24)
            .unwrap_or(24);
        let Some(sym_bytes) = slice_section_bytes(data, sec.sh_offset, sec.sh_size) else {
            continue;
        };
        let strtab_bytes = raw_sections
            .get(sec.sh_link as usize)
            .and_then(|st| slice_section_bytes(data, st.sh_offset, st.sh_size))
            .unwrap_or(&[]);

        let count = sym_bytes.len() / entsize;
        for i in 1..count.min(50_000) {
            let off = i * entsize;
            let Ok(st_name) = read_u32(sym_bytes, off, endian) else {
                break;
            };
            let Ok(st_info) = read_u8(sym_bytes, off + 4) else {
                break;
            };
            let Ok(st_shndx) = read_u16(sym_bytes, off + 6, endian) else {
                break;
            };
            let Ok(st_value) = read_u64(sym_bytes, off + 8, endian) else {
                break;
            };
            let Ok(st_size) = read_u64(sym_bytes, off + 16, endian) else {
                break;
            };
            let name = read_cstr(strtab_bytes, st_name as usize);
            if name.is_empty() {
                continue;
            }
            let bind = st_info >> 4;
            let sym_type = st_info & 0x0f;
            let target_sec_name = raw_sections
                .get(st_shndx as usize)
                .map_or_default(|target| target.name.clone());

            symbols.push(AnalyzedSymbol {
                name,
                addr: st_value,
                size: st_size,
                bind: elf_sym_bind_name(bind).to_owned(),
                kind: elf_sym_type_name(sym_type).to_owned(),
                section: target_sec_name,
                source: source.to_owned(),
            });
        }
    }

    Ok(finalize_analysis(
        data,
        BinaryFormat::Elf64,
        arch,
        64,
        endian,
        e_entry,
        image_base.unwrap_or(0),
        sections,
        symbols,
    ))
}

// ============================================================================
// PE32+ / PE32 Parser
// ============================================================================

fn pe_machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0xaa64 => "aarch64",
        0x01c0 | 0x01c4 => "arm",
        _ => "unknown",
    }
}

fn parse_pe(data: &[u8]) -> Result<BinaryAnalysis, DisasmError> {
    if data.len() < 0x40 {
        return Err(DisasmError::BinaryParse(
            "MZ header too short to read e_lfanew".into(),
        ));
    }
    let pe_off = read_u32(data, 0x3c, Endian::Little)? as usize;
    let sig_end = pe_off
        .checked_add(4)
        .ok_or_else(|| DisasmError::BinaryParse("e_lfanew overflow".into()))?;
    if data.get(pe_off..sig_end) != Some(b"PE\0\0") {
        return Err(DisasmError::BinaryParse(
            "MZ file missing PE\\0\\0 signature at e_lfanew".into(),
        ));
    }
    let coff_off = sig_end;
    let machine = read_u16(data, coff_off, Endian::Little)?;
    let num_sections = read_u16(data, coff_off + 2, Endian::Little)? as usize;
    let opt_hdr_size = read_u16(data, coff_off + 16, Endian::Little)? as usize;
    let opt_off = coff_off + 20;
    if opt_hdr_size < 28 || opt_off.saturating_add(opt_hdr_size) > data.len() {
        return Err(DisasmError::BinaryParse(
            "PE optional header missing or truncated".into(),
        ));
    }

    let opt_magic = read_u16(data, opt_off, Endian::Little)?;
    let (format, bits, entry_rva, image_base) = match opt_magic {
        0x020b => {
            // PE32+
            let entry_rva = u64::from(read_u32(data, opt_off + 16, Endian::Little)?);
            let image_base = read_u64(data, opt_off + 24, Endian::Little)?;
            (BinaryFormat::Pe32Plus, 64, entry_rva, image_base)
        }
        0x010b => {
            // PE32
            let entry_rva = u64::from(read_u32(data, opt_off + 16, Endian::Little)?);
            let image_base = u64::from(read_u32(data, opt_off + 28, Endian::Little)?);
            (BinaryFormat::Pe32, 32, entry_rva, image_base)
        }
        other => {
            return Err(DisasmError::BinaryParse(format!(
                "unsupported PE optional header magic 0x{other:04x}"
            )));
        }
    };

    let sect_table_off = opt_off + opt_hdr_size;
    let mut sections = Vec::with_capacity(num_sections.min(256));
    for i in 0..num_sections.min(256) {
        let Some(off) = i
            .checked_mul(40)
            .and_then(|relative| sect_table_off.checked_add(relative))
        else {
            break;
        };
        let Some(name_bytes) = data
            .get(off..)
            .filter(|header| header.len() >= 40)
            .and_then(|header| header.first_chunk::<8>())
        else {
            break;
        };
        let name = read_fixed_ascii(name_bytes);
        let virtual_size = u64::from(read_u32(data, off + 8, Endian::Little)?);
        let virtual_addr = u64::from(read_u32(data, off + 12, Endian::Little)?);
        let raw_size = u64::from(read_u32(data, off + 16, Endian::Little)?);
        let raw_ptr = u64::from(read_u32(data, off + 20, Endian::Little)?);
        let chars = read_u32(data, off + 36, Endian::Little)?;
        // `SizeOfRawData` is rounded up to the file alignment, so bytes past `VirtualSize` are
        // padding. Some linkers leave `VirtualSize` at zero, and the loader then uses the raw size.
        let file_size = if virtual_size == 0 {
            raw_size
        } else {
            raw_size.min(virtual_size)
        };

        let exec = (chars & 0x2000_0020) != 0;
        let read = (chars & 0x4000_0000) != 0;
        let write = (chars & 0x8000_0000) != 0;
        let read_flag = if read { 'R' } else { '-' };
        let w = if write { 'W' } else { '-' };
        let x = if exec { 'X' } else { '-' };

        sections.push(AnalyzedSection {
            name: if name.is_empty() {
                format!("pe_sect_{i}")
            } else {
                name
            },
            addr: image_base.saturating_add(virtual_addr),
            offset: raw_ptr,
            size: file_size,
            flags: format!("{read_flag}{w}{x}"),
            kind: "PE_SECTION".to_owned(),
            executable: exec,
            allocatable: true,
            nobits: raw_size == 0,
        });
    }

    let entry_addr = if entry_rva > 0 {
        image_base.saturating_add(entry_rva)
    } else {
        0
    };

    Ok(finalize_analysis(
        data,
        format,
        pe_machine_name(machine).to_owned(),
        bits,
        Endian::Little,
        entry_addr,
        image_base,
        sections,
        Vec::new(),
    ))
}

// ============================================================================
// Mach-O 64 Parser
// ============================================================================

fn macho_cpu_name(cputype: u32) -> &'static str {
    match cputype {
        0x0100_0007 => "x86_64",
        0x0100_000c => "aarch64",
        7 => "x86",
        12 => "arm",
        _ => "unknown",
    }
}

fn parse_macho64(data: &[u8], endian: Endian) -> Result<BinaryAnalysis, DisasmError> {
    if data.len() < 32 {
        return Err(DisasmError::BinaryParse(
            "Mach-O 64 header truncated (< 32 bytes)".into(),
        ));
    }
    let cputype = read_u32(data, 4, endian)?;
    let ncmds = read_u32(data, 16, endian)? as usize;
    let sizeofcmds = read_u32(data, 20, endian)? as usize;

    let cmds_end = 32usize
        .checked_add(sizeofcmds)
        .ok_or_else(|| DisasmError::BinaryParse("Mach-O sizeofcmds overflow".into()))?
        .min(data.len());

    let mut sections: Vec<AnalyzedSection> = Vec::new();
    let mut symbols: Vec<AnalyzedSymbol> = Vec::new();
    let mut text_seg_vmaddr: u64 = 0;
    let mut text_seg_fileoff: u64 = 0;
    let mut entry_off: Option<u64> = None;

    let mut lc_off = 32usize;
    for _ in 0..ncmds.min(2048) {
        if lc_off.saturating_add(8) > cmds_end {
            break;
        }
        let cmd = read_u32(data, lc_off, endian)?;
        let cmdsize = read_u32(data, lc_off + 4, endian)? as usize;
        if cmdsize < 8 || lc_off.saturating_add(cmdsize) > cmds_end {
            break;
        }

        match cmd {
            0x19 => {
                // LC_SEGMENT_64 (72-byte header + 80-byte section_64 entries)
                if cmdsize >= 72 {
                    let segname = read_name16(data, lc_off + 8)?;
                    let vmaddr = read_u64(data, lc_off + 24, endian)?;
                    let fileoff = read_u64(data, lc_off + 40, endian)?;
                    let initprot = read_u32(data, lc_off + 60, endian)?;
                    let nsects = read_u32(data, lc_off + 64, endian)? as usize;
                    if segname == "__TEXT" {
                        text_seg_vmaddr = vmaddr;
                        text_seg_fileoff = fileoff;
                    }
                    let read_flag = if (initprot & 1) != 0 { 'R' } else { '-' };
                    let w = if (initprot & 2) != 0 { 'W' } else { '-' };
                    let x = if (initprot & 4) != 0 { 'X' } else { '-' };

                    let mut sec_off = lc_off + 72;
                    for _ in 0..nsects.min(512) {
                        if sec_off.saturating_add(80) > lc_off + cmdsize {
                            break;
                        }
                        let sectname = read_name16(data, sec_off)?;
                        let s_seg = read_name16(data, sec_off + 16)?;
                        let addr = read_u64(data, sec_off + 32, endian)?;
                        let size = read_u64(data, sec_off + 40, endian)?;
                        let offset = u64::from(read_u32(data, sec_off + 48, endian)?);
                        let flags = read_u32(data, sec_off + 64, endian)?;
                        let is_instructions = (flags & 0x8000_0400) != 0
                            || (initprot & 4) != 0 && sectname == "__text";
                        let sx = if is_instructions { 'X' } else { x };
                        sections.push(AnalyzedSection {
                            name: format!("{s_seg}.{sectname}"),
                            addr,
                            offset,
                            size,
                            flags: format!("{read_flag}{w}{sx}"),
                            kind: "MACHO_SECTION_64".to_owned(),
                            executable: is_instructions,
                            allocatable: s_seg != "__LINKEDIT",
                            nobits: (flags & 0xff) == 1, // S_ZEROFILL
                        });
                        sec_off += 80;
                    }
                }
            }
            0x02 => {
                // LC_SYMTAB (24 bytes)
                if cmdsize >= 24 {
                    let symoff = u64::from(read_u32(data, lc_off + 8, endian)?);
                    let nsyms = read_u32(data, lc_off + 12, endian)? as usize;
                    let stroff = u64::from(read_u32(data, lc_off + 16, endian)?);
                    let strsize = u64::from(read_u32(data, lc_off + 20, endian)?);
                    let sym_bytes_len = (nsyms as u64).saturating_mul(16);
                    if let (Some(sym_bytes), Some(str_bytes)) = (
                        slice_section_bytes(data, symoff, sym_bytes_len),
                        slice_section_bytes(data, stroff, strsize),
                    ) {
                        for i in 0..nsyms.min(50_000) {
                            let off = i * 16;
                            if off + 16 > sym_bytes.len() {
                                break;
                            }
                            let n_strx = read_u32(sym_bytes, off, endian)? as usize;
                            let n_type = read_u8(sym_bytes, off + 4)?;
                            let n_sect = read_u8(sym_bytes, off + 5)? as usize;
                            let n_value = read_u64(sym_bytes, off + 8, endian)?;
                            // Skip STAB debug entries (N_STAB = 0xe0).
                            if (n_type & 0xe0) != 0 {
                                continue;
                            }
                            let name = read_cstr(str_bytes, n_strx);
                            if name.is_empty() {
                                continue;
                            }
                            let sec_name = n_sect
                                .checked_sub(1)
                                .and_then(|index| sections.get(index))
                                .map_or_default(|section| section.name.clone());
                            let bind = if (n_type & 0x01) != 0 {
                                "GLOBAL"
                            } else {
                                "LOCAL"
                            };
                            symbols.push(AnalyzedSymbol {
                                name,
                                addr: n_value,
                                size: 0,
                                bind: bind.to_owned(),
                                kind: "SECT".to_owned(),
                                section: sec_name,
                                source: "LC_SYMTAB".to_owned(),
                            });
                        }
                    }
                }
            }
            0x8000_0028 => {
                // LC_MAIN
                if cmdsize >= 24 {
                    entry_off = Some(read_u64(data, lc_off + 8, endian)?);
                }
            }
            _ => {}
        }

        lc_off += cmdsize;
    }

    let entry_addr = match entry_off {
        Some(eoff) => text_seg_vmaddr.saturating_add(eoff.saturating_sub(text_seg_fileoff)),
        None => 0,
    };

    Ok(finalize_analysis(
        data,
        BinaryFormat::MachO64,
        macho_cpu_name(cputype).to_owned(),
        64,
        endian,
        entry_addr,
        text_seg_vmaddr,
        sections,
        symbols,
    ))
}

// ============================================================================
// Common Function Discovery, String Extraction & x86_64 Instruction Disassembly
// ============================================================================

fn slice_section_bytes(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}

fn address_in_exec_section(addr: u64, sections: &[AnalyzedSection]) -> Option<&AnalyzedSection> {
    sections.iter().find(|section| {
        section.executable
            && addr >= section.addr
            && addr < section.addr.saturating_add(section.size)
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "each format parser passes its header fields and tables straight through"
)]
fn finalize_analysis(
    data: &[u8],
    format: BinaryFormat,
    arch: String,
    bits: u32,
    endian: Endian,
    entry_addr: u64,
    image_base: u64,
    sections: Vec<AnalyzedSection>,
    symbols: Vec<AnalyzedSymbol>,
) -> BinaryAnalysis {
    // 1. Seed functions from symbol tables and entrypoint.
    let mut func_by_addr: BTreeMap<u64, AnalyzedFunction> = BTreeMap::new();
    for sym in &symbols {
        if sym.addr == 0 {
            continue;
        }
        let in_exec = address_in_exec_section(sym.addr, &sections);
        let is_func_sym = sym.kind == "FUNC"
            || sym.kind == "IFUNC"
            || (in_exec.is_some()
                && matches!(sym.kind.as_str(), "NOTYPE" | "SECT")
                && !sym.name.starts_with(".L")
                && !sym.name.starts_with('$'));
        if is_func_sym {
            let sec_name = if sym.section.is_empty() {
                in_exec.map_or_default(|section| section.name.clone())
            } else {
                sym.section.clone()
            };
            func_by_addr
                .entry(sym.addr)
                .or_insert_with(|| AnalyzedFunction {
                    name: sym.name.clone(),
                    addr: sym.addr,
                    size: sym.size,
                    section: sec_name,
                    source: sym.source.clone(),
                });
        }
    }

    if entry_addr != 0 {
        if let Some(sec) = address_in_exec_section(entry_addr, &sections) {
            func_by_addr
                .entry(entry_addr)
                .or_insert_with(|| AnalyzedFunction {
                    name: "_start".to_owned(),
                    addr: entry_addr,
                    size: 0,
                    section: sec.name.clone(),
                    source: "entrypoint".to_owned(),
                });
        }
    }

    // 2. Extract printable ASCII/UTF-8 strings from allocated non-executable data sections.
    let mut strings = Vec::new();
    for sec in &sections {
        if strings.len() >= MAX_EXTRACTED_STRINGS {
            break;
        }
        if !sec.allocatable || sec.executable || sec.nobits {
            continue;
        }
        if matches!(
            sec.kind.as_str(),
            "SYMTAB" | "DYNSYM" | "RELA" | "REL" | "DYNAMIC" | "HASH"
        ) {
            continue;
        }
        if let Some(bytes) = slice_section_bytes(data, sec.offset, sec.size) {
            extract_strings_from_slice(
                bytes,
                sec.addr,
                &sec.name,
                MAX_EXTRACTED_STRINGS,
                &mut strings,
            );
        }
    }

    // 3. Disassemble executable sections for x86_64 and discover CALL targets + xrefs.
    let mut instructions = Vec::new();
    let mut raw_xrefs: Vec<(u64, u64, String)> = Vec::new();

    if arch == "x86_64" {
        for sec in &sections {
            if !sec.executable || sec.nobits || instructions.len() >= MAX_DECODED_INSTRUCTIONS {
                continue;
            }
            let Some(bytes) = slice_section_bytes(data, sec.offset, sec.size) else {
                continue;
            };
            decode_x86_64_section(
                bytes,
                sec.addr,
                &sec.name,
                MAX_DECODED_INSTRUCTIONS,
                &mut instructions,
                &mut raw_xrefs,
            );
        }
    }

    // 4. Promote direct `call` targets inside executable sections to discovered functions if unnamed.
    let mut discovered_targets = BTreeSet::new();
    for (_from, to, kind) in &raw_xrefs {
        if kind == "call" && !func_by_addr.contains_key(to) {
            discovered_targets.insert(*to);
        }
    }
    for target in discovered_targets {
        if let Some(sec) = address_in_exec_section(target, &sections) {
            func_by_addr.insert(
                target,
                AnalyzedFunction {
                    name: format!("sub_{target:x}"),
                    addr: target,
                    size: 0,
                    section: sec.name.clone(),
                    source: "call_target".to_owned(),
                },
            );
        }
    }

    // 5. Infer missing function sizes up to next function or end of enclosing section.
    let mut functions: Vec<AnalyzedFunction> = func_by_addr.into_values().collect();
    for i in 0..functions.len() {
        let Some(cur_addr) = functions
            .get(i)
            .filter(|func| func.size == 0)
            .map(|func| func.addr)
        else {
            continue;
        };
        let sec_end = address_in_exec_section(cur_addr, &sections).map_or(cur_addr, |section| {
            section.addr.saturating_add(section.size)
        });
        let next_func_addr = functions
            .get(i + 1)
            .map(|func| func.addr)
            .filter(|&next| next > cur_addr && next <= sec_end);
        let end_addr = next_func_addr.unwrap_or(sec_end);
        if let Some(func) = functions.get_mut(i) {
            func.size = end_addr.saturating_sub(cur_addr);
        }
    }

    // 6. Attach enclosing function names to instructions and xrefs.
    for insn in &mut instructions {
        insn.func_name = find_enclosing_function(insn.addr, &functions).map(str::to_owned);
    }

    let xrefs = raw_xrefs
        .into_iter()
        .map(|(from_addr, to_addr, kind)| AnalyzedXref {
            from_addr,
            to_addr,
            kind,
            from_func: find_enclosing_function(from_addr, &functions).map(str::to_owned),
            to_func: find_exact_or_enclosing_function(to_addr, &functions).map(str::to_owned),
        })
        .collect();

    BinaryAnalysis {
        format,
        arch,
        bits,
        endian,
        entry_addr,
        image_base,
        sections,
        symbols,
        functions,
        instructions,
        strings,
        xrefs,
    }
}

fn find_enclosing_function(addr: u64, functions: &[AnalyzedFunction]) -> Option<&str> {
    let idx = functions.partition_point(|func| func.addr <= addr);
    let cand = functions.get(idx.checked_sub(1)?)?;
    if addr >= cand.addr && (cand.size == 0 || addr < cand.addr.saturating_add(cand.size)) {
        Some(cand.name.as_str())
    } else {
        None
    }
}

fn find_exact_or_enclosing_function(addr: u64, functions: &[AnalyzedFunction]) -> Option<&str> {
    if let Ok(idx) = functions.binary_search_by_key(&addr, |func| func.addr) {
        return functions.get(idx).map(|func| func.name.as_str());
    }
    find_enclosing_function(addr, functions)
}

fn is_printable_string_byte(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte) || byte == b'\t'
}

fn extract_strings_from_slice(
    bytes: &[u8],
    base_addr: u64,
    section_name: &str,
    budget: usize,
    out: &mut Vec<AnalyzedString>,
) {
    let mut i = 0usize;
    while out.len() < budget {
        let Some(&byte) = bytes.get(i) else {
            break;
        };
        if is_printable_string_byte(byte) {
            let start = i;
            while bytes
                .get(i)
                .is_some_and(|&next| is_printable_string_byte(next))
                && (i - start) < 2048
            {
                i += 1;
            }
            let run_len = i - start;
            if run_len >= MIN_EXTRACTED_STRING_LEN {
                if let Some(text) = bytes
                    .get(start..i)
                    .and_then(|run| std::str::from_utf8(run).ok())
                {
                    out.push(AnalyzedString {
                        addr: base_addr.saturating_add(start as u64),
                        length: run_len,
                        encoding: "ascii".to_owned(),
                        value: text.to_owned(),
                        section: section_name.to_owned(),
                    });
                }
            }
        } else {
            i += 1;
        }
    }
}

// ============================================================================
// Safe x86_64 Instruction Decoder
// ============================================================================

const REG64_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

const REG32_NAMES: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d",
    "r13d", "r14d", "r15d",
];

const JCC_NAMES: [&str; 16] = [
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge",
    "jle", "jg",
];

#[expect(
    clippy::indexing_slicing,
    reason = "the index is masked to 0..16, the length of both tables"
)]
fn reg_name(idx: u8, is_64: bool) -> &'static str {
    let i = (idx & 0x0f) as usize;
    if is_64 {
        REG64_NAMES[i]
    } else {
        REG32_NAMES[i]
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "the index is masked to 0..16, the table length"
)]
fn jcc_name(opcode: u8) -> &'static str {
    JCC_NAMES[usize::from(opcode & 0x0f)]
}

const GROUP1_NAMES: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];

#[expect(
    clippy::indexing_slicing,
    reason = "the index is masked to 0..8, the table length"
)]
fn group1_name(modrm: u8) -> &'static str {
    GROUP1_NAMES[usize::from((modrm >> 3) & 0x07)]
}

struct ModRmDecoded {
    len: usize,
    reg: u8,
    rm_text: String,
    rip_disp: Option<i32>,
}

/// Decode ModR/M (+ optional SIB + disp8/disp32) starting at `code[offset]`.
fn decode_modrm(code: &[u8], offset: usize, rex: u8, is_64: bool) -> Option<ModRmDecoded> {
    let modrm = *code.get(offset)?;
    let mod_bits = (modrm >> 6) & 0x03;
    let reg_field = ((modrm >> 3) & 0x07) | (if (rex & 0x04) != 0 { 8 } else { 0 });
    let rm_low = modrm & 0x07;
    let rex_b = if (rex & 0x01) != 0 { 8 } else { 0 };

    if mod_bits == 0b11 {
        return Some(ModRmDecoded {
            len: 1,
            reg: reg_field,
            rm_text: reg_name(rm_low | rex_b, is_64).to_owned(),
            rip_disp: None,
        });
    }

    // RIP-relative addressing: mod == 00, rm_low == 101
    if mod_bits == 0b00 && rm_low == 0b101 {
        let disp = i32::from_le_bytes(array_at(code, offset + 1)?);
        let sign = if disp < 0 { "-" } else { "+" };
        let mag = disp.unsigned_abs();
        return Some(ModRmDecoded {
            len: 5,
            reg: reg_field,
            rm_text: format!("[rip {sign} 0x{mag:x}]"),
            rip_disp: Some(disp),
        });
    }

    let mut cur = offset + 1;

    let mut base_low = rm_low;
    let base_desc: String = if rm_low == 0b100 {
        // SIB byte present
        let sib = *code.get(cur)?;
        cur += 1;
        let scale = 1u8 << ((sib >> 6) & 0x03);
        let index_low = (sib >> 3) & 0x07;
        base_low = sib & 0x07;
        let rex_x = if (rex & 0x02) != 0 { 8 } else { 0 };
        let index_idx = index_low | rex_x;
        if mod_bits == 0b00 && base_low == 0b101 {
            // disp32 without base register
            let disp = i32::from_le_bytes(array_at(code, cur)?);
            cur += 4;
            let rm_text = if index_idx == 4 {
                format!("[0x{:x}]", i64::from(disp))
            } else {
                format!("[{}*{scale} + 0x{:x}]", reg_name(index_idx, true), disp)
            };
            return Some(ModRmDecoded {
                len: cur - offset,
                reg: reg_field,
                rm_text,
                rip_disp: None,
            });
        }
        let base_name = reg_name(base_low | rex_b, true);
        if index_idx == 4 {
            base_name.to_owned()
        } else {
            format!("{base_name} + {}*{scale}", reg_name(index_idx, true))
        }
    } else {
        reg_name(base_low | rex_b, true).to_owned()
    };

    match mod_bits {
        0b00 => Some(ModRmDecoded {
            len: cur - offset,
            reg: reg_field,
            rm_text: format!("[{base_desc}]"),
            rip_disp: None,
        }),
        0b01 => {
            let disp = code.get(cur)?.cast_signed();
            cur += 1;
            let sign = if disp < 0 { "-" } else { "+" };
            let mag = disp.unsigned_abs();
            Some(ModRmDecoded {
                len: cur - offset,
                reg: reg_field,
                rm_text: if disp == 0 {
                    format!("[{base_desc}]")
                } else {
                    format!("[{base_desc} {sign} 0x{mag:x}]")
                },
                rip_disp: None,
            })
        }
        0b10 => {
            let disp = i32::from_le_bytes(array_at(code, cur)?);
            cur += 4;
            let sign = if disp < 0 { "-" } else { "+" };
            let mag = disp.unsigned_abs();
            Some(ModRmDecoded {
                len: cur - offset,
                reg: reg_field,
                rm_text: format!("[{base_desc} {sign} 0x{mag:x}]"),
                rip_disp: None,
            })
        }
        _ => None,
    }
}

fn decode_x86_64_section(
    code: &[u8],
    base_addr: u64,
    section_name: &str,
    budget: usize,
    out_insns: &mut Vec<AnalyzedInstruction>,
    out_xrefs: &mut Vec<(u64, u64, String)>,
) {
    let mut pc = 0usize;
    while pc < code.len() && out_insns.len() < budget {
        let insn_addr = base_addr.saturating_add(pc as u64);
        let Some(tail) = code.get(pc..) else {
            break;
        };

        let (len, mnemonic, operands, xref) = decode_one_x86_64(tail, insn_addr);
        let step = len.max(1).min(tail.len());
        let bytes_hex = hex::encode(tail.get(..step).unwrap_or(tail));

        if let Some((target, kind)) = xref {
            out_xrefs.push((insn_addr, target, kind));
        }

        out_insns.push(AnalyzedInstruction {
            addr: insn_addr,
            size: step,
            bytes_hex,
            mnemonic,
            operands,
            func_name: None,
            section: section_name.to_owned(),
        });

        pc += step;
    }
}

fn rel_target(insn_addr: u64, insn_len: usize, disp: i64) -> u64 {
    insn_addr
        .wrapping_add(insn_len as u64)
        .wrapping_add_signed(disp)
}

type DecodedInsn = (usize, String, String, Option<(u64, String)>);

fn raw_byte(bytes: &[u8]) -> DecodedInsn {
    let operand = bytes.first().map_or_default(|byte| format!("0x{byte:02x}"));
    (1, "db".to_owned(), operand, None)
}

fn decode_one_x86_64(bytes: &[u8], insn_addr: u64) -> DecodedInsn {
    // Check 4-byte CET prologue `endbr64`: F3 0F 1E FA
    if bytes.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) {
        return (4, "endbr64".to_owned(), String::new(), None);
    }

    // Consume legacy prefixes (0x66, 0xF2, 0xF3, segment overrides) up to 4 bytes.
    let mut idx = 0usize;
    while idx < 4
        && matches!(
            bytes.get(idx),
            Some(0x66 | 0xf2 | 0xf3 | 0x2e | 0x3e | 0x26 | 0x64 | 0x65)
        )
    {
        idx += 1;
    }

    // Optional REX prefix (0x40..=0x4F)
    let mut rex = 0u8;
    if let Some(&prefix @ 0x40..=0x4f) = bytes.get(idx) {
        rex = prefix;
        idx += 1;
    }
    let rex_w = (rex & 0x08) != 0;
    let rex_b = if (rex & 0x01) != 0 { 8 } else { 0 };

    let Some(&op) = bytes.get(idx) else {
        return raw_byte(bytes);
    };
    idx += 1;

    match op {
        0x90 if rex == 0 => (idx, "nop".to_owned(), String::new(), None),
        0xc3 => (idx, "ret".to_owned(), String::new(), None),
        0xc2 => {
            if let Some(imm) = array_at(bytes, idx) {
                let val = u16::from_le_bytes(imm);
                (idx + 2, "ret".to_owned(), format!("0x{val:x}"), None)
            } else {
                raw_byte(bytes)
            }
        }
        0xc9 => (idx, "leave".to_owned(), String::new(), None),
        0xcc => (idx, "int3".to_owned(), String::new(), None),

        // push r64 (0x50..=0x57)
        0x50..=0x57 => {
            let reg = (op - 0x50) | rex_b;
            (idx, "push".to_owned(), reg_name(reg, true).to_owned(), None)
        }
        // pop r64 (0x58..=0x5F)
        0x58..=0x5f => {
            let reg = (op - 0x58) | rex_b;
            (idx, "pop".to_owned(), reg_name(reg, true).to_owned(), None)
        }

        // call rel32 (0xE8)
        0xe8 => {
            if let Some(rel) = array_at(bytes, idx) {
                let disp = i32::from_le_bytes(rel);
                let total_len = idx + 4;
                let target = rel_target(insn_addr, total_len, i64::from(disp));
                (
                    total_len,
                    "call".to_owned(),
                    format!("0x{target:x}"),
                    Some((target, "call".to_owned())),
                )
            } else {
                raw_byte(bytes)
            }
        }

        // jmp rel32 (0xE9)
        0xe9 => {
            if let Some(rel) = array_at(bytes, idx) {
                let disp = i32::from_le_bytes(rel);
                let total_len = idx + 4;
                let target = rel_target(insn_addr, total_len, i64::from(disp));
                (
                    total_len,
                    "jmp".to_owned(),
                    format!("0x{target:x}"),
                    Some((target, "jmp".to_owned())),
                )
            } else {
                raw_byte(bytes)
            }
        }

        // jmp rel8 (0xEB)
        0xeb => {
            if let Some(&rel8) = bytes.get(idx) {
                let disp = rel8.cast_signed();
                let total_len = idx + 1;
                let target = rel_target(insn_addr, total_len, i64::from(disp));
                (
                    total_len,
                    "jmp".to_owned(),
                    format!("0x{target:x}"),
                    Some((target, "jmp".to_owned())),
                )
            } else {
                raw_byte(bytes)
            }
        }

        // Jcc rel8 (0x70..=0x7F)
        0x70..=0x7f => {
            if let Some(&rel8) = bytes.get(idx) {
                let disp = rel8.cast_signed();
                let total_len = idx + 1;
                let target = rel_target(insn_addr, total_len, i64::from(disp));
                let mnem = jcc_name(op);
                (
                    total_len,
                    mnem.to_owned(),
                    format!("0x{target:x}"),
                    Some((target, "cond_jmp".to_owned())),
                )
            } else {
                raw_byte(bytes)
            }
        }

        // Two-byte escape 0x0F
        0x0f => {
            let Some(&op2) = bytes.get(idx) else {
                return raw_byte(bytes);
            };
            idx += 1;
            match op2 {
                0x05 => (idx, "syscall".to_owned(), String::new(), None),
                0x0b => (idx, "ud2".to_owned(), String::new(), None),
                0x1f => {
                    // Multi-byte NOP: 0F 1F /0
                    if let Some(decoded) = decode_modrm(bytes, idx, rex, rex_w) {
                        (idx + decoded.len, "nop".to_owned(), decoded.rm_text, None)
                    } else {
                        raw_byte(bytes)
                    }
                }
                0x80..=0x8f => {
                    // Jcc rel32
                    if let Some(rel) = array_at(bytes, idx) {
                        let disp = i32::from_le_bytes(rel);
                        let total_len = idx + 4;
                        let target = rel_target(insn_addr, total_len, i64::from(disp));
                        let mnem = jcc_name(op2);
                        (
                            total_len,
                            mnem.to_owned(),
                            format!("0x{target:x}"),
                            Some((target, "cond_jmp".to_owned())),
                        )
                    } else {
                        raw_byte(bytes)
                    }
                }
                0xb6 | 0xb7 => {
                    if let Some(decoded) = decode_modrm(bytes, idx, rex, rex_w) {
                        let total_len = idx + decoded.len;
                        (
                            total_len,
                            "movzx".to_owned(),
                            format!("{}, {}", reg_name(decoded.reg, rex_w), decoded.rm_text),
                            None,
                        )
                    } else {
                        raw_byte(bytes)
                    }
                }
                _ => raw_byte(bytes),
            }
        }

        // mov r/m, reg (0x89) | mov reg, r/m (0x8B) | lea reg, m (0x8D)
        0x89 | 0x8b | 0x8d => {
            if let Some(decoded) = decode_modrm(bytes, idx, rex, rex_w) {
                let total_len = idx + decoded.len;
                let rname = reg_name(decoded.reg, rex_w);
                let (mnem, ops) = match op {
                    0x89 => ("mov", format!("{}, {rname}", decoded.rm_text)),
                    0x8b => ("mov", format!("{rname}, {}", decoded.rm_text)),
                    _ => ("lea", format!("{rname}, {}", decoded.rm_text)),
                };
                let xref = decoded.rip_disp.map(|disp| {
                    let target = rel_target(insn_addr, total_len, i64::from(disp));
                    (target, "data_rip".to_owned())
                });
                (total_len, mnem.to_owned(), ops, xref)
            } else {
                raw_byte(bytes)
            }
        }

        // ALU r/m, reg / reg, r/m: add(01/03), sub(29/2B), xor(31/33), cmp(39/3B), test(85)
        0x01 | 0x03 | 0x29 | 0x2b | 0x31 | 0x33 | 0x39 | 0x3b | 0x85 => {
            if let Some(decoded) = decode_modrm(bytes, idx, rex, rex_w) {
                let total_len = idx + decoded.len;
                let rname = reg_name(decoded.reg, rex_w);
                let mnem = match op {
                    0x01 | 0x03 => "add",
                    0x29 | 0x2b => "sub",
                    0x31 | 0x33 => "xor",
                    0x39 | 0x3b => "cmp",
                    _ => "test",
                };
                let ops = if matches!(op, 0x03 | 0x2b | 0x33 | 0x3b) {
                    format!("{rname}, {}", decoded.rm_text)
                } else {
                    format!("{}, {rname}", decoded.rm_text)
                };
                (total_len, mnem.to_owned(), ops, None)
            } else {
                raw_byte(bytes)
            }
        }

        // Group 1 immediate8 (0x83): add/or/adc/sbb/and/sub/xor/cmp r/m, imm8
        0x83 => {
            if let Some(decoded) = decode_modrm(bytes, idx, rex, rex_w) {
                if let (Some(&modrm), Some(&imm8)) = (bytes.get(idx), bytes.get(idx + decoded.len))
                {
                    let mnem = group1_name(modrm);
                    let val = imm8.cast_signed();
                    let lit = if val < 0 {
                        format!("-0x{:x}", val.unsigned_abs())
                    } else {
                        format!("0x{val:x}")
                    };
                    return (
                        idx + decoded.len + 1,
                        mnem.to_owned(),
                        format!("{}, {lit}", decoded.rm_text),
                        None,
                    );
                }
            }
            raw_byte(bytes)
        }

        // Group 1 immediate32 (0x81)
        0x81 => {
            if let Some(decoded) = decode_modrm(bytes, idx, rex, rex_w) {
                if let (Some(&modrm), Some(imm)) =
                    (bytes.get(idx), array_at(bytes, idx + decoded.len))
                {
                    let mnem = group1_name(modrm);
                    let val = u32::from_le_bytes(imm);
                    return (
                        idx + decoded.len + 4,
                        mnem.to_owned(),
                        format!("{}, 0x{val:x}", decoded.rm_text),
                        None,
                    );
                }
            }
            raw_byte(bytes)
        }

        // mov r/m, imm32 (0xC7 /0)
        0xc7 => {
            if let Some(decoded) = decode_modrm(bytes, idx, rex, rex_w) {
                if let Some(imm) = array_at(bytes, idx + decoded.len) {
                    let val = u32::from_le_bytes(imm);
                    return (
                        idx + decoded.len + 4,
                        "mov".to_owned(),
                        format!("{}, 0x{val:x}", decoded.rm_text),
                        None,
                    );
                }
            }
            raw_byte(bytes)
        }

        // mov reg, imm32 / imm64 (0xB8..=0xBF)
        0xb8..=0xbf => {
            let reg = (op - 0xb8) | rex_b;
            if rex_w {
                if let Some(imm) = array_at(bytes, idx) {
                    let val = u64::from_le_bytes(imm);
                    return (
                        idx + 8,
                        "mov".to_owned(),
                        format!("{}, 0x{val:x}", reg_name(reg, true)),
                        None,
                    );
                }
            } else if let Some(imm) = array_at(bytes, idx) {
                let val = u32::from_le_bytes(imm);
                return (
                    idx + 4,
                    "mov".to_owned(),
                    format!("{}, 0x{val:x}", reg_name(reg, false)),
                    None,
                );
            }
            raw_byte(bytes)
        }

        // Group 5 (0xFF): inc/dec/call indirect/jmp indirect/push
        0xff => {
            if let (Some(&modrm), Some(decoded)) =
                (bytes.get(idx), decode_modrm(bytes, idx, rex, true))
            {
                let total_len = idx + decoded.len;
                let subop = (modrm >> 3) & 0x07;
                match subop {
                    2 => {
                        let xref = decoded.rip_disp.map(|disp| {
                            (
                                rel_target(insn_addr, total_len, i64::from(disp)),
                                "call_indirect".to_owned(),
                            )
                        });
                        (total_len, "call".to_owned(), decoded.rm_text, xref)
                    }
                    4 => {
                        let xref = decoded.rip_disp.map(|disp| {
                            (
                                rel_target(insn_addr, total_len, i64::from(disp)),
                                "jmp_indirect".to_owned(),
                            )
                        });
                        (total_len, "jmp".to_owned(), decoded.rm_text, xref)
                    }
                    6 => (total_len, "push".to_owned(), decoded.rm_text, None),
                    _ => raw_byte(bytes),
                }
            } else {
                raw_byte(bytes)
            }
        }

        _ => raw_byte(bytes),
    }
}
