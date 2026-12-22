//! ELF64 parser.

use crate::{
    native_analyzer::{
        analysis::finalize_analysis,
        byte_reader::{read_cstr, read_u8, read_u16, read_u32, read_u64, slice_section_bytes},
        image::{
            AnalyzedSection, AnalyzedSymbol, BinaryAnalysis, BinaryFormat, Endian, MAX_SECTIONS,
            MAX_TABLE_SYMBOLS, SymbolBudget,
        },
    },
    types::DisasmError,
};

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

pub(super) fn parse_elf64(data: &[u8]) -> Result<BinaryAnalysis, DisasmError> {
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
            .map_err(|error| DisasmError::BinaryParse(format!("e_phoff is too large: {error}")))?;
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
            .map_err(|error| DisasmError::BinaryParse(format!("e_shoff is too large: {error}")))?;
        let mut sh_name_offsets = Vec::with_capacity(section_count.min(MAX_SECTIONS));
        for i in 0..section_count.min(MAX_SECTIONS) {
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
    let mut budget = SymbolBudget::new();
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
        for i in 1..count.min(MAX_TABLE_SYMBOLS) {
            if !budget.take_entry() {
                break;
            }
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
            budget.count_name(&name);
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
