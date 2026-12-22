//! Mach-O 64 parser.

use crate::{
    native_analyzer::{
        analysis::finalize_analysis,
        byte_reader::{read_cstr, read_name16, read_u8, read_u32, read_u64, slice_section_bytes},
        image::{
            AnalyzedSection, AnalyzedSymbol, BinaryAnalysis, BinaryFormat, Endian, MAX_SECTIONS,
            MAX_TABLE_SYMBOLS, SymbolBudget,
        },
    },
    types::DisasmError,
};

fn macho_cpu_name(cputype: u32) -> &'static str {
    match cputype {
        0x0100_0007 => "x86_64",
        0x0100_000c => "aarch64",
        7 => "x86",
        12 => "arm",
        _ => "unknown",
    }
}

pub(super) fn parse_macho64(data: &[u8], endian: Endian) -> Result<BinaryAnalysis, DisasmError> {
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
    let mut budget = SymbolBudget::new();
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
                        if sec_off.saturating_add(80) > lc_off + cmdsize
                            || sections.len() >= MAX_SECTIONS
                        {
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
                        for i in 0..nsyms.min(MAX_TABLE_SYMBOLS) {
                            let off = i * 16;
                            if off + 16 > sym_bytes.len() || !budget.take_entry() {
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
                            budget.count_name(&name);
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
