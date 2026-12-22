//! PE32 and PE32+ parser.

use crate::{
    native_analyzer::{
        analysis::finalize_analysis,
        byte_reader::{read_fixed_ascii, read_u16, read_u32, read_u64},
        image::{AnalyzedSection, BinaryAnalysis, BinaryFormat, Endian},
    },
    types::DisasmError,
};

fn pe_machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0xaa64 => "aarch64",
        0x01c0 | 0x01c4 => "arm",
        _ => "unknown",
    }
}

pub(super) fn parse_pe(data: &[u8]) -> Result<BinaryAnalysis, DisasmError> {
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
