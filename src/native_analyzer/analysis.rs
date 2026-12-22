//! Format detection and the steps that all formats share: functions, strings and references.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    native_analyzer::{
        byte_reader::slice_section_bytes,
        elf::parse_elf64,
        image::{
            AnalyzedFunction, AnalyzedSection, AnalyzedString, AnalyzedSymbol, AnalyzedXref,
            BinaryAnalysis, BinaryFormat, Endian,
        },
        macho::parse_macho64,
        pe::parse_pe,
        x86_64::{MAX_DECODED_INSTRUCTIONS, decode_x86_64_section},
    },
    types::DisasmError,
};

/// Minimum printable character run length extracted into the `strings` table.
pub const MIN_EXTRACTED_STRING_LEN: usize = 4;

/// Maximum strings extracted per binary to guarantee bounded memory.
pub const MAX_EXTRACTED_STRINGS: usize = 25_000;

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
pub(super) fn finalize_analysis(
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
    // Sections do not overlap in a real file, but the headers can list the same bytes many times.
    let mut unread_bytes = data.len();
    for sec in &sections {
        if strings.len() >= MAX_EXTRACTED_STRINGS || unread_bytes == 0 {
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
            let bytes = bytes.get(..unread_bytes).unwrap_or(bytes);
            unread_bytes = unread_bytes.saturating_sub(bytes.len());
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
