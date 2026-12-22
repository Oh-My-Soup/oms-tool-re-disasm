//! `x86_64` instruction decoder.

use crate::native_analyzer::{byte_reader::array_at, image::AnalyzedInstruction};

/// Maximum instructions decoded per binary to guarantee bounded memory & latency.
pub const MAX_DECODED_INSTRUCTIONS: usize = 50_000;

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

pub(super) fn decode_x86_64_section(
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
