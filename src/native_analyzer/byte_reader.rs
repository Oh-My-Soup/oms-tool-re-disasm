//! Bounds-checked reads from the raw file.

use crate::{native_analyzer::image::Endian, types::DisasmError};

pub(super) fn read_u8(data: &[u8], offset: usize) -> Result<u8, DisasmError> {
    data.get(offset).copied().ok_or_else(|| {
        DisasmError::BinaryParse(format!(
            "unexpected EOF reading u8 at offset 0x{offset:x} (len=0x{:x})",
            data.len()
        ))
    })
}

pub(super) fn read_u16(data: &[u8], offset: usize, endian: Endian) -> Result<u16, DisasmError> {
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

pub(super) fn read_u32(data: &[u8], offset: usize, endian: Endian) -> Result<u32, DisasmError> {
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

pub(super) fn read_u64(data: &[u8], offset: usize, endian: Endian) -> Result<u64, DisasmError> {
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

/// Longest name that is kept. Every symbol can point to the same long text, so the file size does
/// not limit how much memory all names need.
const MAX_NAME_BYTES: usize = 1024;

/// Read a name that ends with a NUL byte. A longer name than [`MAX_NAME_BYTES`] is cut.
pub(super) fn read_cstr(table: &[u8], offset: usize) -> String {
    let tail = table.get(offset..).unwrap_or_default();
    let window = tail.get(..MAX_NAME_BYTES).unwrap_or(tail);
    match window.split(|&byte| byte == 0).next() {
        Some(name) if name.len() < window.len() => String::from_utf8_lossy(name).into_owned(),
        // The cut can be inside a character.
        _ => String::from_utf8_lossy(window)
            .trim_end_matches(char::REPLACEMENT_CHARACTER)
            .to_owned(),
    }
}

pub(super) fn read_fixed_ascii(bytes: &[u8]) -> String {
    let text = bytes.split(|&byte| byte == 0).next().unwrap_or(bytes);
    String::from_utf8_lossy(text).trim().to_owned()
}

pub(super) fn read_name16(data: &[u8], offset: usize) -> Result<String, DisasmError> {
    array_at::<16>(data, offset)
        .map(|name| read_fixed_ascii(&name))
        .ok_or_else(|| {
            DisasmError::BinaryParse(format!(
                "unexpected EOF reading name at offset 0x{offset:x} (len=0x{:x})",
                data.len()
            ))
        })
}

pub(super) fn array_at<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..)?.first_chunk().copied()
}

pub(super) fn slice_section_bytes(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}
