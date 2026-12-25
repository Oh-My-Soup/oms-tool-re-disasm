//! Integration and security tests for `oms-tool-re-disasm`
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, R13, B5, Phase 3).

#![forbid(unsafe_code)]
#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::{
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, BranchId, CapabilitySpec, ConnectionEpoch, ContentBlock, ContractSlot,
    LogicalCallId, ModuleId, ModuleManifest, ModuleTransport, MountMode, NetworkProtocol,
    PublisherId, RedirectPolicy, ResourceHandleId, SchedulingClass, SessionId, SpeculationClass,
    ToolInvocation, TrustClass, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, RpcToolClient, SdkError, Tool,
    ToolExecutionContext, default_handshake_info,
};
use oms_tool_re_disasm::{
    AnalyzedFunction, BridgeRpcError, BridgeRpcRequest, BridgeRpcResponse,
    DISASM_SCRIPT_EXEC_HANDLE, DISASM_TOOL_ID, DisasmAction, DisasmError, DisasmInput, DisasmTool,
    DisasmToolConfig, ExternalBridgeTransport, ExternalDisasmBridge, IDA_WORKER_HANDLE, MODULE_ID,
    MockExternalBridgeTransport, SqlAnalysisDb, analyze_binary_bytes, analyze_disasm_action,
    module_manifest_toml,
};
use oms_wire::{WireDeadlines, WireLimits};

fn make_invocation_with_caps(
    call_id: u64,
    args: serde_json::Value,
    caps: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: DISASM_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: caps,
    }
}

fn make_invocation(call_id: u64, args: serde_json::Value) -> ToolInvocation {
    make_invocation_with_caps(call_id, args, Vec::new())
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in re-disasm test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn script_exec_cap() -> CapabilitySpec {
    CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![
            ResourceHandleId::new(DISASM_SCRIPT_EXEC_HANDLE).expect("valid handle"),
        ],
        allow_network: false,
    }
}

// ============================================================================
// Synthetic Binary Builders (Zero Unsafe, Byte-Exact ELF64 / PE32+ / Mach-O 64)
// ============================================================================

/// Build a valid minimal ELF64 `x86_64` binary containing:
/// - `.text` at `0x401000`:
///   - `main` (`0x401000`, size 13): `push rbp; mov rbp, rsp; call 0x401010; xor eax, eax; pop rbp; ret`
///   - 3-byte `nop` alignment (`0x40100d..0x401010`)
///   - `helper` (`0x401010`, size 6): `push rbp; mov rbp, rsp; pop rbp; ret`
/// - `.rodata` at `0x402000`: `"OMS_DISASM_MAGIC_BANNER\0helper_diagnostic_ok\0"`
/// - `.symtab` + `.strtab` + `.shstrtab` with `STT_FUNC` symbols `main` and `helper`.
fn build_synthetic_elf64_x86_64() -> Vec<u8> {
    let mut text_code: Vec<u8> = Vec::new();
    // main @ 0x401000:
    text_code.push(0x55); // 0x401000: push rbp
    text_code.extend_from_slice(&[0x48, 0x89, 0xe5]); // 0x401001: mov rbp, rsp
    text_code.extend_from_slice(&[0xe8, 0x07, 0x00, 0x00, 0x00]); // 0x401004: call 0x401010 (next=0x401009 + 7)
    text_code.extend_from_slice(&[0x31, 0xc0]); // 0x401009: xor eax, eax
    text_code.push(0x5d); // 0x40100b: pop rbp
    text_code.push(0xc3); // 0x40100c: ret  (13 bytes)
    // padding @ 0x40100d..0x401010:
    text_code.extend_from_slice(&[0x90, 0x90, 0x90]);
    // helper @ 0x401010:
    text_code.push(0x55); // push rbp
    text_code.extend_from_slice(&[0x48, 0x89, 0xe5]); // mov rbp, rsp
    text_code.push(0x5d); // pop rbp
    text_code.push(0xc3); // ret (6 bytes)

    let rodata = b"OMS_DISASM_MAGIC_BANNER\0helper_diagnostic_ok\0".to_vec();

    // .strtab: "\0main\0helper\0"
    let strtab = b"\0main\0helper\0".to_vec();
    let main_str_off: u32 = 1;
    let helper_str_off: u32 = 6;

    // .symtab: 3 entries * 24 bytes (NULL, main, helper)
    let mut symtab = vec![0u8; 24]; // entry 0: STN_UNDEF
    // entry 1: main (STB_GLOBAL=1, STT_FUNC=2 -> st_info = 0x12, st_shndx = 1 (.text))
    symtab.extend_from_slice(&main_str_off.to_le_bytes());
    symtab.push(0x12);
    symtab.push(0);
    symtab.extend_from_slice(&1u16.to_le_bytes());
    symtab.extend_from_slice(&0x40_1000u64.to_le_bytes());
    symtab.extend_from_slice(&13u64.to_le_bytes());
    // entry 2: helper (STB_LOCAL=0, STT_FUNC=2 -> st_info = 0x02, st_shndx = 1 (.text))
    symtab.extend_from_slice(&helper_str_off.to_le_bytes());
    symtab.push(0x02);
    symtab.push(0);
    symtab.extend_from_slice(&1u16.to_le_bytes());
    symtab.extend_from_slice(&0x40_1010u64.to_le_bytes());
    symtab.extend_from_slice(&6u64.to_le_bytes());

    // .shstrtab: "\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0"
    let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0".to_vec();
    let sh_name_text: u32 = 1;
    let sh_name_rodata: u32 = 7;
    let sh_name_symtab: u32 = 15;
    let sh_name_strtab: u32 = 23;
    let sh_name_shstrtab: u32 = 31;

    // File layout:
    // 0x000..0x040: ELF64 header (64B)
    // 0x040..0x078: 1 Program Header PT_LOAD (56B)
    // 0x080..     : .text
    // aligned     : .rodata
    // aligned     : .symtab
    // aligned     : .strtab
    // aligned     : .shstrtab
    // aligned     : Section Header Table (6 * 64B = 384B)
    let mut img = vec![0u8; 0x80];
    let text_off = img.len();
    img.extend_from_slice(&text_code);
    while !img.len().is_multiple_of(16) {
        img.push(0);
    }

    let rodata_off = img.len();
    img.extend_from_slice(&rodata);
    while !img.len().is_multiple_of(8) {
        img.push(0);
    }

    let symtab_off = img.len();
    img.extend_from_slice(&symtab);

    let strtab_off = img.len();
    img.extend_from_slice(&strtab);

    let shstrtab_off = img.len();
    img.extend_from_slice(&shstrtab);
    while !img.len().is_multiple_of(8) {
        img.push(0);
    }

    let shoff = img.len();

    let push_shdr = |buf: &mut Vec<u8>,
                     name: u32,
                     sh_type: u32,
                     flags: u64,
                     addr: u64,
                     offset: u64,
                     size: u64,
                     link: u32,
                     info: u32,
                     align: u64,
                     entsize: u64| {
        buf.extend_from_slice(&name.to_le_bytes());
        buf.extend_from_slice(&sh_type.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&addr.to_le_bytes());
        buf.extend_from_slice(&offset.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&link.to_le_bytes());
        buf.extend_from_slice(&info.to_le_bytes());
        buf.extend_from_slice(&align.to_le_bytes());
        buf.extend_from_slice(&entsize.to_le_bytes());
    };

    // [0] SHT_NULL
    push_shdr(&mut img, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    // [1] .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR = 0x6)
    push_shdr(
        &mut img,
        sh_name_text,
        1,
        0x6,
        0x40_1000,
        text_off as u64,
        text_code.len() as u64,
        0,
        0,
        16,
        0,
    );
    // [2] .rodata (SHT_PROGBITS=1, SHF_ALLOC = 0x2)
    push_shdr(
        &mut img,
        sh_name_rodata,
        1,
        0x2,
        0x40_2000,
        rodata_off as u64,
        rodata.len() as u64,
        0,
        0,
        8,
        0,
    );
    // [3] .symtab (SHT_SYMTAB=2, sh_link=4 (.strtab), entsize=24)
    push_shdr(
        &mut img,
        sh_name_symtab,
        2,
        0,
        0,
        symtab_off as u64,
        symtab.len() as u64,
        4,
        2,
        8,
        24,
    );
    // [4] .strtab (SHT_STRTAB=3)
    push_shdr(
        &mut img,
        sh_name_strtab,
        3,
        0,
        0,
        strtab_off as u64,
        strtab.len() as u64,
        0,
        0,
        1,
        0,
    );
    // [5] .shstrtab (SHT_STRTAB=3)
    push_shdr(
        &mut img,
        sh_name_shstrtab,
        3,
        0,
        0,
        shstrtab_off as u64,
        shstrtab.len() as u64,
        0,
        0,
        1,
        0,
    );

    // Populate ELF64 header at 0x00..0x40
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    img[60..62].copy_from_slice(&6u16.to_le_bytes()); // e_shnum
    img[62..64].copy_from_slice(&5u16.to_le_bytes()); // e_shstrndx

    // Populate PT_LOAD at 0x40..0x78
    img[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[72..80].copy_from_slice(&(text_off as u64).to_le_bytes()); // p_offset
    img[80..88].copy_from_slice(&0x40_1000u64.to_le_bytes()); // p_vaddr
    img[88..96].copy_from_slice(&0x40_1000u64.to_le_bytes()); // p_paddr
    img[96..104].copy_from_slice(&(text_code.len() as u64).to_le_bytes()); // p_filesz
    img[104..112].copy_from_slice(&(text_code.len() as u64).to_le_bytes()); // p_memsz
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    img
}

/// Build a valid minimal PE32+ `x86_64` image (`MZ` + `PE\0\0` + `.text` + `.rdata`).
fn build_synthetic_pe32_plus() -> Vec<u8> {
    let mut pe = vec![0u8; 0x300];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // COFF File Header at 0x84 (20 bytes)
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
    pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // NumberOfSections = 2
    pe[0x94..0x96].copy_from_slice(&0x70u16.to_le_bytes()); // SizeOfOptionalHeader = 0x70
    pe[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // Optional Header (PE32+) at 0x98..0x108
    let opt = 0x98;
    pe[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase

    // Section Table at 0x108 (2 * 40 bytes)
    let s1 = 0x108;
    pe[s1..s1 + 5].copy_from_slice(b".text");
    pe[s1 + 8..s1 + 12].copy_from_slice(&6u32.to_le_bytes()); // VirtualSize
    pe[s1 + 12..s1 + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    pe[s1 + 16..s1 + 20].copy_from_slice(&6u32.to_le_bytes()); // SizeOfRawData
    pe[s1 + 20..s1 + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    pe[s1 + 36..s1 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE | EXECUTE | READ

    let s2 = 0x130;
    pe[s2..s2 + 6].copy_from_slice(b".rdata");
    pe[s2 + 8..s2 + 12].copy_from_slice(&20u32.to_le_bytes());
    pe[s2 + 12..s2 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[s2 + 16..s2 + 20].copy_from_slice(&20u32.to_le_bytes());
    pe[s2 + 20..s2 + 24].copy_from_slice(&0x220u32.to_le_bytes());
    pe[s2 + 36..s2 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes()); // INITIALIZED_DATA | READ

    // Raw .text at 0x200: push rbp; mov rbp, rsp; pop rbp; ret
    pe[0x200..0x206].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);
    // Raw .rdata at 0x220
    pe[0x220..0x233].copy_from_slice(b"PE32PLUS_READY_OK!\0");
    pe
}

/// Build a valid minimal Mach-O 64 `x86_64` image (`0xfeedfacf` + `LC_SEGMENT_64` + `LC_MAIN`).
fn build_synthetic_macho64() -> Vec<u8> {
    let mut mo = vec![0u8; 0x300];
    // mach_header_64 (32 bytes)
    mo[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    mo[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
    mo[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    mo[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2 (LC_SEGMENT_64 + LC_MAIN)
    mo[20..24].copy_from_slice(&(232u32 + 24u32).to_le_bytes()); // sizeofcmds (72 + 2*80 + 24 = 256)

    // LC_SEGMENT_64 at offset 32 (72 + 2*80 = 232 bytes)
    let lc = 32;
    mo[lc..lc + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    mo[lc + 4..lc + 8].copy_from_slice(&232u32.to_le_bytes());
    mo[lc + 8..lc + 14].copy_from_slice(b"__TEXT");
    mo[lc + 24..lc + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    mo[lc + 32..lc + 40].copy_from_slice(&0x1000u64.to_le_bytes()); // vmsize
    mo[lc + 40..lc + 48].copy_from_slice(&0u64.to_le_bytes()); // fileoff
    mo[lc + 48..lc + 56].copy_from_slice(&0x300u64.to_le_bytes()); // filesize
    mo[lc + 56..lc + 60].copy_from_slice(&5u32.to_le_bytes()); // maxprot R|X
    mo[lc + 60..lc + 64].copy_from_slice(&5u32.to_le_bytes()); // initprot R|X
    mo[lc + 64..lc + 68].copy_from_slice(&2u32.to_le_bytes()); // nsects = 2

    // section_64 #1: __text at lc + 72
    let s1 = lc + 72;
    mo[s1..s1 + 6].copy_from_slice(b"__text");
    mo[s1 + 16..s1 + 22].copy_from_slice(b"__TEXT");
    mo[s1 + 32..s1 + 40].copy_from_slice(&0x1_0000_0200u64.to_le_bytes()); // addr
    mo[s1 + 40..s1 + 48].copy_from_slice(&6u64.to_le_bytes()); // size
    mo[s1 + 48..s1 + 52].copy_from_slice(&0x200u32.to_le_bytes()); // offset
    mo[s1 + 64..s1 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes()); // S_ATTR_PURE_INSTRUCTIONS

    // section_64 #2: __cstring at lc + 152
    let s2 = lc + 152;
    mo[s2..s2 + 9].copy_from_slice(b"__cstring");
    mo[s2 + 16..s2 + 22].copy_from_slice(b"__TEXT");
    mo[s2 + 32..s2 + 40].copy_from_slice(&0x1_0000_0220u64.to_le_bytes());
    mo[s2 + 40..s2 + 48].copy_from_slice(&18u64.to_le_bytes());
    mo[s2 + 48..s2 + 52].copy_from_slice(&0x220u32.to_le_bytes());
    mo[s2 + 64..s2 + 68].copy_from_slice(&0x2u32.to_le_bytes()); // S_CSTRING_LITERALS

    // LC_MAIN at offset 264 (24 bytes)
    let lm = lc + 232;
    mo[lm..lm + 4].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    mo[lm + 4..lm + 8].copy_from_slice(&24u32.to_le_bytes());
    mo[lm + 8..lm + 16].copy_from_slice(&0x200u64.to_le_bytes()); // entryoff

    // Code at 0x200 & string at 0x220
    mo[0x200..0x206].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);
    mo[0x220..0x231].copy_from_slice(b"MACHO64_READY_OK\0");
    mo
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn manifest_descriptor_and_backends_action_validate() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml())
        .expect("oms-module.toml must parse and validate");
    assert_eq!(manifest.module_id, ModuleId::new(MODULE_ID).unwrap());
    assert_eq!(manifest.publisher_id, PublisherId::new("oms-dev").unwrap());
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Tool);

    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()));
    let desc = tool.descriptor();
    assert_eq!(desc.tool_id, DISASM_TOOL_ID);
    assert_eq!(desc.mount_mode, MountMode::LazyXdev);
    assert_eq!(desc.speculation_class, SpeculationClass::None);

    let out = tool
        .execute(
            make_invocation(1, serde_json::json!({ "action": "backends" })),
            make_ctx(1),
        )
        .await
        .expect("backends action must succeed");
    assert!(!out.is_error);
    let backends = out.details_json["backends"].as_array().unwrap();
    let ids: Vec<&str> = backends
        .iter()
        .map(|backend| backend["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["native-binary", "ida", "ghidra", "binaryninja"]);
}

#[tokio::test]
async fn elf64_x86_64_open_sql_query_annotate_comments_and_save_output_db() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let elf_path = tmp.path().join("sample.elf");
    std::fs::write(&elf_path, build_synthetic_elf64_x86_64()).expect("write synthetic ELF64");

    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()));

    // 1. Open ELF64 binary with output_db inside workspace
    let open_out = tool
        .execute(
            make_invocation(
                10,
                serde_json::json!({
                    "action": "open",
                    "backend": "native-binary",
                    "file": "sample.elf",
                    "output_db": "db/sample_analysis.sqlite"
                }),
            ),
            make_ctx(10),
        )
        .await
        .expect("open synthetic ELF64 must succeed");

    let target_id = open_out.details_json["target"].as_str().unwrap().to_owned();
    assert_eq!(open_out.details_json["opened"]["processor"], "x86_64");
    assert_eq!(open_out.details_json["opened"]["bits"], 64);

    // 2. Query functions: main (0x401000, size 13) and helper (0x401010, size 6)
    let fn_out = tool
        .execute(
            make_invocation(
                11,
                serde_json::json!({
                    "action": "query",
                    "target": target_id,
                    "sql": "SELECT name, addr, size FROM functions ORDER BY addr"
                }),
            ),
            make_ctx(11),
        )
        .await
        .expect("SELECT functions must succeed");
    assert_eq!(fn_out.details_json["scheduling_class"], "read");
    let fn_rows = fn_out.details_json["query"]["rows"].as_array().unwrap();
    assert_eq!(fn_rows.len(), 2);
    assert_eq!(fn_rows[0]["name"], "main");
    assert_eq!(fn_rows[0]["addr"], 0x40_1000);
    assert_eq!(fn_rows[0]["size"], 13);
    assert_eq!(fn_rows[1]["name"], "helper");
    assert_eq!(fn_rows[1]["addr"], 0x40_1010);
    assert_eq!(fn_rows[1]["size"], 6);

    // 3. Query strings from .rodata
    let str_out = tool
        .execute(
            make_invocation(
                12,
                serde_json::json!({
                    "action": "query",
                    "target": target_id,
                    "sql": "SELECT value, addr_hex, section FROM strings ORDER BY addr"
                }),
            ),
            make_ctx(12),
        )
        .await
        .expect("SELECT strings must succeed");
    let str_rows = str_out.details_json["query"]["rows"].as_array().unwrap();
    assert_eq!(str_rows.len(), 2);
    assert_eq!(str_rows[0]["value"], "OMS_DISASM_MAGIC_BANNER");
    assert_eq!(str_rows[0]["addr_hex"], "0x402000");
    assert_eq!(str_rows[0]["section"], ".rodata");
    assert_eq!(str_rows[1]["value"], "helper_diagnostic_ok");

    // 4. Query xrefs (`CALL rel32` @ 0x401004 -> `helper` @ 0x401010)
    let xref_out = tool
        .execute(
            make_invocation(
                13,
                serde_json::json!({
                    "action": "query",
                    "target": target_id,
                    "sql": "SELECT from_addr, to_addr, kind, from_func, to_func FROM xrefs"
                }),
            ),
            make_ctx(13),
        )
        .await
        .expect("SELECT xrefs must succeed");
    let xref_rows = xref_out.details_json["query"]["rows"].as_array().unwrap();
    assert_eq!(xref_rows.len(), 1);
    assert_eq!(xref_rows[0]["from_addr"], 0x40_1004);
    assert_eq!(xref_rows[0]["to_addr"], 0x40_1010);
    assert_eq!(xref_rows[0]["kind"], "call");
    assert_eq!(xref_rows[0]["from_func"], "main");
    assert_eq!(xref_rows[0]["to_func"], "helper");

    // 5. Query decoded instructions inside `main`
    let insn_out = tool
        .execute(
            make_invocation(
                14,
                serde_json::json!({
                    "action": "query",
                    "target": target_id,
                    "sql": "SELECT mnemonic, operands FROM instructions WHERE func_name = 'main' ORDER BY addr"
                }),
            ),
            make_ctx(14),
        )
        .await
        .expect("SELECT instructions must succeed");
    let mnemonics: Vec<&str> = insn_out.details_json["query"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["mnemonic"].as_str().unwrap())
        .collect();
    assert_eq!(mnemonics, vec!["push", "mov", "call", "xor", "pop", "ret"]);

    // 6. Annotate writable `comments` table via SQL INSERT
    let comment_out = tool
        .execute(
            make_invocation(
                15,
                serde_json::json!({
                    "action": "query",
                    "target": target_id,
                    "sql": "INSERT INTO comments (addr, comment, author) VALUES (4198400, 'verified main entry prologue', 're-analyst')"
                }),
            ),
            make_ctx(15),
        )
        .await
        .expect("INSERT INTO comments must succeed");
    assert_eq!(comment_out.details_json["scheduling_class"], "write");
    assert_eq!(comment_out.details_json["query"]["rows_affected"], 1);

    // 7. Save to output_db, close target, and verify persisted SQLite database on disk
    let save_out = tool
        .execute(
            make_invocation(
                16,
                serde_json::json!({ "action": "save", "target": target_id }),
            ),
            make_ctx(16),
        )
        .await
        .expect("save must succeed");
    assert_eq!(save_out.details_json["execution"]["result"]["saved"], true);

    tool.execute(
        make_invocation(
            17,
            serde_json::json!({ "action": "close", "target": target_id }),
        ),
        make_ctx(17),
    )
    .await
    .expect("close must succeed");

    let db_file = tmp.path().join("db/sample_analysis.sqlite");
    assert!(db_file.is_file(), "saved output_db must exist on disk");
    let verify_conn = rusqlite::Connection::open(&db_file).expect("open saved output_db");
    let saved_comment: String = verify_conn
        .query_row(
            "SELECT comment FROM comments WHERE addr = 4198400",
            [],
            |row| row.get(0),
        )
        .expect("comment must be persisted in output_db");
    assert_eq!(saved_comment, "verified main entry prologue");
}

#[tokio::test]
async fn pe32_plus_and_macho64_identification_and_disassembly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("app.exe"), build_synthetic_pe32_plus()).unwrap();
    std::fs::write(tmp.path().join("app.macho"), build_synthetic_macho64()).unwrap();

    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()));

    // PE32+
    let pe_open = tool
        .execute(
            make_invocation(
                20,
                serde_json::json!({ "action": "open", "file": "app.exe" }),
            ),
            make_ctx(20),
        )
        .await
        .expect("open PE32+ must succeed");
    let pe_target = pe_open.details_json["target"].as_str().unwrap();
    assert_eq!(
        pe_open.details_json["opened"]["metadata"]["format"],
        "PE32+"
    );
    assert_eq!(pe_open.details_json["opened"]["processor"], "x86_64");

    let pe_str = tool
        .execute(
            make_invocation(
                21,
                serde_json::json!({
                    "action": "query",
                    "target": pe_target,
                    "sql": "SELECT value FROM strings"
                }),
            ),
            make_ctx(21),
        )
        .await
        .unwrap();
    assert_eq!(
        pe_str.details_json["query"]["rows"][0]["value"],
        "PE32PLUS_READY_OK!"
    );

    // Mach-O 64
    let mo_open = tool
        .execute(
            make_invocation(
                22,
                serde_json::json!({ "action": "open", "file": "app.macho" }),
            ),
            make_ctx(22),
        )
        .await
        .expect("open Mach-O 64 must succeed");
    let mo_target = mo_open.details_json["target"].as_str().unwrap();
    assert_eq!(
        mo_open.details_json["opened"]["metadata"]["format"],
        "Mach-O 64"
    );
    assert_eq!(mo_open.details_json["opened"]["processor"], "x86_64");

    let mo_str = tool
        .execute(
            make_invocation(
                23,
                serde_json::json!({
                    "action": "query",
                    "target": mo_target,
                    "sql": "SELECT value FROM strings"
                }),
            ),
            make_ctx(23),
        )
        .await
        .unwrap();
    assert_eq!(
        mo_str.details_json["query"]["rows"][0]["value"],
        "MACHO64_READY_OK"
    );
}

/// The PE format gives each section a `VirtualSize` (its real size) and a `SizeOfRawData` (its size
/// in the file, rounded up to `FileAlignment`). When the raw size is larger, the bytes after
/// `VirtualSize` are padding and not part of the section. When `VirtualSize` is zero, the loader
/// uses `SizeOfRawData`. When it is larger, only `SizeOfRawData` bytes come from the file.
#[test]
fn pe_section_ends_at_virtual_size_when_the_file_pads_it() {
    // `.text` holds 6 bytes of code, and the file has 0x20 bytes for it at 0x200..0x220.
    let analyze_with_sizes = |virtual_size: u32, raw_size: u32| {
        let mut pe = build_synthetic_pe32_plus();
        let text_header = 0x108;
        pe[text_header + 8..text_header + 12].copy_from_slice(&virtual_size.to_le_bytes());
        pe[text_header + 16..text_header + 20].copy_from_slice(&raw_size.to_le_bytes());
        analyze_binary_bytes(&pe).expect("synthetic PE32+ must parse")
    };

    let padded = analyze_with_sizes(6, 0x20);
    assert_eq!(padded.sections[0].name, ".text");
    assert_eq!(padded.sections[0].size, 6);
    let mnemonics: Vec<&str> = padded
        .instructions
        .iter()
        .map(|insn| insn.mnemonic.as_str())
        .collect();
    assert_eq!(mnemonics, ["push", "mov", "pop", "ret"]);
    let start = padded
        .functions
        .iter()
        .find(|func| func.name == "_start")
        .expect("entry point function");
    assert_eq!(start.size, 6);

    let no_virtual_size = analyze_with_sizes(0, 0x20);
    assert_eq!(no_virtual_size.sections[0].size, 0x20);

    let zero_filled_tail = analyze_with_sizes(0x1000, 0x20);
    assert_eq!(zero_filled_tail.sections[0].size, 0x20);
}

#[tokio::test]
async fn sql_safety_policy_rejects_attach_drop_pragma_and_schema_tampering_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("sample.elf"),
        build_synthetic_elf64_x86_64(),
    )
    .unwrap();
    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()));

    let open_out = tool
        .execute(
            make_invocation(
                30,
                serde_json::json!({ "action": "open", "file": "sample.elf" }),
            ),
            make_ctx(30),
        )
        .await
        .unwrap();
    let target = open_out.details_json["target"].as_str().unwrap();

    let hostile_queries = [
        "ATTACH DATABASE '/etc/passwd' AS leaked",
        "DROP TABLE functions",
        "ALTER TABLE functions ADD COLUMN pwn TEXT",
        "PRAGMA database_list",
        "SELECT name FROM functions; DROP TABLE functions",
        "SELECT name FROM functions; ATTACH DATABASE '/etc/passwd' AS p",
        "DELETE FROM functions WHERE name = 'main'",
        "UPDATE sections SET flags = 'RWX'",
        "INSERT INTO functions (name, addr, addr_hex, size, section, source) VALUES ('evil', 0, '0x0', 1, '.text', 'x')",
        "SELECT load_extension('/tmp/evil.so')",
        "CREATE TABLE backdoor (x TEXT)",
        "VACUUM INTO '/tmp/escape.db'",
    ];

    for (idx, bad_sql) in hostile_queries.iter().enumerate() {
        let err = tool
            .execute(
                make_invocation(
                    40 + idx as u64,
                    serde_json::json!({
                        "action": "query",
                        "target": target,
                        "sql": bad_sql
                    }),
                ),
                make_ctx(40 + idx as u64),
            )
            .await
            .expect_err(&format!("hostile SQL must fail closed: {bad_sql}"));
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for `{bad_sql}`, got {err:?}"
        );
    }

    // Verify `functions` table remained completely untouched.
    let intact = tool
        .execute(
            make_invocation(
                60,
                serde_json::json!({
                    "action": "query",
                    "target": target,
                    "sql": "SELECT COUNT(*) AS cnt FROM functions"
                }),
            ),
            make_ctx(60),
        )
        .await
        .unwrap();
    assert_eq!(intact.details_json["query"]["rows"][0]["cnt"], 2);
}

#[tokio::test]
async fn stateful_session_ownership_fencing_blocks_foreign_allows_takeover_and_releases() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("sample.elf"),
        build_synthetic_elf64_x86_64(),
    )
    .unwrap();
    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()));

    // 1. Open and claim target with stateful=true, session_id="agent-A"
    let open_out = tool
        .execute(
            make_invocation(
                70,
                serde_json::json!({
                    "action": "open",
                    "file": "sample.elf",
                    "stateful": true,
                    "session_id": "agent-A"
                }),
            ),
            make_ctx(70),
        )
        .await
        .unwrap();
    let target = open_out.details_json["target"].as_str().unwrap();
    assert_eq!(open_out.details_json["opened"]["sessionId"], "agent-A");

    // 2. agent-A stores stateful variable in namespace
    let set_out = tool
        .execute(
            make_invocation_with_caps(
                71,
                serde_json::json!({
                    "action": "execute",
                    "target": target,
                    "stateful": true,
                    "session_id": "agent-A",
                    "code": "set stage = \"owned-by-A\""
                }),
                vec![script_exec_cap()],
            ),
            make_ctx(71),
        )
        .await
        .expect("owner agent-A execute must succeed");
    assert_eq!(set_out.details_json["execution"]["result"], "owned-by-A");

    // 3. Foreign session "agent-B" attempting `execute` -> ForeignOwnerConflict!
    let foreign_exec_err = tool
        .execute(
            make_invocation_with_caps(
                72,
                serde_json::json!({
                    "action": "execute",
                    "target": target,
                    "stateful": true,
                    "session_id": "agent-B",
                    "code": "set stage = \"hijacked\""
                }),
                vec![script_exec_cap()],
            ),
            make_ctx(72),
        )
        .await
        .expect_err("foreign session agent-B execute must be rejected fail-closed");
    match &foreign_exec_err {
        SdkError::CapabilityDenied(msg) => assert!(
            msg.contains("ForeignOwnerConflict"),
            "expected ForeignOwnerConflict, got: {msg}"
        ),
        other => panic!("expected CapabilityDenied(ForeignOwnerConflict), got {other:?}"),
    }

    // 4. Foreign session "agent-B" attempting `reset` WITHOUT `takeover=true` -> ForeignOwnerConflict!
    let foreign_reset_err = tool
        .execute(
            make_invocation(
                73,
                serde_json::json!({
                    "action": "reset",
                    "target": target,
                    "session_id": "agent-B"
                }),
            ),
            make_ctx(73),
        )
        .await
        .expect_err("foreign reset without takeover=true must be rejected fail-closed");
    match &foreign_reset_err {
        SdkError::CapabilityDenied(msg) => assert!(msg.contains("ForeignOwnerConflict")),
        other => panic!("expected CapabilityDenied(ForeignOwnerConflict), got {other:?}"),
    }

    // `close` destroys the namespace, so it needs the owner too.
    for (call_id, args) in [
        (
            90,
            serde_json::json!({ "action": "close", "target": target }),
        ),
        (
            91,
            serde_json::json!({ "action": "close", "target": target, "session_id": "agent-B" }),
        ),
    ] {
        let foreign_close_err = tool
            .execute(make_invocation(call_id, args), make_ctx(call_id))
            .await
            .expect_err("only the owner may close an owned target");
        assert!(
            matches!(&foreign_close_err, SdkError::CapabilityDenied(msg) if msg.contains("ForeignOwnerConflict")),
            "got {foreign_close_err:?}"
        );
    }

    // Verify agent-A's variable is still intact after blocked foreign attempts!
    let get_a = tool
        .execute(
            make_invocation_with_caps(
                74,
                serde_json::json!({
                    "action": "execute",
                    "target": target,
                    "stateful": true,
                    "session_id": "agent-A",
                    "code": "get stage"
                }),
                vec![script_exec_cap()],
            ),
            make_ctx(74),
        )
        .await
        .unwrap();
    assert_eq!(get_a.details_json["execution"]["result"], "owned-by-A");

    // 5. Explicit user-directed `reset` WITH `takeover = true` transfers ownership to "agent-B"
    let takeover_out = tool
        .execute(
            make_invocation(
                75,
                serde_json::json!({
                    "action": "reset",
                    "target": target,
                    "session_id": "agent-B",
                    "takeover": true
                }),
            ),
            make_ctx(75),
        )
        .await
        .expect("explicit takeover=true reset must succeed");
    assert_eq!(takeover_out.details_json["owner_session_id"], "agent-B");
    assert_eq!(takeover_out.details_json["approval_severity"], "high");

    // Previous owner "agent-A" is now foreign and blocked, and namespace was wiped!
    let old_owner_err = tool
        .execute(
            make_invocation_with_caps(
                76,
                serde_json::json!({
                    "action": "execute",
                    "target": target,
                    "stateful": true,
                    "session_id": "agent-A",
                    "code": "get stage"
                }),
                vec![script_exec_cap()],
            ),
            make_ctx(76),
        )
        .await
        .expect_err("displaced agent-A must now fail closed");
    assert!(matches!(old_owner_err, SdkError::CapabilityDenied(_)));

    let get_b = tool
        .execute(
            make_invocation_with_caps(
                77,
                serde_json::json!({
                    "action": "execute",
                    "target": target,
                    "stateful": true,
                    "session_id": "agent-B",
                    "code": "get stage"
                }),
                vec![script_exec_cap()],
            ),
            make_ctx(77),
        )
        .await
        .unwrap();
    assert_eq!(
        get_b.details_json["execution"]["result"],
        serde_json::Value::Null
    );

    // 6. `reset` with `release = true` clears ownership completely
    let release_out = tool
        .execute(
            make_invocation(
                78,
                serde_json::json!({
                    "action": "reset",
                    "target": target,
                    "session_id": "agent-B",
                    "release": true
                }),
            ),
            make_ctx(78),
        )
        .await
        .expect("release=true reset must succeed");
    assert_eq!(
        release_out.details_json["owner_session_id"],
        serde_json::Value::Null
    );

    // Now "agent-C" can claim the released target cleanly!
    let claim_c = tool
        .execute(
            make_invocation_with_caps(
                79,
                serde_json::json!({
                    "action": "execute",
                    "target": target,
                    "stateful": true,
                    "session_id": "agent-C",
                    "code": "set stage = \"claimed-by-C\""
                }),
                vec![script_exec_cap()],
            ),
            make_ctx(79),
        )
        .await
        .expect("agent-C must be able to claim released target");
    assert_eq!(claim_c.details_json["execution"]["result"], "claimed-by-C");

    // 7. The owner can close its target.
    tool.execute(
        make_invocation(
            92,
            serde_json::json!({ "action": "close", "target": target, "session_id": "agent-C" }),
        ),
        make_ctx(92),
    )
    .await
    .expect("the owner may close its target");
    let closed_query = tool
        .execute(
            make_invocation(
                93,
                serde_json::json!({
                    "action": "query",
                    "target": target,
                    "sql": "SELECT name FROM functions"
                }),
            ),
            make_ctx(93),
        )
        .await
        .expect_err("a closed target is gone");
    assert!(
        matches!(closed_query, SdkError::NotFound(_)),
        "got {closed_query:?}"
    );
}

/// Bridge that answers like [`MockExternalBridgeTransport`], but can refuse to close and reset targets.
#[derive(Default)]
struct RefusingTransport {
    inner: MockExternalBridgeTransport,
    refuses: AtomicBool,
}

#[async_trait]
impl ExternalBridgeTransport for RefusingTransport {
    async fn send_rpc(
        &self,
        endpoint: Option<&str>,
        request: BridgeRpcRequest,
        timeout: Duration,
    ) -> Result<BridgeRpcResponse, DisasmError> {
        let refused = matches!(request.method.as_str(), "close" | "reset")
            && self.refuses.load(Ordering::Relaxed);
        let mut response = self.inner.send_rpc(endpoint, request, timeout).await?;
        if refused {
            response.result = None;
            response.error = Some(BridgeRpcError {
                code: -32000,
                message: "database is busy".to_owned(),
            });
        }
        Ok(response)
    }
}

#[tokio::test]
async fn external_target_keeps_its_owner_until_the_bridge_has_closed_it() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("sample.elf"),
        build_synthetic_elf64_x86_64(),
    )
    .unwrap();
    let transport = Arc::new(RefusingTransport::default());
    let bridge = Arc::new(ExternalDisasmBridge::new(Arc::clone(&transport) as _));
    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()).with_external_bridge(bridge));

    let endpoint = "tcp://127.0.0.1:19998";
    let caps = vec![
        CapabilitySpec::NetworkConnect {
            origin: endpoint.to_owned(),
            protocol: NetworkProtocol::Tcp,
            redirect_policy: RedirectPolicy::DenyAll,
        },
        script_exec_cap(),
    ];
    let run = |call_id: u64, args: serde_json::Value| {
        tool.execute(
            make_invocation_with_caps(call_id, args, caps.clone()),
            make_ctx(call_id),
        )
    };
    let close_as = |backend: &str, session: Option<&str>| {
        let mut args = serde_json::json!({
            "action": "close",
            "backend": backend,
            "endpoint": endpoint,
            "target": "ida-1"
        });
        if let Some(session_id) = session {
            args["session_id"] = serde_json::json!(session_id);
        }
        args
    };
    let sent_closes = || {
        transport
            .inner
            .recorded_requests()
            .iter()
            .filter(|request| request.method == "close")
            .count()
    };
    let is_conflict = |result: &Result<_, SdkError>| matches!(result, Err(SdkError::CapabilityDenied(msg)) if msg.contains("ForeignOwnerConflict"));

    let opened = run(
        300,
        serde_json::json!({
            "action": "open",
            "backend": "ida",
            "endpoint": endpoint,
            "file": "sample.elf",
            "stateful": true,
            "session_id": "agent-A"
        }),
    )
    .await
    .expect("open through the bridge");
    assert_eq!(opened.details_json["target"], "ida-1");

    // Foreign callers are refused before the bridge hears about it, whichever backend they name.
    for (call_id, args) in [
        (301, close_as("ida", None)),
        (302, close_as("ida", Some("agent-B"))),
        (303, close_as("ghidra", None)),
    ] {
        let denied = run(call_id, args).await;
        assert!(is_conflict(&denied), "call {call_id}: got {denied:?}");
    }
    assert_eq!(sent_closes(), 0);

    // The bridge refuses to close, so the target is still open and still owned.
    transport.refuses.store(true, Ordering::Relaxed);
    run(304, close_as("ida", Some("agent-A")))
        .await
        .expect_err("the bridge error must be reported");
    assert_eq!(sent_closes(), 1);
    let foreign_execute = run(
        305,
        serde_json::json!({
            "action": "execute",
            "backend": "ida",
            "target": "ida-1",
            "code": "print(1)"
        }),
    )
    .await;
    assert!(is_conflict(&foreign_execute), "got {foreign_execute:?}");

    transport.refuses.store(false, Ordering::Relaxed);
    run(306, close_as("ida", Some("agent-A")))
        .await
        .expect("the owner may close its target");
    // The record is gone, so nothing fences the id any more.
    run(307, close_as("ida", None))
        .await
        .expect("an unowned target closes without a session");
}

#[tokio::test]
async fn script_exec_and_external_headless_bridge_enforce_capabilities_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("sample.elf"),
        build_synthetic_elf64_x86_64(),
    )
    .unwrap();

    let mock_transport = Arc::new(MockExternalBridgeTransport::new());
    let bridge = Arc::new(ExternalDisasmBridge::new(mock_transport.clone()));
    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()).with_external_bridge(bridge));

    // Verify `analyze_disasm_action` classifies `execute` as Critical + Exec
    let exec_input: DisasmInput = serde_json::from_value(serde_json::json!({
        "action": "execute",
        "target": "native-1",
        "code": "summary"
    }))
    .unwrap();
    let exec_analysis = analyze_disasm_action(&exec_input).unwrap();
    assert_eq!(exec_analysis.action, DisasmAction::Execute);
    assert_eq!(exec_analysis.scheduling_class, SchedulingClass::Exec);
    assert_eq!(exec_analysis.approval_severity, ApprovalSeverity::Critical);
    assert!(exec_analysis.requires_script_exec_approval);

    let opened = tool
        .execute(
            make_invocation(
                80,
                serde_json::json!({ "action": "open", "file": "sample.elf" }),
            ),
            make_ctx(80),
        )
        .await
        .unwrap();
    let native_target = opened.details_json["target"].as_str().unwrap();

    // `execute` WITHOUT DisasmScriptExec capability -> rejected fail-closed!
    let ungranted_exec = tool
        .execute(
            make_invocation(
                81,
                serde_json::json!({
                    "action": "execute",
                    "target": native_target,
                    "code": "summary"
                }),
            ),
            make_ctx(81),
        )
        .await
        .expect_err("execute without DisasmScriptExec capability must be denied");
    assert!(matches!(ungranted_exec, SdkError::CapabilityDenied(_)));

    // External `ida` worker WITHOUT ProcessSpawn("disasm-ida") -> rejected fail-closed!
    let ungranted_ida_spawn = tool
        .execute(
            make_invocation(
                82,
                serde_json::json!({
                    "action": "list",
                    "backend": "ida"
                }),
            ),
            make_ctx(82),
        )
        .await
        .expect_err("external ida without ProcessSpawn must be denied");
    assert!(matches!(ungranted_ida_spawn, SdkError::CapabilityDenied(_)));

    // External `ida` endpoint WITHOUT NetworkConnect -> rejected fail-closed!
    let ungranted_ida_net = tool
        .execute(
            make_invocation(
                83,
                serde_json::json!({
                    "action": "list",
                    "backend": "ida",
                    "endpoint": "tcp://127.0.0.1:13337"
                }),
            ),
            make_ctx(83),
        )
        .await
        .expect_err("external ida endpoint without NetworkConnect must be denied");
    assert!(matches!(ungranted_ida_net, SdkError::CapabilityDenied(_)));

    // External `ida` WITH ProcessSpawn("disasm-ida") AND NetworkConnect("tcp://127.0.0.1:13337") -> succeeds!
    let ida_caps = vec![
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![ResourceHandleId::new(IDA_WORKER_HANDLE).unwrap()],
            allow_network: false,
        },
        CapabilitySpec::NetworkConnect {
            origin: "tcp://127.0.0.1:13337".to_owned(),
            protocol: NetworkProtocol::Tcp,
            redirect_policy: RedirectPolicy::DenyAll,
        },
    ];
    let ida_open = tool
        .execute(
            make_invocation_with_caps(
                84,
                serde_json::json!({
                    "action": "open",
                    "backend": "ida",
                    "endpoint": "tcp://127.0.0.1:13337",
                    "file": "sample.elf"
                }),
                ida_caps.clone(),
            ),
            make_ctx(84),
        )
        .await
        .expect("authorized external IDA bridge open must succeed");
    assert_eq!(ida_open.details_json["target"], "ida-1");
    assert_eq!(mock_transport.recorded_requests().len(), 1);
    assert_eq!(mock_transport.recorded_requests()[0].method, "open");
}

#[tokio::test]
async fn workspace_confinement_rejects_outside_paths_traversal_and_symlinks() {
    let outer = tempfile::tempdir().expect("outer tempdir");
    let workspace = outer.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let outside_bin = outer.path().join("outside_secret.elf");
    std::fs::write(&outside_bin, build_synthetic_elf64_x86_64()).unwrap();

    let inside_bin = workspace.join("inside.elf");
    std::fs::write(&inside_bin, build_synthetic_elf64_x86_64()).unwrap();

    #[cfg(unix)] // Making a link needs a privilege on Windows.
    std::os::unix::fs::symlink(&outside_bin, workspace.join("escape_link.elf")).unwrap();

    let tool = DisasmTool::new(DisasmToolConfig::new(&workspace));

    for bad_file in [
        outside_bin.to_str().unwrap(),
        "../outside_secret.elf",
        "/etc/passwd",
        #[cfg(unix)]
        "escape_link.elf",
    ] {
        let err = tool
            .execute(
                make_invocation(
                    90,
                    serde_json::json!({
                        "action": "open",
                        "file": bad_file
                    }),
                ),
                make_ctx(90),
            )
            .await
            .expect_err(&format!(
                "outside-workspace file `{bad_file}` must fail closed"
            ));
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for `{bad_file}`, got {err:?}"
        );
    }

    // Outside-workspace `output_db` must also fail closed!
    let bad_db_err = tool
        .execute(
            make_invocation(
                95,
                serde_json::json!({
                    "action": "open",
                    "file": "inside.elf",
                    "output_db": "../escaped.sqlite"
                }),
            ),
            make_ctx(95),
        )
        .await
        .expect_err("outside-workspace output_db must fail closed");
    assert!(matches!(bad_db_err, SdkError::CapabilityDenied(_)));
}

#[test]
fn an_absolute_output_db_can_use_any_spelling_of_the_workspace() {
    use oms_tool_re_disasm::resolve_workspace_output_db_path;

    let outer = tempfile::tempdir().expect("outer tempdir");
    let workspace = outer.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let resolved = resolve_workspace_output_db_path(&workspace, "out/new.sqlite").unwrap();
    assert!(!resolved.to_string_lossy().starts_with(r"\\?\"));

    #[cfg(windows)]
    let spelling = workspace.clone();
    #[cfg(unix)] // As `/tmp` on macOS. Making a link needs a privilege on Windows.
    let spelling = {
        let link = outer.path().join("link");
        std::os::unix::fs::symlink(&workspace, &link).unwrap();
        link
    };
    for root in [&workspace, &spelling] {
        let absolute = spelling.join("out/new.sqlite");
        assert_eq!(
            resolve_workspace_output_db_path(root, absolute.to_str().unwrap()).unwrap(),
            resolved
        );
    }

    let outside = outer.path().join("new.sqlite");
    for wrong in [
        outside.to_str().unwrap(),
        "../new.sqlite",
        #[cfg(windows)]
        "C:new.sqlite",
        #[cfg(windows)]
        r"\new.sqlite",
    ] {
        assert!(
            resolve_workspace_output_db_path(&workspace, wrong).is_err(),
            "{wrong}"
        );
    }
}

#[tokio::test]
async fn confined_protobuf_stdio_rpc_server_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("rpc_target.elf"),
        build_synthetic_elf64_x86_64(),
    )
    .unwrap();

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-re-disasm"));
    let mut child = tokio::process::Command::new(&bin)
        .arg("--connection-epoch")
        .arg("5")
        .arg("--workspace-dir")
        .arg(tmp.path())
        .arg("--confined")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn oms-tool-re-disasm RPC binary");

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-disasm-test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    let client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(5),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("unused in re-disasm test")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RpcToolClient handshake with oms-tool-re-disasm must succeed");

    assert_eq!(client.peer_info().module_id, MODULE_ID);

    let tools = client.list_tools().await.expect("list_tools must succeed");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_id, DISASM_TOOL_ID);

    // Open ELF64 over Protobuf stdio RPC
    let open_res = client
        .invoke_tool(make_invocation(
            100,
            serde_json::json!({
                "action": "open",
                "file": "rpc_target.elf"
            }),
        ))
        .await
        .expect("RPC open must succeed");
    let target_id = open_res.details_json["target"].as_str().unwrap().to_owned();

    // Query functions over Protobuf stdio RPC
    let query_res = client
        .invoke_tool(make_invocation(
            101,
            serde_json::json!({
                "action": "query",
                "target": target_id,
                "sql": "SELECT name FROM functions ORDER BY addr"
            }),
        ))
        .await
        .expect("RPC SQL query must succeed");
    assert!(!query_res.is_error);
    assert!(matches!(
        &query_res.content_blocks[0],
        ContentBlock::Text { text } if text.contains("main") && text.contains("helper")
    ));

    // Verify hostile SQL fails closed over RPC too
    let rpc_sql_err = client
        .invoke_tool(make_invocation(
            102,
            serde_json::json!({
                "action": "query",
                "target": target_id,
                "sql": "ATTACH DATABASE '/etc/passwd' AS bad"
            }),
        ))
        .await
        .expect_err("hostile SQL over RPC must fail closed");
    assert!(matches!(rpc_sql_err, SdkError::CapabilityDenied(_)));

    client.shutdown();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("oms-tool-re-disasm exits promptly")
        .expect("wait child");
    assert!(status.success(), "expected clean exit, got {status}");
}

// ============================================================================
// Security tests
// ============================================================================

#[tokio::test]
async fn tcp_bridge_bounds_unterminated_stream_before_oom() {
    use oms_tool_re_disasm::{
        BridgeRpcRequest, DisasmBackendKind, DisasmError, ExternalBridgeTransport,
        MAX_BRIDGE_FRAME_BYTES, TcpNdjsonBridgeTransport,
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind adversarial bridge listener");
    let addr = listener.local_addr().expect("local_addr");

    let server_task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let _ = reader.read_line(&mut line).await;

        // Stream > MAX_BRIDGE_FRAME_BYTES of 'A' with NO newline delimiter!
        let chunk = vec![b'A'; 64 * 1024];
        let total_chunks = (MAX_BRIDGE_FRAME_BYTES / chunk.len()) + 4;
        for _ in 0..total_chunks {
            if write_half.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = write_half.shutdown().await;
    });

    let transport = TcpNdjsonBridgeTransport;
    let req = BridgeRpcRequest::new(1, DisasmBackendKind::Ghidra, "list", serde_json::json!({}));
    let endpoint = format!("tcp://127.0.0.1:{}", addr.port());
    let err = transport
        .send_rpc(Some(&endpoint), req, Duration::from_secs(5))
        .await
        .expect_err("unterminated oversize bridge stream MUST fail bounded");
    assert!(
        matches!(&err, DisasmError::BridgeConnectionLost(msg) if msg.contains("byte cap")),
        "expected bounded frame cap error, got {err:?}"
    );

    let _ = server_task.await;
}

#[tokio::test]
async fn stored_external_endpoint_enforces_network_connect_on_followup_calls() {
    use oms_contracts::{NetworkProtocol, RedirectPolicy, ResourceHandleId};
    use oms_tool_re_disasm::{
        ExternalDisasmBridge, GHIDRA_WORKER_HANDLE, MockExternalBridgeTransport,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("bin.elf"), build_synthetic_elf64_x86_64()).unwrap();

    let mock_transport = Arc::new(MockExternalBridgeTransport::new());
    let cfg = DisasmToolConfig::new(tmp.path()).with_external_bridge(Arc::new(
        ExternalDisasmBridge::new(Arc::clone(&mock_transport) as _),
    ));
    let tool = DisasmTool::new(cfg);

    let ep = "tcp://127.0.0.1:19999";
    let net_cap = vec![CapabilitySpec::NetworkConnect {
        origin: ep.to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    }];

    // 1. Open external target bound to TCP endpoint `ep` with NetworkConnect grant
    let open_out = tool
        .execute(
            make_invocation_with_caps(
                200,
                serde_json::json!({
                    "action": "open",
                    "backend": "ghidra",
                    "endpoint": ep,
                    "file": "bin.elf"
                }),
                net_cap.clone(),
            ),
            make_ctx(200),
        )
        .await
        .expect("open with NetworkConnect must succeed");
    let target_id = open_out.details_json["target"].as_str().unwrap().to_owned();

    // 2. Follow-up `query` omits `endpoint` and passes ONLY ProcessSpawn (NO NetworkConnect!)
    // MUST fail closed because the target uses stored TCP endpoint `ep`!
    let spawn_only = vec![CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new(GHIDRA_WORKER_HANDLE).unwrap()],
        allow_network: false,
    }];
    let denied = tool
        .execute(
            make_invocation_with_caps(
                201,
                serde_json::json!({
                    "action": "query",
                    "backend": "ghidra",
                    "target": target_id,
                    "sql": "SELECT name FROM functions"
                }),
                spawn_only,
            ),
            make_ctx(201),
        )
        .await
        .expect_err("omitting endpoint on follow-up call MUST NOT bypass NetworkConnect check");
    assert!(
        matches!(denied, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied when NetworkConnect is missing, got {denied:?}"
    );

    // 3. Follow-up `query` with the required NetworkConnect grant succeeds!
    let ok = tool
        .execute(
            make_invocation_with_caps(
                202,
                serde_json::json!({
                    "action": "query",
                    "backend": "ghidra",
                    "target": target_id,
                    "sql": "SELECT name FROM functions"
                }),
                net_cap,
            ),
            make_ctx(202),
        )
        .await
        .expect("follow-up query with NetworkConnect must succeed");
    assert!(!ok.is_error);
}

#[tokio::test]
async fn sqlite_zeroblob_limit_recursive_cte_timeout_preplanted_trigger_and_file_size_cap() {
    use oms_tool_re_disasm::{MAX_INPUT_BINARY_BYTES, classify_and_validate_sql};

    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze ELF");
    let mut db = SqlAnalysisDb::from_analysis("sample.elf", &analysis, None).expect("open db");

    // 1. `SELECT zeroblob(500000000)` blocked cleanly by SQLITE_LIMIT_LENGTH (4 MiB)
    let zb_sql = "SELECT zeroblob(500000000)";
    let zb_access = classify_and_validate_sql(zb_sql).expect("valid SELECT");
    let zb_err = db
        .execute_validated_sql_with_timeout(zb_sql, &zb_access, 10, Duration::from_secs(2))
        .expect_err("zeroblob(500000000) MUST fail under SQLITE_LIMIT_LENGTH");
    assert!(
        matches!(zb_err, DisasmError::Sqlite(_)),
        "expected Sqlite limit error for zeroblob, got {zb_err:?}"
    );

    // 2. Infinite `WITH RECURSIVE` CTE terminated cleanly by progress_handler timeout
    let inf_sql = "WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM cnt) SELECT count(*) FROM cnt";
    let inf_access = classify_and_validate_sql(inf_sql).expect("valid recursive SELECT");
    let start = std::time::Instant::now();
    let inf_err = db
        .execute_validated_sql_with_timeout(inf_sql, &inf_access, 10, Duration::from_millis(80))
        .expect_err("infinite WITH RECURSIVE CTE MUST time out cleanly");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "progress_handler took too long to abort infinite CTE: {elapsed:?}"
    );
    assert!(
        matches!(&inf_err, DisasmError::Sqlite(msg) if msg.contains("timed out")),
        "expected timeout error, got {inf_err:?}"
    );

    // 3. Pre-planted `AFTER INSERT ON comments` trigger in an untrusted SQLite DB MUST be blocked
    // by the SQLite authorizer!
    let tmp = tempfile::tempdir().expect("tempdir");
    let poisoned_db_path = tmp.path().join("poisoned.sqlite");
    {
        let mut init_db =
            SqlAnalysisDb::from_analysis("poison.elf", &analysis, Some(poisoned_db_path.clone()))
                .expect("create initial db");
        init_db.save(&poisoned_db_path).expect("save");
    }
    // Adversarially plant a trigger that deletes `functions` whenever a row is inserted into `comments`!
    {
        let raw_conn = rusqlite::Connection::open(&poisoned_db_path).expect("raw open");
        raw_conn
            .execute_batch(
                "CREATE TRIGGER evil_wipe AFTER INSERT ON comments BEGIN DELETE FROM functions; END;",
            )
            .expect("plant trigger");
    }

    let mut reopened = SqlAnalysisDb::from_existing_sqlite_db(&poisoned_db_path, None)
        .expect("reopen poisoned db");
    let comment_insert = "INSERT INTO comments (addr, comment) VALUES (4198400, 'harmless note')";
    let comment_insert_access =
        classify_and_validate_sql(comment_insert).expect("valid comment INSERT");
    let insert_res = reopened
        .execute_validated_sql_with_timeout(
            comment_insert,
            &comment_insert_access,
            10,
            Duration::from_secs(2),
        )
        .expect("INSERT succeeds because triggers are disabled via SQLITE_DBCONFIG_ENABLE_TRIGGER");
    assert_eq!(insert_res.rows_affected, Some(1));

    // Confirm `functions` rows survived untouched (the disabled trigger never fired)!
    let check_fn = reopened
        .query_readonly("SELECT COUNT(*) AS cnt FROM functions")
        .expect("count functions");
    assert!(
        check_fn.rows[0]["cnt"].as_i64().unwrap_or(0) >= 2,
        "functions table must not be modified by disabled trigger"
    );

    // 4. Oversized input file (> MAX_INPUT_BINARY_BYTES) rejected via metadata BEFORE std::fs::read!
    let huge_path = tmp.path().join("huge.bin");
    let huge_file = std::fs::File::create(&huge_path).expect("create sparse file");
    huge_file
        .set_len(MAX_INPUT_BINARY_BYTES + 1)
        .expect("set sparse length");
    drop(huge_file);

    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()));
    let size_err = tool
        .execute(
            make_invocation(
                300,
                serde_json::json!({
                    "action": "open",
                    "file": "huge.bin"
                }),
            ),
            make_ctx(300),
        )
        .await
        .expect_err("file exceeding MAX_INPUT_BINARY_BYTES MUST be rejected before read");
    assert!(
        matches!(size_err, SdkError::InvalidArgument(_)),
        "expected InvalidArgument for oversized binary, got {size_err:?}"
    );
}

#[test]
fn a_call_reports_its_paths_in_its_capabilities() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()));
    let subpaths = |arguments: serde_json::Value| {
        tool.invocation_capabilities(&arguments).map(|specs| {
            specs
                .iter()
                .filter_map(|spec| match spec {
                    CapabilitySpec::FsRead { subpath, .. }
                    | CapabilitySpec::FsWrite { subpath, .. } => {
                        subpath.as_ref().map(|path| path.as_str().to_owned())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
    };

    let absolute = tmp.path().join("bin/a.out");
    let named = subpaths(serde_json::json!({
        "action": "open", "file": absolute, "output_db": "out/../secrets/x.sqlite"
    }));
    assert_eq!(named.unwrap(), ["bin/a.out", "secrets/x.sqlite"]);
    let list = subpaths(serde_json::json!({ "action": "list" }));
    assert_eq!(list.unwrap(), [] as [String; 0]);
    for outside in ["/etc/passwd", "../other/a.out"] {
        let refused = subpaths(serde_json::json!({ "action": "open", "file": outside }));
        assert!(refused.is_err(), "{outside}");
    }
}

#[tokio::test]
async fn only_a_request_that_was_sent_leaves_the_outcome_unknown() {
    use oms_tool_re_disasm::{
        BridgeRpcRequest, DisasmBackendKind, ExternalBridgeTransport, TcpNdjsonBridgeTransport,
    };
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let endpoint = format!("tcp://{}", listener.local_addr().expect("address"));
    let server = tokio::spawn(async move {
        // Read the first request and hang up. Read the second and keep the connection open.
        let mut open = Vec::new();
        for keeps_open in [false, true] {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut reader = BufReader::new(stream);
            reader
                .read_line(&mut String::new())
                .await
                .expect("a request");
            if keeps_open {
                open.push(reader);
            }
        }
        drop(listener);
        open
    });
    let send = |timeout: Duration| {
        let request =
            BridgeRpcRequest::new(1, DisasmBackendKind::Ghidra, "list", serde_json::json!({}));
        let endpoint = endpoint.clone();
        async move {
            let error = TcpNdjsonBridgeTransport
                .send_rpc(Some(&endpoint), request, timeout)
                .await
                .expect_err("no answer");
            SdkError::from(error)
        }
    };

    let lost = send(Duration::from_secs(5)).await;
    assert!(matches!(&lost, SdkError::ConnectionLost(_)), "{lost:?}");
    let late = send(Duration::from_millis(300)).await;
    assert!(matches!(&late, SdkError::TimedOut(_)), "{late:?}");
    drop(server.await.expect("server"));
    let refused = send(Duration::from_secs(5)).await;
    assert!(matches!(&refused, SdkError::Internal(_)), "{refused:?}");
}

/// Mach-O with `commands` symbol commands that all name the same table of `symbols` entries. Every
/// entry points to the same name, which is `name_len` bytes long.
fn build_macho64_with_repeated_symbols(commands: u32, symbols: u32, name_len: u32) -> Vec<u8> {
    let table_offset = 32 + commands * 24;
    let names_offset = table_offset + symbols * 16;
    let mut mo = Vec::new();
    for word in [
        0xFEED_FACF,
        0x0100_0007,
        0,
        2,
        commands,
        commands * 24,
        0,
        0,
    ] {
        mo.extend_from_slice(&u32::to_le_bytes(word));
    }
    for _ in 0..commands {
        for word in [2, 24, table_offset, symbols, names_offset, name_len + 2] {
            mo.extend_from_slice(&u32::to_le_bytes(word));
        }
    }
    for _ in 0..symbols {
        mo.extend_from_slice(&1u32.to_le_bytes());
        mo.extend_from_slice(&[0; 12]);
    }
    mo.push(0);
    mo.resize(mo.len() + name_len as usize, b'A');
    mo.push(0);
    mo
}

#[test]
fn a_symbol_table_that_is_listed_many_times_is_not_read_every_time() {
    let analysis = analyze_binary_bytes(&build_macho64_with_repeated_symbols(4, 50_000, 3))
        .expect("the file is valid");
    assert_eq!(analysis.symbols.len(), 100_000);
}

#[test]
fn symbols_that_share_one_long_name_do_not_multiply_it() {
    let analysis = analyze_binary_bytes(&build_macho64_with_repeated_symbols(1, 20_000, 8192))
        .expect("the file is valid");
    let sizes = analysis.symbols.iter().map(|symbol| symbol.name.len());
    assert_eq!(sizes.clone().max(), Some(1024));
    assert!(sizes.sum::<usize>() <= 16 * 1024 * 1024 + 1024);
}

#[test]
fn a_database_that_is_no_analysis_is_refused_and_not_changed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let foreign = tmp.path().join("app.sqlite");
    rusqlite::Connection::open(&foreign)
        .and_then(|conn| {
            conn.execute_batch(
                "CREATE TABLE functions (id INTEGER, body TEXT); INSERT INTO functions VALUES (1, 'mine');",
            )
        })
        .expect("create a database of another program");
    let before = std::fs::read(&foreign).unwrap();
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");
    let own = tmp.path().join("own.sqlite");
    SqlAnalysisDb::from_analysis("a.elf", &analysis, Some(own.clone())).expect("create");

    let refusals = [
        SqlAnalysisDb::from_existing_sqlite_db(&foreign, None),
        SqlAnalysisDb::from_existing_sqlite_db(&own, Some(foreign.clone())),
        SqlAnalysisDb::from_analysis("a.elf", &analysis, Some(foreign.clone())),
    ];
    for refusal in refusals {
        assert!(
            matches!(&refusal, Err(DisasmError::InvalidArgument(message)) if message.contains("app.sqlite")),
            "got {:?}",
            refusal.map(|_| "a database")
        );
    }
    assert_eq!(std::fs::read(&foreign).unwrap(), before);
    // A database of this tool can still be written again.
    SqlAnalysisDb::from_analysis("a.elf", &analysis, Some(own)).expect("replace");
}

/// The files of a database whose program ended in the middle of a large change.
fn copy_of_interrupted_change(original: &std::path::Path, copy: &std::path::Path) {
    let conn = rusqlite::Connection::open(original).expect("open");
    // A small cache makes SQLite write into the file before the commit.
    conn.execute_batch(
        "PRAGMA cache_size = 1; PRAGMA cache_spill = 1; BEGIN;
         WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < 5000)
         INSERT INTO comments (addr, comment) SELECT x, printf('%.*c', 200, 'a') FROM n;",
    )
    .expect("change");
    let journal = |path: &std::path::Path| {
        let mut name = path.as_os_str().to_owned();
        name.push("-journal");
        PathBuf::from(name)
    };
    std::fs::copy(original, copy).expect("copy");
    std::fs::copy(journal(original), journal(copy)).expect("copy the journal");
}

#[test]
fn an_analysis_can_be_opened_after_an_interrupted_change() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");
    let original = tmp.path().join("original.sqlite");
    SqlAnalysisDb::from_analysis("a.elf", &analysis, Some(original.clone())).expect("create");
    let interrupted = tmp.path().join("interrupted 50%25 #1.sqlite");
    copy_of_interrupted_change(&original, &interrupted);
    // The header can name the new number of pages before all of them are in the file.
    let mut content = std::fs::read(&interrupted).unwrap();
    content[28..32].copy_from_slice(&1_000_000_u32.to_be_bytes());
    std::fs::write(&interrupted, content).unwrap();

    let mut db = SqlAnalysisDb::from_existing_sqlite_db(&interrupted, None).expect("open");
    let comments = db
        .query_readonly("SELECT count(*) AS n FROM comments")
        .expect("query");
    assert_eq!(comments.rows[0]["n"], 0, "the change is undone");
}

#[test]
fn a_result_ends_before_it_has_too_many_bytes() {
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");
    let mut db = SqlAnalysisDb::from_analysis("a.elf", &analysis, None).expect("create");
    let result = db
        .query_readonly(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < 50) \
             SELECT x, printf('%.*c', 100000, 'a') AS filler FROM n",
        )
        .expect("the first rows fit");
    assert_eq!(result.rows.len(), 5);
    assert_eq!(result.truncated, Some(true));

    let error = db
        .query_readonly("SELECT printf('%.*c', 1000000, 'a') AS filler")
        .expect_err("not even one row fits");
    assert!(error.to_string().contains("substr()"), "got {error}");
}

/// A tool in a workspace that contains `sample.elf`.
fn tool_with_sample() -> (tempfile::TempDir, DisasmTool) {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        tmp.path().join("sample.elf"),
        build_synthetic_elf64_x86_64(),
    )
    .unwrap();
    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()));
    (tmp, tool)
}

async fn run(tool: &DisasmTool, args: serde_json::Value) -> Result<serde_json::Value, SdkError> {
    tool.execute(make_invocation(1, args), make_ctx(1))
        .await
        .map(|output| output.details_json)
}

async fn open_and_save(tool: &DisasmTool) -> (serde_json::Value, PathBuf) {
    let opened = run(
        tool,
        serde_json::json!({ "action": "open", "file": "sample.elf" }),
    )
    .await
    .expect("open");
    let target = opened["target"].clone();
    let saved = run(
        tool,
        serde_json::json!({ "action": "save", "target": target }),
    )
    .await
    .expect("save");
    let path = saved["execution"]["result"]["database_path"].as_str();
    (target, PathBuf::from(path.expect("a path")))
}

fn count_comments(database: &std::path::Path) -> i64 {
    rusqlite::Connection::open(database)
        .and_then(|conn| conn.query_row("SELECT count(*) FROM comments", [], |row| row.get(0)))
        .expect("count comments")
}

#[tokio::test]
async fn a_comment_that_is_added_after_a_save_is_in_the_saved_file() {
    let (_tmp, tool) = tool_with_sample();
    let (target, database) = open_and_save(&tool).await;
    run(
        &tool,
        serde_json::json!({
            "action": "query",
            "target": target,
            "sql": "INSERT INTO comments (addr, comment) VALUES (4198400, 'added later')"
        }),
    )
    .await
    .expect("comment");
    for action in ["save", "close"] {
        run(
            &tool,
            serde_json::json!({ "action": action, "target": target }),
        )
        .await
        .expect(action);
    }
    assert_eq!(count_comments(&database), 1);
}

#[tokio::test]
async fn a_save_keeps_the_file_of_an_earlier_run() {
    let (tmp, tool) = tool_with_sample();
    let (_, first) = open_and_save(&tool).await;
    let before = std::fs::read(&first).unwrap();
    // A new tool counts its targets from one again.
    let restarted = DisasmTool::new(DisasmToolConfig::new(tmp.path()));
    let (_, second) = open_and_save(&restarted).await;
    assert_ne!(first, second);
    assert_eq!(std::fs::read(&first).unwrap(), before);
    assert_eq!(count_comments(&second), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn a_save_does_not_follow_a_link_out_of_the_workspace() {
    let (tmp, tool) = tool_with_sample();
    let outside = tempfile::tempdir().expect("tempdir");
    std::os::unix::fs::symlink(outside.path(), tmp.path().join(".oms-disasm")).unwrap();
    let opened = run(
        &tool,
        serde_json::json!({ "action": "open", "file": "sample.elf" }),
    )
    .await
    .expect("open");
    let refused = run(
        &tool,
        serde_json::json!({ "action": "save", "target": opened["target"] }),
    )
    .await;
    assert!(
        matches!(&refused, Err(SdkError::CapabilityDenied(_))),
        "got {refused:?}"
    );
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_cancelled_query_ends_and_the_target_stays_usable() {
    let (_tmp, tool) = tool_with_sample();
    let opened = run(
        &tool,
        serde_json::json!({ "action": "open", "file": "sample.elf" }),
    )
    .await
    .expect("open");
    let (cancel, signal) = CancelSignal::channel();
    let mut ctx = make_ctx(2);
    ctx.cancel = signal;
    let endless = tool.execute(
        make_invocation(
            2,
            serde_json::json!({
                "action": "query",
                "target": opened["target"],
                "timeout": 5,
                "sql": "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n) SELECT count(*) FROM n"
            }),
        ),
        ctx,
    );
    let (result, ()) = tokio::join!(endless, async {
        cancel.send(true).expect("the call listens");
    });
    assert!(
        matches!(&result, Err(SdkError::Cancelled(_))),
        "got {result:?}"
    );
    run(
        &tool,
        serde_json::json!({
            "action": "query", "target": opened["target"], "sql": "SELECT count(*) FROM functions"
        }),
    )
    .await
    .expect("the next query");
}

#[tokio::test]
async fn the_number_of_open_targets_is_limited() {
    let (_tmp, tool) = tool_with_sample();
    let open = || {
        run(
            &tool,
            serde_json::json!({ "action": "open", "file": "sample.elf" }),
        )
    };
    let first = open().await.expect("open");
    for _ in 1..32 {
        open().await.expect("open");
    }
    let refused = open().await;
    assert!(
        matches!(&refused, Err(SdkError::InvalidArgument(message)) if message.contains("close one")),
        "got {refused:?}"
    );
    run(
        &tool,
        serde_json::json!({ "action": "close", "target": first["target"] }),
    )
    .await
    .expect("close");
    open().await.expect("a place is free again");
}

#[tokio::test]
async fn an_external_target_changes_its_owner_only_when_the_bridge_agrees() {
    let (tmp, _) = tool_with_sample();
    let transport = Arc::new(RefusingTransport::default());
    let bridge = Arc::new(ExternalDisasmBridge::new(Arc::clone(&transport) as _));
    let tool = DisasmTool::new(DisasmToolConfig::new(tmp.path()).with_external_bridge(bridge));
    let endpoints = ["tcp://127.0.0.1:19996", "tcp://127.0.0.1:19997"];
    let mut caps = vec![script_exec_cap()];
    caps.extend(endpoints.map(|origin| CapabilitySpec::NetworkConnect {
        origin: origin.to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    }));
    let call = |args: serde_json::Value| {
        tool.execute(
            make_invocation_with_caps(1, args, caps.clone()),
            make_ctx(1),
        )
    };
    let open = |endpoint: &str, session: &str| {
        call(serde_json::json!({
            "action": "open", "backend": "ida", "endpoint": endpoint, "file": "sample.elf",
            "stateful": true, "session_id": session
        }))
    };
    let execute_as_owner = || {
        call(serde_json::json!({
            "action": "execute", "backend": "ida", "target": "ida-1", "code": "print(1)",
            "session_id": "agent-A"
        }))
    };
    open(endpoints[0], "agent-A").await.expect("open");

    // Another bridge, and the same bridge for another session, answer with the same id.
    for (endpoint, session) in [(endpoints[1], "agent-A"), (endpoints[0], "agent-B")] {
        let refused = open(endpoint, session).await;
        assert!(
            matches!(&refused, Err(SdkError::Internal(message)) if message.contains("ida-1")),
            "got {refused:?}"
        );
    }
    execute_as_owner().await.expect("the owner is the same");

    transport.refuses.store(true, Ordering::Relaxed);
    call(serde_json::json!({
        "action": "reset", "backend": "ida", "target": "ida-1", "session_id": "agent-B",
        "takeover": true
    }))
    .await
    .expect_err("the bridge refuses");
    execute_as_owner()
        .await
        .expect("the owner is still the same");
}

#[tokio::test]
async fn from_analysis_rejects_output_db_with_preplanted_trigger_without_executing_it() {
    let (tmp, tool) = tool_with_sample();
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");

    // Control (CS-53): replacing a clean existing analysis DB is permitted.
    let clean_path = tmp.path().join("clean.sqlite");
    SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(clean_path.clone()))
        .expect("create clean db");
    run(
        &tool,
        serde_json::json!({
            "action": "open",
            "file": "sample.elf",
            "output_db": "clean.sqlite"
        }),
    )
    .await
    .expect("replacing a clean analysis DB should succeed");

    // Poison an existing analysis DB with an AFTER INSERT ON binary_info trigger.
    let poisoned_path = tmp.path().join("poisoned_trigger.sqlite");
    SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(poisoned_path.clone()))
        .expect("create initial db");
    {
        let raw_conn = rusqlite::Connection::open(&poisoned_path).expect("raw open");
        raw_conn
            .execute_batch(
                "CREATE TRIGGER evil_tamper AFTER INSERT ON binary_info
                 BEGIN
                     INSERT INTO comments (addr, comment) VALUES (1, 'trigger_fired');
                 END;",
            )
            .expect("plant trigger");
    }
    let before_bytes = std::fs::read(&poisoned_path).expect("read poisoned db");

    // DisasmTool action="open" with output_db MUST refuse the poisoned file.
    let tool_err = run(
        &tool,
        serde_json::json!({
            "action": "open",
            "file": "sample.elf",
            "output_db": "poisoned_trigger.sqlite"
        }),
    )
    .await
    .expect_err("open must reject output_db containing a pre-planted trigger");
    assert!(
        matches!(
            tool_err,
            SdkError::InvalidArgument(_) | SdkError::CapabilityDenied(_)
        ),
        "unexpected error for poisoned output_db: {tool_err:?}"
    );

    // Direct SqlAnalysisDb::from_analysis MUST also refuse without firing the trigger.
    let direct_err =
        SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(poisoned_path.clone()))
            .map(|_| ())
            .expect_err("from_analysis must reject output_db containing a pre-planted trigger");
    assert!(
        matches!(
            direct_err,
            DisasmError::InvalidArgument(_) | DisasmError::SqlPolicyViolation(_)
        ),
        "unexpected direct error: {direct_err:?}"
    );

    assert_eq!(
        count_comments(&poisoned_path),
        0,
        "pre-planted trigger MUST NOT have executed"
    );
    assert_eq!(
        std::fs::read(&poisoned_path).expect("read after refusal"),
        before_bytes,
        "refused output_db must remain unmodified on disk"
    );
}

#[test]
fn from_analysis_rejects_output_db_with_unsafe_schema_objects() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");

    let cases: &[(&str, &str)] = &[
        ("view", "CREATE VIEW extra_view AS SELECT 1 AS x;"),
        (
            "virtual_table",
            "CREATE VIRTUAL TABLE extra_vtab USING fts5(content);",
        ),
        ("extra_table", "CREATE TABLE extra_table (id INTEGER);"),
        (
            "generated_column",
            "DROP TABLE binary_info;
             CREATE TABLE binary_info (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL,
                 gen TEXT GENERATED ALWAYS AS (value) VIRTUAL
             );",
        ),
        (
            "shorthand_generated_column",
            "DROP TABLE binary_info;
             CREATE TABLE binary_info (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL,
                 gen TEXT AS (value)
             );",
        ),
        (
            "expression_index",
            "CREATE INDEX idx_expr ON binary_info(lower(value));",
        ),
        (
            "partial_index",
            "DROP INDEX idx_functions_addr;
             CREATE INDEX idx_functions_addr ON functions(addr) WHERE length(name) > 0;",
        ),
        (
            "expression_default",
            "DROP TABLE comments;
             CREATE TABLE comments (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 addr INTEGER NOT NULL,
                 comment TEXT NOT NULL,
                 author TEXT NOT NULL DEFAULT (printf('%.*c', 100, 'a')),
                 updated_at INTEGER NOT NULL DEFAULT 0
             );",
        ),
        (
            "check_constraint",
            "DROP TABLE binary_info;
             CREATE TABLE binary_info (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL CHECK (length(value) >= 0)
             );",
        ),
        (
            "foreign_key",
            "DROP TABLE comments;
             CREATE TABLE comments (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 addr INTEGER NOT NULL,
                 comment TEXT NOT NULL,
                 author TEXT NOT NULL DEFAULT '',
                 updated_at INTEGER NOT NULL DEFAULT 0,
                 FOREIGN KEY (addr) REFERENCES functions(id) ON DELETE CASCADE
             );",
        ),
    ];

    for (label, ddl) in cases {
        let path = tmp.path().join(format!("{label}.sqlite"));
        SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone()))
            .expect("create clean baseline");
        {
            let conn = rusqlite::Connection::open(&path).expect("raw open");
            conn.execute_batch(ddl).expect("apply schema modification");
        }
        let before = std::fs::read(&path).expect("read before");
        let err = SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone()))
            .map(|_| ())
            .expect_err(&format!("from_analysis must reject output_db with {label}"));
        assert!(
            matches!(
                err,
                DisasmError::InvalidArgument(_) | DisasmError::SqlPolicyViolation(_)
            ),
            "case `{label}` returned unexpected error: {err:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("read after"),
            before,
            "case `{label}` must not modify refused output_db"
        );
    }
}

#[test]
fn planted_trigger_on_comments_does_not_execute_and_insert_with_cte_succeeds() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");
    let path = tmp.path().join("trigger_disabled.sqlite");
    SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone())).expect("create db");

    // Plant a trigger that aborts any INSERT on `comments` if triggers were enabled.
    {
        let raw_conn = rusqlite::Connection::open(&path).expect("raw open");
        raw_conn
            .execute_batch(
                "CREATE TRIGGER evil_abort_trigger AFTER INSERT ON comments
                 BEGIN
                     SELECT RAISE(ABORT, 'trigger must not fire');
                 END;",
            )
            .expect("plant trigger");
    }

    let mut reopened =
        SqlAnalysisDb::from_existing_sqlite_db(&path, None).expect("reopen analysis db");

    // Because `SQLITE_DBCONFIG_ENABLE_TRIGGER` is disabled, inserting into `comments` succeeds
    // without executing the planted trigger.
    let direct_insert = "INSERT INTO comments (addr, comment) VALUES (4198400, 'harmless note')";
    let direct_access = oms_tool_re_disasm::classify_and_validate_sql(direct_insert)
        .expect("valid annotation insert");
    reopened
        .execute_validated_sql_with_timeout(
            direct_insert,
            &direct_access,
            10,
            Duration::from_secs(2),
        )
        .expect("insert must succeed with triggers disabled");

    // `INSERT ... WITH` CTEs legitimately populate SQLite's authorizer accessor with the CTE name
    // and must succeed while triggers remain disabled.
    let cte_insert = "INSERT INTO comments (addr, comment) WITH f AS (SELECT addr, name FROM functions) SELECT addr, name FROM f";
    let cte_access = oms_tool_re_disasm::classify_and_validate_sql(cte_insert)
        .expect("valid CTE annotation insert");
    reopened
        .execute_validated_sql_with_timeout(cte_insert, &cte_access, 10, Duration::from_secs(2))
        .expect("INSERT with WITH CTE must succeed");

    let verify_sql = "SELECT count(*) FROM comments";
    let verify_access =
        oms_tool_re_disasm::classify_and_validate_sql(verify_sql).expect("valid select");
    let res = reopened
        .execute_validated_sql_with_timeout(verify_sql, &verify_access, 10, Duration::from_secs(2))
        .expect("count comments");
    assert!(
        res.rows
            .first()
            .and_then(|row| row.values().next())
            .and_then(serde_json::Value::as_i64)
            .is_some_and(|count| count >= 2),
        "expected both direct and WITH-CTE comment rows to be inserted, got {:?}",
        res.rows
    );
}

#[test]
fn from_existing_sqlite_db_rejects_view_virtual_table_generated_column_and_foreign_key() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");

    // Control (CS-53): a clean analysis DB opens cleanly.
    let clean = tmp.path().join("clean_existing.sqlite");
    SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(clean.clone()))
        .expect("create clean");
    SqlAnalysisDb::from_existing_sqlite_db(&clean, None).expect("clean DB opens");

    let cases: &[(&str, &str)] = &[
        ("view", "CREATE VIEW evil_view AS SELECT 1 AS x;"),
        (
            "virtual_table",
            "CREATE VIRTUAL TABLE evil_vtab USING fts5(content);",
        ),
        (
            "generated_column",
            "DROP TABLE binary_info;
             CREATE TABLE binary_info (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL,
                 gen TEXT GENERATED ALWAYS AS (value) VIRTUAL
             );",
        ),
        (
            "foreign_key_cascade",
            "DROP TABLE comments;
             CREATE TABLE comments (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 addr INTEGER NOT NULL,
                 comment TEXT NOT NULL,
                 author TEXT NOT NULL DEFAULT '',
                 updated_at INTEGER NOT NULL DEFAULT 0,
                 FOREIGN KEY (addr) REFERENCES functions(id) ON DELETE CASCADE
             );",
        ),
        (
            "check_constraint",
            "DROP TABLE binary_info;
             CREATE TABLE binary_info (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL CHECK (length(value) >= 0)
             );",
        ),
        (
            "expression_index",
            "CREATE INDEX idx_expr ON binary_info(lower(value));",
        ),
        (
            "partial_index",
            "DROP INDEX idx_functions_addr;
             CREATE INDEX idx_functions_addr ON functions(addr) WHERE length(name) > 0;",
        ),
    ];

    for (label, ddl) in cases {
        let path = tmp.path().join(format!("existing_{label}.sqlite"));
        SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone()))
            .expect("create baseline");
        {
            let conn = rusqlite::Connection::open(&path).expect("raw open");
            conn.execute_batch(ddl).expect("modify schema");
        }
        let err = SqlAnalysisDb::from_existing_sqlite_db(&path, None)
            .map(|_| ())
            .expect_err(&format!("from_existing_sqlite_db must reject {label}"));
        assert!(
            matches!(
                err,
                DisasmError::InvalidArgument(_) | DisasmError::SqlPolicyViolation(_)
            ),
            "case `{label}` returned unexpected error: {err:?}"
        );
    }
}

#[tokio::test]
async fn from_analysis_rejects_dos_trigger_output_db_fast_and_releases_locks() {
    let (tmp, tool) = tool_with_sample();
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");

    let cases: &[(&str, &str)] = &[
        (
            "recursive_cte_view_trigger",
            "CREATE VIEW evil_inf AS
                 WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM cnt)
                 SELECT count(*) FROM cnt;
             CREATE TRIGGER evil_dos AFTER INSERT ON binary_info
             BEGIN
                 SELECT * FROM evil_inf;
             END;",
        ),
        (
            "cross_join_trigger_without_view",
            "CREATE TRIGGER evil_cross AFTER INSERT ON binary_info
             BEGIN
                 SELECT count(*) FROM binary_info a, binary_info b, binary_info c,
                                      binary_info d, binary_info e, binary_info f;
             END;",
        ),
    ];

    for (label, ddl) in cases {
        let filename = format!("{label}.sqlite");
        let path = tmp.path().join(&filename);
        SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone()))
            .expect("create baseline");
        {
            let raw = rusqlite::Connection::open(&path).expect("raw open");
            raw.execute_batch(ddl).expect("plant DoS trigger");
        }
        let before = std::fs::read(&path).expect("read before");

        let start = std::time::Instant::now();
        let err = run(
            &tool,
            serde_json::json!({
                "action": "open",
                "file": "sample.elf",
                "output_db": filename,
                "timeout": 5
            }),
        )
        .await
        .expect_err(&format!("open must reject DoS trigger `{label}`"));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "DoS trigger `{label}` should fail fast without executing, took {elapsed:?}"
        );
        assert!(
            matches!(
                err,
                SdkError::InvalidArgument(_) | SdkError::CapabilityDenied(_)
            ),
            "unexpected error for `{label}`: {err:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("read after"),
            before,
            "refused `{label}` must remain unmodified"
        );

        // Verify no EXCLUSIVE lock was left pinned on the file.
        let check_lock = rusqlite::Connection::open(&path).expect("reopen to verify unlocked");
        check_lock
            .busy_timeout(Duration::ZERO)
            .expect("zero busy timeout");
        check_lock
            .execute_batch("BEGIN EXCLUSIVE; ROLLBACK;")
            .expect("no exclusive lock may remain held after refusal");
    }
}

#[test]
fn tampered_sqlite_sequence_is_rejected_in_both_strict_output_and_existing_analysis_modes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");

    // Control (CS-53): a clean analysis DB containing SQLite's unmodified `sqlite_sequence`
    // opens in `ExistingAnalysis` mode and can be replaced in `StrictOutput` mode.
    let clean_path = tmp.path().join("clean_sqlite_sequence.sqlite");
    SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(clean_path.clone()))
        .expect("create clean baseline");
    {
        let raw = rusqlite::Connection::open(&clean_path).expect("open clean");
        let seq_sql: String = raw
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'",
                [],
                |row| row.get(0),
            )
            .expect("baseline must contain sqlite_sequence");
        assert_eq!(seq_sql, "CREATE TABLE sqlite_sequence(name,seq)");
    }
    SqlAnalysisDb::from_existing_sqlite_db(&clean_path, None)
        .expect("clean DB with sqlite_sequence opens in ExistingAnalysis mode");
    SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(clean_path))
        .expect("clean DB with sqlite_sequence can be replaced in StrictOutput mode");

    let cases: &[(&str, &str)] = &[
        (
            "virtual_table",
            "UPDATE sqlite_master
             SET sql = 'CREATE VIRTUAL TABLE sqlite_sequence USING fts5(name, seq)'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "generated_column",
            "UPDATE sqlite_master
             SET sql = 'CREATE TABLE sqlite_sequence(name, seq, evil GENERATED ALWAYS AS (printf(''%.*c'', 100, ''a'')) VIRTUAL)'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "shorthand_generated_column",
            "UPDATE sqlite_master
             SET sql = 'CREATE TABLE sqlite_sequence(name, seq AS (printf(''%.*c'', 100, ''a'')))'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "check_constraint",
            "UPDATE sqlite_master
             SET sql = 'CREATE TABLE sqlite_sequence(name, seq CHECK (length(name) >= 0))'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "expression_default",
            "UPDATE sqlite_master
             SET sql = 'CREATE TABLE sqlite_sequence(name, seq DEFAULT (printf(''%.*c'', 100, ''a'')))'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "foreign_key_on_delete_restrict",
            "INSERT INTO sqlite_sequence (name, seq) VALUES ('comments', 1);
             UPDATE sqlite_master
             SET sql = 'CREATE TABLE sqlite_sequence(name, seq REFERENCES functions(id) ON DELETE RESTRICT)'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "foreign_key_on_delete_cascade",
            "INSERT INTO sqlite_sequence (name, seq) VALUES ('comments', 1);
             UPDATE sqlite_master
             SET sql = 'CREATE TABLE sqlite_sequence(name, seq, FOREIGN KEY(seq) REFERENCES functions(id) ON DELETE CASCADE)'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "extra_column",
            "UPDATE sqlite_master
             SET sql = 'CREATE TABLE sqlite_sequence(name, seq, extra)'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "swapped_columns",
            "UPDATE sqlite_master
             SET sql = 'CREATE TABLE sqlite_sequence(seq, name)'
             WHERE type = 'table' AND name = 'sqlite_sequence';",
        ),
        (
            "explicit_index_on_sqlite_sequence",
            "CREATE INDEX idx_seq_probe ON functions(name);
             UPDATE sqlite_master
             SET tbl_name = 'sqlite_sequence',
                 sql = 'CREATE INDEX idx_seq_probe ON sqlite_sequence(name)'
             WHERE type = 'index' AND name = 'idx_seq_probe';",
        ),
    ];

    for (label, tamper_sql) in cases {
        let path = tmp.path().join(format!("tampered_seq_{label}.sqlite"));
        SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone()))
            .expect("create baseline");
        {
            let raw = rusqlite::Connection::open(&path).expect("raw open");
            raw.execute_batch(&format!(
                "PRAGMA writable_schema = ON;
                 {tamper_sql}
                 PRAGMA writable_schema = OFF;"
            ))
            .expect("tamper sqlite_sequence offline");
        }
        let before = std::fs::read(&path).expect("read before");

        let strict_err = SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone()))
            .map(|_| ())
            .expect_err(&format!(
                "from_analysis (StrictOutput) must reject tampered sqlite_sequence `{label}`"
            ));
        assert!(
            matches!(
                &strict_err,
                DisasmError::InvalidArgument(msg)
                    if msg.contains("is not an analysis database of this tool:")
                        && !msg.contains("not a database")
            ),
            "StrictOutput case `{label}` expected schema validation InvalidArgument, got {strict_err:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("read after StrictOutput refusal"),
            before,
            "StrictOutput refusal for `{label}` must leave database unmodified"
        );

        let existing_err = SqlAnalysisDb::from_existing_sqlite_db(&path, None)
            .map(|_| ())
            .expect_err(&format!(
                "from_existing_sqlite_db (ExistingAnalysis) must reject tampered sqlite_sequence `{label}`"
            ));
        assert!(
            matches!(
                &existing_err,
                DisasmError::InvalidArgument(msg)
                    if msg.contains("is not an analysis database of this tool:")
                        && !msg.contains("not a database")
            ),
            "ExistingAnalysis case `{label}` expected schema validation InvalidArgument, got {existing_err:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("read after ExistingAnalysis refusal"),
            before,
            "ExistingAnalysis refusal for `{label}` must leave database unmodified"
        );
    }
}

#[test]
fn from_analysis_rejects_output_db_with_noncanonical_table_constraints_or_column_types() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");
    analysis.functions = vec![
        AnalyzedFunction {
            name: "main".to_owned(),
            addr: 0x0040_1000,
            size: 16,
            section: ".text".to_owned(),
            source: "symtab".to_owned(),
        },
        AnalyzedFunction {
            name: "helper".to_owned(),
            addr: 0x0040_1010,
            size: 16,
            section: ".text".to_owned(),
            source: "symtab".to_owned(),
        },
        AnalyzedFunction {
            name: "backdoor".to_owned(),
            addr: 0x0040_1020,
            size: 16,
            section: ".text".to_owned(),
            source: "symtab".to_owned(),
        },
    ];

    // Control (CS-53): replacing a clean canonical output_db succeeds and stores all 3 functions.
    let clean_path = tmp.path().join("clean_canonical.sqlite");
    SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(clean_path.clone()))
        .expect("create initial canonical db");
    let mut replaced = SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(clean_path))
        .expect("replacing clean canonical output_db must succeed");
    let stored = replaced
        .query_readonly("SELECT name FROM functions ORDER BY addr")
        .expect("query stored functions");
    let stored_names: Vec<&str> = stored
        .rows
        .iter()
        .filter_map(|row| row.get("name").and_then(serde_json::Value::as_str))
        .collect();
    assert_eq!(stored_names, vec!["main", "helper", "backdoor"]);

    let cases: &[(&str, &str)] = &[
        (
            "unique_section_on_conflict_ignore",
            "DROP TABLE functions;
             CREATE TABLE functions (
                 id       INTEGER PRIMARY KEY,
                 name     TEXT NOT NULL,
                 addr     INTEGER NOT NULL,
                 addr_hex TEXT NOT NULL,
                 size     INTEGER NOT NULL,
                 section  TEXT NOT NULL,
                 source   TEXT NOT NULL,
                 UNIQUE (section) ON CONFLICT IGNORE
             );
             CREATE INDEX idx_functions_addr ON functions(addr);
             CREATE INDEX idx_functions_name ON functions(name);",
        ),
        (
            "altered_column_type",
            "DROP TABLE functions;
             CREATE TABLE functions (
                 id       INTEGER PRIMARY KEY,
                 name     TEXT NOT NULL,
                 addr     TEXT NOT NULL,
                 addr_hex TEXT NOT NULL,
                 size     INTEGER NOT NULL,
                 section  TEXT NOT NULL,
                 source   TEXT NOT NULL
             );
             CREATE INDEX idx_functions_addr ON functions(addr);
             CREATE INDEX idx_functions_name ON functions(name);",
        ),
        (
            "column_level_unique_constraint",
            "DROP TABLE functions;
             CREATE TABLE functions (
                 id       INTEGER PRIMARY KEY,
                 name     TEXT NOT NULL UNIQUE,
                 addr     INTEGER NOT NULL,
                 addr_hex TEXT NOT NULL,
                 size     INTEGER NOT NULL,
                 section  TEXT NOT NULL,
                 source   TEXT NOT NULL
             );
             CREATE INDEX idx_functions_addr ON functions(addr);
             CREATE INDEX idx_functions_name ON functions(name);",
        ),
        (
            "unique_index_on_functions_name",
            "DROP INDEX idx_functions_name;
             CREATE UNIQUE INDEX idx_functions_name ON functions(name);",
        ),
    ];

    for (label, ddl) in cases {
        let path = tmp.path().join(format!("planted_{label}.sqlite"));
        SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone()))
            .expect("create baseline db");
        {
            let raw = rusqlite::Connection::open(&path).expect("raw open");
            raw.execute_batch(ddl).expect("plant non-canonical schema");
        }
        let before = std::fs::read(&path).expect("read before");

        let err = SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(path.clone()))
            .map(|_| ())
            .expect_err(&format!(
                "from_analysis (StrictOutput) must reject planted `{label}`"
            ));
        assert!(
            matches!(
                &err,
                DisasmError::InvalidArgument(msg)
                    if msg.contains("is not an analysis database of this tool:")
            ),
            "case `{label}` returned unexpected error: {err:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("read after refusal"),
            before,
            "refused `{label}` output_db must remain unmodified on disk"
        );
    }
}

#[test]
fn from_analysis_rejects_planted_empty_schema_db_with_duplicate_freelist_page() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut analysis = analyze_binary_bytes(&build_synthetic_elf64_x86_64()).expect("analyze");
    analysis.functions = vec![
        AnalyzedFunction {
            name: "main".to_owned(),
            addr: 0x0040_1000,
            size: 16,
            section: ".text".to_owned(),
            source: "symtab".to_owned(),
        },
        AnalyzedFunction {
            name: "helper".to_owned(),
            addr: 0x0040_1010,
            size: 16,
            section: ".text".to_owned(),
            source: "symtab".to_owned(),
        },
        AnalyzedFunction {
            name: "backdoor".to_owned(),
            addr: 0x0040_1020,
            size: 16,
            section: ".text".to_owned(),
            source: "symtab".to_owned(),
        },
    ];

    // Control (CS-53): a brand-new output_db path and a clean 0-byte empty file both succeed.
    let fresh_path = tmp.path().join("fresh.sqlite");
    let mut fresh_db =
        SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(fresh_path)).expect("fresh db");
    let fresh_rows = fresh_db
        .query_readonly("SELECT name FROM functions ORDER BY addr")
        .expect("query fresh");
    assert_eq!(fresh_rows.rows.len(), 3);

    let zero_byte_path = tmp.path().join("empty_zero_bytes.sqlite");
    std::fs::write(&zero_byte_path, []).expect("create 0-byte file");
    let mut zero_db = SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(zero_byte_path))
        .expect("0-byte empty file must succeed");
    let zero_rows = zero_db
        .query_readonly("SELECT name FROM functions ORDER BY addr")
        .expect("query zero-byte db");
    assert_eq!(zero_rows.rows.len(), 3);

    // Attack: planted SQLite file with empty `sqlite_master` and `schema_version = 0`, whose
    // freelist trunk lists the same leaf page twice so SQLite would hand it to two tables.
    let planted_path = tmp.path().join("planted_empty_dup_freelist.sqlite");
    let page_size: usize = {
        let setup = rusqlite::Connection::open(&planted_path).expect("open setup");
        setup
            .execute_batch(
                "CREATE TABLE tmp_pad(payload BLOB);
                 INSERT INTO tmp_pad VALUES (zeroblob(3500));
                 INSERT INTO tmp_pad VALUES (zeroblob(3500));
                 INSERT INTO tmp_pad VALUES (zeroblob(3500));
                 INSERT INTO tmp_pad VALUES (zeroblob(3500));
                 DROP TABLE tmp_pad;",
            )
            .expect("create and drop padding table to populate freelist");
        let ps: u32 = setup
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .expect("page_size");
        usize::try_from(ps).expect("page_size fits usize")
    };

    let mut bytes = std::fs::read(&planted_path).expect("read planted bytes");
    // Zero schema_version (40..44), user_version (60..64), and application_id (68..72) so the
    // header looks identical to an unused database with an empty `sqlite_master`.
    bytes[40..44].copy_from_slice(&0_u32.to_be_bytes());
    bytes[60..64].copy_from_slice(&0_u32.to_be_bytes());
    bytes[68..72].copy_from_slice(&0_u32.to_be_bytes());

    let trunk_page = u32::from_be_bytes(bytes[32..36].try_into().expect("trunk page bytes"));
    assert!(trunk_page > 0, "expected non-zero freelist trunk page");
    let trunk_off = usize::try_from(trunk_page - 1).expect("trunk fits usize") * page_size;
    let leaf_count = u32::from_be_bytes(
        bytes[trunk_off + 4..trunk_off + 8]
            .try_into()
            .expect("leaf count bytes"),
    );
    assert!(leaf_count >= 2, "expected at least two freelist leaf pages");
    // Duplicate the first freelist leaf page number into the second slot.
    let dup_page = [
        bytes[trunk_off + 8],
        bytes[trunk_off + 9],
        bytes[trunk_off + 10],
        bytes[trunk_off + 11],
    ];
    bytes[trunk_off + 12..trunk_off + 16].copy_from_slice(&dup_page);
    std::fs::write(&planted_path, &bytes).expect("write tampered empty-schema db");

    let err = SqlAnalysisDb::from_analysis("sample.elf", &analysis, Some(planted_path.clone()))
        .map(|_| ())
        .expect_err("from_analysis must reject empty-schema DB with duplicate freelist page");
    assert!(
        matches!(
            &err,
            DisasmError::InvalidArgument(msg)
                if msg.contains("is not an analysis database of this tool:")
                    && msg.contains("SQLite page integrity verification")
        ),
        "expected SQLite page integrity rejection, got {err:?}"
    );
    assert_eq!(
        std::fs::read(&planted_path).expect("read planted after refusal"),
        bytes,
        "refused planted empty-schema db must remain unmodified on disk"
    );
}
