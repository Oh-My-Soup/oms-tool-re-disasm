# oms-tool-re-disasm

Binary analysis and disassembly tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It analyzes ELF64, PE32+ and Mach-O 64 files and lets you query and annotate the results with SQL. All three formats work on Linux, macOS and Windows.

## Use

```bash
oms-next module enable re-disasm --apply
```

The tool is named `disasm`. Its `action` argument takes `backends`, `open`, `list`, `query`, `execute`, `reset`, `save` or `close`.

If a target was opened with `stateful` and a `session_id`, only that session can run `execute` or `close` on it. Another session can first take it over with `reset` and `takeover`.

The default backend, `native-binary`, is built in and needs no external program. The `ida`, `ghidra` and `binaryninja` backends are clients only: you have to install the disassembler and run your own bridge that accepts newline-delimited JSON-RPC over TCP, then pass its `host:port` as `endpoint`. No bridge is included.

`execute` requires an explicit `disasm-script-exec` grant, and a bridge endpoint requires an explicit network grant. `oms-next` grants neither, so both are refused there.

## Permissions

- Files: read and list the workspace, including subdirectories
- Files: write to the workspace, up to 64 MiB per write

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
