# Phase 9: Read-only memory inspection

Version 0.9.0 connects scan results to byte inspection, x86/x64 disassembly and
static instruction information. The CLI, REPL, command files and Lua use
`ce-core::inspect`; the existing write, AA, CT, freeze and DLL interfaces retain
their behavior. Inspection does not write, allocate, change protection or execute
inspected bytes. The locked iced-x86 1.22.0 decoder and Intel formatter also leave
AA's existing `reassemble` relocation behavior intact.

## Commands and sources

| Command | Default | Limit |
| --- | --- | --- |
| `cer memory dump [ADDRESS] --length N` | 256 bytes, 16 per row | 16 MiB |
| `cer memory disasm [ADDRESS] --count N` | 32 instructions | 4096 |
| `cer memory instruction [ADDRESS]` | One complete instruction | 15 bytes |

Use positive lengths/counts. Normal output contains hexadecimal/ASCII rows,
Intel assembly lines or instruction details. Startup `--json` emits one compact
structured report per command. Existing command output formats are unchanged.

| Input | Selection and address rules |
| --- | --- |
| Live process | Attach with `--pid PID` or an existing session. An address is required; existing module, registered symbol and address expression resolution applies. Architecture comes from the target. |
| Hexadecimal bytes | `--bytes HEX --arch x86\|x64 --base ADDRESS`. Spaces between complete byte pairs are optional; wildcards are rejected. Omitted positional address means the base. |
| Raw file | `--file PATH --arch x86\|x64 --base ADDRESS`. The requested address minus the base is the file offset. This is a raw byte mapping, without PE parsing. |
| Snapshot | `--snapshot DIR [--frame N]`, frame 0 by default. An address is required and may use that frame's recorded module plus offset. Architecture comes from the snapshot. |

The three offline source selectors are mutually exclusive. An explicit `--pid`
with an offline source is rejected before connection. An attached REPL can inspect
offline data, but the current process supplies no bytes, architecture or symbols.
Snapshot expressions cannot dereference live memory or use session symbols.
Numeric addresses are hexadecimal, optionally prefixed with `0x`; `#` selects
decimal. Raw inputs require numeric addresses. Address overflow and x86 ranges
are checked before reading. Files are read by bounded seeks, not loaded whole.

```text
cer memory dump --bytes "48 89 C0 66 0F EF C0 C3" --arch x64 --base 1000 --length 8
cer --json memory disasm --bytes "48 89 C0 66 0F EF C0 C3" --arch x64 --base 1000
cer memory instruction 1003 --file examples/memory/sample.bin --arch x64 --base 1000
cer --pid 1234 memory instruction "application.exe+1200"
cer --json memory disasm "application.exe+1200" --snapshot captures/run --frame 0 --count 8
```

Run `cer --json --commands examples/memory/offline.commands` from the package
root for deterministic examples. The Lua and snapshot examples beside it explain
session setup and relative paths.

## Completeness and static information

Dump reports contain `bytes` (numbers or JSON `null`), 16-byte `rows` with `??`
for unavailable bytes, and `unavailable` ranges with an address, length and reason.
`not_captured` means the snapshot did not cover that address; `unreadable` means
the source was sampled but the byte was not readable. Raw file/byte mapping ends
use `end_of_input`. Dumping beyond a mapping returns an incomplete report.

Disassembly consumes only contiguous valid bytes. It stops at the first gap,
invalid encoding or truncated instruction and preserves the decoded prefix.
`next_address` is the start of the undecoded instruction (or the address following
the final decoded instruction). A complete short instruction succeeds even when
its lookahead is unreadable. It never joins bytes on opposite sides of a gap.
Reaching `count_limit`, or naturally reaching raw EOF after a complete instruction,
is successful. Starting at EOF without an instruction is incomplete.

Each instruction includes address, raw bytes, length, Intel text, mnemonic,
iced-x86 control-flow category, statically known near branch target, IP-relative
address, register accesses, memory operand accesses and flag access masks. The
flag masks use iced-x86 `RflagsBits` constants, not architectural EFLAGS bit
positions. Access and memory-size names come from the pinned iced-x86 enums.
Memory operands describe segment/base/index/scale/displacement and size; they do
not compute an effective address from current registers. Indirect destinations
remain unknown. Optional `symbol` and `target_symbol` annotations do not change
assembly text or substitute for numeric addresses.

All addresses and displacements in JSON and structured Lua results are hexadecimal
strings, preserving 64-bit precision. The report includes `complete`,
`stop_reason`, `architecture`, source identity and, for snapshots, frame number,
sampling start/end times and capture completeness. Live reads are not atomic
snapshots. Static instruction information does not predict execution outcomes.

Exit status is 0 for complete reports, 1 for incomplete reports or input/read
failures, and 2 for parameter errors. Command files stop on failure. The REPL
remains available. Inspection uses a separate CLI cancellation token and restores
the previous interrupt handler token, including after errors; it does not reset
a background script's cancellation state or replace session resources.

## Lua interfaces

The existing attached-session Lua runtime provides these functions on both Lua
5.3 and 5.4; this phase does not add an independent offline Lua runtime:

```lua
local report = cer.memory.disasm {
  bytes = "48 89 C0 66 0F EF C0 C3", arch = "x64",
  base = "FFFF000000001000", count = 32
}
assert(report.complete and #report.instructions == 3)
local one = cer.memory.instruction { address = "application.exe+1200" }
local saved = cer.memory.dump {
  snapshot = "captures/run", frame = 0, address = "application.exe+1200", length = 64
}
```

Options match CLI names (`address`, `bytes`, `file`, `snapshot`, `frame`, `arch`,
`base`, `length`, `count`); unknown options are errors. Addresses/bases accept
strings or Lua integers, with the existing unsigned bit representation for high
addresses. Floating-point addresses are rejected. Structured results match JSON,
except missing byte array elements are `false` so Lua arrays remain dense;
optional absent fields are `nil`. Read/decode gaps return an incomplete report;
invalid arguments and operational errors raise Lua errors.

`disassemble(address)` returns `ADDRESS - BYTES - OPCODE` using numeric addresses,
and `getInstructionSize(address)` returns the complete instruction length.
When a complete valid instruction cannot be obtained, each returns `nil, error`.
Wrong argument types/counts or invalid address syntax raise a Lua error.
`splitDisassembledString(text)` returns **`extra, opcode, bytes, address`**.
This order follows the [pinned CE Lua implementation](https://github.com/cheat-engine/cheat-engine/blob/ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37/Cheat%20Engine/LuaHandler.pas),
not the conflicting documentation order. Our compatible subset splits literal
` - ` boundaries and optional ` : extra`, without CE's dynamic memory-derived
comments. Intel mnemonic formatting is supplied by iced-x86 and is not promised
to be character-for-character identical to every CE formatter setting.

## Snapshots and verification

Both `candidate-windows` and `memory-regions` snapshots are supported in V1–V3.
`exact-pool` continues to use existing results/export commands. No snapshot format,
CT format, CER ABI V1–V3 or CallSpec V1 change is required.

`SnapshotReader::read_window_with_coverage` preserves captured and valid masks.
It reads intersecting payload blocks through the index, validates encountered
index/frame metadata and retains missing coverage. It does not load all payload
data or checksum an entire capture for one view. Use `cer snapshot verify DIR`
for full dataset integrity verification. Existing `read_window` behavior and its
gap/error contract are retained.

Local verification includes deterministic decoder and mock-memory tests, both
Lua backends, offline CLI acceptance, formatting, Clippy, builds and static
package checks. `scripts/verify-phase9.ps1` runs only on GitHub-hosted Windows:
it checks the explicit test manifest, both target widths, page boundaries, live
Lua queries, capture/readback, session preservation, cancellation and target exit.
The added fixture bytes are never executable. Existing runtime regression suites
remain in the Windows matrix. Portable acceptance compares both packaged
backends for bytes, files and snapshots from another working directory, including
spaces/Chinese paths and a PATH without compilers.

The [0.9.0 validation index](releases/0.9.0-validation.json) identifies the actual
validated 0.9.0 hosted build, per-backend results and distribution artifact digests.
