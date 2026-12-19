# Phase 8: Offline CT and Auto Assembler lint

`aa lint` and `table lint` inspect files without attaching to a target, creating a
Lua runtime, loading a DLL, starting workers, or applying patches. They are useful
before migration or as a CI check. Existing `aa check` still performs its documented
runtime checks, including Lua execution and requested DLL loads.

```text
cer aa lint examples/aa/phase8/static.cea
cer --json aa lint examples/aa/phase8/dynamic.cea --arch x86
cer --json table lint examples/aa/phase8/partial.ct --arch both
```

The default architecture is **x64**, independent of an attached REPL target.
`--arch x86`, `x64`, or `both` selects the analysis; `both` reports x86 first and
x64 second and fails if either has a definite error. A `--pid` on the same command
is a parameter conflict, rejected before attachment. An already-attached REPL may
run lint without changing its target, current table, scans, jobs, activation state,
or cancellation token. Command files support both lint commands too.

## Checked behavior

- AA section and architecture markers, directive argument forms, static symbol
  declarations and packed structures use the existing frontend rules. Full static
  parsing applies to pure AA. Unknown directive calls and unsupported language or
  preprocessor controls are definite errors.
- `include` and `loadbinary` use the same containing-file/CT/session-relative paths,
  nested include origins, cycle detection and bounds as activation. Both sections
  of the selected architecture are read before further checks. The limits remain
  32 include levels, 1 MiB expanded text and 16 MiB combined binary dependencies.
  An inactive architecture branch does not open its dependencies.
- CT parsing rejects invalid XML, duplicate/missing IDs and DTD/entity declarations.
  Unsupported entry types and nonliteral offsets are reported using the existing
  table model. Each `AssemblerScript` is analyzed independently. Unknown XML
  extensions are retained by the table parser and are not lint errors.
- `loadlibrary` paths are recorded with `not_checked` status; lint does not validate
  their existence, PE contents, imports or exports. Library and worker directives
  require x64. Lint never attempts a load or worker start.

Lua blocks, inline `luacall`, and root `LuaScript` produce `lua.dynamic` warnings.
Their syntax and effects are not checked. Generated assembly could open/close
structures or add declarations, so mixed source receives only independent shell
checks; cross-dynamic structure and declaration relationships remain unverified.
Comments and Lua strings are interpreted only to locate source boundaries, never
as executable code or as literal dependency directives.

The report's `unchecked` list always excludes target symbol/address resolution,
AOB matches, target memory, instruction encoding, patch layout, execution effects,
Lua semantics, DLL validity and GUI/unknown CT behavior. An unrecognized instruction
mnemonic is therefore not necessarily a lint error. Lint is a bounded compatibility
precheck, not a proof that a script will assemble, activate, or restore successfully.

## Reports and exit status

Both commands use the same JSON model. Normal output is pretty-printed JSON;
startup `--json` emits one JSON object per command on one line.

| Field | Meaning |
| --- | --- |
| `has_errors` | At least one definite error in the requested architectures. |
| `analysis_complete` | All selected static checks completed. False when source errors or dynamic Lua prevent checks; it does not include the exclusions in `unchecked`. |
| `runtime_validation` | Always `"not_performed"`. |
| `architectures` | Per-architecture verdicts, diagnostics and dependency occurrences. |
| `diagnostics` | Stable `code`, `severity`, message, file origin, owning CT `record_id`, optional line/column, section and include trace. |
| `dependencies` | Include/binary/library paths, source sites, include traces and `verified`, `failed` or `not_checked` status. `verified` means that the bounded file read succeeded, not that its contents are runnable. |

AA positions are one-based. Positions for a CT's `AssemblerScript` are relative
to that script, not the XML document. XML/input errors without an exact source
position have null line/column. Included-file diagnostics retain the owning CT ID
and their full include trace. A common-preamble diagnostic can appear in both
section reports because it participates in both operations.

A dependency failure preserves already collected evidence, suppresses dependent
grammar checks for the affected section, and allows other dependencies, sections,
CT entries and architectures to continue. Common-preamble failures prevent grammar
checks for both sections. The parser may stop at the first structural error within
one section; a report is not a promise to enumerate every possible error.

| Exit code | Meaning |
| --- | --- |
| `0` | No definite error was found in the checked subset. Warnings and dynamic/unverified content are allowed. |
| `1` | Definite lint error or input file read failure. A single report is still emitted. |
| `2` | Invalid startup arguments, including an unsupported `--arch` or `--pid` with lint. |

A lint failure stops a command file after emitting its report; it does not emit a
second generic error object. The REPL displays the report and accepts the next
command. Parameter conflicts in the REPL use its existing error response and also
leave the session open. This increment has no strict mode or automatic fixes.

Stable diagnostic codes are `input.read`, `ct.invalid`, `ct.unsupported_entry`,
`source.invalid`, `aa.section`, `aa.syntax`, `aa.unsupported_control`,
`lua.dynamic`, `native.unverified`, and `native.architecture`. Messages provide
details but are not intended as machine-readable discriminators.

## Rust API and validation

`ce_aa::lint` exports `lint_aa`, `lint_table`, `lint_file`, `LintOptions`,
`LintArchitecture`, `LintInput` and serializable report types. Source entry points
take text, a `SourceOrigin`, a working directory and options; none accept memory,
executor or Lua-runtime objects. `SourceDocument::dependencies()` exposes read-only
dependency occurrences. Existing loaders, diagnostics and execution APIs remain
available with their original failure semantics.

The shipped examples cover complete static analysis (`static.cea`, exit 0),
dynamic content (`dynamic.cea`, exit 0), definite errors (`invalid.cea`, exit 1)
and partial CT analysis (`partial.ct`, exit 1). Their intended failures are part
of offline acceptance and they must not be activated as runtime examples.

```powershell
. .\scripts\env.ps1
cargo test --locked -p ce-aa --lib
foreach ($backend in @('lua53', 'lua54')) {
    cargo test --locked -p ce-cli --no-default-features --features $backend --test phase8_offline
}
```

The ordinary Windows workspace test matrix includes the offline suite for both
Lua backends. Package acceptance compares both packaged executables' reports
against the shipped examples from another working directory with compilers absent
from PATH. Offline lint tests may run locally. Existing DLL/injection/generated-code
acceptance remains restricted to GitHub-hosted Windows fixtures.

`python scripts/verify_package.py <package-directory> --offline-lint-only` runs
only the packaged offline comparison, without the native acceptance scenarios.
`--static-only` keeps its original meaning and executes no binaries.

The workspace version is 0.8.0 for the planned pre-release. CER ABI V1–V3,
CallSpec V1, the CT format and existing `aa check`/activation behavior remain
compatible. See the [0.8.0 release preparation record](releases/0.8.0.md) for
verified implementation evidence and the remaining publication steps.
