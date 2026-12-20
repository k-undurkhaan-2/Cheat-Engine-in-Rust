# Read-only inspection examples

`sample.bin` contains exactly `48 89 C0 66 0F EF C0 C3` (8 bytes). In x64 mode
these decode as `mov rax,rax`, `pxor xmm0,xmm0`, `ret`; x86 mode starts with
one-byte `dec eax` followed by `mov eax,eax`. The file is read as raw bytes and is
never executed. Its intended example base is `0x1000`.

Run from the repository or extracted package root:

```text
cer --json --commands examples/memory/offline.commands
cer memory disasm --file examples/memory/sample.bin --arch x86 --base 1000
cer --pid PID lua examples/memory/inspect.lua
```

The Lua example needs an existing process session but all of its inputs are
explicitly offline. The live process does not provide bytes or architecture.

To browse an existing snapshot, replace the example address with an address or
module plus offset recorded in that capture:

```text
cer snapshot verify captures/run
cer memory dump application.exe+1200 --snapshot captures/run --length 64
cer --json memory disasm application.exe+1200 --snapshot captures/run --frame 0 --count 8
cer memory instruction application.exe+1200 --snapshot captures/run
```

Use `candidate-windows` or `memory-regions` captures. Uncollected bytes display
as `??`; decoding stops at the first gap. `exact-pool` uses snapshot export.
