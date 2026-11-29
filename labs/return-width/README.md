# Reading x64 return values from the caller

A Ghidra declaration can look more certain than its evidence. For the same C function, the saved x64 analyses infer `uint` at O0 and `ulonglong` at O2. The [original signature](../binary-boundary/fixture.c) returns `int`. This experiment measures the effect of that ambiguity at an actual call site.

[Two C callers](callers.c) import the same `canonical_boolean(unsigned char)` declaration. One returns its result as signed 64-bit. The other explicitly converts it to unsigned 32-bit before widening to unsigned 64-bit. Both callers are compiled at O2. Only the optimization of the imported decoder varies.

| Decoder input | Signed caller | Unsigned caller | Number of byte values |
|---|---:|---:|---:|
| 0 | 0 | 0 | 1 |
| 1 | 1 | 1 | 1 |
| 2 through 255 | -1 | 4294967295 | 254 |

On both builds, a rejected byte returns the low 32 bits `ffffffff`. Disassembling the separately compiled callers shows what the consumer does with those bits after the import call:

| Caller instruction | Bytes | Result when EAX is ffffffff |
|---|---|---|
| `cdqe` | `48 98` | Extend EAX sign bit to RAX, yielding `ffffffffffffffff` |
| `mov eax, eax` | `89 c0` | A 32-bit register write clears upper RAX, yielding `00000000ffffffff` |

The difference is observable on 254 of 256 possible inputs for each decoder. All 1,024 native calls agreed with their respective C conversions. This provides direct evidence about how these callers consume the value. The original header supplies the signed declaration; a stripped callee in isolation can leave that question open.

## Reproduce

From the repository root on Windows, use x64 Python and the LLVM 22.1.8 toolchain with lld-link. The original builder emits both callee DLLs and their import libraries. The runner checks the DLL hashes against the saved Ghidra exports before linking its callers, disassembling them with llvm-objdump and exercising every byte through both native exports.

```powershell
./labs/binary-boundary/build-fixture.ps1
python -B ./labs/return-width/measure.py
Get-FileHash ./dist/binary-boundary/return-width.json, ./labs/return-width/report.json
```

For a different LLVM installation, pass the original builder its `-Clang` path and the runner its `--llvm-bin` directory. The [saved report](report.json) contains compiler versions, source and binary hashes, the inferred return types, disassembled caller instructions and losslessly grouped observations for the full byte domain. The Ghidra types come from the project's existing recorded analyses of those exact callee binaries.
