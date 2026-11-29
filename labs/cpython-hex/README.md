# Why CPython writes hex backwards

The bytes `e8 56 5a f6 ff` are a call instruction in the Windows release of CPython 3.14.5. They also make a good test input for its hex formatter. Give those five bytes to `bytes.hex` with a colon every two bytes and the short group lands on the left. Change the width from `2` to `-2` and the short group moves to the right. In the shipped DLL the two cases write the characters in opposite directions. [Illustrated study](https://sergrdz.pages.dev/labs/binary-boundary/cpython-hex/)

```python
>>> call = bytes.fromhex("e8 56 5a f6 ff")
>>> call.hex(":", 2)
'e8:565a:f6ff'
>>> call.hex(":", -2)
'e856:5af6:ff'
```

## From a Python method to a private formatter

The specimen is `python314.dll` from the official Windows 64-bit embeddable archive. The DLL is 6,776,544 bytes and its SHA-256 is `18310593c50ad109fc5c95db1fd5c92ecec9e1bfc66c976df9fc11dd62616d5a`. The addresses below are relative to its image base, so they still identify the same instructions when Windows relocates the DLL. [Release and downloads](https://www.python.org/downloads/release/python-3145/)

In that interpreter, `PyCFunction_GetFunction` on the bound method `b"".hex` yields an entry point at RVA `0x1c9c00` after subtracting the loaded module base. At `0x1c9c6d` the byte `e8` introduces a near call. The remaining four bytes encode the signed little-endian displacement `-0x9a5aa`. Add it to the address immediately after the instruction, `0x1c9c72`, and the destination is `0x12f6c8`. Two named exports, `_Py_strhex` and `_Py_strhex_bytes_with_sep`, independently lead to that same address. That gives the internal routine an identity before consulting the tagged source. [Instruction bytes and listings](disassembly.txt)

The nearest export name in an unsymbolized disassembly can make the call destination look like `_Py_strhex+0x1c`. Windows x64 unwind metadata places the end of that export at the exact address where the destination begins. The ranges returned by `RtlLookupFunctionEntry` are half-open. The endpoint in the middle row belongs to the next entry.

| Runtime function entry | First RVA | End RVA (exclusive) |
| --- | ---: | ---: |
| Python method wrapper | `0x1c9c00` | `0x1c9ce6` |
| Exported `_Py_strhex` | `0x12f6ac` | `0x12f6c8` |
| Private formatter | `0x12f6c8` | `0x12fa2c` |

The call displacement identifies a destination, the unwind record identifies a function boundary, and the hex grouping loops identify what that function does. [Unwind range reader](unwind_ranges.py) · [Recorded unwind entries](unwind-ranges.txt)

## Read the paired stores

At RVA `0x12f89c`, `test r14d,r14d` sets the sign flag from the grouping width. The next instruction overwrites `r14` with a pointer from the stack. A debugger stopped at the jump would show that pointer in the register. The two intervening moves preserve the flags, so the `js` at `0x12f8a7` still branches on the earlier width. It takes a negative width to `0x12f96a`. Zero and widths spanning the entire input have a separate ungrouped path.

| Grouped path | Input cursor | Order of the two output digits | Output cursor |
| --- | --- | --- | --- |
| Positive width | `0x12f8c3  dec rdi` | Low nibble first, high nibble one position to its left | `0x12f8ec  sub r9,2` |
| Negative width | `0x12f982  inc rdi` | High nibble first, low nibble one position to its right | `0x12f9ab  add r9,2` |

Take the last byte, `ff`. Both digits are identical, so that byte alone conceals the order of the stores. The preceding byte, `f6`, exposes it. In the positive-width loop the character `6` goes into the higher-addressed slot first. The subsequent store puts `f` one character to its left. Reading the finished string in ascending address order still gives `f6`. In the negative-width loop the earlier store writes the high digit and the cursor advances. The sign controls where grouping starts, while the two stores in each loop preserve the spelling of every byte. [Tagged formatter source](https://github.com/python/cpython/blob/v3.14.5/Python/pystrhex.c#L75-L125)

LLDB connected the listings to execution. With breakpoints on the input load in each loop, the positive-width call reached RVA `0x12f8be` and the negative-width call reached RVA `0x12f97d`. Each run hit only its predicted site. The breakpoints locate the path taken. The two store destinations and cursor updates above come from the disassembly of that path. [Debugger transcript](branch-trace.txt)

## A test that can hide the difference

With six bytes and groups of three, either direction puts the colon after the third byte. A debugger session that compares only these two returned strings loses the distinction. Extend the input by two bytes and the leftover group makes the direction visible.

| Input bytes | Width | Returned string |
| --- | ---: | --- |
| `01 02 03 04 05 06` | +3 | `010203:040506` |
| `01 02 03 04 05 06` | −3 | `010203:040506` |
| `01 02 03 04 05 06 07 08` | +3 | `0102:030405:060708` |
| `01 02 03 04 05 06 07 08` | −3 | `010203:040506:0708` |

For eight bytes and a group width of eight, the first complete group consumes the entire input. Width zero also yields an uninterrupted string. Across lengths 0 through 32 and widths −35 through +35, all 2,343 native results matched a separate formatter that splits sequences into groups. The loop direction comes from the decoded instructions. The returned strings come from executing the pinned interpreter. [Recorded observations](evidence.json)

## Reproduce the capture

Extract the official Windows embeddable package for CPython 3.14.5 AMD64 and install LLVM with `llvm-objdump`. Run the verifier from the repository root, passing the extracted executable for the native calls. The example assumes the archive was saved and extracted in the current directory.

```powershell
py -3 labs/cpython-hex/verify.py --python .\python-3.14.5-embed-amd64\python.exe --archive .\python-3.14.5-embed-amd64.zip
.\python-3.14.5-embed-amd64\python.exe labs/cpython-hex/unwind_ranges.py
```

Omitting `--archive` downloads the pinned ZIP. Omitting `--python` uses the interpreter running the verifier, which must then have the matching DLL. The script compares the loaded DLL against the official archive before accepting the capture. To select an LLVM installation, pass `--objdump C:\path\llvm-objdump.exe`. The release archive SHA-256 is `ba6bd811c4eedb19195cf275770ef127e893d63701e24152606e2cb76f6d876a`. [Verifier](verify.py)
