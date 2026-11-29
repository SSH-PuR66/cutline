# The named event in SHARDLOADER

A Windows handle inspector in Acronis’ published analysis shows an object named `\Sessions\1\BaseNamedObjects\uydgcfteionxcfd`. Its type is **Event**. Thirty-six bytes in the adjacent debugger pane explain why the name matters. A SHARDLOADER v1.0 DLL checks whether that event already exists and takes an early return when it does. [Acronis report, figures 7 and 8](https://www.acronis.com/en/tru/posts/mustang-panda-targets-indias-government-and-energy-sectors/) · [Original debugger and object capture](https://staticfiles.acronis.com/images/content@2x/c25696257baf648ffd34ccbc8613750f.png)

**Specimen.** Acronis identifies the Campaign I DLL as `SolidPDFCreator.dll`, SHA-256 `ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a`. Its separately hashed launcher has a similar-looking product identity. The event check belongs to the DLL’s exported `GetSPApp` routine. Acronis attributes the campaign to the China-linked group Mustang Panda with high confidence, on evidence that includes operational patterns and overlaps across campaigns. The event name alone cannot establish that attribution. [Report and indicator table](https://www.acronis.com/en/tru/posts/mustang-panda-targets-indias-government-and-energy-sectors/)

## Read the two return conditions

The four pushes at the start of the [instruction listing](disassembly.txt) set up the arguments for `CreateEventW` in x86 stack order. The first push points to the UTF-16 event name. Three zeroes request an initially nonsignaled, auto-reset event with default security attributes. Those state and reset parameters govern a newly created event. If the same named event already exists, Windows can return a valid handle to it and report last error 183, `ERROR_ALREADY_EXISTS`. [Microsoft’s CreateEventW reference](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-createeventw)

| Captured VA | Instruction | What the value means here |
| --- | --- | --- |
| `6f1014a6` | `mov esi, eax` | Save the event handle before a second API call overwrites EAX. |
| `6f1014a8` | `call dword ptr [0x6f11b030]` | The debugger identifies the imported function as GetLastError. |
| `6f1014ae` | `cmp eax, 0xb7` | Compare the last-error value against decimal 183. |
| `6f1014b3` | `je 0x6f1014d0` | Return early if the event already existed. |
| `6f1014b5` | `test esi, esi` | Examine the saved handle from CreateEventW. |
| `6f1014b7` | `je 0x6f1014d0` | Return early if that handle is null. |

The two branches have different immediate operands. The first uses `+0x1b` from the next instruction at `0x6f1014b5`. The second uses `+0x17` from `0x6f1014b9`. Both reach the same return block in the publisher’s control-flow graph. Looking at the handle alone would miss the valid-handle, already-existing case. [Figure 7, control flow](https://staticfiles.acronis.com/images/content/e172019c0af62985be9aa1c0d981147b.png)

## What an investigator can look for

The object inspector supplies a third piece of evidence beyond the name and call. It shows an event handle in the captured Windows session. A search restricted to mutex handles would miss it. Session 1 is the publisher’s observation. A different interactive session can have its own instance of the same unprefixed name. The object disappears once its last handle closes, so a later snapshot can legitimately show nothing. Neither a surviving name nor its absence identifies the operator. [Figure 8](https://staticfiles.acronis.com/images/content@2x/c25696257baf648ffd34ccbc8613750f.png) · [Windows kernel object namespaces](https://learn.microsoft.com/en-us/windows/win32/termserv/kernel-object-namespaces) · [Event handle lifetime](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-createeventw#remarks)

## Check the transcription

A separate Windows control used a fresh random event name. The first call returned a valid handle with last error zero. A second call while that handle was still open returned another valid handle with last error 183. After both handles closed, a third call again returned zero for last error. This isolates the API behavior behind the two branches. [Control program](windows_control.py) · [Captured result](windows-control.txt)

Faultline transcribed the byte column from Figure 8 and independently decoded the 36-byte excerpt with LLVM 22.1.8. The addresses in the listing are virtual addresses from the published debugger session. Two address labels around the first call are under a tooltip in Figure 8; their positions follow from the contiguous instruction bytes. The byte stream gives the import-slot addresses and branch destinations. The names of the APIs and kernel object come from the report. The live inspection belongs to Acronis. [Capture record and image hashes](evidence.json) · [Decoded listing](disassembly.txt)

With Python 3 and LLVM on the path, run this from the repository root.

```text
python labs/shardloader-event/verify.py
```

Use `--llvm-bin "C:\Program Files\LLVM\bin"` for an LLVM installation outside the path. Optionally pass the publisher’s saved PNG to `--figure8` to check it against the recorded image hash. The verifier places the transcribed bytes into a temporary unlinked object, disassembles it, and checks every line against the recorded output. No malware binary is needed. [Verifier](verify.py)

Follow the same specimen onto disk in [How SHARDLOADER writes MediumInstStart.exe](../shardloader-disk/README.md).
