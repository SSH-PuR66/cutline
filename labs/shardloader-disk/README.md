# Inside SHARDLOADER’s CopyFileW call

The Campaign I `SolidPDFCreator.dll` (SHA-256 `ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a`) calls the same imported function twice, sixteen bytes apart. The second instruction, `ff d6` at RVA **0x1282** (file offset **0x682**), calls `esi`. The path pushed just before it tells the two copies apart.

![The three operands supplied to the second CopyFileW call](copy-flow.png)

## The sixteen bytes that set up and make the call

```text
RVA    File bytes         Instruction
1274   6a 01              push 1
1276   68 18 06 02 10     push 0x10020618
127b   8d 85 88 fb ff ff  lea eax, [ebp - 0x478]
1281   50                 push eax
1282   ff d6              call esi
```

The load at RVA `0x125f` reads ESI from the import address table at preferred VA `0x1001b03c`. The PE names this entry `KERNEL32.dll!CopyFileW`. Read the pushes right to left in API argument order. The first argument points to the stack buffer filled by `GetModuleFileNameW(NULL, …)`. The second points to the 88-byte, NUL-terminated UTF-16LE string `C:\ProgramData\IDM\logs\MediumInstStart.exe`. The last is 1, which makes an existing destination a failure. At `0x1284` the caller immediately overwrites the return register EAX. [Instruction transcript](call-trace.txt) · [File offsets, imports and independent disassembly](copy-site.json) · [Printable figures](copy-figures.pdf)

The single specimen was hashed before parsing. The observed byte count was 181,760; its SHA-256 also matches the independent Triage report. Capstone 5.0.7 and LLVM 22.1.8 agreed on the instruction slices. The preferred image base is `0x10000000`. Add it to an RVA to recover the preferred VA. [Triage identity](https://tria.ge/260702-lkvvhsft9x/static1) · [Collection provenance](https://bazaar.abuse.ch/faq/) · [Acronis decompiler capture](https://staticfiles.acronis.com/images/content@2x/4574bb0bada8a9af698d30ec4dc939a2.png)

## Which process wrote the file?

In the Zenbox capture of the exact Hydropower ZIP, the dropped-file row gives all three identifiers together.

| Zenbox field | Value |
| --- | --- |
| Writer image | `C:\Users\user\AppData\Local\Temp\4vrj2cvd.cwc\Hydropower Cooperation Project Proposal\Project Proposal.exe` |
| Writer PID | `5480` |
| Destination | `C:\ProgramData\IDM\logs\MediumInstStart.exe` |
| Destination SHA-256 | `fcf4efa82d477c924d42cc6b71aa672ab2381ca256769925ae34dabe2e77e025` |

The extracted proposal host has the same SHA-256, and the adjacent extracted DLL has the Campaign I hash. CAPE Sandbox independently associates the same destination and digest with `Project Proposal.exe`, PID 3272, by joining its dropped-file record to that process’s written-file list. These are separate runs with separate PIDs. [Archive behavior reports](https://www.virustotal.com/gui/file/cd9397797216fd4c08df324937509124e57258328c8e4c6d795c6a2cd25b69b0/behavior) · [Preserved rows](vt-writer-records.json)

Open Threat Exchange also ran the same ZIP. Its destination record gives **1,574,184 bytes** and the version resource for **Solid PDF Creator 9.0.2479.1**. The OTX row has an empty PID field. [Original OTX analysis](https://otx.alienvault.com/api/v1/indicators/file/cd9397797216fd4c08df324937509124e57258328c8e4c6d795c6a2cd25b69b0/analysis) · [Selected fields](otx-destination.json)

Zenbox’s DLL-only run used `rundll32.exe` PID 6476 and recorded a **41,984-byte** Rundll32 executable at that path. C2AE’s DLL-only run recorded another build of Rundll32 at **45,056 bytes**. Its destination row omits a writer. [DLL behavior reports](https://www.virustotal.com/gui/file/ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a/behavior) · [Full destination hashes](vt-writer-records.json)

**The identity of Acronis Figure 10’s 72 KB file remains open.** Explorer’s rounded 72 KB means **72,705–73,728 bytes**. None of these measured files qualifies. Figure 10 records a modification timestamp, but no digest or process that created or wrote the pictured file. [Figure 10](https://staticfiles.acronis.com/images/content@2x/d733feccdb9fca88e72c881fc49f35e0.png) · [Explorer’s Size column](https://devblogs.microsoft.com/oldnewthing/20110315-00/?p=11223)

Two September 2025 Myanmar runs do record a match. In both, Triage lists the executed `Call Notes… .exe` under **General** and the full `MediumInstStart.exe` path under **Downloads** with the same host SHA-256 above. Both also list a different `SolidPDFCreator.dll`, SHA-256 `564a03763879aaed4da8a8c1d6067f4112d8e13bb46c2f80e0fcb9ffdd40384c`. These records show the same host bytes at that destination in those two runs. [Windows 10 capture](https://tria.ge/250906-s1bvxaytbw/behavioral3) · [Windows 11 capture](https://tria.ge/250906-s1bvxaytbw/behavioral4)

## Check the evidence

- `python verify_writer_records.py` checks the preserved per-sandbox rows. For each reported writer PID, it compares the full image path in the dropped-file event with the leading executable in the process tree and checks that the process lists the full destination among its writes. Three records support that join. The fourth, from C2AE, has no writer PID. [Recorded checks](writer-record-check.txt)
- `python -m unittest -v test_writer_records` exercises the join offline. One control keeps the PID, destination and executable basename but moves the writer to a different directory. The verifier rejects that attribution. [Regression tests](test_writer_records.py)
- `python verify_otx_capture.py` extracts the destination, digest, length and version fields from the public OTX analysis. [Stored output](otx-destination.json)

- `python verify_copy_site.py` checks the recorded instruction bytes and operands. [Verification code](verify_copy_site.py) · [Recorded full-specimen check](copy-site-check.txt)
- `python plot_copy.py` regenerates the diagrams and print PDF with Matplotlib. [Figure source](plot_copy.py)

- `python verify_reports.py` checks the public sandbox records and prints the hash pairs, lengths and import evidence. [Recorded check](report-check.txt)
- `python verify_evidence.py` hashes four original figure images and decodes the upstream relative call. [Machine-readable record](case-record.json)
- `python windows_control.py` on Windows exercises the fail-if-exists flag on two temporary text files. [Windows control](windows-control.txt)

[Read the published case](https://sergrdz.pages.dev/labs/binary-boundary/shardloader-disk/)
