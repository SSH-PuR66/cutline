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

## Which hash comparison holds?

Acronis gives `fcf4efa82d477c924d42cc6b71aa672ab2381ca256769925ae34dabe2e77e025` for the original proposal executable. Triage measures that hash at **1,574,184 bytes**, consistent with Figure 2. Figure 10 has no destination digest. The May 28 Hydropower sandbox report flags an executable write by `Project Proposal.exe` (PID 2340), but its public event summary supplies no path-and-hash pair for this destination. Whether the screenshot depicts a pre-existing file or a different execution remains open. [Host file record](https://tria.ge/250906-sx9mrshm9w/static1) · [Hydropower sandbox record](https://any.run/report/3d4d3df7e90b4f818d8da82d8e5547486260906f1842c183a8af9b9c17f9071b/2ba1b201-4e4b-4156-bee9-1665bf859e70) · [Acronis campaign indicators](https://www.acronis.com/en/tru/posts/mustang-panda-targets-indias-government-and-energy-sectors/)

Two September 2025 Myanmar runs do record a match. In both, Triage lists the executed `Call Notes… .exe` under **General** and the full `MediumInstStart.exe` path under **Downloads** with the same host SHA-256 above. Both also list a different `SolidPDFCreator.dll`, SHA-256 `564a03763879aaed4da8a8c1d6067f4112d8e13bb46c2f80e0fcb9ffdd40384c`. These records show the same host bytes at that destination in those two runs. [Windows 10 capture](https://tria.ge/250906-s1bvxaytbw/behavioral3) · [Windows 11 capture](https://tria.ge/250906-s1bvxaytbw/behavioral4)

## Check the evidence

- `python verify_copy_site.py` checks the recorded instruction bytes and operands. [Verification code](verify_copy_site.py) · [Recorded full-specimen check](copy-site-check.txt)
- `python plot_copy.py` regenerates the diagrams and print PDF with Matplotlib. [Figure source](plot_copy.py)

- `python verify_reports.py` checks the public sandbox records and prints the hash pairs, lengths and import evidence. [Recorded check](report-check.txt)
- `python verify_evidence.py` hashes four original figure images and decodes the upstream relative call. [Machine-readable record](case-record.json)
- `python windows_control.py` on Windows exercises the fail-if-exists flag on two temporary text files. [Windows control](windows-control.txt)

[Read the published case](https://sergrdz.pages.dev/labs/binary-boundary/shardloader-disk/)
