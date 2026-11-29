# SHARDLOADER’s 72 KB MediumInstStart.exe

The two Explorer screenshots in Acronis’s Campaign I investigation show different file sizes. Figure 2 lists the application `Project Proposal` at **1,538 KB**. Figure 10 lists `MediumInstStart` at **72 KB**. A successful `CopyFileW` would preserve the source file’s contents. Those two pictured files cannot be byte-for-byte copies of one another. [Figure 2, host](https://staticfiles.acronis.com/images/content@2x/84b8dcaa0ce1b0b245c7b4a19d2ed255.png) · [Figure 10, destination](https://staticfiles.acronis.com/images/content@2x/d733feccdb9fca88e72c881fc49f35e0.png)

## What the DLL asks Windows to copy

The Campaign I `SolidPDFCreator.dll` has SHA-256 `ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a`. Its Triage PE record lists both `GetModuleFileNameW` and `CopyFileW` under kernel32. In Acronis Figure 9, the first call puts the current process executable’s path in `Filename`. The decompiler shows the second call using that buffer as its source and `C:\ProgramData\IDM\logs\MediumInstStart.exe` as its destination. Its final argument is one, so an existing file at that path makes the copy fail. [Triage static report](https://tria.ge/260702-lkvvhsft9x/static1) · [Acronis Figure 9](https://staticfiles.acronis.com/images/content@2x/4574bb0bada8a9af698d30ec4dc939a2.png) · [Windows copy contract](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-copyfilew)

Figure 8 shows process VA `0x6f1014b9` and bytes `e8 32 fc ff ff`. They decode to an internal call to `0x6f1010f0`. Figure 9 shows decompiled C. The public records examined leave the address, bytes and return value of the destination-specific `CopyFileW` call unknown. [Figure 8](https://staticfiles.acronis.com/images/content/c25696257baf648ffd34ccbc8613750f.png) · [Instruction transcript](call-trace.txt)

## Which hash comparison holds?

Acronis gives `fcf4efa82d477c924d42cc6b71aa672ab2381ca256769925ae34dabe2e77e025` for the original proposal executable. Triage measures that hash at **1,574,184 bytes**, consistent with Figure 2. Figure 10 has no destination digest. The May 28 Hydropower sandbox report flags an executable write by `Project Proposal.exe` (PID 2340), but its public event summary supplies no path-and-hash pair for this destination. Whether the screenshot depicts a pre-existing file or a different execution remains open. [Host file record](https://tria.ge/250906-sx9mrshm9w/static1) · [Hydropower sandbox record](https://any.run/report/3d4d3df7e90b4f818d8da82d8e5547486260906f1842c183a8af9b9c17f9071b/2ba1b201-4e4b-4156-bee9-1665bf859e70) · [Acronis campaign indicators](https://www.acronis.com/en/tru/posts/mustang-panda-targets-indias-government-and-energy-sectors/)

Two September 2025 Myanmar runs do record a match. In both, Triage lists the executed `Call Notes… .exe` under **General** and the full `MediumInstStart.exe` path under **Downloads** with the same host SHA-256 above. Both also list a different `SolidPDFCreator.dll`, SHA-256 `564a03763879aaed4da8a8c1d6067f4112d8e13bb46c2f80e0fcb9ffdd40384c`. These records show the same host bytes at that destination in those two runs. [Windows 10 capture](https://tria.ge/250906-s1bvxaytbw/behavioral3) · [Windows 11 capture](https://tria.ge/250906-s1bvxaytbw/behavioral4)

## Check the evidence

- `python verify_reports.py` checks the public sandbox records and prints the hash pairs, lengths and import evidence. [Recorded check](report-check.txt)
- `python verify_evidence.py` hashes four original figure images and decodes the upstream relative call. [Machine-readable record](case-record.json)
- `python windows_control.py` on Windows exercises the fail-if-exists flag on two temporary text files. [Windows control](windows-control.txt)

[Read the published case](https://sergrdz.pages.dev/labs/binary-boundary/shardloader-disk/)
