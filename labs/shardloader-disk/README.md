# The executable SHARDLOADER leaves in the logs directory

Acronis’ Explorer capture shows an application named `MediumInstStart` in `C:\ProgramData\IDM\logs`. The file is reported as 72 KB. The companion decompiler capture supplies the missing extension and identifies what was copied there: the executable hosting the DLL. [Figure 10, Explorer](https://staticfiles.acronis.com/images/content@2x/d733feccdb9fca88e72c881fc49f35e0.png) · [Figure 9, file operations](https://staticfiles.acronis.com/images/content@2x/4574bb0bada8a9af698d30ec4dc939a2.png)

## Which file supplies the bytes?

The sample is the Campaign I `SolidPDFCreator.dll`, SHA-256 `ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a`. Acronis calls this loader SHARDLOADER v1.0. IBM X-Force tracks the same hash as Claimloader and independently reports the host executable under the same destination name. [Acronis campaign and indicators](https://www.acronis.com/en/tru/posts/mustang-panda-targets-indias-government-and-energy-sectors/) · [IBM X-Force investigation](https://www.ibm.com/think/x-force/trapping-a-mustang-panda)

The first waypoint is machine code. Figure 8 shows `e8 32 fc ff ff` at process VA `0x6f1014b9`, immediately after the two branches in the [event case](../shardloader-event/README.md). Adding its signed displacement of −974 to the next instruction at `0x6f1014be` yields `0x6f1010f0`. The publisher labels that internal call as part of staging. Figure 9 shows the file operations as decompiled C. The screenshot omits the enclosing function header and the copy instruction’s virtual address, so the internal call is as far as the machine-byte trail goes. [Figure 8, debugger](https://staticfiles.acronis.com/images/content/c25696257baf648ffd34ccbc8613750f.png) · [Call trace](call-trace.txt)

In Figure 9, `GetModuleFileNameW(0, Filename, 0x104u)` fills a local buffer. A null module argument selects the executable for the current process. Farther down, the decompiler passes the same `Filename` buffer as the first argument to `CopyFileW`. Its second argument names the absolute path `C:\ProgramData\IDM\logs\MediumInstStart.exe`. No known-folder resolution is needed to read the destination from this call. The third argument is one. If something already occupies that path, Windows refuses to overwrite it. The capture does not show the call returning. [Module filename semantics](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulefilenamew) · [CopyFileW semantics](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-copyfilew)

## What the directory view establishes

Explorer corroborates the directory, base name and file type. Its timestamp is explicitly labeled **Date modified**. The image cannot supply a creation time or an attribution for an arbitrary file found at that location. On a collected endpoint, compare the recovered file's hash with the campaign's host EXE. Comparing only against the SHARDLOADER DLL would be comparing two different roles.

Acronis lists `fcf4efa82d477c924d42cc6b71aa672ab2381ca256769925ae34dabe2e77e025` for the hydropower proposal executable. It is a candidate comparison value. The report does not expose the destination bytes or a measured digest for the file in Figure 10. [Source figures, hashes and observation record](case-record.json)

## Reproduce the checks

Run `python verify_evidence.py` from this directory to verify the three publisher images and recalculate the upstream relative call target. On Windows, run `python windows_control.py` for a no-overwrite test with two different text files in a temporary directory. The first copy created the destination. The second returned Windows error 80 and the destination digest stayed the same. [Figure verifier](verify_evidence.py) · [Windows control](windows_control.py) · [Recorded output](windows-control.txt) · [Published case](https://sergrdz.pages.dev/labs/binary-boundary/shardloader-disk/)
