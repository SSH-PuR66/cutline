"""Verify the Windows AMD64 CPython 3.14.5 bytes.hex case with stock LLVM."""

import argparse
import ctypes
import difflib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys


CASE = Path(__file__).resolve().parent
URL = "https://www.python.org/ftp/python/3.14.5/python-3.14.5-embed-amd64.zip"
ZIP_HASH = "ba6bd811c4eedb19195cf275770ef127e893d63701e24152606e2cb76f6d876a"
DLL_HASH = "18310593c50ad109fc5c95db1fd5c92ecec9e1bfc66c976df9fc11dd62616d5a"
CALL = 0x1C9C6D
WINDOWS = (
    ("Argument setup and call in the bound bytes.hex method", 0x1C9C5B, 0x1C9C72),
    ("Exported _Py_strhex wrapper", 0x12F6AC, 0x12F6C8),
    ("Exported _Py_strhex_bytes_with_sep wrapper", 0x30A8C4, 0x30A8DA),
    ("Magnitude of the signed width", 0x12F701, 0x12F716),
    ("Result length and effective group widths", 0x12F72C, 0x12F745),
    ("Separator count before allocation", 0x12F873, 0x12F88D),
    ("Grouped or plain hex", 0x12F786, 0x12F794),
    ("Chunk count and signed direction test", 0x12F88D, 0x12F8B1),
    ("Positive width, backward input and output", 0x12F8BE, 0x12F906),
    ("Negative width, forward input and output", 0x12F96A, 0x12F9C5),
)


def run(argv, **kwargs):
    return subprocess.run(argv, check=True, capture_output=True, text=True, **kwargs).stdout


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pe_layout(data):
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[:2] != b"MZ" or data[offset:offset + 4] != b"PE\0\0":
        raise ValueError("Expected a Portable Executable")
    machine, count, timestamp = struct.unpack_from("<HHI", data, offset + 4)
    optional_size = struct.unpack_from("<H", data, offset + 20)[0]
    optional = offset + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if (machine, magic) != (0x8664, 0x20B):
        raise ValueError("Expected an AMD64 PE32+ image")
    base = struct.unpack_from("<Q", data, optional + 24)[0]
    for i in range(count):
        section = optional + optional_size + i * 40
        if data[section:section + 8].rstrip(b"\0") == b".text":
            text_rva, raw_size, raw_start = struct.unpack_from("<III", data, section + 12)
            return base, timestamp, text_rva, data[raw_start:raw_start + raw_size]
    raise ValueError("Missing .text section")


def reference(data, width):
    # Decide at each input boundary, always reading from the left.
    output = []
    for i, byte in enumerate(data):
        distance = len(data) - i if width > 0 else i
        if i and width and distance % abs(width) == 0:
            output.append(":")
        output.append(format(byte, "02x"))
    return "".join(output)


def runtime_probe(call_bytes):
    get_module_path = ctypes.windll.kernel32.GetModuleFileNameW
    get_module_path.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
    get_module_path.restype = ctypes.c_uint32
    module_path = ctypes.create_unicode_buffer(32768)
    length = get_module_path(ctypes.pythonapi._handle, module_path, len(module_path))
    if not 0 < length < len(module_path):
        raise OSError("Could not resolve the loaded CPython DLL")
    if digest(Path(module_path.value).read_bytes()) != DLL_HASH:
        raise ValueError("Run with --python pointing to the official CPython 3.14.5 AMD64 interpreter")
    get_function = ctypes.pythonapi.PyCFunction_GetFunction
    get_function.argtypes = [ctypes.py_object]
    get_function.restype = ctypes.c_void_p
    wrapper = get_function(b"".hex) - ctypes.pythonapi._handle
    rows = []

    def record(data, widths):
        for width in widths:
            actual = data.hex(":", width)
            if actual != reference(data, width):
                raise ValueError((data, width, actual))
            rows.append({"input_hex": data.hex(), "width": width, "output": actual})

    record(call_bytes[:4], (2,))
    record(call_bytes, (2, -2))
    ramp = bytes(range(1, 9))
    record(ramp, (3, -3, 0, 8, -9, -2147483648))
    record(ramp[:6], (3, -3))
    record(b"", (3,))
    tested = 0
    for length in range(33):
        data = bytes((0xA7 + i * 0x3D) % 256 for i in range(length))
        for width in range(-35, 36):
            if data.hex(":", width) != reference(data, width):
                raise ValueError((data, width))
            tested += 1
    return {
        "module_path": module_path.value, "version": sys.version, "bytes_hex_wrapper_rva": hex(wrapper),
        "separator": ":",
        "observations": rows,
        "oracle": {
            "lengths_inclusive": [0, 32], "widths_inclusive": [-35, 35],
            "input_byte_at_i": "(0xa7 + 0x3d * i) % 256",
            "comparisons": tested, "mismatches": 0,
        },
    }


def disassemble(objdump, dll, base, text_rva, section):
    lines = [
        "# python314.dll | AMD64 | Intel syntax | selected windows",
        "# Left column is an RVA. Branch operands use the preferred image base 0x180000000.",
        "# Headings describe the recovered behavior. Raw instruction bytes come from .text.",
    ]
    instruction = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(\S.*)$")
    for title, start, stop in WINDOWS:
        listing = run([objdump, "-d", "--x86-asm-syntax=intel",
                       f"--start-address={base + start:#x}", f"--stop-address={base + stop:#x}", str(dll)])
        lines.extend(["", f"[{title}]"])
        cursor = start
        for line in listing.splitlines():
            match = instruction.match(line)
            if not match:
                continue
            rva = int(match[1], 16) - base
            machine = bytes.fromhex(match[2])
            at = rva - text_rva
            if rva != cursor or section[at:at + len(machine)] != machine:
                raise ValueError(f"LLVM output disagrees with .text at {rva:#x}")
            cursor += len(machine)
            asm = match[3].split("#", 1)[0].split("<", 1)[0]
            asm = " ".join(asm.split())
            lines.append(f"{rva:08x}  {machine.hex(' '):<32}  {asm}")
        if cursor != stop:
            raise ValueError(f"Incomplete disassembly of {start:#x} through {stop:#x}")
    return "\n".join(lines) + "\n"


def collect(data, objdump, interpreter):
    import zipfile

    if digest(data) != ZIP_HASH:
        raise ValueError("Release ZIP hash mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        specimen = archive.read("python314.dll")
    if digest(specimen) != DLL_HASH:
        raise ValueError("Archived python314.dll hash mismatch")
    base, timestamp, text_rva, section = pe_layout(specimen)
    call_bytes = section[CALL - text_rva:CALL - text_rva + 5]
    if call_bytes[0] != 0xE8:
        raise ValueError("Expected a rel32 call at the observed call site")
    displacement = int.from_bytes(call_bytes[1:], "little", signed=True)
    probe = subprocess.run([interpreter, "-I", "-S", str(Path(__file__).resolve()),
                            "--probe", call_bytes.hex()], stdout=subprocess.PIPE, text=True, check=True)
    runtime = json.loads(probe.stdout)
    dll = Path(runtime.pop("module_path"))
    capture = {
        "url": URL, "archive_bytes": len(data), "archive_sha256": digest(data),
        "pe": {
            "file": dll.name, "bytes": len(specimen), "sha256": digest(specimen),
            "machine": "AMD64", "format": "PE32+", "preferred_base": hex(base),
            "coff_timestamp": hex(timestamp), "text_rva": hex(text_rva),
        },
        "call": {"rva": hex(CALL), "bytes": call_bytes.hex(" "), "rel32": displacement,
                 "target_rva": hex(CALL + 5 + displacement)},
        "runtime": runtime,
    }
    return {
        "evidence.json": json.dumps(capture, indent=2) + "\n",
        "disassembly.txt": disassemble(objdump, dll, base, text_rva, section),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="Existing copy of the official embeddable ZIP")
    parser.add_argument("--objdump", help="Path to llvm-objdump.exe")
    parser.add_argument("--python", default=sys.executable, help="Path to the CPython 3.14.5 AMD64 executable")
    parser.add_argument("--capture-dir", type=Path, help="Write fresh captures to an empty directory")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("The runtime experiment uses the Windows AMD64 release")
    objdump = args.objdump or shutil.which("llvm-objdump")
    if not objdump:
        objdump = Path(os.environ["ProgramFiles"]) / "LLVM" / "bin" / "llvm-objdump.exe"
    if args.archive:
        data = args.archive.read_bytes()
    else:
        import urllib.request

        with urllib.request.urlopen(URL, timeout=60) as response:
            data = response.read()
    result = collect(data, objdump, args.python)
    if args.capture_dir:
        args.capture_dir.mkdir(parents=True, exist_ok=True)
        if any((args.capture_dir / name).exists() for name in result):
            parser.error("Choose a new capture directory to preserve the existing evidence")
        for name, content in result.items():
            with (args.capture_dir / name).open("x", encoding="utf-8", newline="\n") as file:
                file.write(content)
    else:
        for name, actual in result.items():
            expected = (CASE / name).read_text(encoding="utf-8")
            if actual != expected:
                sys.stderr.writelines(difflib.unified_diff(expected.splitlines(True), actual.splitlines(True),
                                                          fromfile=name, tofile="new capture"))
                return 1
    print(f"Verified ZIP and DLL SHA-256, {len(WINDOWS)} disassembly windows and 2,343 grouping cases.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--probe":
        print(json.dumps(runtime_probe(bytes.fromhex(sys.argv[2]))))
    else:
        raise SystemExit(main())
