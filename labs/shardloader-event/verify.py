"""Decode the 36-byte figure excerpt in a disposable, unlinked i386 object file."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

CASE = Path(__file__).resolve().parent
LINE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)(\w+)\s+(.*)$")


def resolve_tool(name, directory):
    if directory is None:
        installed = shutil.which(name)
        if installed:
            return installed
        if os.name != "nt":
            raise SystemExit(f"Could not find {name}. Add LLVM to PATH or use --llvm-bin.")
        directory = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "LLVM" / "bin"
    for item in (directory / name, directory / (name + ".exe")):
        if item.is_file():
            return str(item)
    raise SystemExit(f"Missing {name} in {directory}. Select an LLVM installation with --llvm-bin.")


def decode(machine_bytes, start, llvm_bin):
    source = ".text\n.byte " + ",".join(hex(b) for b in machine_bytes) + "\n"
    with tempfile.TemporaryDirectory() as tmp:
        obj = str(Path(tmp) / "excerpt.obj")
        subprocess.run([resolve_tool("clang", llvm_bin), "--target=i686-pc-windows-msvc",
                        "-x", "assembler", "-c", "-o", obj, "-"],
                       input=source, text=True, check=True)
        output = subprocess.check_output(
            [resolve_tool("llvm-objdump", llvm_bin), "-d", "--x86-asm-syntax=intel", obj],
            text=True,
        )
    listing = []
    cursor = 0
    for line in output.splitlines():
        match = LINE.match(line)
        if match is None:
            continue
        offset, encoded, mnemonic, operand = match.groups()
        chunk = bytes.fromhex(encoded)
        if int(offset, 16) != cursor or chunk != machine_bytes[cursor:cursor + len(chunk)]:
            raise ValueError(f"Disassembly disagrees with the byte span near {offset}")
        if mnemonic == "je":
            # A COFF section starts at zero. Put relative jump targets back in the capture.
            operand = f"0x{start + int(operand.split()[0], 16):08x}"
        listing.append(f"{start + cursor:08x}  {chunk.hex(' '):<18} {mnemonic:<5} {operand.strip()}")
        cursor += len(chunk)
    if cursor != len(machine_bytes):
        raise ValueError("Disassembly did not cover the entire excerpt.")
    return "\n".join(listing) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-bin", type=Path, help="directory containing clang and llvm-objdump")
    parser.add_argument("--figure8", type=Path, help="optional original publisher PNG, at either documented resolution")
    args = parser.parse_args()
    evidence = json.loads((CASE / "evidence.json").read_text(encoding="utf8"))
    if args.figure8:
        expected = {evidence["source"]["figure8_sha256"], evidence["source"]["figure8_high_resolution_sha256"]}
        if hashlib.sha256(args.figure8.read_bytes()).hexdigest() not in expected:
            raise SystemExit("The supplied figure did not match either documented publisher image.")
        print("Figure 8 matches a documented publisher PNG.")
    capture = evidence["capture"]
    code = bytes.fromhex(capture["instruction_bytes"])
    start = int(capture["start_va"], 16)
    if start + len(code) != int(capture["end_va_exclusive"], 16):
        raise SystemExit("Instruction span disagrees with the capture bounds.")
    actual = decode(code, start, args.llvm_bin)
    expected = (CASE / "disassembly.txt").read_text(encoding="utf8")
    if actual != expected:
        print(actual, end="")
        raise SystemExit("Decoded instructions differ from disassembly.txt.")
    print(actual, end="")
    print(f"Verified {len(code)} bytes and {len(actual.splitlines())} instructions.")


if __name__ == "__main__":
    main()
