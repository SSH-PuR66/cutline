"""Measure two native x64 callers of the repository's canonical Boolean decoder."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import sysconfig
import re
import subprocess

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "binary-boundary"
BUILD = HERE.parents[1] / "dist" / "binary-boundary"
NAMES = ("signed_widen", "unsigned_widen")


def run(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, check=True, text=True)
    return result.stdout


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def callers_disassembly(objdump, dll):
    dump = run(objdump, "-d", "--x86-asm-syntax=intel", dll)
    result = {}
    active = None
    for line in dump.splitlines():
        label = re.fullmatch(r"[0-9a-f]+ <([^>]+)>:", line)
        if label:
            name = label.group(1)
            active = result.setdefault(name, []) if name in NAMES else None
        elif active is not None and re.match(r"^[0-9a-f]+:", line):
            active.append(" ".join(line.split()))
            if line.split()[-1] == "ret":
                active = None  # The next label may be preceded by alignment padding.
    if set(result) != set(NAMES) or any(not ops or not ops[-1].endswith(" ret")
                                         for ops in result.values()):
        raise ValueError(f"Missing caller disassembly in {dll}")
    return result


def measure(optimization, clang, objdump):
    fixture = BUILD / f"fixture-{optimization}.dll"
    caller = BUILD / f"caller-{optimization}.dll"
    record = json.loads((FIXTURE / f"analysis-{optimization}.json").read_bytes())
    if sha(fixture) != record["binary_sha256"]:
        raise ValueError(f"{fixture.name} differs from the existing Ghidra input")
    function = next(f for f in record["functions"] if f["name"] == "canonical_boolean")
    declaration = re.search(r"^\s*(\w+) canonical_boolean\(", function["decompiled_c"], re.M)
    if not declaration:
        raise ValueError("Could not identify the inferred return type")

    run(clang, "--target=x86_64-pc-windows-msvc", "-O2", "-ffreestanding", "-fno-builtin",
        "-fno-stack-protector", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,/noentry",
        "-Wl,/timestamp:0", "-Wl,/Brepro", "-Wl,/nodefaultlib", HERE / "callers.c",
        fixture.with_suffix(".lib"), "-o", caller)
    assembly = callers_disassembly(objdump, caller)
    with os.add_dll_directory(str(BUILD)):
        lib = ctypes.CDLL(str(caller))
    signed, unsigned = lib.signed_widen, lib.unsigned_widen
    signed.argtypes = unsigned.argtypes = [ctypes.c_uint8]
    signed.restype, unsigned.restype = ctypes.c_int64, ctypes.c_uint64

    groups = []
    differences = signed_mismatches = unsigned_mismatches = 0
    for value in range(256):
        left, right = signed(value), unsigned(value)
        expected = value if value < 2 else -1
        signed_mismatches += left != expected
        unsigned_mismatches += right != expected % (1 << 32)
        differences += left != right
        if groups and (left, right) == (groups[-1]["signed"], groups[-1]["unsigned"]):
            groups[-1]["last"] = value
        else:
            groups.append(dict(first=value, last=value, signed=left, unsigned=right))
    if signed_mismatches or unsigned_mismatches:
        raise ValueError(f"Native outputs disagreed with the C return conversions: {groups}")
    return dict(optimization=optimization, fixture_sha256=sha(fixture), caller_sha256=sha(caller),
                ghidra_return_type=declaration.group(1), inputs_tested=256,
                differing_interpretations=differences, signed_mismatches=signed_mismatches,
                unsigned_mismatches=unsigned_mismatches, groups=groups, disassembly=assembly)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-bin", type=Path, default=Path("C:/Program Files/LLVM/bin"))
    parser.add_argument("--output", type=Path, default=BUILD / "return-width.json")
    args = parser.parse_args()
    if os.name != "nt" or sysconfig.get_platform() != "win-amd64":
        parser.error("Use an x64 Windows Python interpreter (emulation is supported).")
    clang, objdump = (args.llvm_bin / name for name in ("clang.exe", "llvm-objdump.exe"))
    objdump_version = next(line.strip() for line in run(objdump, "--version").splitlines()
                           if "LLVM version " in line)
    report = dict(schema_version=1, symbol="canonical_boolean",
                  toolchain=dict(clang=run(clang, "--version").splitlines()[0],
                                 llvm_objdump=objdump_version),
                  caller_source_sha256=sha(HERE / "callers.c"),
                  fixture_source_sha256=sha(FIXTURE / "fixture.c"),
                  builds=[measure(opt, clang, objdump) for opt in ("O0", "O2")])
    args.output.write_bytes((json.dumps(report, indent=2) + "\n").encode())
    print(f"512 comparisons across two callee builds; zero mismatches. Results: {args.output}")


if __name__ == "__main__":
    main()
