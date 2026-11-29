"""Check the published SHARDLOADER excerpt. Optionally match it against the exact PE."""
import argparse
import hashlib
import json
from pathlib import Path
import sys


SHA256 = "ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a"
SIZE = 181_760
DESTINATION = r"C:\ProgramData\IDM\logs\MediumInstStart.exe"
GROUPS = ("source_path_call", "copy_function_load", "host_copy", "following_instruction")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def check_excerpt(record):
    require(record["sample"]["sha256"] == SHA256 and record["sample"]["bytes"] == SIZE,
            "Unexpected recorded sample identity.")
    base = int(record["sample"]["preferred_image_base"], 16)
    require(base == 0x10000000, "Preferred image base differs.")
    code = {}
    for group in GROUPS:
        next_rva = None
        for row in record[group]:
            rva = int(row["rva"], 16)
            require(int(row["va"], 16) == base + rva, "Preferred VA and RVA disagree.")
            require(rva not in code and next_rva in (None, rva), "Gap or overlap inside instruction group.")
            code[rva] = bytes.fromhex(row["bytes"])
            next_rva = rva + len(code[rva])

    def operand(rva, opcode, signed=False):
        data = code[rva]
        start = bytes.fromhex(opcode)
        require(data.startswith(start) and len(data) == len(start) + 4, f"Unexpected encoding at {rva:#x}.")
        return int.from_bytes(data[len(start):], "little", signed=signed)

    def slot(symbol):
        return int(record["imports"][symbol]["iat_slot"]["va"], 16)

    for rva, hex_bytes in ((0x11FF, "50"), (0x1200, "6a 00"), (0x1274, "6a 01"),
                           (0x1281, "50"), (0x1282, "ff d6")):
        require(code[rva] == bytes.fromhex(hex_bytes), f"Unexpected bytes at {rva:#x}.")
    require(operand(0x11F4, "8d 85", True) == operand(0x127B, "8d 85", True) == -0x478,
            "Source-path buffer offsets differ.")
    require(operand(0x11FA, "68") == 260, "Unexpected source buffer capacity.")
    require(operand(0x1202, "ff 15") == slot("GetModuleFileNameW"), "Source API slot differs.")
    require(operand(0x125F, "8b 35") == slot("CopyFileW"), "The ESI load uses a different IAT slot.")
    require(operand(0x1276, "68") == int(record["destination"]["va"], 16) == base + 0x20618
            and int(record["destination"]["rva"], 16) == 0x20618
            and record["destination"]["text"] == DESTINATION, "Destination reference differs.")
    require(operand(0x1284, "8b 85", True) == -0x47C, "Expected EAX overwrite after the call.")
    block = b"".join(bytes.fromhex(row["bytes"]) for row in record["host_copy"])
    require(len(block) == 16 and hashlib.sha256(block).hexdigest() == record["host_copy_block_sha256"],
            "Host copy block digest differs.")
    print("Excerpt: host path buffer [ebp-0x478], destination RVA 0x20618, fail-if-exists 1.")
    print("RVA 0x1282: ff d6 calls ESI. The next instruction overwrites EAX.")
    print("16-byte argument and call block SHA-256:", hashlib.sha256(block).hexdigest())


def check_pe(data, record):
    require(len(data) == SIZE and hashlib.sha256(data).hexdigest() == SHA256,
            "Input does not match the pinned Campaign I DLL length and SHA-256.")
    try:
        import pefile
    except ImportError:
        raise SystemExit("The optional PE check requires pefile.") from None
    with pefile.PE(data=data, fast_load=True) as pe:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        base = pe.OPTIONAL_HEADER.ImageBase
        require(base == int(record["sample"]["preferred_image_base"], 16) and pe.FILE_HEADER.Machine == 0x14C
                and pe.OPTIONAL_HEADER.Magic == 0x10B, "Unexpected image base or PE architecture.")

        def verify_location(location):
            rva = int(location["rva"], 16)
            offset = int(location["file_offset"], 16)
            require(base + rva == int(location["va"], 16) and pe.get_offset_from_rva(rva) == offset,
                    f"PE location differs at RVA {rva:#x}.")
            return offset

        for group in GROUPS:
            for row in record[group]:
                offset = verify_location(row)
                expected = bytes.fromhex(row["bytes"])
                require(data[offset:offset + len(expected)] == expected, f"Instruction mismatch at {offset:#x}.")
        path = record["destination"]
        offset = verify_location(path)
        name = (DESTINATION + "\0").encode("utf-16le")
        require(data[offset:offset + len(name)] == name, "UTF-16LE destination differs.")
        for name, entry in record["imports"].items():
            verify_location(entry["iat_slot"])
            verify_location(entry["hint_name"])
            slots = [(symbol.address, symbol.hint_name_table_rva)
                     for dll in pe.DIRECTORY_ENTRY_IMPORT if dll.dll.decode() == entry["module"]
                     for symbol in dll.imports if symbol.name == name.encode()]
            require(slots == [(int(entry["iat_slot"]["va"], 16), int(entry["hint_name"]["rva"], 16))],
                    f"PE import entry differs for {name}.")
    print(f"PE verified: {SIZE:,} bytes, SHA-256 {SHA256}.")
    print("Matched all 12 instruction rows, both KERNEL32 imports, and the UTF-16LE destination.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", metavar="FILE", help="Read an existing DLL or '-' for stdin. Requires pefile.")
    args = parser.parse_args()
    record = json.loads(Path(__file__).with_name("copy-site.json").read_text(encoding="utf-8"))
    check_excerpt(record)
    if args.dll:
        if args.dll == "-":
            data = sys.stdin.buffer.read(SIZE + 1)
        else:
            with Path(args.dll).open("rb") as stream:
                data = stream.read(SIZE + 1)
        check_pe(data, record)
    else:
        print("Checked the published excerpt only. Use --dll FILE for the independent specimen check.")


if __name__ == "__main__":
    main()
