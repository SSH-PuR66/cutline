"""Check the original figure hashes and the one visible x86 relative call."""
import argparse
import hashlib
import json
from pathlib import Path
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-directory", type=Path,
                        help="Read previously saved figure-2.png, figure-8.png, figure-9.png and figure-10.png.")
    args = parser.parse_args()
    case = Path(__file__).resolve().parent
    evidence = json.loads((case / "case-record.json").read_text(encoding="utf-8"))
    for index in (2, 8, 9, 10):
        figure = evidence["sources"][f"figure{index}"]
        if args.from_directory:
            png = (args.from_directory / f"figure-{index}.png").read_bytes()
        else:
            with urllib.request.urlopen(figure["url"], timeout=20) as response:
                png = response.read(2_000_001)
        if not png.startswith(b"\x89PNG\r\n\x1a\n") or hashlib.sha256(png).hexdigest() != figure["sha256"]:
            raise SystemExit(f"Figure {index} differs from the cited capture.")
        print(f"Figure {index}: SHA-256 matches the cited PNG.")
    row = evidence["instruction"]
    code = bytes.fromhex(row["bytes"])
    if len(code) != 5 or code[0] != 0xe8:
        raise SystemExit("Expected a five-byte rel32 CALL.")
    end = int(row["va"], 16) + len(code)
    delta = int.from_bytes(code[1:], "little", signed=True)
    target = end + delta
    if (end, delta, target) != (int(row["next_va"], 16), row["signed_displacement"],
                                 int(row["destination_va"], 16)):
        raise SystemExit("Upstream CALL does not match the record.")
    print(f"Upstream CALL: {row['va']} -> {target:#x} (rel32 {delta}).")


if __name__ == "__main__":
    main()
