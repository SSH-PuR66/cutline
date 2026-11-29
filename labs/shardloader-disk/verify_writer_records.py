"""Verify the saved VirusTotal file-writer evidence. Optional exports stay offline."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath


HERE = Path(__file__).resolve().parent
ARCHIVE = "cd9397797216fd4c08df324937509124e57258328c8e4c6d795c6a2cd25b69b0"
DLL = "ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a"
HOST = "fcf4efa82d477c924d42cc6b71aa672ab2381ca256769925ae34dabe2e77e025"
PATH = r"C:\ProgramData\IDM\logs\MediumInstStart.exe"
NAME = PureWindowsPath(PATH).name
EXPECTED = {
    ("archive", "Zenbox"): ("5480", HOST, 1_574_184),
    ("archive", "CAPE Sandbox"): ("3272", HOST, 1_574_184),
    ("dll", "Zenbox"): ("6476", "c4815ead0abe44972ae918cab9b21289b29cf5d3471fe102c27e1a86601a729c", 41_984),
    ("dll", "C2AE"): (None, "3fa4912eb43fc304652d7b01f118589259861e2d628fa7c86193e54d5f987670", 45_056),
}


def require(test, message):
    if not test:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def walk(nodes):
    for node in nodes:
        yield node
        yield from walk(node.get("children", []))


def utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def same_writer_image(reported_image, tree_command):
    """Compare an image field with the leading executable in a process-tree entry."""
    if not isinstance(reported_image, str) or not isinstance(tree_command, str):
        return False
    image = reported_image.strip()
    if image.startswith('"') and image.endswith('"'):
        image = image[1:-1]
    expected = PureWindowsPath(image)
    if '"' in image or not expected.is_absolute():
        return False

    command = tree_command.strip()
    if command.startswith('"'):
        executable, close, tail = command[1:].partition('"')
        if not close or (tail and not tail[0].isspace()):
            return False
    else:
        # A path containing spaces needs quotes to establish where arguments start.
        words = command.split(maxsplit=1)
        executable = words[0] if words else ""
    return PureWindowsPath(executable) == expected


def select_reports(folder):
    """Project public file_behaviour and dropped_files collections onto this filename."""
    selected = []
    for kind, input_hash in (("archive", ARCHIVE), ("dll", DLL)):
        files = {r["id"]: r.get("attributes", {}) for r in read(folder / f"{kind}-dropped_files.json")["data"]}
        for report in read(folder / f"{kind}-behaviours.json")["data"]:
            attrs = report["attributes"]
            drops = attrs.get("files_dropped", [])
            matching = [d for d in drops if PureWindowsPath(d["path"]).name.casefold() == NAME.casefold()]
            require(len(matching) <= 1, "Multiple candidate rows in one analysis; review individually.")
            row = {
                "input": kind, "input_sha256": input_hash,
                "analysis_id": report["id"], "sandbox_name": attrs["sandbox_name"],
                "analysis_date_utc": utc(attrs["analysis_date"]),
                "files_dropped_count": len(drops), "drop": None,
                "process_tree_writer": None, "dropped_file_object": None,
            }
            if matching:
                drop = matching[0]
                row["drop"] = {key: drop[key] for key in ("path", "sha256", "process_name", "process_id") if key in drop}
                if "process_id" in drop:
                    actor, = [n for n in walk(attrs.get("processes_tree", []))
                              if str(n.get("process_id")) == drop["process_id"] and PATH in n.get("files_written", [])]
                    row["process_tree_writer"] = {
                        "process_id": actor["process_id"], "name": actor["name"], "files_written_path": PATH}
                digest = drop["sha256"]
                file_obj = files[digest]
                info = file_obj["signature_info"]
                row["dropped_file_object"] = {
                    "sha256": digest, "size_bytes": file_obj["size"], "original_name": info["original name"],
                    "description": info["description"], "file_version": info["file version"],
                    "details_url": f"https://www.virustotal.com/gui/file/{digest}/details",
                }
            if kind == "archive" and attrs["sandbox_name"] == "Zenbox":
                extracted = {}
                for d in drops:
                    if "Hydropower Cooperation Project Proposal" in d["path"]:
                        extracted[PureWindowsPath(d["path"]).name] = {"path": d["path"], "sha256": d["sha256"]}
                row["extracted_pair"] = extracted
            selected.append(row)
    return sorted(selected, key=lambda r: (r["input"], r["sandbox_name"]))


def verify(rows):
    require(len(rows) == 9 and len({r["analysis_id"] for r in rows}) == 9,
            "Expected nine distinct captured sandbox reports.")
    seen = {}
    for row in rows:
        kind, vendor = row["input"], row["sandbox_name"]
        require(row["input_sha256"] == {"archive": ARCHIVE, "dll": DLL}[kind], "Input identity differs.")
        require(row["analysis_id"] == row["input_sha256"] + "_" + vendor, "Sandbox report identity differs.")
        actor = row["process_tree_writer"]
        if not row["drop"]:
            require(actor is None, "Writer recorded without a destination row.")
            continue
        drop, file = row["drop"], row["dropped_file_object"]
        require(drop["sha256"] == file["sha256"], "Dropped file and metadata IDs differ.")
        key = (kind, vendor)
        seen[key] = (drop.get("process_id"), drop["sha256"], file["size_bytes"])
        if drop.get("process_id"):
            require(isinstance(actor, dict) and actor.get("process_id") == drop["process_id"]
                    and actor.get("files_written_path") == PATH,
                    "Process record lacks the matching PID or full destination.")
            require(same_writer_image(drop.get("process_name"), actor.get("name")),
                    "Process-tree image differs from the dropped-file writer.")
        else:
            require(actor is None, "Writer recorded without a dropped-file PID.")
        if vendor == "Zenbox":
            require(drop["path"] == PATH, "Expected the full destination in the Zenbox drop.")
        if key == ("archive", "Zenbox"):
            pair = row["extracted_pair"]
            require(pair["Project Proposal.exe"] == {"path": drop["process_name"], "sha256": HOST}
                    and pair["SolidPDFCreator.dll"]["sha256"] == DLL, "Extracted pair differs.")
        kib = (file["size_bytes"] + 1023) // 1024
        require(kib != 72, "72 KB candidate found; re-examine attribution.")
        print(f"{kind} / {vendor}: {file['original_name']}, {file['size_bytes']:,} bytes ({kib:,} KiB rounded up); "
              f"writer PID {drop.get('process_id', 'absent from row')}.")
    require(seen == EXPECTED, "Captured writer, size, or SHA-256 differs from the reference.")
    print("Nine reported sandbox summaries; four destination rows; no 72 KB file identified.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exports", type=Path, help="Folder containing the four locally saved, unmodified "
                        "archive- and dll- behaviours.json and dropped_files.json collections, e.g. archive-behaviours.json.")
    args = parser.parse_args()
    saved = read(HERE / "vt-writer-records.json")["reports"]
    if args.exports:
        require(select_reports(args.exports) == saved, "Original report fields differ from the saved excerpt.")
        print("Source-export check: all selected fields match the four original JSON collections.")
    else:
        print("Offline check of preserved report fields.")
    verify(saved)


if __name__ == "__main__":
    main()
