"""Extract the destination row from the public OTX analysis of the Campaign I ZIP."""
import argparse
import json
from pathlib import Path, PureWindowsPath
from urllib.request import Request, urlopen

ZIP = "cd9397797216fd4c08df324937509124e57258328c8e4c6d795c6a2cd25b69b0"
DLL = "ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a"
HOST = "fcf4efa82d477c924d42cc6b71aa672ab2381ca256769925ae34dabe2e77e025"
DESTINATION = r"C:\ProgramData\IDM\logs\MediumInstStart.exe"
URL = "https://otx.alienvault.com/api/v1/indicators/file/" + ZIP + "/analysis"


def extract(document):
    analysis = document["analysis"]
    plugins = analysis["plugins"]
    members = {PureWindowsPath(row["file_name"]).name: row["sha256"]
               for row in plugins["zipfiles"]["results"]["filelist"]}
    if (analysis["info"]["results"]["sha256"], members["SolidPDFCreator.dll"],
            members["Project Proposal.exe"]) != (ZIP, DLL, HOST):
        raise ValueError("The reported ZIP, host or DLL identity changed.")

    sandbox = plugins["cuckoo"]["result"]
    matches = [item for item in sandbox["dropped"] if DESTINATION in item["guest_paths"]]
    if len(matches) != 1 or DESTINATION not in sandbox["behavior"]["write_files"]:
        raise ValueError("Expected one collected file at the reported write path.")
    drop = matches[0]
    if drop["sha256"] != HOST or drop["size"] != 1_574_184:
        raise ValueError("The collected destination hash or length changed.")
    version = {prop["name"]: prop["value"] for prop in drop["pe"]["versioninfo"]}
    return {
        "report": URL,
        "analysis_datetime_as_reported": analysis["datetime_int"],
        "input_zip_sha256": ZIP,
        "archive_member_hashes": {name: members[name] for name in ("Project Proposal.exe", "SolidPDFCreator.dll")},
        "destination_path_in_write_files_and_dropped": DESTINATION,
        "destination_sha256": drop["sha256"],
        "destination_size_bytes": drop["size"],
        "destination_version_info": {key: version[key] for key in ("FileDescription", "FileVersion", "CompanyName")},
        "writer_pid_field_as_reported": drop["pid"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Read a previously saved OTX JSON report.")
    options = parser.parse_args()
    if options.report:
        with options.report.open(encoding="utf8") as handle:
            data = json.load(handle)
    else:
        request = Request(URL, headers={"Accept": "application/json"})
        with urlopen(request, timeout=30) as response:
            data = json.load(response)
    print(json.dumps(extract(data), indent=2))


if __name__ == "__main__":
    main()
