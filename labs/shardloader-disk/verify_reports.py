"""Compare the file records in fixed, public Triage HTML reports."""
import json
import re
from html.parser import HTMLParser
from urllib.request import Request, urlopen


MYANMAR = "https://tria.ge/250906-s1bvxaytbw"
CAMPAIGN_I = "https://tria.ge/260702-lkvvhsft9x/static1"
HOST = "fcf4efa82d477c924d42cc6b71aa672ab2381ca256769925ae34dabe2e77e025"
MYANMAR_DLL = "564a03763879aaed4da8a8c1d6067f4112d8e13bb46c2f80e0fcb9ffdd40384c"
CAMPAIGN_I_DLL = "ebd533de7ca16daa70093b0b1084fb6136b6ba091d6ee0e4199762581e1b2e5a"
DIRECTORY = r"C:\ProgramData\IDM\logs"
DESTINATION = DIRECTORY + r"\MediumInstStart.exe"


def report(url):
    request = Request(url, headers={"Accept": "text/html", "User-Agent": "Faultline-Report-Check/1.0"})
    with urlopen(request, timeout=20) as response:
        if response.geturl() != url or response.headers.get_content_type() != "text/html":
            raise ValueError(f"Expected a Triage HTML report at {url}")
        return response.read().decode("utf-8")


def static_files(url):
    html = report(url)
    match = re.search(r'\btask_report:\s*(?=\{")', html)
    if not match:
        raise ValueError(f"Missing embedded static report at {url}")
    data, _ = json.JSONDecoder().raw_decode(html, match.end())
    return {item["filename"]: item for item in data["files"]}


class FileRows(HTMLParser):
    """Read each path and hash from its own file card in the behavioral report."""

    def __init__(self):
        super().__init__()
        self.general = {}
        self.cards = []
        self.divs = [None]
        self.row = None

    def handle_starttag(self, tag, attrs):
        if tag == "div":
            attrs = dict(attrs)
            record = self.divs[-1]
            if attrs.get("id") == "general":
                record = self.general
            elif "downloads-item" in attrs.get("class", "").split():
                record = {}
                self.cards.append(record)
            self.divs.append(record)
        elif tag == "li" and self.divs[-1] is not None:
            self.row = []

    def handle_data(self, data):
        if self.row is not None and data.strip():
            self.row.append(data.strip())

    def handle_endtag(self, tag):
        if tag == "div":
            self.divs.pop()
        elif tag == "li" and self.row is not None:
            if len(self.row) == 2 and self.row[0] in ("Target", "Path", "SHA256"):
                field, value = self.row
                record = self.divs[-1]
                if field in record:
                    raise ValueError(f"Duplicate {field} in report card")
                record[field] = value
            self.row = None


def check(label, observed, expected):
    if observed != expected:
        raise ValueError(f"{label}: expected {expected!r}, saw {observed!r}")


def main():
    myanmar_static = MYANMAR + "/static1"
    print(myanmar_static)
    archive = static_files(myanmar_static)
    (host,) = [item for item in archive.values() if item["sha256"] == HOST]
    host_name = host["filename"]
    check("Myanmar input name", " ".join(host_name.split()), "Call Notes/Call Notes .exe")
    check("Myanmar input DLL", archive["Call Notes/SolidPDFCreator.dll"]["sha256"], MYANMAR_DLL)
    size = host["filesize"]
    check("Input byte count", size, 1_574_184)
    rounded = (size + 1023) // 1024
    print(f"  Input host: {size:,} bytes, rounded up to {rounded:,} KiB. SHA-256 {HOST}")
    print(f"  Figure 10 reads 72 KB. Maximum at that rounded size: {72 * 1024:,} bytes.")
    if rounded == 72:
        raise ValueError("Recheck the Figure 10 size discrepancy")

    for task, os_name in (("behavioral3", "Windows 10"), ("behavioral4", "Windows 11")):
        url = f"{MYANMAR}/{task}"
        rows = FileRows()
        rows.feed(report(url))
        rows.close()
        check("Behavioral input", rows.general["Target"], host_name)
        check("Input SHA-256", rows.general["SHA256"], HOST)
        (exe,) = [card for card in rows.cards if card.get("Path") == DESTINATION]
        (dll,) = [card for card in rows.cards if card.get("Path") == DIRECTORY + r"\SolidPDFCreator.dll"]
        check("Captured EXE SHA-256", exe["SHA256"], rows.general["SHA256"])
        check("Captured DLL SHA-256", dll["SHA256"], MYANMAR_DLL)
        print(f"{url} ({os_name}, Myanmar)")
        print(f"  {exe['Path']} matches input SHA-256 {exe['SHA256']}")
        print(f"  {dll['Path']} SHA-256 {dll['SHA256']}")

    print(CAMPAIGN_I)
    campaign = static_files(CAMPAIGN_I)
    (dll,) = [item for item in campaign.values() if item["sha256"] == CAMPAIGN_I_DLL]
    print(f"  Campaign I DLL: {dll['filesize']:,} bytes. SHA-256 {dll['sha256']}")
    (kernel32,) = [group for group in dll["metadata"]["pe"]["imports"] if group["dll_name"] == "kernel32"]
    for symbol in ("GetModuleFileNameW", "CopyFileW"):
        if symbol not in kernel32["imports"]:
            raise ValueError(f"Missing KERNEL32 import {symbol}")
        print(f"  Imports KERNEL32!{symbol}")
    print("This Triage check covers the Myanmar drops and the Campaign I DLL imports. See vt-writer-records.json for Campaign I disk captures.")


if __name__ == "__main__":
    main()
