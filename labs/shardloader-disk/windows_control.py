"""Check no-overwrite copy behavior on two harmless text files in a temp directory."""
import ctypes as ct
import hashlib
from ctypes import wintypes
from pathlib import Path
import sys
import tempfile


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if sys.platform != "win32":
        raise SystemExit("This control uses the Windows CopyFileW API.")
    copy = ct.WinDLL("kernel32", use_last_error=True).CopyFileW
    copy.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.BOOL]
    copy.restype = wintypes.BOOL
    with tempfile.TemporaryDirectory(prefix="faultline-copy-control-") as temp:
        folder = Path(temp)
        first, second, output = (folder / file for file in ("first.txt", "second.txt", "observation.txt"))
        first.write_bytes(b"First text record.\r\n")
        second.write_bytes(b"Different text record.\r\n")
        if not copy(str(first), str(output), True):
            raise ct.WinError(ct.get_last_error())
        original = sha256(output)
        if original != sha256(first):
            raise RuntimeError("The new file differs from its source.")
        print("Destination initially absent: copy succeeded.")
        print(f"Destination SHA-256 after first call:  {original}")
        if copy(str(second), str(output), True):
            raise RuntimeError("The second copy unexpectedly replaced the file.")
        status = ct.get_last_error()
        if status != 80 or sha256(output) != original or sha256(second) == original:
            raise RuntimeError(f"Unexpected second-call result (Windows error {status}).")
        print(f"Destination already present: copy failed with Windows error {status} (ERROR_FILE_EXISTS).")
        print(f"Destination SHA-256 after second call: {sha256(output)}")


if __name__ == "__main__":
    main()
