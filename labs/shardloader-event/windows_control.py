"""Observe the lifetime of one ordinary Windows Event with a fresh name."""
import ctypes as ct
import sys
import uuid
from ctypes import wintypes


def main():
    if sys.platform != "win32":
        raise SystemExit("Windows is required.")
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateEventW
    create.argtypes = [ct.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL

    # Each run gets a new name. Only these three calls share it.
    name = "Faultline-control-" + uuid.uuid4().hex

    def observe(label, expected_status):
        ct.set_last_error(0)
        handle = create(None, False, False, name)
        status = ct.get_last_error()
        if not handle:
            raise ct.WinError(status)
        if status != expected_status:
            close(handle)
            raise RuntimeError(f"{label}: unexpected status {status}")
        print(f"{label:32} handle=valid  last_error={status}")
        return handle

    def release(handle):
        if not close(handle):
            raise ct.WinError(ct.get_last_error())

    first = observe("First open", 0)
    try:
        second = observe("Open while first handle exists", 183)
        release(second)
    finally:
        release(first)
    third = observe("Open after both handles closed", 0)
    release(third)


if __name__ == "__main__":
    main()
