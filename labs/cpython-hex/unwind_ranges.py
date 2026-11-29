"""Identify the native bytes.hex wrapper and check function extents in the loaded image."""

import ctypes as ct
import hashlib
import sys
from pathlib import Path


EXPECTED = '18310593c50ad109fc5c95db1fd5c92ecec9e1bfc66c976df9fc11dd62616d5a'


class RuntimeFunction(ct.Structure):
    _fields_ = [('begin', ct.c_uint32), ('end', ct.c_uint32), ('unwind', ct.c_uint32)]


def main():
    if sys.platform != 'win32' or ct.sizeof(ct.c_void_p) != 8:
        raise SystemExit('Run with the CPython 3.14.5 Windows x64 release.')
    base = ct.pythonapi._handle
    module_path = ct.WinDLL('kernel32').GetModuleFileNameW
    module_path.argtypes = [ct.c_void_p, ct.c_wchar_p, ct.c_uint32]
    module_path.restype = ct.c_uint32
    path = ct.create_unicode_buffer(32768)
    if not 0 < module_path(base, path, len(path)) < len(path):
        raise SystemExit('Could not identify the loaded Python DLL.')
    digest = hashlib.sha256(Path(path.value).read_bytes()).hexdigest()
    if digest != EXPECTED:
        raise SystemExit(f'Unexpected binary SHA-256: {digest}')

    method_address = ct.pythonapi.PyCFunction_GetFunction
    method_address.argtypes = [ct.py_object]
    method_address.restype = ct.c_void_p
    wrapper = method_address(b''.hex) - base

    lookup = ct.WinDLL('ntdll').RtlLookupFunctionEntry
    lookup.argtypes = [ct.c_uint64, ct.POINTER(ct.c_uint64), ct.c_void_p]
    lookup.restype = ct.POINTER(RuntimeFunction)
    print(f'{Path(path.value).name}  SHA-256 {digest}')
    print('location          query RVA  begin RVA   end RVA  unwind RVA')
    for label, rva in [('bound bytes.hex', wrapper), ('wrapper call', 0x1c9c6d),
                       ('_Py_strhex', 0x12f6ac), ('call target', 0x12f6c8),
                       ('sign test', 0x12f89c), ('forward load', 0x12f97d)]:
        owner = ct.c_uint64()
        record = lookup(base + rva, ct.byref(owner), None)
        if not record or owner.value != base:
            raise SystemExit(f'No matching runtime function record at {rva:#x}')
        entry = record.contents
        print(f'{label:16}  {rva:08x}   {entry.begin:08x}  {entry.end:08x}  {entry.unwind:08x}')


if __name__ == '__main__':
    main()
