/* Two consumers of the same public C signature. Neither re-declares the return type. */
__declspec(dllimport) int canonical_boolean(unsigned char value);

__declspec(dllexport) long long signed_widen(unsigned char value) {
    return canonical_boolean(value);
}

__declspec(dllexport) unsigned long long unsigned_widen(unsigned char value) {
    return (unsigned int)canonical_boolean(value);
}
