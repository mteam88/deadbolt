"""Check 16 KiB APK and ELF alignment, including bundled third-party libraries."""
import struct
import sys
import zipfile

PAGE = 16384
PT_LOAD, PT_GNU_RELRO, PF_W = 1, 0x6474E552, 2


def check_elf(data):
    # The app targets little-endian ELF64 (arm64 and optionally x86_64).
    if data[:6] != b'\x7fELF\x02\x01':
        yield 'expected a little-endian ELF64 library'
        return
    phoff, = struct.unpack_from('<Q', data, 32)
    stride, count = struct.unpack_from('<HH', data, 54)
    writable, relro = [], []
    for i in range(count):
        kind, flags, offset, addr, _, _, size, align = struct.unpack_from(
            '<IIQQQQQQ', data, phoff + i * stride)
        if kind == PT_LOAD:
            if align % PAGE or align < PAGE or (addr - offset) % PAGE:
                yield f'LOAD at {addr:#x} is not 16 KiB aligned'
            if flags & PF_W:
                writable.append((addr, addr + size))
        elif kind == PT_GNU_RELRO:
            relro.append(addr + size)
    # A dedicated RELRO LOAD may end mid-page. Only reject it if rounding
    # protection up to the next page would cover subsequent writable data.
    for end in relro:
        page_end = (end + PAGE - 1) // PAGE * PAGE
        if end != page_end and any(start < page_end and stop > end for start, stop in writable):
            yield f'RELRO ends at {end:#x} on a page shared with writable data'


def check_apk(path):
    with zipfile.ZipFile(path) as apk, open(path, 'rb') as raw:
        libs = [e for e in apk.infolist() if e.filename.startswith('lib/') and e.filename.endswith('.so')]
        if not libs:
            sys.exit('No native libraries found in APK')
        errors = []
        for lib in libs:
            # Local extra fields include packaging padding absent from the central directory.
            raw.seek(lib.header_offset + 26)
            name_len, extra_len = struct.unpack('<HH', raw.read(4))
            if lib.compress_type == zipfile.ZIP_STORED and (raw.tell() + name_len + extra_len) % PAGE:
                errors.append(f'{lib.filename}: unaligned APK entry')
            errors.extend(f'{lib.filename}: {e}' for e in check_elf(apk.read(lib)))
        if errors:
            sys.exit('\n'.join(errors))
        print(f'16 KiB APK, LOAD and RELRO checks passed for {len(libs)} native libraries')


if __name__ == '__main__':
    check_apk(sys.argv[1])
