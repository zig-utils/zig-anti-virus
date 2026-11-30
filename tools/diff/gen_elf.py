#!/usr/bin/env python3
"""Write ELF64 files whose headers put libclamav's offsets in unusual places, for offsets.py
(and formats.py): an entry point in a .bss tail past p_filesz, in a
PT_NOTE, in segments with p_filesz 0 (objcopy --only-keep-debug), outside every header; section
headers stripped (llvm-objcopy --strip-sections leaves e_shentsize 0); e_shentsize wrong with no
sections; and EI_DATA 0 and 3.

  gen_elf.py OUTDIR
"""
import os
import struct
import sys

PT_LOAD = 1
PT_NOTE = 4
SIZE = 0x1000
SHSTRTAB = b"\0.text\0.data\0.bss\0.shstrtab\0"


def elf(entry, phdrs, shentsize=64, shnum=None, shoff=None, ei_data=1):
    """phdrs: [(type, offset, vaddr, filesz, memsz)]. Sections: null, .text, .data, .bss and
    .shstrtab, with the table at 0xe00."""
    b = bytearray((k * 7 + 3) & 0xFF for k in range(SIZE))
    b[0:64] = bytes(64)
    b[0:4] = b"\x7fELF"
    b[4], b[5], b[6] = 2, ei_data, 1
    table = 0xE00
    struct.pack_into("<HHIQQQIHHHHHH", b, 16, 2, 0x3E, 1, entry, 64, table if shoff is None else shoff, 0, 64, 56,
                     len(phdrs), shentsize, 5 if shnum is None else shnum, 4)
    for i, (t, off, va, fs, ms) in enumerate(phdrs):
        struct.pack_into("<IIQQQQQQ", b, 64 + 56 * i, t, 5 if i == 0 else 6, off, va, va, fs, ms, 0x1000)
    strtab = 0xD00
    b[strtab:strtab + len(SHSTRTAB)] = SHSTRTAB
    sections = [
        (0, 0, 0, 0, 0, 0),
        (1, 1, 6, 0x400100, 0x100, 0x200),  # .text
        (7, 1, 3, 0x600800, 0x800, 0x400),  # .data
        (13, 8, 3, 0x600C00, 0xC00, 0x400),  # .bss
        (18, 3, 0, 0, strtab, len(SHSTRTAB)),  # .shstrtab
    ]
    for i, (name, typ, flags, addr, off, size) in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", b, table + 64 * i, name, typ, flags, addr, off, size, 0, 0, 16, 0)
    return bytes(b)


TEXT = (PT_LOAD, 0, 0x400000, 0x800, 0x800)
DATA = (PT_LOAD, 0x800, 0x600800, 0x400, 0x800)


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    cases = {
        "plain": elf(0x400100, [TEXT, DATA]),
        "ep-bss-tail": elf(0x600D00, [TEXT, DATA]),
        "ep-note": elf(0x500010, [(PT_NOTE, 0x300, 0x500000, 0x40, 0x40), TEXT, DATA]),
        "only-keep-debug": elf(0x400100, [(PT_LOAD, 0x100, 0x400000, 0, 0x800), (PT_LOAD, 0x800, 0x600800, 0, 0x800)]),
        "ep-outside": elf(0x700000, [TEXT, DATA]),
        "strip-sections": elf(0x400100, [TEXT, DATA], shentsize=0, shnum=0, shoff=0),
        "shentsize-40-no-sections": elf(0x400100, [TEXT, DATA], shentsize=40, shnum=0),
        "no-sections": elf(0x400100, [TEXT, DATA], shnum=0),
        "eidata-0": elf(0x400100, [TEXT, DATA], ei_data=0),
        "eidata-3": elf(0x400100, [TEXT, DATA], ei_data=3),
    }
    for name, data in cases.items():
        with open(os.path.join(out, name + ".elf"), "wb") as f:
            f.write(data)
    print("gen_elf.py: %d files" % len(cases))


if __name__ == "__main__":
    main()
