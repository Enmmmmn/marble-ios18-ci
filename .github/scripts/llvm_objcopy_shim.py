#!/usr/bin/env python3
"""llvm-objcopy shim: LLVM <20 cannot --globalize-symbol on Mach-O objects.

Delegates to the real llvm-objcopy without the --globalize-symbol options, then flips
Mach-O::N_EXT on the requested symbols in the output object (same bit the upstream
LLVM >=20 MachOObjcopy sets: n_type |= N_EXT for a defined symbol).
"""
import os
import struct
import subprocess
import sys

REAL = os.environ.get('MARBLE_REAL_LLVM_OBJCOPY', '@REAL_OBJCOPY@')


def globalize(path, names):
    with open(path, 'rb') as f:
        data = bytearray(f.read())
    if struct.unpack_from('<I', data, 0)[0] != 0xfeedfacf:
        raise SystemExit(f'{path}: not a 64-bit Mach-O object')
    ncmds = struct.unpack_from('<I', data, 16)[0]
    off = 32
    symtab = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == 0x2:  # LC_SYMTAB
            symtab = struct.unpack_from('<4I', data, off + 8)
        off += cmdsize
    if symtab is None:
        raise SystemExit(f'{path}: no LC_SYMTAB')
    symoff, nsyms, stroff, _ = symtab
    wanted = set(names)
    found = set()
    for i in range(nsyms):
        base = symoff + i * 16
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from('<IBBHQ', data, base)
        if (n_type & 0x0e) == 0:  # undefined symbol: nothing to globalize
            continue
        start = stroff + n_strx
        end = data.find(b'\0', start)
        name = bytes(data[start:end]).decode('utf-8', 'replace')
        if name in wanted:
            data[base + 4] = n_type | 0x01  # N_EXT
            found.add(name)
    missing = wanted - found
    if missing:
        raise SystemExit(f'{path}: symbols not globalized: ' + ', '.join(sorted(missing)))
    with open(path, 'wb') as f:
        f.write(data)


def main():
    args = sys.argv[1:]
    globalize_names = []
    passthrough = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == '--globalize-symbol' and i + 1 < len(args):
            globalize_names.append(args[i + 1])
            i += 2
            continue
        if a.startswith('--globalize-symbol='):
            globalize_names.append(a.split('=', 1)[1])
            i += 1
            continue
        passthrough.append(a)
        i += 1
    rc = subprocess.call([REAL] + passthrough)
    if rc or not globalize_names:
        return rc
    positionals = []
    skip_next = False
    for a in passthrough:
        if skip_next:
            skip_next = False
            continue
        if a in ('-o', '-O', '-B', '-j', '--only-section', '--remove-section', '--add-section',
                 '--set-section-flags', '--rename-section', '--dump-section', '--update-section'):
            if a in ('-o', '--dump-section', '--add-section', '--update-section'):
                skip_next = True
            continue
        if a.startswith('-'):
            continue
        positionals.append(a)
    if not positionals:
        raise SystemExit('llvm-objcopy shim: no input file in arguments')
    out = positionals[-1] if len(positionals) >= 2 else positionals[0]
    globalize(out, globalize_names)
    return 0


if __name__ == '__main__':
    sys.exit(main())
