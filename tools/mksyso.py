# Device Desk
# Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
# Licensed under the MIT License. See LICENSE in the project root.
#
# Regenerate the icon + version info:  python tools/mksyso.py rsrc_windows_amd64.syso
"""Builds a Windows resource object (.syso) holding an icon and version info,
so `go build` embeds them in the .exe. Pure Python, no Windows tools needed."""
import struct, io, sys
from PIL import Image, ImageDraw

def make_icon_pngs():
    out = []
    for size in (16, 24, 32, 48, 64, 128, 256):
        s = size * 4
        im = Image.new('RGBA', (s, s), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
        d.rounded_rectangle([0, 0, s - 1, s - 1], radius=int(s * 0.22), fill=(21, 94, 239, 255))
        xs = [0.25, 0.37, 0.47, 0.60, 0.72]; ws = [0.06, 0.04, 0.07, 0.04, 0.06]
        for x, w in zip(xs, ws):
            d.rectangle([int(s * x), int(s * 0.24), int(s * (x + w)), int(s * 0.76)], fill=(255, 255, 255, 255))
        im = im.resize((size, size), Image.LANCZOS)
        b = io.BytesIO(); im.save(b, 'PNG'); out.append((size, b.getvalue()))
    return out

def u16(s): return s.encode('utf-16-le') + b'\0\0'
def pad4(b): return b + b'\0' * ((4 - len(b) % 4) % 4)

def block(key, value=b'', vtype=1, children=b'', value_len=None):
    head_rest = u16(key)
    body = pad4(struct.pack('<HHH', 0, 0, 0) + head_rest)[6:]
    data = pad4(struct.pack('<HHH', 0, 0, 0) + head_rest) + pad4(value) + children if value else pad4(struct.pack('<HHH', 0, 0, 0) + head_rest) + children
    vl = value_len if value_len is not None else (len(value) // 2 if vtype == 1 else len(value))
    return struct.pack('<HHH', len(data), vl, vtype) + data[6:]

def version_info(fields, ver):
    a, b, c, d = ver
    fixed = struct.pack('<13I', 0xFEEF04BD, 0x00010000, (a << 16) | b, (c << 16) | d, (a << 16) | b, (c << 16) | d,
                        0x3F, 0, 0x40004, 1, 0, 0, 0)
    strings = b''.join(pad4(block(k, u16(v), 1)) for k, v in fields.items())
    table = block('040904B0', children=strings)
    sfi = block('StringFileInfo', children=pad4(table))
    var = block('Translation', struct.pack('<HH', 0x0409, 0x04B0), 0)
    vfi = block('VarFileInfo', children=pad4(var))
    return block('VS_VERSION_INFO', fixed, 0, pad4(sfi) + pad4(vfi))

def build(path, fields, ver):
    icons = make_icon_pngs()
    # resources: list of (type, id, data)
    res = []
    for i, (size, png) in enumerate(icons, 1):
        res.append((3, i, png))                                  # RT_ICON
    grp = struct.pack('<HHH', 0, 1, len(icons))
    for i, (size, png) in enumerate(icons, 1):
        wh = 0 if size >= 256 else size
        grp += struct.pack('<BBBBHHIH', wh, wh, 0, 0, 1, 32, len(png), i)
    res.append((14, 1, grp))                                     # RT_GROUP_ICON
    res.append((16, 1, version_info(fields, ver)))               # RT_VERSION
    types = sorted(set(t for t, _, _ in res))
    # layout: root dir, type dirs, name dirs, data entries, data
    def dirhdr(n): return struct.pack('<IIHHHH', 0, 0, 0, 0, 0, n)
    root_size = 16 + 8 * len(types)
    type_dirs = {t: [r for r in res if r[0] == t] for t in types}
    off = root_size
    type_off = {}
    for t in types: type_off[t] = off; off += 16 + 8 * len(type_dirs[t])
    name_off = {}
    for t in types:
        for r in type_dirs[t]: name_off[(t, r[1])] = off; off += 16 + 8
    entry_off = {}
    for t in types:
        for r in type_dirs[t]: entry_off[(t, r[1])] = off; off += 16
    data_off = {}
    for t in types:
        for r in type_dirs[t]:
            off = (off + 7) & ~7; data_off[(t, r[1])] = off; off += len(r[2])
    buf = bytearray(off)
    buf[0:16] = dirhdr(len(types))
    for i, t in enumerate(types):
        struct.pack_into('<II', buf, 16 + 8 * i, t, 0x80000000 | type_off[t])
        o = type_off[t]; buf[o:o + 16] = dirhdr(len(type_dirs[t]))
        for j, r in enumerate(type_dirs[t]):
            struct.pack_into('<II', buf, o + 16 + 8 * j, r[1], 0x80000000 | name_off[(t, r[1])])
            no = name_off[(t, r[1])]; buf[no:no + 16] = dirhdr(1)
            struct.pack_into('<II', buf, no + 16, 0x0409, entry_off[(t, r[1])])
    relocs = []
    for t in types:
        for r in type_dirs[t]:
            eo = entry_off[(t, r[1])]
            struct.pack_into('<IIII', buf, eo, data_off[(t, r[1])], len(r[2]), 0, 0)
            relocs.append(eo)                                    # OffsetToData needs an RVA fix-up
            do = data_off[(t, r[1])]; buf[do:do + len(r[2])] = r[2]
    raw = bytes(buf)
    # COFF object: header, one section (.rsrc), raw data, relocations, symbol table, string table
    nsec = 1; hdr_size = 20 + 40 * nsec
    raw_ptr = hdr_size; reloc_ptr = raw_ptr + len(raw); sym_ptr = reloc_ptr + 10 * len(relocs)
    coff = struct.pack('<HHIIIHH', 0x8664, nsec, 0, sym_ptr, 1, 0, 0)
    sect = struct.pack('<8sIIIIIIHHI', b'.rsrc', 0, 0, len(raw), raw_ptr, reloc_ptr, 0, len(relocs), 0, 0x40000040)
    rel = b''.join(struct.pack('<IIH', r, 0, 3) for r in relocs)  # IMAGE_REL_AMD64_ADDR32NB against symbol 0
    sym = struct.pack('<8sIhHBB', b'.rsrc', 0, 1, 0, 3, 0)        # static section symbol
    open(path, 'wb').write(coff + sect + raw + rel + sym + struct.pack('<I', 4))
    return [s for s, _ in icons]

if __name__ == '__main__':
    A = 'Daniel S. Cahill'
    sizes = build(sys.argv[1], {
        'CompanyName': A, 'FileDescription': 'Device Desk: device check-in/check-out with IP tracking',
        'FileVersion': '1.0.0.0', 'InternalName': 'DeviceDesk', 'LegalCopyright': 'Copyright (c) 2026 ' + A + '. MIT License.',
        'OriginalFilename': 'Device Desk.exe', 'ProductName': 'Device Desk', 'ProductVersion': '1.0.0', 'Comments': 'Built by ' + A + ' <Christ.fitness23@gmail.com>',
    }, (1, 0, 0, 0))
    print('icon sizes', sizes)
