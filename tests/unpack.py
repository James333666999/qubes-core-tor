#!/usr/bin/env python3
"""A small model of what Linux does with an initramfs (init/initramfs.c): cpio archives
(newc) and compressed members in any mix, zero padding skipped. Prints the names it
would create; exits non-zero with the kernel's own error text where the kernel would
fail. Also models Xen's domain builder: a file that starts with gzip magic would be
gunzipped (first member only) before Linux ever sees it.
usage: unpack.py FILE"""
import sys, zlib
d = open(sys.argv[1], "rb").read()
if d[:2] == b"\x1f\x8b":
    sys.exit("xen would gunzip this file and keep only its first gzip member")
names = []
def cpio(buf, off):
    """parse one newc archive starting at off; return offset after its zero padding"""
    while True:
        if buf[off:off + 6] != b"070701":
            sys.exit("no cpio magic at %d" % off)
        f = [int(buf[off + 6 + 8 * i:off + 14 + 8 * i], 16) for i in range(13)]
        name = buf[off + 110:off + 110 + f[11] - 1].decode()
        off = (off + 110 + f[11] + 3) & ~3
        off = (off + f[6] + 3) & ~3
        if name == "TRAILER!!!":
            break
        names.append(name.lstrip("./") or ".")
    while off < len(buf) and buf[off] == 0:
        off += 1
    return off
def unpack(buf):
    off = 0
    while off < len(buf):
        if buf[off] == 0:
            off += 1
        elif buf[off:off + 1] == b"0":
            if off & 3:
                sys.exit("broken padding")
            off = cpio(buf, off)
        elif buf[off:off + 2] == b"\x1f\x8b":
            z = zlib.decompressobj(31)
            out = z.decompress(buf[off:])
            off = len(buf) - len(z.unused_data)
            unpack(out)
        else:
            sys.exit("invalid magic at start of compressed archive")
unpack(d)
print("\n".join(names))
