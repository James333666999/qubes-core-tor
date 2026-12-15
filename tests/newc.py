#!/usr/bin/env python3
"""List the file names in a (gzip'd) cpio 'newc' archive; only the first archive of a
concatenation is read, like the kernel/cpio do. usage: newc.py FILE.gz"""
import gzip, sys
modes = "-m" in sys.argv
d = gzip.open([a for a in sys.argv[1:] if a != "-m"][0], "rb").read()
o = 0
while True:
    if d[o:o + 6] != b"070701":
        sys.exit("bad cpio magic at %d" % o)
    f = [int(d[o + 6 + 8 * i:o + 14 + 8 * i], 16) for i in range(13)]
    size, nsize = f[6], f[11]
    name = d[o + 110:o + 110 + nsize - 1].decode()
    if name == "TRAILER!!!":
        break
    print((name.lstrip("./") or ".") + ((" %o" % f[1]) if modes else ""))
    o = (o + 110 + nsize + 3) & ~3
    o = (o + size + 3) & ~3
