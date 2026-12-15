#!/usr/bin/env python3
"""Stand-in for `cpio -o -H newc` (file names on stdin, archive on stdout) and `cpio -it`
(archive on stdin, names on stdout), used by the build test on machines that have no
cpio. Not shipped in the image."""
import os, sys
if "-i" in sys.argv[1:] or "-it" in sys.argv[1:]:
    d = sys.stdin.buffer.read()
    o = 0
    while d[o:o + 6] == b"070701":
        f = [int(d[o + 6 + 8 * i:o + 14 + 8 * i], 16) for i in range(13)]
        name = d[o + 110:o + 110 + f[11] - 1].decode()
        if name == "TRAILER!!!":
            break
        print(name)
        o = (o + 110 + f[11] + 3) & ~3
        o = (o + f[6] + 3) & ~3
    sys.exit(0)
out = sys.stdout.buffer
ino = [0]
def pad(n): out.write(b"\0" * ((4 - n % 4) % 4))
def entry(name, mode, data):
    ino[0] += 1
    f = [ino[0], mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0]
    h = b"070701" + b"".join(b"%08x" % x for x in f)
    out.write(h + name.encode() + b"\0")
    pad(110 + len(name) + 1)
    out.write(data)
    pad(len(data))
for line in sys.stdin.read().splitlines():
    st = os.lstat(line)
    data = b""
    if os.path.islink(line):
        data = os.readlink(line).encode()
    elif os.path.isfile(line):
        data = open(line, "rb").read()
    entry(line, st.st_mode, data)
entry("TRAILER!!!", 0, b"")
