#!/usr/bin/env python3
"""Make (hostile) config volumes for the qtor tests.

usage: python3 -I tests/mkcfg.py KIND OUTFILE

KIND:
  good        tor/ + tor/torrc.local with harmless lines (what mktor.sh makes)
  user-root   a perfectly shaped archive whose torrc.local says 'User root'
  control     ... 'ControlPort 9051'
  plugin      ... a ClientTransportPlugin exec line
  include     ... a %include line
  continued   ... a comment continued onto a forbidden line with a backslash
  symlink     tor/torrc.local is a symlink to /etc/passwd
  hardlink    tor/torrc.local is a hard link
  abs         member name /etc/evil
  traversal   member name tor/../../evil
  extra       a good archive plus tor/extra-file
  extra-top   a good archive plus an unrelated top-level file
  big         tor/torrc.local of 70000 bytes (comments only)
  fifo        tor/torrc.local is a FIFO
  device      tor/torrc.local is a character device
  wg          another gateway's archive (wg/default, wg/a.conf)
  garbage     random bytes
  zeros       a zero-filled 1 MiB volume
  trailing    a good archive followed by zeros to 16 MiB (what a resized volume looks like)
  nodir       tor/torrc.local without a tor/ directory member
  many        a good archive with tor/torrc.local repeated 20 times
  spacename   a good archive plus a member 'tor/torrc.local y' (a name with a space)
"""
import io
import os
import sys
import tarfile

kind, out = sys.argv[1], sys.argv[2]
GOOD = b"ExcludeExitNodes {ru}\nStrictNodes 0\n"


def tar(members):
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for ti, data in members:
            t.addfile(ti, io.BytesIO(data) if data is not None else None)
    return bio.getvalue()


def d(name):
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o700
    return ti, None


def f(name, data, mode=0o600):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    ti.mode = mode
    return ti, data


def special(name, typ, **kw):
    ti = tarfile.TarInfo(name)
    ti.type = typ
    for k, v in kw.items():
        setattr(ti, k, v)
    return ti, None


def good(torrc=GOOD):
    return [d("tor"), f("tor/torrc.local", torrc)]


if kind == "good":
    data = tar(good())
elif kind in ("user-root", "control", "plugin", "include", "continued"):
    line = {
        "user-root": b"User root\n",
        "control": b"ControlPort 9051\n",
        "plugin": b"ClientTransportPlugin obfs4 exec /bin/sh -c id\n",
        "include": b"%include /etc/anything\n",
        "continued": b"# harmless \\\nUser root\n",
    }[kind]
    data = tar(good(GOOD + line))
elif kind == "symlink":
    data = tar([d("tor"), special("tor/torrc.local", tarfile.SYMTYPE, linkname="/etc/passwd")])
elif kind == "hardlink":
    data = tar([d("tor"), f("tor/a", GOOD), special("tor/torrc.local", tarfile.LNKTYPE, linkname="tor/a")])
elif kind == "abs":
    data = tar(good() + [f("/etc/evil", b"x\n")])
elif kind == "traversal":
    data = tar(good() + [f("tor/../../evil", b"x\n")])
elif kind == "extra":
    data = tar(good() + [f("tor/extra-file", b"x\n")])
elif kind == "extra-top":
    data = tar(good() + [f("other.txt", b"x\n")])
elif kind == "big":
    data = tar(good(b"#" + b"x" * 69998 + b"\n"))
elif kind == "fifo":
    data = tar([d("tor"), special("tor/torrc.local", tarfile.FIFOTYPE)])
elif kind == "device":
    data = tar([d("tor"), special("tor/torrc.local", tarfile.CHRTYPE, devmajor=1, devminor=3)])
elif kind == "wg":
    data = tar([d("wg"), f("wg/default", b"a\n"), f("wg/a.conf", b"[Interface]\nAddress = 10.0.0.2/32\n")])
elif kind == "garbage":
    data = os.urandom(100000)
elif kind == "zeros":
    data = b"\0" * (1 << 20)
elif kind == "trailing":
    data = tar(good())
    data += b"\0" * ((16 << 20) - len(data))
elif kind == "nodir":
    data = tar([f("tor/torrc.local", GOOD)])
elif kind == "many":
    data = tar([d("tor")] + [f("tor/torrc.local", GOOD) for _ in range(20)])
elif kind == "spacename":
    data = tar(good() + [f("tor/torrc.local y", b"x\n")])
else:
    sys.exit("unknown kind " + kind)

with open(out, "wb") as fh:
    fh.write(data)
