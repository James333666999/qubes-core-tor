#!/bin/sh
# fetch-tor.sh - collect Tor (and the libc/libs it needs) from this Debian qube
# into ./torb, so build.sh can put it into the gateway image.
# Run once, in your 'work' qube:   sh fetch-tor.sh
#
# Tiny Core has no 64-bit Tor package, and Tor 0.4.8 and older no longer work
# on the Tor network, so we bundle Debian's Tor (0.4.9 or newer) instead. If it
# is not installed here:    sudo apt install tor tor-geoipdb
# That only lasts until 'work' restarts, which is fine: this script copies what
# it needs. (Do not enable/run that tor; the gateway runs its own.)
set -e
cd "$(dirname "$0")"
MIN=0.4.9

TOR=$(command -v tor 2>/dev/null || true)
[ -n "$TOR" ] || [ ! -x /usr/bin/tor ] || TOR=/usr/bin/tor
if [ -z "$TOR" ]; then
	echo "fetch-tor: tor is not installed in this qube. Run:"
	echo "    sudo apt install tor tor-geoipdb"
	echo "and then this script again."
	exit 1
fi

VER=$("$TOR" --version 2>/dev/null | sed -n 's/^Tor version \([0-9][0-9.]*[0-9]\).*/\1/p' | head -n 1)
[ -n "$VER" ] || { echo "fetch-tor: cannot read the version from '$TOR --version'"; exit 1; }
if [ "$(printf '%s\n%s\n' "$MIN" "$VER" | sort -V | head -n 1)" != "$MIN" ]; then
	echo "fetch-tor: this is Tor $VER. Tor older than $MIN is end-of-life and no longer"
	echo "connects to the Tor network. Use a newer Debian release or the Tor Project's"
	echo "apt repository (https://support.torproject.org/apt/tor-deb-repo/)."
	exit 1
fi

rm -rf torb
mkdir -p torb/bin torb/lib torb/share
cp -L "$TOR" torb/bin/tor
cp -L /lib64/ld-linux-x86-64.so.2 torb/ld.so
for l in $(ldd "$TOR" | awk '/=> \//{print $3}'); do
	cp -L "$l" torb/lib/
done
chmod 755 torb/ld.so torb/bin/tor

# Country data: only needed for options like ExcludeNodes {cc}; harmless if absent.
for f in geoip geoip6; do
	for d in /usr/share/tor /usr/share/tor/geoip; do
		[ -f "$d/$f" ] && { cp -L "$d/$f" torb/share/; break; }
	done
done
[ -f torb/share/geoip ] || echo "fetch-tor: note: no geoip file (package tor-geoipdb); country-based options will not work"

echo "$VER" > torb/VERSION
OUT=$(./torb/ld.so --inhibit-cache --library-path ./torb/lib ./torb/bin/tor --version | head -n 1)
echo "fetch-tor: ok - $OUT ($(du -sh torb | cut -f1)) -> ./torb"
