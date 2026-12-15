#!/bin/sh
# build.sh - make initramfs.gz for the Tiny Core + Qubes-kernel Tor gateway.
# Run in the qube that has /lib/modules from the Qubes kernel (your 'work'
# qube), from this folder:
#     sh fetch-nft.sh                 # once: collects 'nft' into ./nftb
#     sh fetch-tor.sh                 # once: collects Tor into ./torb
#     make                            # once: builds the small helper ./qvif
#     sh build.sh ~/rootfs64.gz       # path of Tiny Core's rootfs64.gz
# Needs: cpio, gzip, sha256sum. Output: ./initramfs.gz (rootfs64.gz + a small overlay).
# rootfs64.gz must be the pinned Tiny Core release (ROOTFS_SHA256 overrides the pin,
# only for a newer release you have checked yourself).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOTFS=${1:-rootfs64.gz}
OUT=${OUT:-initramfs.gz}
MODROOT=${MODROOT:-/lib/modules}

# The Tiny Core 17.x rootfs64.gz this image was tested with (same pin as Qubes Core WG).
TC17_ROOTFS_SHA256=4eff7d1c521a77f00da07c56dd80d2c9ca4d667bf0919bcb7f05f86bf663a6ae
EXPECT_SHA256=${ROOTFS_SHA256:-$TC17_ROOTFS_SHA256}

command -v cpio > /dev/null || { echo "build: cpio is not installed (sudo apt install cpio)"; exit 1; }
command -v sha256sum > /dev/null || { echo "build: sha256sum is not installed"; exit 1; }
[ -s "$ROOTFS" ] || { echo "build: cannot find $ROOTFS (pass its path as the argument)"; exit 1; }
printf '%s\n' "$EXPECT_SHA256" | grep -Eq '^[0-9a-fA-F]{64}$' || {
	echo "build: invalid ROOTFS_SHA256 '$EXPECT_SHA256' (expected 64 hex digits)"
	exit 1
}
ACTUAL_SHA256=$(sha256sum "$ROOTFS" | awk '{print tolower($1)}')
EXPECT_LOWER=$(printf '%s' "$EXPECT_SHA256" | tr 'A-F' 'a-f')
if [ "$ACTUAL_SHA256" != "$EXPECT_LOWER" ]; then
	echo "build: SHA-256 mismatch for $ROOTFS"
	echo "  expected: $EXPECT_LOWER"
	echo "  actual  : $ACTUAL_SHA256"
	echo "  (set ROOTFS_SHA256=<sha256> only after verifying a newer Tiny Core rootfs64.gz release)"
	exit 1
fi
echo "build: verified $ROOTFS (sha256 $ACTUAL_SHA256)"
for f in qvif qtor qvif-up qvif-down qinit.sh inittab nft-wrapper tor-wrapper torrc-check.awk nftb/ld.so nftb/bin/nft torb/ld.so torb/bin/tor; do
	[ -s "$HERE/$f" ] || { echo "build: $HERE/$f missing (qvif: run 'make'; nftb/: 'sh fetch-nft.sh'; torb/: 'sh fetch-tor.sh')"; exit 1; }
done

# Kernel version: must equal the kernel dir you copied vmlinuz/modules.img from.
if [ -z "$KV" ]; then
	KV=$(uname -r)
	[ -f "$MODROOT/$KV/kernel/drivers/block/xen-blkfront.ko" ] ||
		KV=$(ls "$MODROOT" | grep qubes | sort -V | tail -n 1)
fi
BLK="$MODROOT/$KV/kernel/drivers/block/xen-blkfront.ko"
[ -f "$BLK" ] || { echo "build: $BLK not found (set KV=... to the Qubes kernel version)"; exit 1; }
echo "build: kernel modules for $KV"

# We boot with rdinit=/sbin/init (busybox init) and our own inittab.
if ! zcat "$ROOTFS" | cpio -it 2>/dev/null | grep -Eq '^(\./)?sbin/init$'; then
	echo "build: ERROR: sbin/init not found in $ROOTFS - not a valid Tiny Core rootfs64.gz"
	exit 1
fi

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/lib/modules/$KV/kernel/drivers/block" "$W/usr/local/sbin" "$W/usr/local/lib/qtor" "$W/etc" "$W/opt"
cp "$BLK" "$W/lib/modules/$KV/kernel/drivers/block/"
echo "$KV" > "$W/etc/qkernel"
cp "$HERE/qvif" "$HERE/qtor" "$HERE/qvif-up" "$HERE/qvif-down" "$W/usr/local/sbin/"
cp "$HERE/nft-wrapper" "$W/usr/local/sbin/nft"
cp "$HERE/tor-wrapper" "$W/usr/local/sbin/tor"
cp "$HERE/torrc-check.awk" "$W/usr/local/lib/qtor/"
cp "$HERE/qinit.sh" "$HERE/inittab" "$W/etc/"
cp -a "$HERE/nftb" "$W/opt/nftb"
cp -a "$HERE/torb" "$W/opt/torb"
chmod 755 "$W/usr/local/sbin/"* "$W/etc/qinit.sh" "$W/opt/nftb/ld.so" "$W/opt/nftb/bin/nft" "$W/opt/torb/ld.so" "$W/opt/torb/bin/tor"
chmod 644 "$W/etc/inittab" "$W/usr/local/lib/qtor/torrc-check.awk"
# The overlay's top-level entry ('.') is applied to the image's own root directory. mktemp
# makes $W mode 700, which would lock every non-root user (Tor!) out of the whole system.
chmod 755 "$W"

(cd "$W" && find . | cpio -o -H newc -R 0:0 --quiet) > ov2.cpio ||
	{ echo "build: cpio failed while packing the overlay"; rm -f ov2.cpio; exit 1; }
gzip -9 < ov2.cpio > ov2.gz && rm -f ov2.cpio
# Never ship an image whose overlay is not really in there (a silent failure would
# boot Tiny Core's stock init, with no qtor).
LIST=$(gzip -dc ov2.gz | cpio -it 2>/dev/null)
for f in etc/inittab etc/qinit.sh usr/local/sbin/qtor usr/local/sbin/qvif usr/local/lib/qtor/torrc-check.awk opt/torb/bin/tor opt/nftb/bin/nft; do
	echo "$LIST" | grep -Eq "^(\./)?$f\$" || { echo "build: overlay is missing $f - not building $OUT"; exit 1; }
done
# Xen's domain builder gunzips any initrd that starts with gzip magic and then keeps
# only the FIRST gzip member (the rest is silently dropped). Whether our overlay
# survived used to depend on luck with the sizes. So the file starts with a tiny
# UNCOMPRESSED cpio archive: Xen then hands the whole file to Linux untouched, and Linux
# reads the gzip members that follow, as it does for an early-microcode initrd.
H=$(mktemp -d)
mkdir "$H/.qcwg"
(cd "$H" && echo .qcwg | cpio -o -H newc -R 0:0 --quiet) > ov-hdr.cpio ||
	{ echo "build: cpio failed while making the header archive"; rm -rf "$H" ov-hdr.cpio; exit 1; }
rm -rf "$H"
cat ov-hdr.cpio "$ROOTFS" ov2.gz > "$OUT"
rm -f ov-hdr.cpio
[ "$(head -c 2 "$OUT" | od -An -tx1 | tr -d ' \n')" != 1f8b ] || { echo "build: $OUT starts with gzip magic - Xen would drop the overlay"; exit 1; }
ls -l "$ROOTFS" ov2.gz "$OUT"
echo "build: done -> $OUT (kernel $KV, Tor $(cat "$HERE/torb/VERSION" 2>/dev/null))"
