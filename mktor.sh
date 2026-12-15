#!/bin/sh
# mktor.sh - OPTIONAL: pack extra Tor settings for the Tor gateway qube.
# The gateway works without any of this. Use it for plain bridges
# (UseBridges 1 / Bridge IP:PORT ...) or ExcludeNodes and the like. Put the
# lines in ~/tor/torrc.local and run:    sh mktor.sh
#
#   sh mktor.sh [-f FILE] [-o FILE] [-q QUBE]
#       -f FILE   extra torrc lines     (default ~/tor/torrc.local)
#       -o FILE   tar to write          (default ~/tor.tar)
#       -q QUBE   the gateway's name    (default sys-tor)
# Only a short allow-list of options is accepted (see torrc-check.awk): UseBridges,
# Bridge, StrictNodes, EntryNodes, ExitNodes, ExcludeNodes, ExcludeExitNodes,
# ReachableAddresses. The gateway runs the very same check at boot and refuses
# (and does not start Tor with) a file that fails it.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
CHECK=$HERE/torrc-check.awk
SRC=$HOME/tor/torrc.local
OUT=$HOME/tor.tar
QUBE=sys-tor
while getopts f:o:q:h o; do
	case $o in
	f) SRC=$OPTARG ;;
	o) OUT=$OPTARG ;;
	q) QUBE=$OPTARG ;;
	*) sed -n '2,15p' "$0"; exit 2 ;;
	esac
done
[ -f "$CHECK" ] || { echo "mktor: $CHECK is missing"; exit 1; }
[ -f "$SRC" ] || { echo "mktor: no $SRC (put your extra torrc lines there)"; exit 1; }

# The name and the path end up inside commands we print for you to run in dom0.
printf '%s\n' "$QUBE" | awk '/^[A-Za-z][A-Za-z0-9_-]*$/ && length($0) <= 31 { ok = 1 } END { exit !ok }' ||
	{ echo "mktor: '$QUBE' is not a plausible qube name (letters, digits, - and _, at most 31)"; exit 1; }
case $OUT in
*[!A-Za-z0-9_./~+@:=,-]*) echo "mktor: the output path may only contain letters, digits and _ . / ~ + @ : = , -"; exit 1 ;;
esac

size=$(wc -c < "$SRC")
[ "$size" -le 65536 ] || { echo "mktor: $SRC is $size bytes; the limit is 65536"; exit 1; }

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir "$T/tor"
tr -d '\r' < "$SRC" > "$T/tor/torrc.local"
if ! bad=$(awk -f "$CHECK" "$T/tor/torrc.local" 2>&1); then
	echo "mktor: the gateway would refuse these lines ($SRC):"
	echo "$bad"
	echo "mktor: nothing was packed. Fix them and run again."
	exit 1
fi
chmod 700 "$T/tor"
chmod 600 "$T/tor/torrc.local"
umask 077
rm -f "$OUT"
tar --format=ustar --owner=0 --group=0 --numeric-owner -cf "$OUT" -C "$T" tor
chmod 600 "$OUT"

HOST=$(hostname)
echo
echo "Packed $(wc -l < "$SRC") line(s) into $OUT"
echo
echo "Now in dom0 (the gateway qube must be stopped for the import):"
echo "    qvm-kill $QUBE"
echo "    qvm-run -p $HOST 'cat $OUT' > ~/tor.tar"
echo "    qvm-volume import $QUBE:private ~/tor.tar"
echo "    shred -u ~/tor.tar"
echo "    qvm-volume resize $QUBE:private 16777216"
echo "    qvm-start $QUBE"
echo "(Qubes imports exactly as many bytes as the volume is long, so import first: the"
echo " volume becomes the size of the tar. The resize then grows it to 16 MiB, which only"
echo " silences Qubes' '120% full' warning; the tar stays at the start.)"
echo
echo "Bridge lines are semi-secret: shred the copies when you are done."
echo "Then here:   shred -u $OUT"
