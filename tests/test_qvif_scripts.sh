#!/bin/sh
# qvif-up / qvif-down: input validation, order of operations, locking.
# Real nft (the shipped ruleset, loaded by qtor), stub ifconfig/route that log their calls.
# Run inside a network namespace:   unshare -n sh tests/test_qvif_scripts.sh
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
n_ok=0; n_bad=0
ok() { echo "ok   $1"; n_ok=$((n_ok + 1)); }
bad() { echo "FAIL $1${2:+   <- $2}"; n_bad=$((n_bad + 1)); }
check() { # name command...
	name=$1; shift
	if "$@" > "$T/last.out" 2>&1 < /dev/null; then ok "$name"; else bad "$name" "$(tail -n 3 "$T/last.out" | tr '\n' '|')"; fi
}
trap 'rm -rf "$T"' EXIT

REALNFT=$(command -v nft)
mkdir -p "$T/bin" "$T/state" "$T/sysnet/vif7.0" "$T/sysnet/vif8.0"
: > "$T/calls"; : > "$T/routes"
cat > "$T/bin/ifconfig" <<S
#!/bin/sh
echo "ifconfig \$*" >> $T/calls
S
cat > "$T/bin/route" <<S
#!/bin/sh
if [ "\$1" = -n ]; then cat $T/routes; exit 0; fi
echo "route \$*" >> $T/calls
S
cat > "$T/bin/nft" <<S
#!/bin/sh
echo "nft \$*" >> $T/calls
exec $REALNFT "\$@"
S
chmod 755 "$T/bin/ifconfig" "$T/bin/route" "$T/bin/nft"
export QTOR_PATH="$T/bin:/usr/bin:/bin:/usr/sbin:/sbin" QTOR_STATE="$T/state" QTOR_SYSNET="$T/sysnet"
echo 10.137.0.81 > "$T/state/qvgw"
UP="sh $HERE/qvif-up"
DOWN="sh $HERE/qvif-down"
elems() { "$REALNFT" list set inet qtor allowed 2> /dev/null | tr -d '\n\t'; }
reset() { : > "$T/calls"; }
nth() { grep -n -- "$1" "$T/calls" | head -n 1 | cut -d: -f1; }

echo "== qvif-up / qvif-down"
check "up: refuses while the firewall is not loaded, interface untouched" sh -c "! $UP vif7.0 10.137.0.20 2> $T/err && grep -q 'not loaded' $T/err && ! grep -q '^ifconfig' $T/calls"
sh "$HERE/qtor" closed > /dev/null 2>&1
check "(the firewall is loaded now)" "$REALNFT" list table inet qtor

reset
check "up: succeeds for a valid vif and client" $UP vif7.0 10.137.0.20
check "up: the vif gets the qube's address as /32" grep -qx 'ifconfig vif7.0 10.137.0.81 netmask 255.255.255.255 up' "$T/calls"
check "up: host route to the client on that vif" grep -qx 'route add -host 10.137.0.20 dev vif7.0' "$T/calls"
check "up: (vif . client) is in the allow-set" sh -c "$REALNFT list set inet qtor allowed | tr -d '\n\t' | grep -q '\"vif7.0\" . 10.137.0.20'"
a=$(nth '^ifconfig vif7.0'); r=$(nth '^route add'); n=$(nth '^nft add element')
check "up: order is interface, route, allow-set" sh -c "[ -n '$a' ] && [ '$a' -lt '$r' ] && [ '$r' -lt '$n' ]"

reset
printf 'Destination Gateway Genmask Flags Metric Ref Use Iface\n10.137.0.20 0.0.0.0 255.255.255.255 UH 0 0 0 vif7.0\n' > "$T/routes"
check "up again: an existing host route is not added twice" sh -c "$UP vif7.0 10.137.0.20 && ! grep -q '^route add' $T/calls"
: > "$T/routes"

reset
check "up: two clients" $UP vif8.0 10.137.0.30 10.137.0.31
check "up: both in the allow-set" sh -c "$REALNFT list set inet qtor allowed | tr -d '\n\t' | grep -q '\"vif8.0\" . 10.137.0.30' && $REALNFT list set inet qtor allowed | tr -d '\n\t' | grep -q '\"vif8.0\" . 10.137.0.31'"

# validation happens before anything is touched
for v in 'vif7.0;id' 'eth0' 'lo' '../vif7.0' 'vif7' 'vif7.0.1' 'vif.0' 'VIF7.0' '' 'vif7.0 x'; do
	reset
	check "up: bad vif name '$v' is refused, nothing touched" sh -c "! $UP '$v' 10.137.0.20 2> /dev/null && [ ! -s $T/calls ]"
	reset
	check "down: bad vif name '$v' is refused, nothing touched" sh -c "! $DOWN '$v' 10.137.0.20 2> /dev/null && [ ! -s $T/calls ]"
done
before=$(elems)
for a in '10.137.0.1;id' '300.1.1.1' '01.2.3.4' '10.0.0.1/32' '1.2.3' '1.2.3.4.5' '0x7f.1.1.1' '$(id)' '-1.2.3.4' '10.137.0.5 junk'; do
	reset
	check "up: bad client '$a' is refused before the vif is touched" sh -c "! $UP vif7.0 10.137.0.40 '$a' 2> /dev/null && [ ! -s $T/calls ]"
done
if [ "$before" = "$(elems)" ]; then ok "up: nothing was added to the allow-set by those"; else bad "up: nothing was added to the allow-set by those" "set changed"; fi

mv "$T/state/qvgw" "$T/qvgw.keep"
reset
check "up: no gateway address -> refused, nothing touched" sh -c "! $UP vif7.0 10.137.0.20 2> /dev/null && [ ! -s $T/calls ]"
echo '10.137.0.81; id' > "$T/state/qvgw"
check "up: a malformed gateway address -> refused" sh -c "! $UP vif7.0 10.137.0.20 2> /dev/null && [ ! -s $T/calls ]"
mv "$T/qvgw.keep" "$T/state/qvgw"

[ -n "$QTOR_TEST_FAST" ] || check "up: a vif that never appears -> refused" sh -c "rm -rf $T/sysnet/vif9.0; ! timeout 40 $UP vif9.0 10.137.0.50 2> $T/err && grep -q 'never appeared' $T/err"

reset
check "down: succeeds" $DOWN vif7.0 10.137.0.20
r=$(nth '^route del'); e=$(nth '^nft delete element'); i=$(nth '^ifconfig vif7.0 down')
check "down: order is route, allow-set, interface" sh -c "[ -n '$r' ] && [ '$r' -lt '$e' ] && [ '$e' -lt '$i' ]"
check "down: the pair is gone from the allow-set" sh -c "! $REALNFT list set inet qtor allowed | tr -d '\n\t' | grep -q '\"vif7.0\" . 10.137.0.20'"
check "down: the other vif is untouched" sh -c "$REALNFT list set inet qtor allowed | tr -d '\n\t' | grep -q '\"vif8.0\" . 10.137.0.30'"
reset
check "down: a bad client address is skipped, the interface still goes down" sh -c "$DOWN vif8.0 '1.2.3.4;id' 10.137.0.30 && ! grep -q 'id' $T/calls && grep -q '^ifconfig vif8.0 down' $T/calls && grep -q '^route del -host 10.137.0.30' $T/calls"
check "down twice is harmless" $DOWN vif8.0 10.137.0.30

if command -v flock > /dev/null 2>&1; then
	reset
	flock "$T/state/qtor.lock" sleep 3 &
	holder=$!
	sleep 0.5
	timeout 1 sh "$HERE/qvif-up" vif7.0 10.137.0.20 > /dev/null 2>&1; rc=$?
	check "up waits for the lock held by someone else (and does nothing meanwhile)" sh -c "[ $rc -eq 124 ] && ! grep -q '^nft add element' $T/calls"
	wait "$holder" 2> /dev/null
	check "up goes through once the lock is free" $UP vif7.0 10.137.0.20
	reset
	flock "$T/state/qtor.lock" sleep 3 &
	holder=$!
	sleep 0.5
	timeout 1 sh "$HERE/qvif-down" vif7.0 10.137.0.20 > /dev/null 2>&1; rc=$?
	check "down waits for the lock too" sh -c "[ $rc -eq 124 ] && ! grep -q '^route del' $T/calls"
	wait "$holder" 2> /dev/null
else
	echo "skip: no flock here, lock tests not run"
fi

echo "$n_ok passed, $n_bad failed"
[ "$n_bad" -eq 0 ]
