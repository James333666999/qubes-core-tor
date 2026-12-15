#!/bin/sh
# qinit.sh: order of events and input validation, with the real qtor/nft and stub
# mount/ifconfig/route/modprobe. qinit.sh is run from a copy in which only a few
# absolute paths (/proc/sys, /proc/cmdline, /run/q*, /sys/class/net, /etc/qkernel)
# and the PATH line are redirected into a scratch directory; the test first proves
# that nothing else differs from the shipped file.
# Run inside a network namespace:   unshare -n sh tests/test_qinit.sh
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
n_ok=0; n_bad=0
ok() { echo "ok   $1"; n_ok=$((n_ok + 1)); }
bad() { echo "FAIL $1${2:+   <- $2}"; n_bad=$((n_bad + 1)); }
check() { # name command...
	name=$1; shift
	if "$@" > "$T/last.out" 2>&1 < /dev/null; then ok "$name"; else bad "$name" "$(tail -n 3 "$T/last.out" | tr '\n' '|')"; fi
}
trap 'nft delete table inet qtor 2>/dev/null; rm -rf "$T"' EXIT

# --- the redirected copy, and proof that it is the shipped file apart from those paths
sed -e 's#^export PATH=.*#export PATH="@FAKE@/bin:$PATH"#' \
	-e 's#/proc/sys/#@FAKE@/proc/sys/#g' \
	-e 's#/proc/cmdline#@FAKE@/proc/cmdline#g' \
	-e 's#/run/q#@FAKE@/run/q#g' \
	-e 's#/sys/class/net/#@FAKE@/sys/class/net/#g' \
	-e 's#/etc/qkernel#@FAKE@/etc/qkernel#g' \
	"$HERE/qinit.sh" > "$T/qinit.tmpl"
sed -e 's#@FAKE@##g' "$T/qinit.tmpl" | grep -v '^export PATH=' > "$T/back.txt"
grep -v '^export PATH=' "$HERE/qinit.sh" > "$T/orig.txt"
check "the test copy of qinit.sh differs from the shipped file only in redirected paths" cmp "$T/orig.txt" "$T/back.txt"
check "... and those paths are really redirected" sh -c "grep -c '@FAKE@' $T/qinit.tmpl | grep -qv '^[0-3]\$'"

# scenario NAME "CMDLINE" [flags]: runs qinit in $T/NAME; leaves log in $T/NAME/log
scenario() {
	S=$T/$1
	rm -rf "$S"
	mkdir -p "$S/bin" "$S/run" "$S/etc" "$S/proc/sys/net/ipv4/conf/all" "$S/proc/sys/net/ipv4/conf/default" \
		"$S/proc/sys/net/ipv6/conf/all" "$S/proc/sys/net/ipv6/conf/default" "$S/sys/class/net/eth0" "$S/cwd"
	: > "$S/log"
	[ -n "$DECOY" ] && touch "$S/cwd/qip=6.6.6.6" "$S/cwd/qgw=6.6.6.7"
	echo 1 > "$S/proc/sys/net/ipv4/ip_forward"
	for f in all default; do
		echo 0 > "$S/proc/sys/net/ipv6/conf/$f/disable_ipv6"
		for k in accept_redirects send_redirects accept_source_route; do echo 1 > "$S/proc/sys/net/ipv4/conf/$f/$k"; done
	done
	printf '%s\n' "$2" > "$S/proc/cmdline"
	sed "s#@FAKE@#$S#g" "$T/qinit.tmpl" > "$S/qinit.sh"
	fwstate='if nft list table inet qtor > /dev/null 2>&1; then echo "[fw loaded]"; else echo "[NO FIREWALL]"; fi'
	# stubs: log what they are asked to do
	for c in mount ln chmod insmod sleep; do
		printf '#!/bin/sh\necho "%s $*" >> %s/log\n' "$c" "$S" > "$S/bin/$c"
	done
	[ -n "$MOUNT_TMPFS_FAILS" ] && printf '#!/bin/sh\necho "mount $*" >> %s/log\ncase "$*" in *tmpfs*) exit 1 ;; esac\n' "$S" > "$S/bin/mount"
	printf '#!/bin/sh\necho 6.1.0-test\n' > "$S/bin/uname"
	cat > "$S/bin/modprobe" <<M
#!/bin/sh
echo "modprobe \$* [ip_forward=\$(cat $S/proc/sys/net/ipv4/ip_forward)]" >> $S/log
# a new network interface resets the defaults: simulate it for the backend driver
[ "\$1" = xen-netback ] && for f in all default; do echo 0 > $S/proc/sys/net/ipv6/conf/\$f/disable_ipv6; done
exit 0
M
	for c in ifconfig route; do
		printf '#!/bin/sh\necho "%s $* $(%s)" >> %s/log\n' "$c" "$fwstate" "$S" > "$S/bin/$c"
	done
	cat > "$S/bin/qtor" <<Q
#!/bin/sh
echo "qtor \$1" >> $S/log
[ "\$1" = boot ] && exit 0
exec sh $HERE/qtor "\$@"
Q
	chmod 755 "$S"/bin/*
	nft delete table inet qtor 2> /dev/null
	# qtor itself: its state dir, and the real nft/awk (but our stubs first)
	( cd "$S/cwd" && QTOR_STATE="$S/run" QTOR_PATH="$S/bin:/usr/sbin:/usr/bin:/sbin:/bin" sh "$S/qinit.sh" > "$S/out" 2>&1 )
	sleep 0.3   # the background 'qtor boot'
}
line() { grep -n -- "$2" "$T/$1/log" | head -n 1 | cut -d: -f1; }

echo "== qinit.sh"
scenario good 'console=hvc0 rdinit=/sbin/init qip=10.137.0.81 qgw=10.137.0.72'
S=$T/good
check "good: the firewall was loaded, then the uplink configured, then Tor started" sh -c "
	c=\$(grep -n '^qtor closed' $S/log | head -n 1 | cut -d: -f1); i=\$(grep -n '^ifconfig eth0' $S/log | head -n 1 | cut -d: -f1)
	b=\$(grep -n '^qtor boot' $S/log | head -n 1 | cut -d: -f1)
	[ -n \"\$c\" ] && [ -n \"\$i\" ] && [ -n \"\$b\" ] && [ \"\$c\" -lt \"\$i\" ] && [ \"\$i\" -lt \"\$b\" ]"
check "good: eth0 got its address only while the firewall was already loaded" grep -qx 'ifconfig eth0 10.137.0.81 netmask 255.255.255.255 up \[fw loaded\]' "$S/log"
check "good: host route to the gateway, default route" sh -c "grep -q '^route add -host 10.137.0.72 dev eth0' $S/log && grep -q '^route add default gw 10.137.0.72 dev eth0' $S/log"
check "good: /run/qvgw is the qube's address, /run/qgw the gateway" sh -c "[ \"\$(cat $S/run/qvgw)\" = 10.137.0.81 ] && [ \"\$(cat $S/run/qgw)\" = 10.137.0.72 ]"
check "good: the firewall table is loaded" nft list table inet qtor
check "good: /run is a private tmpfs, mode 0755" grep -q '^mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run' "$S/log"
check "good: / and /run stay searchable for Tor's user" sh -c "grep -qx 'chmod 755 /' $S/log"
check "good: forwarding is off" sh -c "[ \"\$(cat $S/proc/sys/net/ipv4/ip_forward)\" = 0 ]"
check "good: IPv6 off, redirects and source routing off" sh -c "
	for f in all default; do [ \"\$(cat $S/proc/sys/net/ipv6/conf/\$f/disable_ipv6)\" = 1 ] || exit 1
	for k in accept_redirects send_redirects accept_source_route; do [ \"\$(cat $S/proc/sys/net/ipv4/conf/\$f/\$k)\" = 0 ] || exit 1; done; done"
check "good: forwarding was already off when the network drivers were loaded" grep -q '^modprobe xen-netfront \[ip_forward=0\]' "$S/log"
check "good: ... and the sysctls are set again after the drivers (the netback reset is undone)" sh -c "[ \"\$(cat $S/proc/sys/net/ipv6/conf/default/disable_ipv6)\" = 1 ]"

MOUNT_TMPFS_FAILS=1 scenario notmpfs 'qip=10.137.0.81 qgw=10.137.0.72'
check "no tmpfs: falls back to chmod 755 /run" grep -qx 'chmod 755 /run' "$T/notmpfs/log"
MOUNT_TMPFS_FAILS=

# bad values: ignored, and then the firewall cannot be built -> nothing comes up
for bad_ip in '10.137.0.81;id' '300.1.1.1' '01.2.3.4' '10.137.0.81/32' '1.2.3' "'*'" '$(id)' ''; do
	name=badqip
	scenario $name "console=hvc0 qip=$bad_ip qgw=10.137.0.72"
	S=$T/$name
	[ -z "$bad_ip" ] || check "qip='$bad_ip' is reported as invalid" grep -q "invalid qip=" "$S/out"
	check "qip='$bad_ip': firewall not loaded, uplink and Tor stay off" sh -c "! grep -q '^ifconfig' $S/log && ! grep -q '^route' $S/log && ! grep -q '^qtor boot' $S/log && [ ! -e $S/run/qvgw ] && ! nft list table inet qtor > /dev/null 2>&1 && grep -q 'uplink and Tor stay OFF' $S/out"
done
for bad_gw in '10.137.0.72;id' '999.1.1.1' '10.137.0.72/32' ''; do
	scenario badgw "console=hvc0 qip=10.137.0.81 qgw=$bad_gw"
	S=$T/badgw
	check "qgw='$bad_gw': firewall loaded, but no uplink and no default route" sh -c "! grep -q '^ifconfig' $S/log && ! grep -q '^route' $S/log && [ ! -e $S/run/qgw ] && nft list table inet qtor > /dev/null 2>&1 && grep -q 'uplink NOT configured' $S/out"
done
# the kernel command line is not globbed
DECOY=1 scenario glob 'qip=10.137.0.81 qgw=10.137.0.72 *'
S=$T/glob
check "a * on the kernel command line does not pull in files named qip=... from the directory" sh -c "[ \"\$(cat $S/run/qvgw)\" = 10.137.0.81 ] && grep -q '^ifconfig eth0 10.137.0.81 ' $S/log"
check "(the decoy files were there)" test -e "$S/cwd/qip=6.6.6.6"

echo "$n_ok passed, $n_bad failed"
[ "$n_bad" -eq 0 ]
