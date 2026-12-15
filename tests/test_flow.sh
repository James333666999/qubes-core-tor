#!/bin/sh
# Flow tests: qtor (real nft ruleset, stub Tor), mktor.sh, fetch-tor.sh, build.sh.
# Run inside a network namespace:   unshare -n sh tests/test_flow.sh
HERE=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
n_ok=0; n_bad=0
ok() { echo "ok   $1"; n_ok=$((n_ok + 1)); }
bad() { echo "FAIL $1${2:+   <- $2}"; n_bad=$((n_bad + 1)); }
check() { # name command...
	name=$1; shift
	if "$@" > "$T/last.out" 2>&1; then ok "$name"; else bad "$name" "$(tail -n 3 "$T/last.out" | tr '\n' '|')"; fi
}
cleanup() {
	[ -f "$T/tor/supervisor.pid" ] && kill "$(cat "$T/tor/supervisor.pid")" 2>/dev/null
	[ -f "$T/tor/tor.pid" ] && kill "$(cat "$T/tor/tor.pid")" 2>/dev/null
	rm -rf "$T"
}
trap cleanup EXIT

mkdir -p "$T/bin" "$T/state" "$T/home/tor"
echo 10.137.0.81 > "$T/state/qvgw"

# stub Tor: records its arguments, "bootstraps" after a second, then idles
cat > "$T/bin/tor" <<'S'
#!/bin/sh
echo $$ > "$QTOR_TORDIR/tor.pid"
echo "$@" > "$QTOR_TORDIR/args"
sleep 1
echo "Nov 30 03:00:00.000 [notice] Bootstrapped 100% (done): Done" >> "$QTOR_TORDIR/notice.log"
exec sleep 300
S
chmod 755 "$T/bin/tor"
: > "$T/passwd"; : > "$T/group"

export QTOR_PATH="$T/bin:/usr/sbin:/usr/bin:/sbin:/bin" QTOR_STATE="$T/state" QTOR_ROOT="$T/qtor" \
	QTOR_TORDIR="$T/tor" QTOR_PASSWD="$T/passwd" QTOR_GROUP="$T/group" QTOR_RESTART_DELAY=1 \
	QTOR_BOOT_WAIT=20 QTOR_GEOIP=/nonexistent QTOR_GEOIP6=/nonexistent QTOR_CHECK="$HERE/torrc-check.awk"
Q="sh $HERE/qtor"

echo "== qtor"
check "boot refuses to start Tor without the firewall" sh -c "! $Q boot"
check "ruleset fails without a gateway address" sh -c "mv $T/state/qvgw $T/qvgw.keep; ! $Q ruleset; mv $T/qvgw.keep $T/state/qvgw"
check "closed loads the firewall" $Q closed
check "firewall table exists, policies drop" sh -c "nft list ruleset | grep -c 'policy drop' | grep -qx 3"
check "no qtable file: qvif-up/down use the fixed table inet qtor" sh -c "[ ! -e $T/state/qtable ]"
check "the ruleset file is private (mode 600)" sh -c "[ \"\$(stat -c %a $T/state/qtor.nft)\" = 600 ]"
check "the ruleset takes only vif traffic from allowed pairs, also for established flows" sh -c "$Q ruleset | grep -q 'iifname != \"vif\\*\" ct state established,related accept' && $Q ruleset | grep -q 'iifname . ip saddr @allowed ct state established,related accept'"
check "closed twice is harmless" sh -c "$Q closed | grep -q 'already loaded'"

# a config volume made by mktor.sh
mkdir -p "$T/home/tor"
printf 'ExcludeExitNodes {ru}\r\nStrictNodes 0\r\n' > "$T/home/tor/torrc.local"
check "mktor.sh packs torrc.local" sh "$HERE/mktor.sh" -f "$T/home/tor/torrc.local" -o "$T/tor.tar" -q sys-tor
check "mktor.sh prints import then resize to 16 MiB" sh -c "sh $HERE/mktor.sh -f $T/home/tor/torrc.local -o $T/tor2.tar > $T/mktor.out; grep -q 'qvm-volume import sys-tor:private ~/tor.tar' $T/mktor.out && grep -q 'qvm-volume resize sys-tor:private 16777216' $T/mktor.out && ! grep -q -e '--size' -e '--no-resize' $T/mktor.out"
printf 'User root\n' > "$T/home/bad"
check "mktor.sh refuses a User line" sh -c "! sh $HERE/mktor.sh -f $T/home/bad -o $T/bad.tar"
n=0
while IFS= read -r line; do
	n=$((n + 1))
	printf '%s\n' "$line" > "$T/home/bad$n"
	check "mktor.sh refuses: $line" sh -c "rm -f $T/bad.tar; ! sh $HERE/mktor.sh -f '$T/home/bad$n' -o $T/bad.tar > $T/bad.out 2>&1 && [ ! -e $T/bad.tar ] && grep -q 'would refuse' $T/bad.out" < /dev/null
done <<'L'
SocksPort 0.0.0.0:9050
TransPort 9040
DNSPort 53
ControlPort 9051
DataDirectory /
PidFile /etc/x
Log notice file /etc/passwd
%include /etc/anything
HiddenServiceDir /x
ClientTransportPlugin obfs4 exec /bin/sh -c id
Bridge obfs4 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=a iat-mode=0
Bridge [2001:db8::1]:443
ExitNodes {de} # trailing comment
ExitNodes "{de}"
UseBridges 2
usER root
L
printf '# comment \\\nUser root\n' > "$T/home/badcont"
check "mktor.sh refuses a backslash-continued comment" sh -c "! sh $HERE/mktor.sh -f $T/home/badcont -o $T/bad.tar"
head -c 70000 /dev/zero | tr '\0' '#' > "$T/home/big"
check "mktor.sh refuses a file over 64 KiB" sh -c "! sh $HERE/mktor.sh -f $T/home/big -o $T/bad.tar"
check "mktor.sh refuses a qube name with shell syntax" sh -c "! sh $HERE/mktor.sh -f $T/home/tor/torrc.local -o $T/bad.tar -q 'sys-tor; id'"
check "mktor.sh refuses an empty qube name" sh -c "! sh $HERE/mktor.sh -f $T/home/tor/torrc.local -o $T/bad.tar -q ''"
check "mktor.sh refuses an output path with a quote" sh -c "! sh $HERE/mktor.sh -f $T/home/tor/torrc.local -o \"$T/it's.tar\""
check "mktor.sh output is mode 600 even under umask 022" sh -c "(umask 022; sh $HERE/mktor.sh -f $T/home/tor/torrc.local -o $T/m600.tar > /dev/null) && [ \"\$(stat -c %a $T/m600.tar)\" = 600 ]"
check "mktor.sh packs exactly tor/ and tor/torrc.local, owner 0/0" sh -c "tar tvf $T/m600.tar | awk '{print \$2, \$6}' | sort | tr '\n' ' ' | grep -qx '0/0 tor/ 0/0 tor/torrc.local '"
export QTOR_DEV="$T/tor.tar"

$Q boot > "$T/boot.out" 2>&1
check "boot succeeds and reports Tor up" sh -c "grep -q 'tor is up' $T/boot.out"
check "Tor's directory is searchable and its data dir owned by uid 9001" sh -c "[ \"\$(stat -c %u $T/tor/data)\" = 9001 ] && [ \"\$(stat -c %a $T/tor/data)\" = 700 ] && [ \"\$(stat -c %a $T/tor)\" = 755 ]"
check "the tor user was created (uid 9001)" grep -q '^tor:x:9001:9001' "$T/passwd"
check "tor was started with our torrc" sh -c "grep -q -- '-f $T/tor/torrc --defaults-torrc /dev/null' $T/tor/args"
check "torrc: TransPort on the qube's address" grep -qx 'TransPort 10.137.0.81:9040 IsolateClientAddr' "$T/tor/torrc"
check "torrc: DNSPort 5353" grep -qx 'DNSPort 10.137.0.81:5353 IsolateClientAddr' "$T/tor/torrc"
check "torrc: SOCKS ports" sh -c "grep -q '^SocksPort 10.137.0.81:9050 ' $T/tor/torrc && grep -q '^SocksPort 10.137.0.81:9049 ' $T/tor/torrc"
check "torrc: runs as the tor user" grep -qx 'User tor' "$T/tor/torrc"
check "torrc: user lines appended, CRs removed" sh -c "grep -qx 'ExcludeExitNodes {ru}' $T/tor/torrc && ! grep -q \"$(printf '\r')\" $T/tor/torrc"
check "torrc: no listener on any other address" sh -c "! grep -E '^(SocksPort|TransPort|DNSPort) (0\\.0\\.0\\.0|127\\.)' $T/tor/torrc"
check "status: running and bootstrapped" sh -c "$Q status | grep -q 'running.*Bootstrapped 100%'"
check "status: firewall loaded" sh -c "$Q status | grep -q 'firewall: loaded'"
check "log shows the bootstrap" sh -c "$Q log 5 | grep -q 'Bootstrapped 100%'"

old=$(cat "$T/tor/tor.pid")
$Q restart > /dev/null 2>&1
i=0; new=$old
while [ "$i" -lt 15 ] && { [ "$new" = "$old" ] || ! kill -0 "$new" 2>/dev/null; }; do sleep 1; i=$((i + 1)); new=$(cat "$T/tor/tor.pid" 2>/dev/null); done
check "restart: the supervisor starts Tor again (new pid)" sh -c "[ '$new' != '$old' ] && kill -0 '$new'"
check "restart: the firewall never went away" sh -c "$Q status | grep -q 'firewall: loaded'"
kill "$(cat "$T/tor/supervisor.pid")" 2>/dev/null; kill "$(cat "$T/tor/tor.pid")" 2>/dev/null; sleep 1

# no config volume at all: defaults only
rm -f "$T/tor/args"
QTOR_DEV=/nonexistent $Q boot > "$T/boot2.out" 2>&1
check "no volume: boots with defaults" sh -c "grep -q 'defaults only' $T/boot2.out && ! grep -q ExcludeExitNodes $T/tor/torrc"
check "boot twice does not duplicate the tor user" sh -c "[ \$(grep -c '^tor:' $T/passwd) -eq 1 ]"
kill "$(cat "$T/tor/supervisor.pid")" 2>/dev/null; kill "$(cat "$T/tor/tor.pid")" 2>/dev/null

echo "== config volume: what is refused, what is ignored"
# A config that is not acceptable must stop Tor from starting. Never fall back to defaults:
# the defaults (a direct Tor connection) may be exactly what the config was there to avoid.
refuse() { # name kind
	python3 -I "$HERE/tests/mkcfg.py" "$2" "$T/v-$2.tar" || { bad "$1" "mkcfg failed"; return; }
	d=$T/tor_$2
	QTOR_DEV="$T/v-$2.tar" QTOR_TORDIR=$d QTOR_ROOT=$T/qtor_$2 $Q boot > "$T/r-$2.out" 2>&1; rc=$?
	if [ $rc -ne 0 ] && grep -q 'REFUSING' "$T/r-$2.out" && grep -q 'Tor is NOT started' "$T/r-$2.out" &&
		[ ! -e "$d/torrc" ] && [ ! -e "$d/supervisor.pid" ] && [ ! -e "$d/args" ] && [ ! -e "$T/qtor_$2/tor" ]; then
		ok "$1"
	else
		bad "$1" "rc=$rc $(tail -n 3 "$T/r-$2.out" | tr '\n' '|')"
	fi
}
defaults() { # name kind: not our archive -> boots with defaults, ignoring it
	python3 -I "$HERE/tests/mkcfg.py" "$2" "$T/v-$2.tar" || { bad "$1" "mkcfg failed"; return; }
	d=$T/tor_$2
	QTOR_DEV="$T/v-$2.tar" QTOR_TORDIR=$d QTOR_ROOT=$T/qtor_$2 $Q boot > "$T/r-$2.out" 2>&1; rc=$?
	if [ $rc -eq 0 ] && grep -q 'defaults only' "$T/r-$2.out" && [ -s "$d/torrc" ] && ! grep -q 'ExcludeExitNodes' "$d/torrc"; then
		ok "$1"
	else
		bad "$1" "rc=$rc $(tail -n 3 "$T/r-$2.out" | tr '\n' '|')"
	fi
	[ -f "$d/supervisor.pid" ] && kill "$(cat "$d/supervisor.pid")" 2>/dev/null
	[ -f "$d/tor.pid" ] && kill "$(cat "$d/tor.pid")" 2>/dev/null
}
refuse "a User line smuggled into a well-shaped archive is refused" user-root
refuse "a ControlPort line is refused" control
refuse "a ClientTransportPlugin exec line is refused" plugin
refuse "a %include line is refused" include
refuse "a backslash-continued comment hiding a User line is refused" continued
refuse "a symlink as torrc.local is refused" symlink
refuse "a hard link as torrc.local is refused" hardlink
refuse "an absolute member name is refused" abs
refuse "a ../ member name is refused" traversal
refuse "an extra file under tor/ is refused" extra
refuse "an extra top-level file next to tor/ is refused" extra-top
refuse "a torrc.local over 64 KiB is refused" big
refuse "a FIFO as torrc.local is refused" fifo
refuse "a device node as torrc.local is refused" device
refuse "an archive with the same member repeated 20 times is refused" many
refuse "a member whose name contains a space is refused" spacename
defaults "another gateway's archive (wg/...) is ignored: defaults" wg
defaults "random bytes on the volume: defaults" garbage
defaults "a zero-filled volume: defaults" zeros
python3 -I "$HERE/tests/mkcfg.py" good "$T/v-good.tar"
d=$T/tor_nochk
QTOR_CHECK=/nonexistent QTOR_DEV="$T/v-good.tar" QTOR_TORDIR=$d QTOR_ROOT=$T/qtor_nochk $Q boot > "$T/r-nochk.out" 2>&1; rc=$?
check "no checker file: a config is refused, not trusted" sh -c "[ $rc -ne 0 ] && grep -q 'checker.*missing' $T/r-nochk.out && [ ! -e $d/torrc ]"
python3 -I "$HERE/tests/mkcfg.py" trailing "$T/v-trailing.tar"
d=$T/tor_trail
QTOR_DEV="$T/v-trailing.tar" QTOR_TORDIR=$d QTOR_ROOT=$T/qtor_trail $Q boot > "$T/r-trail.out" 2>&1; rc=$?
check "a good archive padded with zeros to 16 MiB (a resized volume) is accepted" sh -c "[ $rc -eq 0 ] && grep -q 'extra config loaded' $T/r-trail.out && grep -qx 'ExcludeExitNodes {ru}' $d/torrc"
[ -f "$d/supervisor.pid" ] && kill "$(cat "$d/supervisor.pid")" 2>/dev/null
[ -f "$d/tor.pid" ] && kill "$(cat "$d/tor.pid")" 2>/dev/null
check "after all those refusals the firewall is still loaded" sh -c "$Q status | grep -q 'firewall: loaded'"
check "qtor log refuses a non-numeric count" sh -c "! $Q log '5; id' 2>/dev/null"

echo "== fetch-tor.sh"
mk_fake() { printf '#include <stdio.h>\nint main(void){puts("Tor version %s.");return 0;}\n' "$1" | gcc -x c -o "$T/fbin/tor" -; }
mkdir -p "$T/fbin" "$T/fetch"
cp "$HERE/fetch-tor.sh" "$T/fetch/"
mk_fake 0.4.9.15
check "accepts Tor 0.4.9.15 and bundles it" sh -c "PATH=$T/fbin:\$PATH sh $T/fetch/fetch-tor.sh"
check "bundle has tor, loader, libc, VERSION" sh -c "[ -x $T/fetch/torb/bin/tor ] && [ -x $T/fetch/torb/ld.so ] && ls $T/fetch/torb/lib | grep -q '^libc.so' && [ \"\$(cat $T/fetch/torb/VERSION)\" = 0.4.9.15 ]"
check "bundled tor runs with its own libc" sh -c "$T/fetch/torb/ld.so --inhibit-cache --library-path $T/fetch/torb/lib $T/fetch/torb/bin/tor --version | grep -q 'Tor version 0.4.9.15'"
mk_fake 0.4.8.22
check "refuses end-of-life Tor 0.4.8.22" sh -c "out=\$(PATH=$T/fbin:\$PATH sh $T/fetch/fetch-tor.sh 2>&1); rc=\$?; [ \$rc -ne 0 ] && echo \"\$out\" | grep -q end-of-life"
mk_fake 0.4.10.1
check "0.4.10 sorts after 0.4.9 (accepted)" sh -c "PATH=$T/fbin:\$PATH sh $T/fetch/fetch-tor.sh"

echo "== build.sh"
B=$T/b; mkdir -p "$B/ml/6.1.0-1.qubes.fc41/kernel/drivers/block" "$B/rf/sbin" "$B/torb/bin" "$B/nftb/bin"
cp "$HERE"/qtor "$HERE"/qvif-up "$HERE"/qvif-down "$HERE"/qinit.sh "$HERE"/inittab "$HERE"/nft-wrapper "$HERE"/tor-wrapper "$HERE"/torrc-check.awk "$HERE"/build.sh "$B/"
echo x > "$B/qvif"; echo x > "$B/torb/ld.so"; echo x > "$B/torb/bin/tor"; echo 0.4.9.15 > "$B/torb/VERSION"
echo x > "$B/nftb/ld.so"; echo x > "$B/nftb/bin/nft"
echo x > "$B/ml/6.1.0-1.qubes.fc41/kernel/drivers/block/xen-blkfront.ko"
echo x > "$B/rf/sbin/init"
mkdir -p "$T/cpiobin"
printf '#!/bin/sh\nexec python3 -I %s/tests/fakecpio.py "$@"\n' "$HERE" > "$T/cpiobin/cpio"; chmod 755 "$T/cpiobin/cpio"
CPIOPATH=$PATH; command -v cpio > /dev/null || CPIOPATH=$T/cpiobin:$PATH   # no cpio here: use the stand-in
mkdir -p "$B/rf/etc"; echo "stock tiny core inittab" > "$B/rf/etc/inittab"
(cd "$B/rf" && find . | PATH=$CPIOPATH cpio -o -H newc --quiet | gzip) > "$B/rootfs64.gz"
RSHA=$(sha256sum "$B/rootfs64.gz" | cut -d' ' -f1)
mkdir -p "$T/nocpio"; for t in sh cat ls find gzip zcat grep sed mktemp cp mkdir chmod rm dirname uname sort tail cmp; do ln -sf "$(command -v $t)" "$T/nocpio/$t"; done
check "build.sh says so when cpio is missing" sh -c "out=\$(cd $B && PATH=$T/nocpio MODROOT=$B/ml sh build.sh $B/rootfs64.gz 2>&1); rc=\$?; [ \$rc -ne 0 ] && echo \"\$out\" | grep -q 'cpio'"
check "build.sh refuses a rootfs64.gz that is not the pinned release" sh -c "cd $B && out=\$(PATH=$CPIOPATH MODROOT=$B/ml sh build.sh $B/rootfs64.gz 2>&1); rc=\$?; [ \$rc -ne 0 ] && echo \"\$out\" | grep -q 'SHA-256 mismatch' && echo \"\$out\" | grep -q 4eff7d1c521a77f00da07c56dd80d2c9ca4d667bf0919bcb7f05f86bf663a6ae && [ ! -e ov2.gz ] && [ ! -e initramfs.gz ]"
check "build.sh rejects a malformed ROOTFS_SHA256" sh -c "cd $B && ! ROOTFS_SHA256=nothex PATH=$CPIOPATH MODROOT=$B/ml sh build.sh $B/rootfs64.gz > bad.out 2>&1 && grep -q 'invalid ROOTFS_SHA256' bad.out"
check "build.sh assembles the image once the hash is given" sh -c "cd $B && ROOTFS_SHA256=$RSHA PATH=$CPIOPATH MODROOT=$B/ml sh build.sh $B/rootfs64.gz | grep -q 'build: done.*6.1.0-1.qubes.fc41.*Tor 0.4.9.15'"
check "build.sh accepts the hash in upper case too" sh -c "cd $B && rm -f ov2.gz initramfs.gz && ROOTFS_SHA256=\$(echo $RSHA | tr a-f A-F) PATH=$CPIOPATH MODROOT=$B/ml sh build.sh $B/rootfs64.gz | grep -q 'build: done'"
check "overlay contains every piece" sh -c "cd $B && python3 -I $HERE/tests/newc.py ov2.gz > list.txt; for f in usr/local/sbin/qtor usr/local/sbin/tor usr/local/sbin/nft usr/local/sbin/qvif usr/local/sbin/qvif-up usr/local/sbin/qvif-down usr/local/lib/qtor/torrc-check.awk etc/qinit.sh etc/inittab etc/qkernel opt/torb/bin/tor opt/torb/ld.so opt/nftb/bin/nft lib/modules/6.1.0-1.qubes.fc41/kernel/drivers/block/xen-blkfront.ko; do grep -qx \"\$f\" list.txt || { echo missing \$f; exit 1; }; done"
check "image root directory is mode 755 (Tor runs as a normal user)" sh -c "cd $B && python3 -I $HERE/tests/newc.py -m ov2.gz | grep -qx '. 40755'"
check "initramfs does not start with gzip magic (Xen would drop the overlay)" sh -c "cd $B && [ \"\$(head -c 2 initramfs.gz | od -An -tx1 | tr -d ' ')\" != 1f8b ]"
check "initramfs = header archive + rootfs + overlay, kernel-style unpack works" sh -c "cd $B && python3 -I $HERE/tests/unpack.py initramfs.gz > unpacked.txt && grep -qx etc/inittab unpacked.txt && grep -qx etc/qkernel unpacked.txt && grep -qx opt/torb/bin/tor unpacked.txt && grep -qx usr/local/sbin/qtor unpacked.txt"
check "the same image as the old two-member layout is refused by the model (control)" sh -c "cd $B && cat rootfs64.gz ov2.gz > old.gz && ! python3 -I $HERE/tests/unpack.py old.gz"
check "build.sh stops when Tor was not fetched" sh -c "cd $B && rm -rf torb && ! ROOTFS_SHA256=$RSHA PATH=$CPIOPATH MODROOT=$B/ml sh build.sh $B/rootfs64.gz > nofetch.out 2>&1 && grep -q 'torb/ld.so missing' nofetch.out"
check "build.sh stops when torrc-check.awk is missing" sh -c "cd $B && mkdir -p torb/bin && echo x > torb/ld.so && echo x > torb/bin/tor && mv torrc-check.awk x.keep && ! ROOTFS_SHA256=$RSHA PATH=$CPIOPATH MODROOT=$B/ml sh build.sh $B/rootfs64.gz > nochk.out 2>&1 && grep -q 'torrc-check.awk missing' nochk.out; mv x.keep torrc-check.awk"
mkdir -p "$B/rf3"; echo "not tiny core" > "$B/rf3/readme"
(cd "$B/rf3" && find . | PATH=$CPIOPATH cpio -o -H newc --quiet | gzip) > "$B/notcore.gz"
check "build.sh refuses an archive without sbin/init (even with a matching hash)" sh -c "cd $B && ! ROOTFS_SHA256=\$(sha256sum notcore.gz | cut -d' ' -f1) PATH=$CPIOPATH MODROOT=$B/ml sh build.sh $B/notcore.gz > noinit.out 2>&1 && grep -q 'not a valid Tiny Core' noinit.out"

echo "$n_ok passed, $n_bad failed"
[ "$n_bad" -eq 0 ]
