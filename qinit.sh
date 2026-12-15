#!/bin/sh
# qinit.sh - sysinit for the "Tiny Core userland on the Qubes kernel" Tor gateway.
# Runs as the busybox init sysinit action. Kernel command line (qvm-prefs
# kernelopts) carries the settings:
#   qip=A.B.C.D   this qube's own Qubes IP         (qvm-prefs <qube> ip)
#   qgw=A.B.C.D   its uplink gateway               (qvm-prefs <qube> visible_gateway)
# Values that are not a plain dotted-quad IPv4 address are ignored (and logged);
# without a valid qip= the firewall cannot be built and Tor is not started.
export PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

log() { echo "qinit: $*"; }

isv4() {
	printf "%s\n" "$1" | awk -F. '
		NF != 4 { exit 1 }
		{
			for (i = 1; i <= 4; i++) {
				if ($i !~ /^(0|[1-9][0-9]*)$/) exit 1
				if ($i + 0 > 255) exit 1
			}
			exit 0
		}
	'
}

# The Tor gateway never forwards: client TCP is redirected into Tor locally.
harden_net_sysctls() {
	echo 0 > /proc/sys/net/ipv4/ip_forward
	for f in all default; do
		[ -w "/proc/sys/net/ipv6/conf/$f/disable_ipv6" ] && echo 1 > "/proc/sys/net/ipv6/conf/$f/disable_ipv6"
		[ -w "/proc/sys/net/ipv4/conf/$f/accept_redirects" ] && echo 0 > "/proc/sys/net/ipv4/conf/$f/accept_redirects"
		[ -w "/proc/sys/net/ipv4/conf/$f/send_redirects" ] && echo 0 > "/proc/sys/net/ipv4/conf/$f/send_redirects"
		[ -w "/proc/sys/net/ipv4/conf/$f/accept_source_route" ] && echo 0 > "/proc/sys/net/ipv4/conf/$f/accept_source_route"
	done
}

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
# devtmpfs has no stdio symlinks; some tools (nft -f -) open /dev/stdin.
ln -sf /proc/self/fd /dev/fd
ln -sf /proc/self/fd/0 /dev/stdin
ln -sf /proc/self/fd/1 /dev/stdout
ln -sf /proc/self/fd/2 /dev/stderr
mkdir -p /run /tmp
# Tor runs as an ordinary user and must be able to walk down to /run/tor.
chmod 755 /
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run 2>/dev/null || chmod 755 /run
chmod 1777 /tmp

# No forwarding, IPv6, redirects or source routing before any network driver loads.
harden_net_sysctls

KV=$(uname -r)
KB=$(cat /etc/qkernel 2>/dev/null)   # the kernel this image was built for (build.sh)
MISMATCH=
if [ -n "$KB" ] && [ "$KB" != "$KV" ]; then
	MISMATCH=1
	log "KERNEL MISMATCH: this image was built for $KB but the qube runs $KV."
	log "Copy vmlinuz and modules.img from the dom0 kernel directory of $KB into this qube's kernel directory (or rebuild with KV=$KV)."
fi

# Qubes' kernel builds xen-blkfront as a module; we need it to see modules.img.
insmod /lib/modules/${KB:-$KV}/kernel/drivers/block/xen-blkfront.ko 2>/dev/null
i=0
[ -n "$MISMATCH" ] && i=20   # no point waiting for a disk that cannot appear
while [ ! -b /dev/xvdd ] && [ $i -lt 20 ]; do sleep 1; i=$((i + 1)); done
if mount -o ro /dev/xvdd /lib/modules; then
	log "modules.img mounted ($KV)"
else
	log "FAILED to mount /dev/xvdd (modules.img)"
fi

modprobe xen-netfront || log "FAILED: modprobe xen-netfront"
modprobe xen-netback || log "FAILED: modprobe xen-netback"
# New interfaces inherit the "default" settings; set them again now the drivers are in.
harden_net_sysctls

# xenstore access for qvif: /dev/xen/xenbus normally, else xenfs.
if [ ! -e /dev/xen/xenbus ]; then
	modprobe xenfs 2>/dev/null
	mkdir -p /proc/xen 2>/dev/null
	mount -t xenfs xenfs /proc/xen 2>/dev/null
fi
[ -e /dev/xen/xenbus ] || [ -e /proc/xen/xenbus ] || log "WARNING: no xenstore device found"

set -f   # the kernel command line is untrusted text: no globbing while we split it
for a in $(cat /proc/cmdline); do
	case $a in
	qip=*) QIP=${a#qip=} ;;
	qgw=*) QGW=${a#qgw=} ;;
	esac
done
set +f

if [ -n "$QIP" ] && ! isv4 "$QIP"; then
	log "invalid qip='$QIP' ignored"
	QIP=
fi
if [ -n "$QGW" ] && ! isv4 "$QGW"; then
	log "invalid qgw='$QGW' ignored"
	QGW=
fi

# Netfilter modules (failures only matter if the ruleset then fails to load).
FAILED=
for m in nf_tables nf_conntrack nf_nat nft_chain_nat nft_nat nft_redir nft_ct; do
	modprobe "$m" 2>/dev/null || FAILED="$FAILED $m"
done

# qtor reads the qube's own address from /run/qvgw when it builds the ruleset,
# and qvif-up uses it as the address downstream qubes see as their gateway.
# Without a valid one, no file: the ruleset fails to load and Tor never starts.
rm -f /run/qvgw
if [ -n "$QIP" ]; then
	echo "$QIP" > /run/qvgw
	log "downstream vifs will use address $QIP"
fi

# Firewall first and synchronously, BEFORE eth0 gets an address, so nothing can
# ever enter or leave the uplink unfiltered. Then the uplink, then Tor in the
# background so the console is usable meanwhile. If the firewall fails, neither
# the uplink nor Tor is started.
if qtor closed; then
	# Uplink: Qubes point-to-point style (/32, host route to the gateway, default).
	i=0
	while [ ! -e /sys/class/net/eth0 ] && [ $i -lt 20 ]; do sleep 1; i=$((i + 1)); done
	if [ -n "$QIP" ] && [ -n "$QGW" ] && [ -e /sys/class/net/eth0 ]; then
		ifconfig eth0 "$QIP" netmask 255.255.255.255 up
		route add -host "$QGW" dev eth0
		route add default gw "$QGW" dev eth0
		echo "$QGW" > /run/qgw
		log "uplink eth0 $QIP via $QGW"
	else
		log "uplink NOT configured (need valid qip= qgw= on the kernel command line and eth0)"
	fi
	(qtor boot) &
else
	log "firewall FAILED to load (modprobe failures:${FAILED:- none}): uplink and Tor stay OFF"
fi

log "ready - type 'qtor' for status"
exit 0
