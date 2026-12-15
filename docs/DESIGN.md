# Design notes

## What is shared with Qubes Core WG
Kernel-dir boot (`vmlinuz`, `initramfs` = Tiny Core rootfs + overlay, `modules.img`),
`qinit.sh`, `qvif` + `qvif-up`/`qvif-down` (xen-netback hotplug, anti-spoof set),
the bundled nft, the kernel options `qip=`/`qgw=`, config-on-private-volume import, and
the hardening from Qubes Core WG's audit: firewall before the uplink, validated kernel
options and vif/client values, `qvif` ignoring Reconfiguring/Reconfigured, the rootfs hash
pin. `qvif-up`/`qvif-down` work on the fixed table `inet qtor` and refuse to bring a vif up
while it is not loaded.

## What differs
No `wg`, no `qlink`, no `qvpn`. Instead Tor (bundled from Debian), `qtor`, and a
firewall that never forwards.

## Image layout
`initramfs.gz` = a tiny UNCOMPRESSED cpio archive, then Tiny Core's `rootfs64.gz`, then our
overlay (gzip members). Xen's domain builder gunzips any initrd that starts with gzip
magic, keeps only the first gzip member and sizes its buffer from the LAST member's
length, so a plain `cat rootfs64.gz overlay.gz` is passed through or truncated depending
on the sizes. With the uncompressed head Xen never touches it and Linux unpacks all the
parts, like an early-microcode initrd. `tests/unpack.py` models that unpack.

## Firewall (`inet qtor`, all hooks default drop)
* input: lo; established/related replies on any non-vif interface (Tor's own uplink
  connections); from a vif only an allowed (vif . address) pair is accepted, **whatever the
  connection state** (so a qube removed from the set loses its established flows at once):
  TCP 9040, 9050, 9049, UDP 5353, ICMP echo, all to this qube's own address. Nothing from
  `eth0` is ever accepted as a new connection, although Tor listens on the same address.
* output: lo; vif*; **only `meta skuid 9001` TCP on eth0**.
* forward: drop everything (and `ip_forward` is 0 anyway; the tests cover both).
* prerouting nat: traffic to this qube itself is left alone; UDP 53 to Qubes' virtual
  DNS (10.139.1.1/.2) -> DNAT to DNSPort 5353; TCP 53 to them is dropped; every other
  TCP from a vif -> REDIRECT to TransPort 9040.
The ruleset is loaded once at boot, before Tor, and not touched afterwards, so Tor
crashing or restarting cannot open anything. Loading failure means Tor is not started.

## Config archive
The private volume may hold a tar made by `mktor.sh`. At boot `qtor` copies at most 1 MiB of
the volume into RAM and looks at the member list: no `tor/` means "not ours" (empty volume,
another gateway's data): defaults. With `tor/`, the archive must be exactly `tor/` and a
regular `tor/torrc.local` of at most 64 KiB (no links, devices, absolute or `..` names, no
other member), and every line of the file must pass `torrc-check.awk`, the same allow-list
`mktor.sh` applies. A config that fails is refused and Tor is not started; it is never
replaced by the defaults. A missing checker counts as failing. `torrc-check.awk` is plain
POSIX awk without regex intervals so that busybox, mawk and gawk read it alike.

## Tor
`torrc` is generated at boot: listeners only on the qube's own address, SocksPort
9050 and 9049 (stricter isolation), TransPort 9040, DNSPort 5353,
AutomapHostsOnResolve with 172.16.0.0/12 (as in 3isec-tor), `ClientOnly`,
DataDirectory in RAM. No ControlPort yet. A supervisor loop restarts Tor if it exits.
Debian's Tor is bundled with its own loader and libs (like nft), and `fetch-tor.sh`
refuses versions older than 0.4.9 because older Tor no longer connects.

## Tests
Besides the flow, script and `qinit.sh` tests (see the README), `tests/test_netns.py` builds client / gateway / uplink namespaces joined by veth pairs
(raw netlink, no iproute2) and checks, with the real kernel and the shipped ruleset:
original destination preserved through REDIRECT, DNS DNAT, what is dropped (other
UDP, ICMP, TCP DNS, spoofed sources, other gateway ports), that nothing a client does
reaches the uplink (sniffer with a positive control), and that only the Tor uid's TCP
leaves the gateway, that the uplink side cannot use Tor's listeners, and that removing a
client from the allow-set cuts its established connections. Mutating the ruleset (uid rule, redirect, spoof set, forward
policy) makes the matching checks fail.

## Open
Bridges with pluggable transports; persistent guard state (needs a filesystem on the
private volume); ControlPort/NEWNYM; per-qube circuits are isolated by client address.
