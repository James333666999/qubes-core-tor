# Qubes Core Tor (alpha, stage 1)

A Tor gateway qube for Qubes OS made of Tiny Core's userland running on the
dom0-provided Qubes kernel. Sister project of Qubes Core WG, same base. Inspired
by unman's [3isec-tor](https://github.com/unman/3isec-tor) TorVM, minus
everything that needs qrexec and the Debian toolchain.

    sys-net -> mirage-fw -> [this qube: Tor] -> your qubes

Downstream qubes use it as their netvm. All their TCP is redirected into Tor
(TransPort), their DNS goes to Tor (DNSPort), and **everything else is dropped**:
other UDP (including QUIC), ICMP, IPv6. Only Tor's own user may send anything out
of the uplink, nothing is ever forwarded. The firewall is loaded before Tor
exists and never changes, so if Tor is down, crashed or still bootstrapping,
downstream qubes simply have no network. There are no keys in the image.

**Status: stage 1.** The firewall and redirect logic are tested against the real
kernel (network namespaces). It has **not yet been run on Qubes hardware** with this
version; see "Not verified yet" below. The shared parts (`qvif`, `qvif-up/down`, `qinit.sh`,
the image build) carry the hardening from Qubes Core WG's audit (issue #1 / PR #2);
the Tor-specific parts (config archive checks, firewall input rules) were written and
tested here and have **not** been reviewed by anyone else.

## Files

| file | what it does |
|---|---|
| `build.sh` | builds `initramfs.gz` (Tiny Core rootfs + this overlay) in your `work` qube |
| `fetch-tor.sh` | once: collects Tor (0.4.9 or newer) from your Debian qube |
| `fetch-nft.sh` | once: collects `nft` from your Debian qube |
| `mktor.sh` | optional: packs extra torrc lines (bridges, ExcludeNodes...) for import |
| `torrc-check.awk` | the allow-list for those lines; used by `mktor.sh` and by the gateway at boot |
| `qtor` | on the gateway: status, log, restart, boot logic, the firewall |
| `qvif` / `qvif-up` / `qvif-down` | replaces `xl devd`: sets up each downstream vif |
| `qinit.sh`, `inittab` | init |
| `nftb/`, `torb/` | nft and Tor with their own libc (independent of Tiny Core's libs) |

Why Debian's Tor and not Tiny Core's `tor.tcz`: Tiny Core has Tor only in its
32-bit repository, and this image is 64-bit. Tor 0.4.8 and older no longer work
on the Tor network, so `fetch-tor.sh` refuses anything older than 0.4.9
(Debian 12 and 13 both ship 0.4.9.x).

## Build the image

In `work` (needs `cpio`, `gcc`/`make` for the small helper):

    sudo apt install tor tor-geoipdb     # temporary in an AppVM, fine; do not run it
    sh fetch-tor.sh
    sh fetch-nft.sh                      # skip if nftb/ exists already
    make
    sh build.sh ~/rootfs64.gz            # same rootfs64.gz as for Qubes Core WG

`build.sh` refuses any `rootfs64.gz` whose SHA-256 is not the pinned Tiny Core 17.x one
(`4eff7d1c...a6ae`, see the top of `build.sh`). Download it over HTTPS from
`https://distro.ibiblio.org/tinycorelinux/17.x/x86_64/release/distribution_files/rootfs64.gz`
and compare it with the hash the mirror publishes next to it. For a newer Tiny Core release
you have checked yourself: `ROOTFS_SHA256=<hash> sh build.sh ~/rootfs64.gz`.

## Create the qube (dom0)

Easiest: clone your working WG gateway and give it its own kernel directory.

    K=/var/lib/qubes/vm-kernels
    sudo mkdir -p $K/tcqtor
    sudo cp $K/tcq/vmlinuz $K/tcq/modules.img $K/tcqtor/
    qvm-run -p work 'cat ~/qubes-core-tor/initramfs.gz' | sudo tee $K/tcqtor/initramfs >/dev/null
    qvm-clone tcqtest sys-tor
    qvm-prefs sys-tor kernel tcqtor
    qvm-prefs sys-tor memory 512         # the image unpacks to ~45 MB of RAM; trim later
    qvm-prefs sys-tor maxmem 0
    qvm-prefs sys-tor ip                 # only PRINTS the qube's address: don't give it a value
    qvm-prefs sys-tor visible_gateway    # only PRINTS the gateway's address (read-only)
    # now type those two addresses in place of IP and GW:
    qvm-prefs sys-tor kernelopts 'console=hvc0 rdinit=/sbin/init qip=IP qgw=GW'
    qvm-prefs sys-tor provides_network true

(`initramfs.gz` starts with a tiny uncompressed archive on purpose, so `gzip -t` on it
fails; see docs/DESIGN.md.) `vmlinuz` and `modules.img` must come from the same Qubes kernel the image was
built against (`build.sh` prints it); they are copies, so dom0 kernel updates do
not touch them (see Qubes Core WG's "Updating the kernel").

The clone also copies tcqtest's private volume, which holds your WireGuard
configs. Gateways ignore each other's data, but if you want it gone, import an
empty-ish tar over it (next section) or set `qvm-volume config sys-tor:private
revisions_to_keep 0` before importing so Qubes keeps no old copy.

Then: `qvm-start sys-tor`, `sudo xl console sys-tor`, and give it a minute or two.
`qtor` shows the state; "firewall: loaded" and "tor: running ... Bootstrapped
100%" is the goal. For a test client: `qvm-prefs tcqclient netvm sys-tor`.

## Extra Tor settings (optional)

The gateway needs none. For plain bridges, `ExcludeNodes` and the like, put the
lines in `~/tor/torrc.local` in `work` and run `sh mktor.sh -q sys-tor`. It prints
the dom0 commands to import them (same method as Qubes Core WG: kill the qube,
`qvm-volume import ...`, `qvm-volume resize ... 16777216`, start it).

Only a short allow-list is accepted: `UseBridges`, `Bridge IPV4:PORT [FINGERPRINT]`,
`StrictNodes`, `EntryNodes`, `ExitNodes`, `ExcludeNodes`, `ExcludeExitNodes`,
`ReachableAddresses` (details at the top of `torrc-check.awk`). Anything else is
refused: `mktor.sh` stops, and the gateway applies the same check at boot, so a volume
that was not made by `mktor.sh` gets no further. Comments are whole lines starting with `#`.
Pluggable transports (obfs4, snowflake) are not bundled yet, so only plain bridges work.

The archive on the private volume must be exactly `tor/torrc.local`. If it is there but
not acceptable, the gateway **refuses it and does not start Tor** (downstream qubes
have no network, the firewall stays up): it never quietly falls back to the defaults,
because a direct connection to the Tor network may be what your bridges were there to
avoid. A volume with no `tor/` in it (empty, random, or another gateway's data such as a
cloned WireGuard qube's) means "no extra config": defaults. Bridge lines are
semi-secret: `shred` the tar after the import.

## Make it permanent (dom0)

    qvm-prefs sys-tor autostart true
    qvm-prefs SOMEQUBE netvm sys-tor

## Checking it

On the gateway console: `qtor`. In a downstream qube:

    curl -s https://check.torproject.org/api/ip      # {"IsTor":true,...}

Leak checks worth doing once, in the downstream qube: `ping 1.1.1.1` must fail;
`dig @1.1.1.1 example.com` (UDP to a foreign resolver) must fail; `nslookup
example.com` must work (it goes through Tor). Then on the gateway run
`qtor restart` and retry `curl` in the client during the 5 seconds Tor is down:
it must fail, never fall back to a direct connection.

## Kernel options

| option | meaning |
|---|---|
| `qip=` | this qube's own Qubes IP (`qvm-prefs <qube> ip`) |
| `qgw=` | its uplink gateway (`qvm-prefs <qube> visible_gateway`) |

Values that are not a plain dotted-quad IPv4 address are ignored and logged. Without a
valid `qip=` the firewall cannot be built, so neither the uplink nor Tor comes up. The
firewall is always loaded before `eth0` gets its address.

## If something is wrong

| symptom | meaning |
|---|---|
| console shows `Booting Core 17.1` (Tiny Core's own boot, no `qinit:` lines) | the overlay was not applied. `build.sh` now starts the image with a small uncompressed archive so Xen passes it through untouched; use an `initramfs.gz` built by this version (the file is deliberately not a plain gzip file) |
| `firewall FAILED to load` at boot | a kernel module is missing (the line names them), or `qip=` is missing/invalid; the uplink and Tor are deliberately not started |
| `REFUSING the config archive` / `REFUSING tor/torrc.local` | the private volume holds a config that fails the checks (the lines below it say which); Tor is not started. Fix it with `mktor.sh` and re-import, or import an empty volume |
| `build: SHA-256 mismatch` | `rootfs64.gz` is not the pinned Tiny Core release; re-download it (see "Build the image") |
| `clock says 19xx` / Tor stuck at 0-10% | wrong time; Tor will not bootstrap. `date` on the console |
| `NOT bootstrapped after 300s` | `qtor log`; the uplink may be blocked, or a bridge/torrc.local line is wrong |
| downstream has no network, Tor is up | `qtor` -> `vifs :` empty means `qvif` did not see the qube; look for `qvif:` lines on the console |

## Limits (by design)

* TCP and DNS only. UDP (QUIC/HTTP3, VoIP, games), ICMP and IPv6 are dropped.
* A transparent proxy routes through Tor; it does not make an ordinary browser
  anonymous (fingerprinting, logins). Use Tor Browser for that.
* Tor's state is in RAM: every boot is a fresh bootstrap, and the guard
  selection is not persisted yet.

## Not verified yet (alpha)

* Everything on real Qubes hardware: boot, bootstrap, redirect with real Tor.
* That the Qubes kernel has `nft_redir` (the boot log will say if not).
* `User tor` privilege drop with the bundled glibc.
* Time: the guest should take its time from Xen at boot; check `date` first.
* RAM: 512 MiB is a safe first value (the image alone unpacks to about 45 MB); trim after measuring.

## Tests

`make test` (root, nft, unshare, python3, gcc, flock; builds with `-Werror` first):
qvif against a fake xenstore (including Reconfiguring/Reconfigured, reconnects and
hostile address values); qtor/mktor/fetch/build flows with a stub Tor (hostile config
archives, the allow-list, the rootfs hash pin); `qvif-up`/`qvif-down` (validation, order,
locking); `qinit.sh` (firewall before uplink, sysctls, validation); and the firewall in
three network namespaces (client, gateway, uplink) with the real kernel, including a
sniffer on the uplink that must see Tor's traffic and nothing else, and a check that a
client removed from the allow-set loses even its already-established connections.
Not covered: busybox's own `awk`, `tar`, `flock` and `ifconfig` (the tests run the scripts
with the host's tools), and anything on Qubes hardware.

MIT licensed.
