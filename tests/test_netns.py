#!/usr/bin/env python3
"""Network-namespace test of the Tor gateway firewall, with the real kernel.

Three network namespaces joined by veth pairs, like the real thing:

    client ns (eth0 10.137.0.20)  --vif7.0--  gateway ns (this process, eth0)  --up0--  uplink ns

The gateway ns gets the real ruleset from `qtor ruleset`. Stand-ins for Tor
listen on the TransPort/SocksPort/DNSPort. The uplink ns listens on a TCP port
and sniffs every IPv4 packet that reaches it: it must see Tor's traffic and
NOTHING else. Needs root and `unshare -n` (the runner does that).

usage: unshare -n python3 tests/test_netns.py
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
QTOR = os.environ.get("QTOR") or os.path.join(HERE, "..", "qtor")

GW_IP = "10.137.0.81"      # the qube itself (qip=)
UP_GW = "10.137.0.72"      # its uplink gateway (qgw=)
CLIENT_IP = "10.137.0.20"
VIF = "vif7.0"
TUID = 9001

NLM_F_REQUEST, NLM_F_ACK, NLM_F_EXCL, NLM_F_CREATE = 1, 4, 0x200, 0x400
RTM_NEWLINK, RTM_NEWADDR, RTM_NEWROUTE = 16, 20, 24


# ---------------------------------------------------------------- netlink
def _attr(t, data):
    n = 4 + len(data)
    return struct.pack("HH", n, t) + data + b"\0" * ((4 - n % 4) % 4)


def _ifinfo(index=0, flags=0, change=0):
    return struct.pack("BxHiII", 0, 0, index, flags, change)


def _nl(msgtype, flags, payload):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.send(struct.pack("IHHII", 16 + len(payload), msgtype,
                       flags | NLM_F_REQUEST | NLM_F_ACK, 1, 0) + payload)
    r = s.recv(65536)
    s.close()
    mtype = struct.unpack("IHHII", r[:16])[1]
    if mtype == 2:
        err = struct.unpack("i", r[16:20])[0]
        if err:
            raise OSError(-err, os.strerror(-err))


def veth(name, peer, peer_pid):
    peer_info = _ifinfo() + _attr(3, peer.encode() + b"\0") + _attr(19, struct.pack("I", peer_pid))
    data = _attr(2 | 0x8000, _attr(1, peer_info))
    linkinfo = _attr(1, b"veth\0") + data
    _nl(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL,
        _ifinfo() + _attr(3, name.encode() + b"\0") + _attr(18 | 0x8000, linkinfo))


def link_up(name):
    _nl(RTM_NEWLINK, 0, _ifinfo(socket.if_nametoindex(name), 1, 1))


def add_addr(name, ip, plen=32):
    a = socket.inet_aton(ip)
    _nl(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL,
        struct.pack("BBBBI", socket.AF_INET, plen, 0, 0, socket.if_nametoindex(name))
        + _attr(1, a) + _attr(2, a))


def add_route(dst, plen, dev, gw=None):
    scope = 0 if gw else 253
    p = struct.pack("BBBBBBBBI", socket.AF_INET, plen, 0, 0, 254, 3, scope, 1, 0)
    if dst:
        p += _attr(1, socket.inet_aton(dst))
    if gw:
        p += _attr(5, socket.inet_aton(gw))
    p += _attr(4, struct.pack("I", socket.if_nametoindex(dev)))
    _nl(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, p)


def configure(dev, ip, peer_ip, default_via=True):
    """Qubes style: /32 address, host route to the other side, optional default."""
    add_addr(dev, ip)
    link_up(dev)
    add_route(peer_ip, 32, dev)
    if default_via:
        add_route(None, 0, dev, peer_ip)


# ---------------------------------------------------------------- helpers
def icmp_echo(dst, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(timeout)
    body = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + b"qtor"
    ck = sum(struct.unpack("!%dH" % (len(body) // 2), body))
    ck = (ck >> 16) + (ck & 0xFFFF)
    ck = ~(ck + (ck >> 16)) & 0xFFFF
    body = body[:2] + struct.pack("!H", ck) + body[4:]
    try:
        s.sendto(body, (dst, 0))
        end = time.time() + timeout
        while time.time() < end:
            data, addr = s.recvfrom(1024)
            if addr[0] == dst and data[20] == 0:
                return "reply"
    except OSError:
        pass
    return "timeout"


def tcp_try(dst, port, src=None, timeout=1.5):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        if src:
            s.bind((src, 0))
        s.connect((dst, port))
        try:
            data = s.recv(100).decode(errors="replace")
        except OSError:
            data = ""
        return "connected:" + data
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        return "timeout" if isinstance(e, TimeoutError) else "blocked:" + str(e.errno)
    finally:
        s.close()


def tcp_open(dst, port, timeout=2.0):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((dst, port))
        return s
    except OSError:
        s.close()
        return None


def tcp_talk(s, data, timeout, until=None):
    """send data on an open connection; returns what comes back, or 'timeout'.
    With until=TEXT, keeps reading until the reply ends with TEXT (data that was
    held back earlier may arrive first, in any grouping)."""
    if s is None:
        return "noconn"
    s.settimeout(timeout)
    try:
        s.sendall(data.encode())
        got = s.recv(100).decode(errors="replace")
        end = time.time() + timeout
        while until is not None and not got.endswith(until) and time.time() < end:
            s.settimeout(max(0.1, end - time.time()))
            got += s.recv(100).decode(errors="replace")
        return "echo:" + got
    except OSError as e:
        return "timeout" if isinstance(e, TimeoutError) else "error:" + str(e.errno)


def serve_echo(bind, port):
    """keeps every connection open and echoes what it receives"""
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((bind, port))
    ls.listen(16)

    def one(c):
        try:
            while True:
                d = c.recv(100)
                if not d:
                    return
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return ls


def udp_try(dst, port, timeout=1.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(b"q", (dst, port))
        data, _ = s.recvfrom(100)
        return "reply:" + data.decode(errors="replace")
    except OSError:
        return "timeout"
    finally:
        s.close()


def serve_tcp(bind, port, banner):
    """banner(conn, addr) -> bytes"""
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((bind, port))
    ls.listen(16)

    def loop():
        while True:
            c, a = ls.accept()
            try:
                c.sendall(banner(c, a))
            except OSError:
                pass
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return ls


def orig_dst(c, a):
    raw = c.getsockopt(socket.SOL_IP, 80, 16)  # SO_ORIGINAL_DST
    port, ip = struct.unpack("!2x H 4s 8x", raw)
    return ("orig=%s:%d src=%s" % (socket.inet_ntoa(ip), port, a[0])).encode()


def child_loop(f, setup):
    """Command loop for a helper namespace; talks JSON lines over f."""
    state = setup()
    for line in f:
        cmd = json.loads(line)
        op = cmd["op"]
        if op == "tcp":
            r = tcp_try(cmd["dst"], cmd["port"], cmd.get("src"))
        elif op == "udp":
            r = udp_try(cmd["dst"], cmd["port"])
        elif op == "icmp":
            r = icmp_echo(cmd["dst"], 1.0)
        elif op == "open":
            state["conn"] = tcp_open(cmd["dst"], cmd["port"])
            r = "open" if state["conn"] else "failed"
        elif op == "talk":
            r = tcp_talk(state.get("conn"), cmd["data"], cmd.get("timeout", 1.5), cmd.get("until"))
        elif op == "addaddr":
            add_addr("eth0", cmd["ip"])
            r = "ok"
        elif op == "sniff":
            r = state["sniff"]()
        elif op == "quit":
            break
        else:
            r = "bad op"
        f.write(json.dumps(r) + "\n")
    os._exit(0)


def sniffer(dev):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    s.bind((dev, 0x0800))
    s.setblocking(False)

    def drain():
        out = []
        while True:
            try:
                data, meta = s.recvfrom(65535)
            except BlockingIOError:
                return out
            if meta[2] == socket.PACKET_OUTGOING:
                continue
            ip = data[14:]
            ihl = (ip[0] & 15) * 4
            proto = ip[9]
            dport = struct.unpack("!H", ip[ihl + 2:ihl + 4])[0] if proto in (6, 17) else 0
            out.append("%d %s>%s:%d" % (proto, socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]), dport))
    return drain


# ---------------------------------------------------------------- the test
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else "   <- " + str(detail)), flush=True)


def spawn(setup):
    """Fork a helper that unshares a net namespace. Returns (pid, file, ready-fd)."""
    a, b = socket.socketpair()
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        a.close()
        os.close(r)
        os.unshare(os.CLONE_NEWNET)
        os.write(w, b"R")
        # wait for the parent to move the veth in and send "go"
        f = b.makefile("rw", buffering=1)
        f.readline()
        child_loop(f, setup)
        os._exit(0)
    b.close()
    os.close(w)
    os.read(r, 1)
    return pid, a.makefile("rw", buffering=1)


def call(f, **cmd):
    f.write(json.dumps(cmd) + "\n")
    return json.loads(f.readline())


def main():
    if os.geteuid() != 0:
        print("needs root")
        return 2
    tmp = tempfile.mkdtemp()
    with open(tmp + "/qvgw", "w") as fh:
        fh.write(GW_IP + "\n")

    def client_setup():
        configure("eth0", CLIENT_IP, GW_IP)
        link_up("lo")
        return {}

    def up_setup():
        configure("up0", UP_GW, GW_IP, default_via=False)
        link_up("lo")
        serve_tcp("0.0.0.0", 9999, lambda c, a: b"up-ok")
        return {"sniff": sniffer("up0")}

    cpid, cf = spawn(client_setup)
    upid, uf = spawn(up_setup)

    veth(VIF, "eth0", cpid)      # gateway side vif7.0, client side eth0
    veth("eth0", "up0", upid)    # gateway uplink eth0, uplink side up0
    link_up("lo")
    # gateway side, as qinit.sh / qvif-up do it
    configure("eth0", GW_IP, UP_GW)
    add_addr(VIF, GW_IP)
    link_up(VIF)
    add_route(CLIENT_IP, 32, VIF)
    cf.write("go\n")
    uf.write("go\n")
    time.sleep(0.3)

    # firewall exactly as shipped
    env = dict(os.environ, QTOR_STATE=tmp)
    rc = subprocess.run(["sh", QTOR, "closed"], env=env).returncode
    check("qtor closed loads the firewall", rc == 0)
    if rc != 0:
        return 1
    if os.environ.get("QTOR_TEST_FORWARD"):
        # belt and braces: even with forwarding switched ON the ruleset must stop everything
        open("/proc/sys/net/ipv4/ip_forward", "w").write("1\n")
        print("(mode: ip_forward=1)")
    else:
        check("ip_forward is off", open("/proc/sys/net/ipv4/ip_forward").read().strip() == "0")
    check("no qtable file (qvif-up/down use the fixed table)", not os.path.exists(tmp + "/qtable"))
    subprocess.run(["nft", "add", "element", "inet", "qtor", "allowed",
                    '{ "%s" . %s }' % (VIF, CLIENT_IP)], check=True)

    # --- phase 0: Tor is not running yet -> nothing may get out
    uf_d = call(uf, op="sniff")
    r = call(cf, op="tcp", dst="1.2.3.4", port=80, timeout=1)
    check("Tor down: client TCP does not connect", not r.startswith("connected"), r)
    r = call(cf, op="tcp", dst="1.2.3.4", port=443)
    check("Tor down: still nothing", not r.startswith("connected"), r)
    seen = call(uf, op="sniff")
    check("Tor down: nothing reached the uplink", seen == [], seen)

    # --- Tor stand-ins up
    serve_tcp(GW_IP, 9040, orig_dst)
    serve_tcp(GW_IP, 9050, lambda c, a: b"socks")
    serve_echo(GW_IP, 9049)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((GW_IP, 5353))

    def dnsloop():
        while True:
            d, a = udp.recvfrom(100)
            udp.sendto(("dns-from:%s" % a[0]).encode(), a)
    threading.Thread(target=dnsloop, daemon=True).start()

    # --- phase 1: what a downstream qube can and cannot do
    r = call(cf, op="tcp", dst="93.184.216.34", port=80)
    check("TCP to any address lands in the TransPort with its original destination",
          r == "connected:orig=93.184.216.34:80 src=" + CLIENT_IP, r)
    r = call(cf, op="tcp", dst="172.16.5.5", port=443)
    check("TCP to a Tor virtual (automap) address lands in the TransPort",
          r == "connected:orig=172.16.5.5:443 src=" + CLIENT_IP, r)
    r = call(cf, op="tcp", dst=GW_IP, port=9050)
    check("client can use the SOCKS port directly (no redirect)", r == "connected:socks", r)
    r = call(cf, op="tcp", dst=GW_IP, port=22)
    check("client cannot reach any other port on the gateway", not r.startswith("connected"), r)
    for vd in ("10.139.1.1", "10.139.1.2"):
        r = call(cf, op="udp", dst=vd, port=53)
        check("DNS to Qubes virtual DNS %s goes to the DNSPort" % vd, r == "reply:dns-from:" + CLIENT_IP, r)
    r = call(cf, op="udp", dst="8.8.8.8", port=53)
    check("DNS to any other server is dropped", r == "timeout", r)
    r = call(cf, op="udp", dst="93.184.216.34", port=443)
    check("other UDP (QUIC...) is dropped", r == "timeout", r)
    r = call(cf, op="tcp", dst="10.139.1.1", port=53)
    check("TCP DNS to the virtual DNS is dropped, not sent into Tor", not r.startswith("connected"), r)
    r = call(cf, op="icmp", dst="1.1.1.1")
    check("ping to the internet gets no answer", r == "timeout", r)
    r = call(cf, op="icmp", dst=UP_GW)
    check("ping to the uplink gateway gets no answer", r == "timeout", r)
    r = call(cf, op="icmp", dst=GW_IP)
    check("ping to the gateway itself works (diagnostics)", r == "reply", r)
    call(cf, op="addaddr", ip="10.137.0.99")
    # pretend another qube owns .99 (so replies WOULD find their way back to the client's vif)
    add_route("10.137.0.99", 32, VIF)
    r = call(cf, op="tcp", dst="1.2.3.4", port=80, src="10.137.0.99")
    check("a spoofed source address is dropped", not r.startswith("connected"), r)
    seen = call(uf, op="sniff")
    check("NOTHING a client did reached the uplink", seen == [], seen)

    # --- the uplink side cannot use Tor's listeners (they are bound to the same address as eth0)
    for port in (9040, 9050, 9049):
        r = call(uf, op="tcp", dst=GW_IP, port=port)
        check("uplink side cannot connect to Tor's port %d on the gateway" % port, not r.startswith("connected"), r)
    r = call(uf, op="udp", dst=GW_IP, port=5353)
    check("uplink side cannot use the DNSPort", r == "timeout", r)
    r = call(uf, op="icmp", dst=GW_IP)
    check("uplink side gets no ping answer from the gateway", r == "timeout", r)

    # --- a flow that is already established is served only while its (vif . address) pair is allowed
    pair = '{ "%s" . %s }' % (VIF, CLIENT_IP)
    r = call(cf, op="open", dst=GW_IP, port=9049)
    check("long-lived connection to the isolated SOCKS port opens", r == "open", r)
    r = call(cf, op="talk", data="one")
    check("... and works", r == "echo:one", r)
    subprocess.run(["nft", "delete", "element", "inet", "qtor", "allowed", pair], check=True)
    r = call(cf, op="talk", data="two", timeout=1.5)
    check("pair removed from the allow-set: the established flow is cut at once", r == "timeout", r)
    r = call(cf, op="tcp", dst=GW_IP, port=9050)
    check("pair removed: new connections are refused too", not r.startswith("connected"), r)
    r = call(cf, op="udp", dst="10.139.1.1", port=53)
    check("pair removed: DNS gets no answer", r == "timeout", r)
    subprocess.run(["nft", "add", "element", "inet", "qtor", "allowed", pair], check=True)
    # TCP re-sends the held-back "two" once it is let through again, so "two" may come back
    # before, or together with, the echo of "three"; what matters is that "three" arrives.
    r = call(cf, op="talk", data="three", timeout=8, until="three")
    check("(control) pair back: the same flow carries on", r.startswith("echo:") and r.endswith("three"), r)

    # --- phase 2: the gateway's own egress
    def as_uid(uid, fn):
        rr, ww = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(rr)
            if uid is not None:
                os.setgid(uid)
                os.setuid(uid)
            os.write(ww, json.dumps(fn()).encode())
            os._exit(0)
        os.close(ww)
        out = os.read(rr, 1000).decode()
        os.waitpid(pid, 0)
        return json.loads(out)

    call(uf, op="sniff")
    r = as_uid(None, lambda: tcp_try(UP_GW, 9999))
    check("root on the gateway cannot connect out", not r.startswith("connected"), r)
    r = as_uid(1000, lambda: tcp_try(UP_GW, 9999))
    check("another user cannot connect out", not r.startswith("connected"), r)
    r = as_uid(TUID, lambda: udp_try(UP_GW, 53))
    check("even the Tor user cannot send UDP", r == "timeout", r)
    seen = call(uf, op="sniff")
    check("none of those reached the uplink", seen == [], seen)
    r = as_uid(TUID, lambda: tcp_try(UP_GW, 9999))
    check("the Tor user's TCP goes out", r == "connected:up-ok", r)
    seen = call(uf, op="sniff")
    check("(control) the sniffer does see Tor's own traffic",
          any(x.startswith("6 %s>%s:9999" % (GW_IP, UP_GW)) for x in seen), seen)

    # --- no cross traffic between downstream qubes is possible by design
    for pid in (cpid, upid):
        os.kill(pid, 15)
    ok = all(results)
    print("%d/%d checks passed" % (sum(results), len(results)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
