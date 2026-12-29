#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only OR LGPL-2.1-only OR BSD-2-Clause
"""End-to-end test of the CLAT counters.

Starts ebpf-clat on a TUN device (no L2 header, like WireGuard), sends one
packet in each direction, and checks the stats file, the respondd output,
the cleanup at SIGTERM, ICMPv6 errors, and IPv4 UDP with checksum 0 (also
fragments and a pending checksum offload). The device has the qdiscs of
simple-tc (mesh VPN bandwidth limit) before the CLAT starts: both must work
together. Needs root, a kernel with tcx (6.6 or later), tc, the built
ebpf-clat and respondd.so (see e2e.sh).
"""
import ctypes
import fcntl
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time

SRC = sys.argv[1] if len(sys.argv) > 1 else "."
IFNAME = "clat0"
CLAT_PREFIX = "2001:db8:64::"
PLAT_PREFIX = "64:ff9b::"
LOCAL4 = "192.0.0.1"
REMOTE4 = "198.51.100.7"
STATS = "/var/run/ebpf-clat/" + IFNAME
PAYLOAD = b"hello clat"
SO_NO_CHECK = 11


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def v6(prefix, addr4):
    raw = bytearray(socket.inet_pton(socket.AF_INET6, prefix))
    raw[12:16] = socket.inet_aton(addr4)
    return bytes(raw)


def udp6(src, dst, sport, dport, payload):
    length = 8 + len(payload)
    pseudo = src + dst + struct.pack("!I3xB", length, 17)
    udp = struct.pack("!HHHH", sport, dport, length, 0) + payload
    udp = udp[:6] + struct.pack("!H", csum(pseudo + udp)) + udp[8:]
    hdr = struct.pack("!IHBB", 6 << 28, length, 17, 64) + src + dst
    return hdr + udp


def tcp6(src, dst, sport, dport):
    """TCP SYN without options."""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 2, 65535, 0, 0)
    pseudo = src + dst + struct.pack("!I3xB", len(tcp), 6)
    tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp)) + tcp[18:]
    hdr = struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + src + dst
    return hdr + tcp


def icmp6(src, dst, msg_type, code, rest, data):
    icmp = struct.pack("!BBHI", msg_type, code, 0, rest) + data
    pseudo = src + dst + struct.pack("!I3xB", len(icmp), 58)
    icmp = icmp[:2] + struct.pack("!H", csum(pseudo + icmp)) + icmp[4:]
    return struct.pack("!IHBB", 6 << 28, len(icmp), 58, 64) + src + dst + icmp


def icmp6_error(inner):
    """ICMPv6 port unreachable from the remote host about the packet inner."""
    return icmp6(v6(PLAT_PREFIX, REMOTE4), v6(CLAT_PREFIX, LOCAL4), 1, 4, 0, inner)


def open_tun(name):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    # TUNSETIFF, IFF_TUN | IFF_NO_PI
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", name.encode(), 0x0001 | 0x1000))
    return fd


def respondd_statistics():
    json_c = ctypes.CDLL("libjson-c.so.5")
    json_c.json_object_to_json_string.restype = ctypes.c_char_p
    json_c.json_object_to_json_string.argtypes = [ctypes.c_void_p]
    mod = ctypes.CDLL(os.path.join(SRC, "respondd.so"))

    class Provider(ctypes.Structure):
        _fields_ = [("request", ctypes.c_char_p),
                    ("provider", ctypes.CFUNCTYPE(ctypes.c_void_p))]

    providers = ctypes.cast(mod.respondd_providers, ctypes.POINTER(Provider))
    assert providers[0].request == b"statistics"
    return json.loads(json_c.json_object_to_json_string(providers[0].provider()))


def tc_sent_packets(*args):
    out = subprocess.run(["tc", "-s"] + list(args), capture_output=True, text=True).stdout
    m = re.search(r"Sent \d+ bytes (\d+) pkt", out)
    return int(m.group(1)) if m else None


def check(cond, msg):
    if not cond:
        print("FAIL:", msg)
        sys.exit(1)


def check_icmp_errors(fd):
    """An ICMPv6 error arrives as ICMPv4 only if its inner packet is one that
    the CLAT sent. Otherwise the inner header stays untranslated."""
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    raw.bind((IFNAME, 0x0800))

    def received():
        pkts = []
        while select.select([raw], [], [], 0.5)[0]:
            pkt, addr = raw.recvfrom(65535)
            if addr[2] != socket.PACKET_OUTGOING and pkt[9] == 1:
                pkts.append(pkt)
        return pkts

    ours, remote = v6(CLAT_PREFIX, LOCAL4), v6(PLAT_PREFIX, REMOTE4)
    good = udp6(ours, remote, 4000, 5000, PAYLOAD)
    for name, packet in (("UDP", good),
                         ("UDP, 64 bytes", udp6(ours, remote, 4000, 5000, b"A" * 64)),
                         ("TCP", tcp6(ours, remote, 4000, 5000)),
                         ("ICMP echo", icmp6(ours, remote, 128, 0, 0x12340001, PAYLOAD))):
        os.write(fd, icmp6_error(packet))
        pkts = received()
        check(len(pkts) == 1, "ICMPv6 error about %s: not translated" % name)
        pkt = pkts[0]
        check(struct.unpack("!H", pkt[2:4])[0] == len(pkt), "ICMPv6 error about %s: wrong length" % name)
        check(csum(pkt[20:]) == 0, "ICMPv6 error about %s: wrong checksum" % name)
        inner = pkt[28:]
        addrs = socket.inet_aton(LOCAL4) + socket.inet_aton(REMOTE4)
        check(inner[0] >> 4 == 4 and inner[12:20] == addrs, "ICMPv6 error about %s: wrong inner header" % name)
        if name == "ICMP echo":
            check(inner[9] == 1 and inner[20] == 8, "ICMPv6 error about %s: inner packet is no ICMPv4 echo" % name)
            check(csum(inner[20:]) == 0, "ICMPv6 error about %s: wrong inner checksum" % name)

    other = v6("2001:db8:99::", LOCAL4)
    for name, inner in (("no IPv6 header", b"\x45" + good[1:]),
                        ("wrong source prefix", udp6(other, remote, 4000, 5000, PAYLOAD)),
                        ("wrong destination prefix", udp6(ours, other, 4000, 5000, PAYLOAD))):
        os.write(fd, icmp6_error(inner))
        check(received() == [], "ICMPv6 error, inner packet with %s: not dropped" % name)
    raw.close()


def read_udp6(fd, timeout):
    """Return the IPv6 UDP packets and IPv6 fragments that leave the tunnel."""
    pkts = []
    end = time.time() + timeout
    while time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            pkt = os.read(fd, 65535)
            if pkt[0] >> 4 == 6 and pkt[6] in (17, 44):
                pkts.append(pkt)
    return pkts


def udp6_csum_ok(pkt):
    udp = pkt[40:]
    pseudo = pkt[8:40] + struct.pack("!I3xB", len(udp), 17)
    return udp[6:8] != b"\0\0" and csum(pseudo + udp) == 0


def payload_for_zero_csum(sport, dport):
    """Return a 2-byte payload that makes the IPv6 UDP checksum fold to 0."""
    src, dst = v6(CLAT_PREFIX, LOCAL4), v6(PLAT_PREFIX, REMOTE4)
    udp = struct.pack("!HHHH", sport, dport, 10, 0) + b"\0\0"
    s = ~csum(src + dst + struct.pack("!I3xB", 10, 17) + udp) & 0xFFFF
    return struct.pack("!H", ~s & 0xFFFF)


def ipv4_frag(ident, offset, mf, payload):
    flags = (offset // 8) | (0x2000 if mf else 0)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, flags, 64, 17, 0,
                      socket.inet_aton(LOCAL4), socket.inet_aton(REMOTE4))
    return hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:] + payload


def check_zero_udp_checksum(fd):
    """IPv4 UDP with checksum 0 (RFC 768, for example IPsec NAT-T) must leave
    with a valid IPv6 UDP checksum, because IPv6 does not allow checksum 0."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, SO_NO_CHECK, 1)
    sock.bind((LOCAL4, 4500))
    for size in (0, 1, 255, 256, 257, 1000, 1400):
        sock.sendto(os.urandom(size), (REMOTE4, 4500))
        pkts = read_udp6(fd, 0.5)
        check(len(pkts) == 1 and pkts[0][6] == 17, "zero checksum, %d B: no IPv6 UDP packet" % size)
        check(udp6_csum_ok(pkts[0]), "zero checksum, %d B: wrong IPv6 UDP checksum" % size)

    # An IPv6 UDP checksum that folds to 0 must leave as 0xffff (RFC 8200 8.1),
    # for IPv4 UDP with and without checksum.
    sock2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock2.bind((LOCAL4, 4501))
    for name, s, sport in (("checksum 0", sock, 4500), ("checksum", sock2, 4501)):
        s.sendto(payload_for_zero_csum(sport, 4500), (REMOTE4, 4500))
        pkts = read_udp6(fd, 0.5)
        check(len(pkts) == 1 and pkts[0][6] == 17, "IPv4 %s, IPv6 sum 0: no IPv6 UDP packet" % name)
        check(pkts[0][46:48] == b"\xff\xff" and udp6_csum_ok(pkts[0]),
              "IPv4 %s, IPv6 sum 0: checksum %s, want ffff" % (name, pkts[0][46:48].hex()))
    sock2.close()
    sock.close()

    # Fragments, sent one by one on a raw socket. The first fragment of a
    # zero-checksum datagram has the UDP header: the CLAT drops it (RFC 7915
    # 4.5). A later fragment has no UDP header: the CLAT translates it.
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    udp = struct.pack("!HHHH", 4500, 4500, 8 + 32, 0) + os.urandom(16)
    raw.sendto(ipv4_frag(0x4001, 0, True, udp), (REMOTE4, 0))
    check(read_udp6(fd, 0.5) == [], "zero checksum, first fragment: packet leaves the tunnel")
    later = os.urandom(16)
    raw.sendto(ipv4_frag(0x4002, 24, False, later), (REMOTE4, 0))
    pkts = read_udp6(fd, 0.5)
    check(len(pkts) == 1 and pkts[0][6] == 44, "later fragment: no IPv6 fragment")
    nexthdr, _, frag_off, ident = struct.unpack("!BBHI", pkts[0][40:48])
    check(nexthdr == 17 and frag_off == 24 and ident == 0x4002 and pkts[0][48:] == later,
          "later fragment: wrong IPv6 fragment")
    # Control: the first fragment of a datagram with a checksum is translated.
    udp = udp[:6] + b"\x12\x34" + udp[8:]
    raw.sendto(ipv4_frag(0x4003, 0, True, udp), (REMOTE4, 0))
    pkts = read_udp6(fd, 0.5)
    check(len(pkts) == 1 and pkts[0][6] == 44 and pkts[0][40] == 17, "first fragment with checksum: not translated")
    raw.close()


def check_pending_offload(fd):
    """A VXLAN tunnel without UDP checksums leaves the inner checksum to the
    offload (CHECKSUM_PARTIAL). The kernel completes it after the CLAT, so the
    CLAT cannot compute a valid outer checksum and must drop the packet."""
    vx = ["ip", "link", "add", "vx0", "type", "vxlan", "id", "42", "local", LOCAL4, "remote", REMOTE4,
          "dstport", "4789", "noudpcsum"]
    if subprocess.run(vx, stderr=subprocess.DEVNULL).returncode != 0:
        print("SKIP: no VXLAN support, pending checksum offload not tested")
        return
    # No IPv6 on vx0: its autoconfiguration packets also leave the tunnel.
    with open("/proc/sys/net/ipv6/conf/vx0/disable_ipv6", "w") as f:
        f.write("1")
    for cmd in ("link set vx0 up", "addr add 10.99.0.1/24 dev vx0",
                "neigh add 10.99.0.2 lladdr 02:00:00:00:00:02 dev vx0 nud permanent"):
        subprocess.run(["ip"] + cmd.split(), check=True)
    read_udp6(fd, 0.3)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Control: an inner packet without checksum has no pending offload.
    sock.setsockopt(socket.SOL_SOCKET, SO_NO_CHECK, 1)
    sock.sendto(PAYLOAD, ("10.99.0.2", 7))
    pkts = read_udp6(fd, 0.5)
    check(len(pkts) == 1 and udp6_csum_ok(pkts[0]), "VXLAN, inner checksum 0: no valid IPv6 UDP packet")
    sock.setsockopt(socket.SOL_SOCKET, SO_NO_CHECK, 0)
    sock.sendto(PAYLOAD, ("10.99.0.2", 7))
    pkts = read_udp6(fd, 0.5)
    check(pkts == [], "VXLAN, pending inner checksum: packet leaves the tunnel (checksum %s)" %
          ("valid" if pkts and udp6_csum_ok(pkts[0]) else "wrong"))
    sock.close()
    subprocess.run(["ip", "link", "del", "vx0"], check=True)


def main():
    fd = open_tun(IFNAME)
    subprocess.run(["ip", "link", "set", IFNAME, "up"], check=True)
    subprocess.run(["ip", "addr", "add", LOCAL4 + "/32", "dev", IFNAME], check=True)
    subprocess.run(["ip", "route", "add", REMOTE4 + "/32", "dev", IFNAME], check=True)
    ifindex = socket.if_nametoindex(IFNAME)
    # The same qdiscs and filter as `simple-tc clat0 12000 1500`.
    for cmd in ("qdisc add dev %s ingress" % IFNAME,
                "filter add dev %s parent ffff: basic action police rate 12mbit burst 64k drop" % IFNAME,
                "qdisc add dev %s root tbf rate 1500kbit burst 2k latency 50ms" % IFNAME):
        subprocess.run(["tc"] + cmd.split(), check=True)

    check(respondd_statistics() == {}, "clat data without a running CLAT")

    clat = subprocess.Popen([os.path.join(SRC, "ebpf-clat"), str(ifindex), CLAT_PREFIX, PLAT_PREFIX],
                            stdout=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if os.path.exists(STATS):
                break
            time.sleep(0.1)
        check(os.path.exists(STATS), "no stats file after start")

        # 4to6: an IPv4 packet goes out of the tunnel as IPv6.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((LOCAL4, 4000))
        sock.sendto(PAYLOAD, (REMOTE4, 5000))
        out = None
        while select.select([fd], [], [], 2)[0]:
            pkt = os.read(fd, 2048)
            if pkt[0] >> 4 == 6 and pkt[6] == 17:
                out = pkt
                break
        check(out is not None, "no translated IPv6 packet on the tunnel")
        check(out[24:40] == v6(PLAT_PREFIX, REMOTE4), "wrong IPv6 destination")

        # 6to4: an IPv6 packet comes in from the tunnel and arrives as IPv4.
        os.write(fd, udp6(v6(PLAT_PREFIX, REMOTE4), v6(CLAT_PREFIX, LOCAL4), 5000, 4000, PAYLOAD))
        sock.settimeout(2)
        data, peer = sock.recvfrom(2048)
        check(data == PAYLOAD and peer == (REMOTE4, 5000), "wrong translated IPv4 packet")

        # A packet that the CLAT does not translate (wrong prefix) does not count.
        os.write(fd, udp6(v6("2001:db8:99::", REMOTE4), v6(CLAT_PREFIX, LOCAL4), 5000, 4000, PAYLOAD))

        # The daemon writes the file every 10 s.
        v4len = 20 + 8 + len(PAYLOAD)
        counter = {"packets": 1, "bytes": v4len}
        want = {"clat": {"v4_to_v6": counter, "v6_to_v4": counter}}
        got = None
        for _ in range(150):
            got = respondd_statistics()
            if got == want:
                break
            time.sleep(0.1)
        check(got == want, "respondd: got %s, want %s" % (got, want))
        print("respondd statistics:", json.dumps(got))

        # The CLAT passes the packets on to the qdiscs and filters.
        police = tc_sent_packets("filter", "show", "dev", IFNAME, "ingress") or 0
        check(police >= 2, "ingress police did not see the packets")
        tbf = tc_sent_packets("qdisc", "show", "dev", IFNAME, "root") or 0
        check(tbf >= 1, "egress tbf did not see the packet")

        check_icmp_errors(fd)
        check_zero_udp_checksum(fd)
        check_pending_offload(fd)
    finally:
        clat.terminate()
        clat.wait(timeout=5)

    check(not os.path.exists(STATS), "stats file stays after SIGTERM")
    check(respondd_statistics() == {}, "clat data after stop")
    police = tc_sent_packets("filter", "show", "dev", IFNAME, "ingress")
    check(police is not None, "ingress police filter removed by the CLAT")
    print("e2e-test: OK")


main()
