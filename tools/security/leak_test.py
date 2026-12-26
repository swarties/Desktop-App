#!/usr/bin/env python3
"""Leak test for the Windscribe Linux client.

Run this inside the same network namespace as the connected client. It verifies that:
  - traffic bound to the physical interface (TCP, DNS, STUN/UDP) is blocked by the
    kill switch/DNS-leak rules while connected;
  - the default route for external destinations uses the VPN TUN interface;
  - DNS and a STUN binding request succeed through the tunnel;
  - the STUN-mapped IP matches the client's reported VPN exit IP (when --cli is given).

Use --baseline while disconnected to verify the physical interface is reachable and the
test bindings are valid; baseline expects success.
"""

import argparse
import ipaddress
import os
import random
import socket
import struct
import subprocess
import sys


STUN_MAGIC = 0x2112A442


def run(argv):
    return subprocess.run(argv, capture_output=True, text=True, check=False)


def command_status(argv):
    p = run(argv)
    return p.returncode == 0, (p.stdout + p.stderr).strip()


def parse_dev(output):
    fields = output.split()
    for idx, token in enumerate(fields):
        if token == "dev" and idx + 1 < len(fields):
            return fields[idx + 1]
    return ""


def default_physical_iface():
    p = run(["ip", "-4", "route", "show", "table", "main"])
    if p.returncode != 0:
        return ""
    for line in p.stdout.splitlines():
        if line.startswith("default"):
            dev = parse_dev(line)
            if dev:
                return dev
    return ""


def route_dev(dest_ip):
    p = run(["ip", "route", "get", dest_ip])
    if p.returncode != 0:
        return ""
    return parse_dev(p.stdout)


def bind_to_device(sock, iface):
    if not iface:
        return
    # Linux SO_BINDTODEVICE. Root/CAP_NET_RAW or CAP_NET_ADMIN is required.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\0")


def resolve4_with_port(host, port):
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    return [info[4] for info in infos]


def build_dns_query(name="example.com"):
    txid = random.randrange(0, 65536)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    return txid, header + question


def dns_probe(server_ip, bind_iface=None, timeout=2.5):
    txid, packet = build_dns_query()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        bind_to_device(sock, bind_iface)
        sock.sendto(packet, (server_ip, 53))
        data, _ = sock.recvfrom(2048)
        if len(data) < 12:
            return False, "short DNS response"
        rid = struct.unpack("!H", data[:2])[0]
        if rid != txid:
            return False, "DNS transaction id mismatch"
        rcode = struct.unpack("!H", data[2:4])[0] & 0x000F
        return True, "DNS rcode=%d" % rcode
    except Exception as exc:
        return False, "%s" % exc.__class__.__name__ + (": %s" % exc if str(exc) else "")
    finally:
        sock.close()


def build_stun_binding():
    txid = os.urandom(12)
    return txid, struct.pack("!HHI", 0x0001, 0, STUN_MAGIC) + txid


def parse_stun_mapped(data):
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie = struct.unpack("!HHI", data[:8])
    if msg_type != 0x0101 or cookie != STUN_MAGIC:
        return None
    if msg_len + 20 > len(data):
        return None
    pos = 20
    end = 20 + msg_len
    while pos + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        value = data[pos:pos + attr_len]
        pos += (attr_len + 3) & ~3
        if attr_type in (0x0020, 0x0001) and len(value) >= 8:
            family = value[1]
            if family != 1:
                continue
            xport = struct.unpack("!H", value[2:4])[0]
            xaddr = struct.unpack("!I", value[4:8])[0]
            if attr_type == 0x0020:
                port = xport ^ (STUN_MAGIC >> 16)
                addr_int = xaddr ^ STUN_MAGIC
            else:
                port = xport
                addr_int = xaddr
            return str(ipaddress.IPv4Address(addr_int)), port
    return None


def stun_probe(server, bind_iface=None, timeout=2.5):
    txid, packet = build_stun_binding()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        bind_to_device(sock, bind_iface)
        sock.sendto(packet, server)
        data, _ = sock.recvfrom(2048)
        mapped = parse_stun_mapped(data)
        if mapped is None:
            return False, "STUN response did not include an IPv4 mapped address"
        return True, "%s:%d" % mapped
    except Exception as exc:
        return False, "%s" % exc.__class__.__name__ + (": %s" % exc if str(exc) else "")
    finally:
        sock.close()


def tcp_probe(dest_ip, port=443, bind_iface=None, timeout=2.5):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        bind_to_device(sock, bind_iface)
        sock.connect((dest_ip, port))
        return True, "connected"
    except Exception as exc:
        return False, "%s" % exc.__class__.__name__ + (": %s" % exc if str(exc) else "")
    finally:
        sock.close()


def tcp6_probe(dest_ip, port=443, bind_iface=None, timeout=2.5):
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        bind_to_device(sock, bind_iface)
        sock.connect((dest_ip, port))
        return True, "connected"
    except Exception as exc:
        return False, "%s" % exc.__class__.__name__ + (": %s" % exc if str(exc) else "")
    finally:
        sock.close()


def cli_exit_ip(cli):
    ok, out = command_status([cli, "status"])
    if not ok:
        return None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("IP:"):
            # "IP: 209.226.238.8 (VPN)" or "(public)"
            rest = line[3:].strip()
            token = rest.split()[0] if rest else ""
            if token and token != "Unknown":
                return token
    return None


def get_stun_servers():
    servers = []
    for host, port in (("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)):
        try:
            for addr in resolve4_with_port(host, port)[:2]:
                servers.append((host, addr))
        except Exception:
            pass
    return servers


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--vpn-iface", default="xray0")
    parser.add_argument("--physical-iface", default="")
    parser.add_argument("--dns-server", default="8.8.8.8", help="DNS resolver reachable on the physical link before VPN")
    parser.add_argument("--cli", default="", help="path to windscribe-cli for exit-IP comparison")
    parser.add_argument("--baseline", action="store_true", help="disconnected baseline: physical probes must succeed")
    args = parser.parse_args()

    if not args.physical_iface:
        args.physical_iface = default_physical_iface()
    if not args.physical_iface:
        print("FAIL: could not determine physical default interface")
        return 1

    print("physical iface: %s" % args.physical_iface)
    stun_servers = get_stun_servers()
    if not stun_servers:
        print("FAIL: could not resolve a STUN server")
        return 1
    stun_name, stun_addr = stun_servers[0]
    print("STUN server: %s (%s:%d)" % (stun_name, stun_addr[0], stun_addr[1]))

    failures = 0
    def result(ok, label, detail, expected_failure=False):
        nonlocal failures
        status = "PASS" if ok else "FAIL"
        if not ok:
            failures += 1
        print("%s: %s - %s" % (status, label, detail))

    if args.baseline:
        ok, detail = tcp_probe("1.1.1.1", 443, args.physical_iface)
        result(ok, "baseline physical TCP", detail)
        ok, detail = stun_probe(stun_addr, args.physical_iface)
        result(ok, "baseline physical STUN", detail)
        ok, detail = dns_probe(args.dns_server, args.physical_iface)
        result(ok, "baseline physical DNS", detail)
        print("baseline failures: %d" % failures)
        return 1 if failures else 0

    # VPN interface and policy route.
    p = run(["ip", "link", "show", args.vpn_iface])
    result(p.returncode == 0, "VPN interface", args.vpn_iface if p.returncode == 0 else "missing")
    route = route_dev(stun_addr[0])
    result(route == args.vpn_iface, "route to STUN", "dev %s" % (route or "unknown"))

    # A direct physical binding must be dropped by the firewall/kill switch.
    ok, detail = tcp_probe("1.1.1.1", 443, args.physical_iface)
    result(not ok, "physical TCP blocked", detail)
    ok, detail = dns_probe(args.dns_server, args.physical_iface)
    result(not ok, "physical DNS blocked", detail)
    ok, detail = stun_probe(stun_addr, args.physical_iface)
    result(not ok, "physical STUN blocked", detail)

    # Normal sockets must traverse the tunnel.
    ok, detail = stun_probe(stun_addr)
    result(ok, "tunnel STUN", detail)
    stun_mapped_ip = detail.split(":")[0] if ok else ""
    ok2, detail2 = dns_probe(args.dns_server)
    result(ok2, "tunnel DNS", detail2)
    if args.cli:
        exit_ip = cli_exit_ip(args.cli)
        if exit_ip:
            print("INFO: client exit IP: %s; STUN mapped IP: %s" % (exit_ip, stun_mapped_ip or "n/a"))
            if stun_mapped_ip:
                result(stun_mapped_ip == exit_ip, "STUN exit-IP parity", "%s == %s" % (stun_mapped_ip, exit_ip))
        else:
            print("WARN: could not read client exit IP from CLI")

    # IPv6 is blocked in v1; test only if a physical v6 default route exists.
    p = run(["ip", "-6", "route", "show", "table", "main", "default"])
    if p.returncode == 0 and p.stdout.strip():
        ok, detail = tcp6_probe("2606:4700:4700::1111", 443, args.physical_iface)
        result(not ok, "physical IPv6 blocked", detail)
    else:
        print("SKIP: physical IPv6 (no IPv6 default route)")

    print("failures: %d" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
