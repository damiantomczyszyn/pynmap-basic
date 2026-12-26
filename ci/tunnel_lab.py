#!/usr/bin/env python3
"""
--traceroute przez udawane routery, ale na prawdziwym jądrze Linuksa albo macOS.

Program otwiera wirtualną kartę sieciową (TUN), odbiera z niej wszystko, co
system wysyła do 198.18.0.0/16, i odpowiada tak, jak zrobiłyby to trzy routery
i stojące za nimi hosty. Potem uruchamia pynmap i porównuje trasy z siecią,
którą sam udaje:

    ten komputer ─ router 1 ─ router 2 (milczy) ─ router 3 ─ hosty

    sudo python3 ci/tunnel_lab.py

Linuksowe routery i prawdziwy nmap są w ci/nmap_diff.py, ale macOS nie ma
przestrzeni sieciowych. Tutaj pynmap działa też bez uprawnień administratora,
bo wtedy o routerach dowiaduje się zupełnie inaczej.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import socket
import struct
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pynmap.constants import TcpFlags  # noqa: E402
from pynmap.tcpip import (  # noqa: E402
    checksum,
    parse_icmp_header,
    parse_ip_header,
    parse_tcp_header,
)

NETWORK, ME = "198.18.0.0/16", "198.18.0.1"        # RFC 2544: adresy do testów, nie z internetu
ROUTERS = ("198.18.1.1", None, "198.18.3.1")       # None nie odsyła "time exceeded"
HOST, NO_PING, NOWHERE = "198.18.9.1", "198.18.9.2", "198.18.9.3"
OPEN_PORTS = (80,)
LINUX = sys.platform.startswith("linux")


# ---------------------------------------------------------------------------
# Sieć
# ---------------------------------------------------------------------------


def packet(source: str, protocol: int, body: bytes, ttl: int = 64) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, ttl, protocol, 0,
                         socket.inet_aton(source), socket.inet_aton(ME))
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + body


def icmp(source: str, kind: int, code: int, rest: bytes, data: bytes, ttl: int = 64) -> bytes:
    total = checksum(struct.pack("!BBH", kind, code, 0) + rest + data)
    return packet(source, socket.IPPROTO_ICMP,
                  struct.pack("!BBH", kind, code, total) + rest + data, ttl)


def answer(sent: bytes) -> bytes | None:
    """Co odpowiedziałaby sieć na ten pakiet."""
    ip = parse_ip_header(sent)
    if ip is None:
        return None
    body, quote = sent[ip.header_len:], sent[:ip.header_len + 8]
    if ip.ttl <= len(ROUTERS):
        router = ROUTERS[ip.ttl - 1]
        return router and icmp(router, 11, 0, bytes(4), quote, 65 - ip.ttl)
    if ip.dst == NOWHERE:
        return icmp(ROUTERS[-1], 3, 1, bytes(4), quote, 62)

    ttl = 64 - len(ROUTERS)
    if ip.proto == socket.IPPROTO_ICMP and ip.dst != NO_PING:
        query = parse_icmp_header(body)
        return icmp(ip.dst, 0, 0, query.rest, body[8:], ttl) if query.type == 8 else None
    if ip.proto == socket.IPPROTO_UDP:
        return icmp(ip.dst, 3, 3, bytes(4), quote, ttl)
    tcp = parse_tcp_header(body) if ip.proto == socket.IPPROTO_TCP else None
    if tcp is None or not tcp.flags & TcpFlags.SYN:
        return None
    flags = TcpFlags.ACK | (TcpFlags.SYN if tcp.dport in OPEN_PORTS else TcpFlags.RST)
    fields = tcp.dport, tcp.sport, 1000, (tcp.seq + 1) % 2**32, 5 << 4, int(flags), 1024
    pseudo = socket.inet_aton(ip.dst) + socket.inet_aton(ip.src) + struct.pack("!HH", ip.proto, 20)
    total = checksum(pseudo + struct.pack("!HHIIBBHHH", *fields, 0, 0))
    return packet(ip.dst, ip.proto, struct.pack("!HHIIBBHHH", *fields, total, 0), ttl)


def run(*command: str) -> None:
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)


@contextlib.contextmanager
def tunnel():
    """Wirtualna karta z siecią 198.18.0.0/16 po drugiej stronie; znika razem z programem."""
    if LINUX:
        prefix = b""
        device = os.open("/dev/net/tun", os.O_RDWR)
        request = fcntl.ioctl(device, 0x400454CA, struct.pack("16sH22x", b"pynmap%d", 0x1001))
        name = request[:16].rstrip(b"\0").decode()
        run("ip", "address", "add", ME, "dev", name)
        run("ip", "link", "set", name, "up")
        run("ip", "route", "add", NETWORK, "dev", name)
    else:
        prefix = struct.pack("!I", socket.AF_INET)       # utun dokłada rodzinę adresów
        control = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
        control.connect("com.apple.net.utun_control")
        name = control.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).rstrip(b"\0").decode()
        device = control.detach()
        run("ifconfig", name, "inet", ME, ROUTERS[0], "up")
        run("route", "-n", "add", "-net", NETWORK, "-interface", name)

    def serve() -> None:
        while True:
            reply = answer(os.read(device, 65535)[len(prefix):])
            if reply:
                os.write(device, prefix + reply)

    threading.Thread(target=serve, daemon=True).start()
    yield


# ---------------------------------------------------------------------------
# Scenariusze
# ---------------------------------------------------------------------------


def traces(arguments: str, privileged: bool) -> dict[str, tuple[list[str | None], str | None]]:
    """Trasy, które znalazł pynmap: cel -> (adresy, powód odmowy)."""
    who = {}
    if not privileged:
        who = {"user": int(os.environ.get("SUDO_UID", 65534)),
               "group": int(os.environ.get("SUDO_GID", 65534)), "extra_groups": []}
    done = subprocess.run(
        [sys.executable, "-m", "pynmap", "-n", "--traceroute", "-oJ", "-", *arguments.split()],
        cwd=ROOT, capture_output=True, text=True, timeout=60, check=False, **who)
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[-1000:])
    return {
        host["ip"]: ([hop["ip"] for hop in host["trace"]["hops"]], host["trace"]["stopped_by"])
        for host in json.loads(done.stdout)["hosts"]
    }


SCENARIOS = {
    f"-sn {HOST}": {HOST: ([*ROUTERS, HOST], None)},
    f"-p 22,80 {HOST}": {HOST: ([*ROUTERS, HOST], None)},
    f"-sn {HOST} {NO_PING}": {
        HOST: ([*ROUTERS, HOST], None), NO_PING: ([*ROUTERS, NO_PING], None)},
    f"-sn -Pn {NOWHERE}": {NOWHERE: (list(ROUTERS), "host-unreach")},
}


def main() -> int:
    if os.geteuid():
        print("Wirtualną kartę może założyć tylko root: sudo python3 ci/tunnel_lab.py")
        return 2

    def check(scenario: tuple[str, bool]) -> bool:
        arguments, privileged = scenario
        try:
            found: object = traces(arguments, privileged)
        except (RuntimeError, KeyError, ValueError) as exc:
            found = exc
        right = found == SCENARIOS[arguments]
        print(f"  {'zgadza się' if right else 'NIEPRAWDA '}  "
              f"{'root          ' if privileged else 'bez uprawnień '}  {arguments}"
              + ("" if right else f"\n      jest: {found}\n      ma być: {SCENARIOS[arguments]}"))
        return right

    # Surowe pakiety pynmap wysyła tylko na Linuksie, gdzie indziej root niczego nie zmienia
    planned = [(arguments, privileged) for privileged in ((False, True) if LINUX else (False,))
               for arguments in SCENARIOS]
    with tunnel(), ThreadPoolExecutor(4) as pool:
        results = list(pool.map(check, planned))
    print(f"{sum(results)} z {len(results)} tras zgodnych z prawdą")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
