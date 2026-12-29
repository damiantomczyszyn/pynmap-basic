#!/usr/bin/env python3
"""
--traceroute przez udawane routery, ale na prawdziwym Linuksie, macOS albo Windowsie.

Program zakłada wirtualną kartę sieciową, taką jak VPN, odbiera z niej wszystko,
co system wysyła do 198.18.0.0/16, i odpowiada tak, jak zrobiłyby to trzy
routery i stojące za nimi hosty. Potem uruchamia pynmap i porównuje trasy
z siecią, którą sam udaje:

    ten komputer ─ router 1 ─ router 2 (milczy) ─ router 3 ─ hosty

    sudo python3 ci/tunnel_lab.py

Na Windowsie trzeba do tego konsoli administratora i sterownika Wintun
(https://www.wintun.net); ścieżkę do wintun.dll podaje zmienna WINTUN_DLL.

Linuksowe routery i prawdziwy nmap są w ci/nmap_diff.py, ale inne systemy nie
mają przestrzeni sieciowych. Tutaj pynmap działa też bez uprawnień
administratora, bo wtedy o routerach dowiaduje się zupełnie inaczej.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable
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
LINUX, WINDOWS = sys.platform.startswith("linux"), sys.platform == "win32"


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


def answer(sent: bytes, routers: tuple[str | None, ...] = ROUTERS) -> bytes | None:
    """Co odpowiedziałaby sieć na ten pakiet."""
    ip = parse_ip_header(sent)
    if ip is None:
        return None
    body, quote = sent[ip.header_len:], sent[:ip.header_len + 8]
    if ip.ttl <= len(routers):
        router = routers[ip.ttl - 1]
        return router and icmp(router, 11, 0, bytes(4), quote, 65 - ip.ttl)
    if ip.dst == NOWHERE:
        return icmp(routers[-1], 3, 1, bytes(4), quote, 62)

    ttl = 64 - len(routers)
    if ip.proto == socket.IPPROTO_ICMP and ip.dst != NO_PING:
        query = parse_icmp_header(body)
        return icmp(ip.dst, 0, 0, query.rest, body[8:], ttl) if query.type == 8 else None
    if ip.proto == socket.IPPROTO_UDP:
        return icmp(ip.dst, 3, 3, bytes(4), quote, ttl)
    tcp = parse_tcp_header(body) if ip.proto == socket.IPPROTO_TCP else None
    if tcp is None or tcp.flags & TcpFlags.RST:
        return None
    # RFC 9293, 3.10.7: port otwarty milczy na segment bez SYN i ACK, zamknięty nigdy
    if tcp.dport in OPEN_PORTS and not tcp.flags & (TcpFlags.SYN | TcpFlags.ACK):
        return None
    accepts = tcp.dport in OPEN_PORTS and not tcp.flags & TcpFlags.ACK
    flags = TcpFlags.SYN | TcpFlags.ACK if accepts else TcpFlags.RST
    seq, ack = 1000, (tcp.seq + 1) % 2**32
    if tcp.flags & TcpFlags.ACK:
        seq, ack = tcp.ack, 0
    elif not accepts:
        seq, flags = 0, flags | TcpFlags.ACK
    fields = tcp.dport, tcp.sport, seq, ack, 5 << 4, int(flags), 1024 if accepts else 0
    pseudo = socket.inet_aton(ip.dst) + socket.inet_aton(ip.src) + struct.pack("!HH", ip.proto, 20)
    total = checksum(pseudo + struct.pack("!HHIIBBHHH", *fields, 0, 0))
    return packet(ip.dst, ip.proto, struct.pack("!HHIIBBHHH", *fields, total, 0), ttl)


# ---------------------------------------------------------------------------
# Wirtualna karta: po jednej funkcji na system, każda zwraca (odbierz, wyślij).
# Karta znika razem z programem.
# ---------------------------------------------------------------------------

Card = tuple[Callable[[], bytes], Callable[[bytes], object]]


def run(*command: str) -> None:
    done = subprocess.run(command, capture_output=True, text=True, errors="replace", check=False)
    if done.returncode:
        raise RuntimeError(f"{' '.join(command)}: {done.stdout}{done.stderr}")


def linux_card() -> Card:
    import fcntl

    device = os.open("/dev/net/tun", os.O_RDWR)
    request = fcntl.ioctl(device, 0x400454CA, struct.pack("16sH22x", b"pynmap%d", 0x1001))
    name = request[:16].rstrip(b"\0").decode()
    run("ip", "address", "add", ME, "dev", name)
    run("ip", "link", "set", name, "up")
    run("ip", "route", "add", NETWORK, "dev", name)
    return lambda: os.read(device, 65535), lambda data: os.write(device, data)


def macos_card() -> Card:
    family = struct.pack("!I", socket.AF_INET)       # utun poprzedza nią każdy pakiet
    control = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
    control.connect("com.apple.net.utun_control")
    name = control.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).rstrip(b"\0").decode()
    device = control.detach()
    run("ifconfig", name, "inet", ME, ROUTERS[0], "up")
    run("route", "-n", "add", "-net", NETWORK, "-interface", name)
    return lambda: os.read(device, 65535)[4:], lambda data: os.write(device, family + data)


def windows_card() -> Card:
    import ctypes
    from ctypes import wintypes

    handle, dword = ctypes.c_void_p, wintypes.DWORD
    wintun = ctypes.WinDLL(os.environ["WINTUN_DLL"], use_last_error=True)
    for name, result, *arguments in (                # wintun.h
        ("CreateAdapter", handle, wintypes.LPCWSTR, wintypes.LPCWSTR, handle),
        ("StartSession", handle, handle, dword),
        ("GetReadWaitEvent", handle, handle),
        ("ReceivePacket", handle, handle, ctypes.POINTER(dword)),
        ("ReleaseReceivePacket", None, handle, handle),
        ("AllocateSendPacket", handle, handle, dword),
        ("SendPacket", None, handle, handle),
    ):
        function = getattr(wintun, f"Wintun{name}")
        function.restype, function.argtypes = result, arguments
    wait = ctypes.WinDLL("kernel32").WaitForSingleObject
    wait.argtypes = [handle, dword]

    card = wintun.WintunCreateAdapter("pynmap", "pynmap", None)
    session = card and wintun.WintunStartSession(card, 0x400000)
    if not session:
        raise ctypes.WinError(ctypes.get_last_error())
    arrived = wintun.WintunGetReadWaitEvent(session)

    def receive() -> bytes:
        size = dword()
        while not (place := wintun.WintunReceivePacket(session, ctypes.byref(size))):
            wait(arrived, 1000)
        data = ctypes.string_at(place, size.value)
        wintun.WintunReleaseReceivePacket(session, place)
        return data

    def send(data: bytes) -> None:
        place = wintun.WintunAllocateSendPacket(session, len(data))
        ctypes.memmove(place, data, len(data))
        wintun.WintunSendPacket(session, place)

    # Bez sprawdzania, czy ktoś już nie ma tego adresu, można go używać od razu
    run("netsh", "interface", "ipv4", "set", "interface", "pynmap", "dadtransmits=0")
    run("netsh", "interface", "ipv4", "set", "address", "pynmap", "static", ME, "255.255.0.0")
    return receive, send


def open_card() -> Card:
    """Od tej chwili sieć 198.18.0.0/16 istnieje, a odpowiada w niej ten, kto wziął kartę."""
    card = (linux_card if LINUX else windows_card if WINDOWS else macos_card)()
    deadline = time.monotonic() + 30
    while True:                                      # Windows dodaje adres z opóźnieniem
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind((ME, 0))
            return card
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)


def start_network() -> None:
    receive, send = open_card()

    def serve() -> None:
        while True:
            reply = answer(receive())
            if reply:
                send(reply)

    threading.Thread(target=serve, daemon=True).start()


# ---------------------------------------------------------------------------
# Scenariusze
# ---------------------------------------------------------------------------


Found = tuple[dict[str, str], list[str | None] | None, str | None]


def scan(arguments: str, privileged: bool) -> dict[str, Found]:
    """Co znalazł pynmap: cel -> (stany portów, adresy na trasie, powód odmowy po drodze)."""
    who = {}
    if not privileged and not WINDOWS:               # tam uprawnienia niczego nie zmieniają
        who = {"user": int(os.environ.get("SUDO_UID", 65534)),
               "group": int(os.environ.get("SUDO_GID", 65534)), "extra_groups": []}
    done = subprocess.run(
        [sys.executable, "-X", "utf8", "-m", "pynmap", "-n", "-oJ", "-", *arguments.split()],
        cwd=ROOT, capture_output=True, encoding="utf-8", timeout=60, check=False, **who)
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[-1000:])
    return {
        host["ip"]: (
            {str(port["port"]): port["state"] for port in host["ports"]},
            [hop["ip"] for hop in host["trace"]["hops"]] if "trace" in host else None,
            host["trace"]["stopped_by"] if "trace" in host else None,
        )
        for host in json.loads(done.stdout)["hosts"] if host["up"]
    }


ROUTE = [*ROUTERS, HOST]
# Zapora Windows zatrzymuje odmowy ICMP, a Npcap nie podsłucha ich w tunelu
REFUSED, UNREACHABLE = ("open|filtered",) * 2 if WINDOWS else ("closed", "filtered")
SCENARIOS = {
    # Drugi nie istnieje. O tym, że w tunelu nie ma ARP, Windows ma wiedzieć bez pytania
    f"-sn --traceroute {HOST} {NOWHERE}": {HOST: ({}, ROUTE, None)},
    f"-p 22,80 --traceroute {HOST}": {HOST: ({"22": "closed", "80": "open"}, ROUTE, None)},
    f"-sn --traceroute {HOST} {NO_PING}": {
        HOST: ({}, ROUTE, None), NO_PING: ({}, [*ROUTERS, NO_PING], None)},
    f"-sn -Pn --traceroute {NOWHERE}": {NOWHERE: ({}, list(ROUTERS), "host-unreach")},
    # o porcie UDP wiadomo tylko tyle, ile system powie zwykłemu gniazdu
    f"-sU -p 53 {HOST}": {HOST: ({"53": REFUSED}, None, None)},
    f"-sU -p 53 -Pn {NOWHERE}": {NOWHERE: ({"53": UNREACHABLE}, None, None)},
}


def main() -> int:
    sys.stdout.reconfigure(errors="replace")         # konsola Windowsa nie zna polskich liter
    if not WINDOWS and os.geteuid():
        print("Wirtualną kartę może założyć tylko root: sudo python3 ci/tunnel_lab.py")
        return 2

    def check(scenario: tuple[str, bool]) -> bool:
        arguments, privileged = scenario
        started = time.perf_counter()
        try:
            found: object = scan(arguments, privileged)
        except (RuntimeError, KeyError, ValueError) as exc:
            found = exc
        right = found == SCENARIOS[arguments]
        print(f"  {'zgadza się' if right else 'NIEPRAWDA '}  "
              f"{time.perf_counter() - started:4.1f} s  "
              f"{'root          ' if privileged else 'bez uprawnień '}  {arguments}"
              + ("" if right else f"\n      jest: {found}\n      ma być: {SCENARIOS[arguments]}"))
        return right

    # Npcap nie obsługuje tuneli, a macOS surowych skanów, więc poza Linuksem
    # administrator widzi to samo co zwykły użytkownik
    planned = [(arguments, privileged) for privileged in ((False, True) if LINUX else (False,))
               for arguments in SCENARIOS]
    start_network()
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(check, planned))
    print(f"{sum(results)} z {len(results)} skanów zgodnych z prawdą")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
