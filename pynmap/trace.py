"""
--packet-trace: każdy wysłany i odebrany pakiet w jednym wierszu.

Odpowiednik PacketTrace (tcpip.cc) i ippackethdrinfo() (netutil.cc), w tym samym
formacie:

    SENT (0.0520s) TCP 10.0.0.1:52210 > 10.0.0.2:80 S ttl=64 id=1414 iplen=44  seq=12 win=1024 ...
    RCVD (0.0525s) TCP 10.0.0.2:80 > 10.0.0.1:52210 SA ttl=64 id=0 iplen=44  seq=34 win=64240 ...

Zwykłe gniazda (-sT, -sU) pakietów nie pokazują. Tam widać to, co wie o nich
program: próbę połączenia i jej wynik, wysłany datagram, błąd ICMP. Wszystko
idzie na stderr, żeby nie mieszać się z raportem.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import time
from collections.abc import Callable

from .constants import Reason, TcpFlags
from .tcpip import (
    ICMP_HEADER_LEN,
    TCP_HEADER_LEN,
    IPHeader,
    parse_icmp_header,
    parse_icmp_quote,
    parse_ip_header,
    parse_tcp_header,
)

SENT, RECEIVED = "SENT", "RCVD"

# Kolejność jak w tcpdumpie
_FLAG_LETTERS = (
    (TcpFlags.SYN, "S"), (TcpFlags.FIN, "F"), (TcpFlags.RST, "R"), (TcpFlags.PSH, "P"),
    (TcpFlags.ACK, "A"), (TcpFlags.URG, "U"), (TcpFlags.ECE, "E"), (TcpFlags.CWR, "C"),
)

# "Destination unreachable" (typ 3): {dst}, {proto} i {port} z cytowanego pakietu
_UNREACHABLE = {
    0: "Network {dst} unreachable",
    1: "Host {dst} unreachable",
    2: "Protocol {proto} unreachable",
    3: "Port {port} unreachable",
    4: "Fragmentation required",
    9: "Destination network {dst} administratively prohibited",
    10: "Destination host {dst} administratively prohibited",
    13: "Communication administratively prohibited by filtering",
}
_WITH_IDENTIFIER = {
    0: "Echo reply", 8: "Echo request", 13: "Timestamp request", 14: "Timestamp reply",
}


class PacketTrace:
    """Wypisuje pakiety. Czas liczy od swojego powstania, czyli od startu programu."""

    def __init__(
        self,
        write: Callable[[str], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        # Jedno write() zamiast print(): wiersze z różnych wątków nie mogą się skleić
        self._write = write or (lambda text: sys.stderr.write(f"{text}\n"))
        self._clock = clock
        self._started = clock()

    def line(self, kind: str, text: str) -> None:
        self._write(f"{kind} ({self._clock() - self._started:.4f}s) {text}")

    def packet(self, kind: str, packet: bytes) -> None:
        """Pakiet od nagłówka IP, wysłany albo odebrany surowym socketem."""
        self.line(kind, describe_packet(packet))

    def arp(self, kind: str, frame: bytes) -> None:
        """Ramka ethernetowa z pytaniem albo odpowiedzią ARP."""
        self.line(kind, f"ARP {describe_arp(frame[14:])}")

    def connect(self, ip: str, port: int, code: int) -> None:
        """Próba connect(), a potem jej wynik."""
        # Kodów z Windowsa (np. 10061) strerror() nie zna, za to zna je moduł socket
        errors = getattr(socket, "errorTab", {})
        result = "Connected" if code == 0 else errors.get(code) or os.strerror(code)
        self.line("CONN", f"TCP localhost > {_endpoint(ip, port)} => {result}")

    def datagram(
        self, kind: str, sock: socket.socket, size: int, ttl: int | None = None
    ) -> None:
        """Datagram UDP; ze zwykłego gniazda nie widać pól nagłówka IP poza TTL."""
        ends = [_endpoint(*end[:2]) for end in (sock.getsockname(), sock.getpeername())]
        source, target = ends if kind == SENT else reversed(ends)
        header = 28 if sock.family == socket.AF_INET else 48
        self.line(kind, f"UDP {source} > {target} "
                        f"{f'ttl={ttl} ' if ttl else ''}iplen={header + size}")

    def icmp_error(
        self, sock: socket.socket, reason: Reason, sender: str | None, ttl: int | None
    ) -> None:
        """Błąd ICMP, który wywołał nasz datagram. Poza Linuksem nie wiadomo, od kogo."""
        port = sock.getpeername()[1]
        self.line(RECEIVED, f"ICMP [{sender or '??'} > {sock.getsockname()[0]} {reason}, "
                            f"port {port}/udp]{f' IP [ttl={ttl} ]' if ttl else ''}")


def _endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def describe_packet(packet: bytes) -> str:
    """Pakiet IPv4 w jednym wierszu."""
    ip = parse_ip_header(packet)
    if ip is None:
        return "BOGUS!  Can't parse supposed IP packet"
    body = packet[ip.header_len:]
    header = f"ttl={ip.ttl} id={ip.ip_id} iplen={ip.total_length} "
    if ip.proto == socket.IPPROTO_TCP:
        return _describe_tcp(ip, body, header)
    if ip.proto == socket.IPPROTO_ICMP:
        return _describe_icmp(ip, body, header)
    if ip.proto == socket.IPPROTO_UDP and len(body) >= 8:
        source, target = struct.unpack("!HH", body[:4])
        return f"UDP {ip.src}:{source} > {ip.dst}:{target} {header}"
    return f"Unknown protocol ({ip.proto}) {ip.src} > {ip.dst}: {header}"


def _describe_tcp(ip: IPHeader, body: bytes, header: str) -> str:
    tcp = parse_tcp_header(body)
    if tcp is None:
        return f"TCP {ip.src}:?? > {ip.dst}:?? ?? {header} (incomplete)"
    flags = "".join(letter for flag, letter in _FLAG_LETTERS if tcp.flags & flag)
    options = describe_tcp_options(body[TCP_HEADER_LEN:tcp.header_len])
    return (f"TCP {ip.src}:{tcp.sport} > {ip.dst}:{tcp.dport} {flags} {header} "
            f"seq={tcp.seq} win={tcp.window} {options}")


def describe_tcp_options(data: bytes) -> str:
    """Np. "<mss 1460,nop,wscale 7>"; pusty napis, gdy opcji nie ma albo są zepsute."""
    found = []
    while data:
        kind, size = data[0], 1
        if kind > 1:
            size = data[1] if len(data) > 1 else 0
            if not 2 <= size <= len(data):
                return ""
        value = data[2:size]
        if kind == 8 and size == 10:
            found.append("timestamp {} {}".format(*struct.unpack("!II", value)))
        else:
            found.append({
                (0, 1): "eol", (1, 1): "nop", (4, 2): "sackOK",
                (2, 4): f"mss {int.from_bytes(value, 'big')}",
                (3, 3): f"wscale {int.from_bytes(value, 'big')}",
            }.get((kind, size), f"option {kind}"))
        data = data[size:]
    return f"<{','.join(found)}>" if found else ""


def _describe_icmp(ip: IPHeader, body: bytes, header: str) -> str:
    icmp = parse_icmp_header(body)
    if icmp is None:
        return f"ICMP {ip.src} > {ip.dst} [??] {header}"
    name, fields = _WITH_IDENTIFIER.get(icmp.type, "Unknown type"), ""
    quote = parse_icmp_quote(body[ICMP_HEADER_LEN:]) if icmp.type == 3 else None
    if icmp.type in _WITH_IDENTIFIER:
        fields = "id={} seq={}".format(*struct.unpack("!HH", icmp.rest))
        if icmp.type in (13, 14) and len(body) >= 20:
            fields += " orig={} recv={} trans={}".format(*struct.unpack("!3I", body[8:20]))
    elif icmp.type == 11:
        name = "TTL=0 during reassembly" if icmp.code else "TTL=0 during transit"
    elif icmp.type == 3 and quote is None:
        name = "Destination unreachable"
    elif icmp.type == 3:
        name = _UNREACHABLE.get(icmp.code, "Destination unreachable (unknown code)").format(
            dst=quote.ip.dst, proto=quote.ip.proto, port=quote.ports[1])
    return (f"ICMP [{ip.src} > {ip.dst} {name} (type={icmp.type}/code={icmp.code}) {fields}] "
            f"IP [{header}]")


def describe_arp(packet: bytes) -> str:
    if len(packet) < 28:
        return "?? (incomplete)"
    sender = socket.inet_ntoa(packet[14:18])
    if packet[7] == 1:
        return f"who-has {socket.inet_ntoa(packet[24:28])} tell {sender}"
    return f"reply {sender} is-at {':'.join(f'{byte:02X}' for byte in packet[8:14])}"
