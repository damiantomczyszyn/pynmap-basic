"""
Szesnaście sond -O: jak wyglądają i po czym poznać odpowiedź na każdą z nich.

    S1–S6     SYN do otwartego portu, co 100 ms, za każdym razem z innymi opcjami
    IE1, IE2  echo ICMP; pierwsze z kodem 9, choć taki nie istnieje
    U1        datagram UDP do zamkniętego portu
    ECN       SYN z prośbą o Explicit Congestion Notification
    T2–T4     bez flag, SYN+FIN+URG+PSH i ACK do otwartego portu
    T5–T7     SYN, ACK i FIN+PSH+URG do zamkniętego portu

Rozmiary okien, kolejność opcji i dziwne flagi są takie jak w nmapie (osscan2.cc),
bo tylko na takie same pytania można dostać odpowiedzi porównywalne z jego bazą.
Zmierzyliśmy je, podsłuchując nmapa 7.94.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from .constants import TcpFlags
from .os_fingerprint import SEQUENCE_PROBES, TcpReply
from .tcpip import (
    ICMP_HEADER_LEN,
    IPPROTO_ICMP,
    IPPROTO_TCP,
    IPPROTO_UDP,
    build_icmp_query,
    build_mss_option,
    build_tcp_probe,
    build_udp_probe,
    parse_icmp_header,
    parse_icmp_quote,
    parse_ip_header,
    random_seq,
)

# Kolejność wysyłania. Odpowiedzi na sąsiednie sondy mówią, jak rosną liczniki celu,
# więc S1–S6, IE1 i IE2 oraz T5–T7 muszą iść jedna po drugiej.
ORDER = (*SEQUENCE_PROBES, "IE1", "IE2", "U1", "ECN", "T2", "T3", "T4", "T5", "T6", "T7")

_NOP, _END, _SACK_PERMITTED = b"\x01", b"\x00", b"\x04\x02"
_TIMESTAMP = struct.pack("!BBII", 8, 10, 0xFFFFFFFF, 0)
_NO_FLAGS = TcpFlags(0)


def _scale(shift: int) -> bytes:
    """Opcja "window scale"."""
    return bytes((3, 3, shift))


@dataclass(frozen=True)
class _TcpProbe:
    flags: TcpFlags
    window: int
    options: bytes
    to_open: bool = True                 # False = do zamkniętego portu
    df: bool = False
    acked: bool = True                   # czy pole ACK ma numer, czy zero
    reserved: int = 0
    urgent: int = 0


_SYN = TcpFlags.SYN
_ODD_OPTIONS = _NOP + build_mss_option(265) + _TIMESTAMP + _SACK_PERMITTED

_TCP_PROBES = {
    "S1": _TcpProbe(_SYN, 1, _scale(10) + _NOP + build_mss_option(1460) + _TIMESTAMP
                    + _SACK_PERMITTED),
    "S2": _TcpProbe(_SYN, 63, build_mss_option(1400) + _scale(0) + _SACK_PERMITTED + _TIMESTAMP
                    + _END),
    "S3": _TcpProbe(_SYN, 4, _TIMESTAMP + _NOP * 2 + _scale(5) + _NOP + build_mss_option(640)),
    "S4": _TcpProbe(_SYN, 4, _SACK_PERMITTED + _TIMESTAMP + _scale(10) + _END),
    "S5": _TcpProbe(_SYN, 16, build_mss_option(536) + _SACK_PERMITTED + _TIMESTAMP + _scale(10)
                    + _END),
    "S6": _TcpProbe(_SYN, 512, build_mss_option(265) + _SACK_PERMITTED + _TIMESTAMP),
    "ECN": _TcpProbe(_SYN | TcpFlags.ECE | TcpFlags.CWR, 3, _scale(10) + _NOP
                     + build_mss_option(1460) + _SACK_PERMITTED + _NOP * 2,
                     acked=False, reserved=8, urgent=0xF7F5),
    "T2": _TcpProbe(_NO_FLAGS, 128, _scale(10) + _ODD_OPTIONS, df=True),
    "T3": _TcpProbe(_SYN | TcpFlags.FIN | TcpFlags.URG | TcpFlags.PSH, 256,
                    _scale(10) + _ODD_OPTIONS),
    "T4": _TcpProbe(TcpFlags.ACK, 1024, _scale(10) + _ODD_OPTIONS, df=True),
    "T5": _TcpProbe(_SYN, 31337, _scale(10) + _ODD_OPTIONS, to_open=False),
    "T6": _TcpProbe(TcpFlags.ACK, 32768, _scale(10) + _ODD_OPTIONS, to_open=False, df=True),
    "T7": _TcpProbe(TcpFlags.FIN | TcpFlags.PSH | TcpFlags.URG, 65535,
                    _scale(15) + _ODD_OPTIONS, to_open=False),
}

# Każda sonda TCP i UDP ma własny port źródłowy, po nim poznajemy odpowiedź
_NUMBERED = (*_TCP_PROBES, "U1")
SOURCE_PORTS = len(_NUMBERED)

_ECHO_REPLY, _UNREACHABLE, _PORT_UNREACHABLE = 0, 3, 3
ICMP_REPLIES = (_ECHO_REPLY, _UNREACHABLE)

_UDP_DATA, _UDP_IP_ID = b"C" * 300, 0x1042
_ECHO_SEQ = 295                          # nmap wysyła 295 i 296
_ECHO_DATA = {"IE1": bytes(120), "IE2": bytes(150)}


@dataclass(frozen=True)
class OsPorts:
    """Porty, które pytamy. Zamknięte bywają zgadnięte, gdy skan żadnego nie znalazł."""

    open_tcp: int | None
    closed_tcp: int
    closed_udp: int
    closed_tcp_is_known: bool = True


class ProbeSet:
    """Komplet sond do jednego hosta, ze świeżymi numerami sekwencyjnymi."""

    def __init__(
        self, source: str, target: str, ports: OsPorts, first_source_port: int, ttl: int = 64
    ):
        self._target = target
        self._ports = ports
        self._ident = int.from_bytes(os.urandom(2), "big") % 0xFFFF        # drugie echo ma o 1 więcej
        self._sources = {name: first_source_port + n for n, name in enumerate(_NUMBERED)}
        self._names = {port: name for name, port in self._sources.items()}
        self.packets = dict(self._build(source, ttl))

    def _build(self, source: str, ttl: int):
        ends, seq, ack = (source, self._target), random_seq(), random_seq()
        for name in ORDER:
            if name in _ECHO_DATA:
                second = name == "IE2"
                yield name, build_icmp_query(
                    *ends, 8, (self._ident + second), ttl, _ECHO_SEQ + second,
                    code=0 if second else 9, data=_ECHO_DATA[name], tos=4 if second else 0,
                    df=not second,
                )
            elif name == "U1":
                yield name, build_udp_probe(
                    *ends, self._sources[name], self._ports.closed_udp, _UDP_DATA, ttl, _UDP_IP_ID)
            else:
                probe = _TCP_PROBES[name]
                port = self._ports.open_tcp if probe.to_open else self._ports.closed_tcp
                if port is None:
                    continue
                # Numery S1–S6 rosną o jeden, żeby cel nie wziął ich za jedno połączenie
                step = SEQUENCE_PROBES.index(name) if name in SEQUENCE_PROBES else 0
                yield name, build_tcp_probe(
                    *ends, self._sources[name], port, seq + step, probe.flags,
                    ack=ack if probe.acked else 0, window=probe.window, ttl=ttl,
                    options=probe.options, urgent=probe.urgent, reserved=probe.reserved,
                    df=probe.df,
                )

    def recognise(self, packet: bytes) -> str | None:
        """Na którą sondę odpowiada ten pakiet; None, gdy na żadną albo jest uszkodzony."""
        ip = parse_ip_header(packet)
        if ip is None or ip.src != self._target:
            return None
        body = packet[ip.header_len:]
        if ip.proto == IPPROTO_TCP:
            if len(body) < 20 or TcpReply(packet).options is None:
                return None
            sender, receiver = struct.unpack("!HH", body[:4])
            name = self._names.get(receiver)
            probe = _TCP_PROBES.get(name)
            if probe is None:
                return None
            asked = self._ports.open_tcp if probe.to_open else self._ports.closed_tcp
            return name if sender == asked else None
        icmp = parse_icmp_header(body) if ip.proto == IPPROTO_ICMP else None
        if icmp is None:
            return None
        if icmp.type == _ECHO_REPLY:
            numbers = struct.unpack("!HH", icmp.rest)
            return {(self._ident, _ECHO_SEQ): "IE1",
                    (self._ident + 1, _ECHO_SEQ + 1): "IE2"}.get(numbers)
        if (icmp.type, icmp.code) == (_UNREACHABLE, _PORT_UNREACHABLE):
            quote = parse_icmp_quote(body[ICMP_HEADER_LEN:])
            if quote and (quote.ip.proto, quote.ip.dst, quote.ports) == (
                IPPROTO_UDP, self._target, (self._sources["U1"], self._ports.closed_udp)
            ):
                return "U1"
        return None
