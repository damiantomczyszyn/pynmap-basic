"""
Jedna sonda do śledzenia trasy: jak ją wysłać i jak poznać, kto odpowiedział.

O tym, o co i kiedy pytać, decyduje traceroute.py. Tutaj jest tylko to, co
zależy od systemu i uprawnień:

    RawTransport      Linux z CAP_NET_RAW: własne pakiety TCP, UDP i ICMP, jak w nmapie
    ThreadTransport   bez uprawnień: zwykłe wywołanie systemowe, które czeka na odpowiedź
        Linux           dowolne gniazdo z ustawionym TTL; o tym, który router wyrzucił
                        pakiet, jądro mówi w kolejce błędów
        Windows, macOS  systemowe echo ICMP, a dla celów, które na nie milczą,
                        równolegle connect() do portu, o którym wiemy, że odpowiada
"""

from __future__ import annotations

import errno
import itertools
import os
import queue
import selectors
import socket
import struct
import sys
import threading
from dataclasses import dataclass, field

from .bpf import accept_only_icmp_types, accept_only_ports
from .constants import Reason, TcpFlags
from .engine import ScanOptions, clock, pick_source_port
from .scan_udp import read_datagram, read_icmp_error, want_icmp_details
from .targets import Target
from .tcpip import (
    ICMP_HEADER_LEN,
    IPPROTO_ICMP,
    IPPROTO_TCP,
    IPPROTO_UDP,
    build_icmp_message,
    build_icmp_query,
    build_tcp_probe,
    build_udp_probe,
    icmp_error_reason,
    parse_icmp_header,
    parse_icmp_quote,
    parse_ip_header,
    random_seq,
)
from .trace import RECEIVED, SENT
from .udp_payloads import payloads_for
from .winsock import disable_syn_retransmissions, icmp_echo

# Tyle czekamy na router albo cel (traceroute.cc: PROBE_TIMEOUT)
ANSWER_TIMEOUT_S = 1.0

# Każda próba do tego samego hosta ma inny port źródłowy, więc NAT po drodze
# widzi osobne połączenia. 30 skoków po 3 próby mieści się z zapasem.
_SOURCE_PORTS = 128

_ECHO_REPLY, _TIME_EXCEEDED, _TIMESTAMP_REPLY = 0, 11, 14
_ICMPV6_ECHO = 128
_REFUSED = {errno.ECONNREFUSED, 10061}              # 10061: to samo na Windowsie
_LINGER_RST = struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)


@dataclass(frozen=True)
class Question:
    """Pakiet, którym pytamy. Cel powinien umieć na niego odpowiedzieć."""

    protocol: str                        # "tcp", "udp" albo "icmp"
    port: int | None = None              # tylko TCP i UDP
    flags: TcpFlags = TcpFlags.SYN       # tylko TCP
    icmp_type: int = 8                   # 8 = echo, 13 = timestamp


ECHO = Question("icmp")


@dataclass(eq=False)
class Probe:
    """Jedna próba: pakiet, który ma dojść najwyżej do routera numer `ttl`."""

    target: Target
    questions: tuple[Question, ...]      # zadawane naraz; wystarczy odpowiedź na jedno
    ttl: int
    number: int = 0                      # która z kolei do tego hosta
    tryno: int = 0                       # która z kolei z tym TTL
    source: str | None = None            # nasz adres
    owner: object = field(default=None, repr=False)     # dla algorytmu, który pyta


@dataclass(frozen=True)
class Answer:
    probe: Probe
    question: Question
    sender: str
    rtt_ms: float
    ttl: int | None = None               # z jakim TTL przyszła, o ile wiadomo
    error: Reason | None = None          # błąd ICMP; None = zwykła odpowiedź celu


# ---------------------------------------------------------------------------
# Linux z CAP_NET_RAW
# ---------------------------------------------------------------------------


class RawTransport:
    """Pakiety budujemy sami, a odpowiedzi czytamy z surowych socketów."""

    max_waiting = 1000                   # sonda zajmuje tu tylko miejsce w słowniku

    def __init__(self, opts: ScanOptions):
        self._trace = opts.trace
        self._first_port = pick_source_port()
        self._ident = int.from_bytes(os.urandom(2), "big")
        self._numbers = itertools.count()
        # (cel, protokół, numer z pakietu) -> sonda i chwila wysłania
        self._sent: dict[tuple[str, str, int], tuple[Probe, float]] = {}
        self._selector = selectors.DefaultSelector()
        self._open_sockets()

    def _open_sockets(self) -> None:
        self._out = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        self._out.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        for protocol in (IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP):
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol)
            sock.setblocking(False)
            if protocol == IPPROTO_ICMP:
                accept_only_icmp_types(
                    sock, (_ECHO_REPLY, 3, _TIME_EXCEEDED, _TIMESTAMP_REPLY))
            else:
                accept_only_ports(sock, self._first_port, self._first_port + _SOURCE_PORTS - 1)
            self._selector.register(sock, selectors.EVENT_READ)

    def close(self) -> None:
        for key in list(self._selector.get_map().values()):
            key.fileobj.close()
        self._selector.close()
        self._out.close()

    def send(self, probe: Probe) -> None:
        packet, number = self._build(probe)
        self._sent[probe.target.ip, probe.questions[0].protocol, number] = probe, clock()
        try:
            self._out.sendto(packet, (probe.target.ip, 0))
        except OSError:
            return                       # pełny bufor albo reguła firewalla: jak zgubiony pakiet
        if self._trace:
            self._trace.packet(SENT, packet)

    def _build(self, probe: Probe) -> tuple[bytes, int]:
        """Pakiet oraz numer, po którym poznamy odpowiedź."""
        question, ends = probe.questions[0], (probe.source, probe.target.ip)
        if question.protocol == "icmp":
            number = next(self._numbers) & 0xFFFF
            return build_icmp_query(
                *ends, question.icmp_type, self._ident, probe.ttl, number), number
        number = self._first_port + probe.number % _SOURCE_PORTS
        if question.protocol == "udp":
            payloads = payloads_for(question.port)
            return build_udp_probe(*ends, number, question.port,
                                   payloads[probe.tryno % len(payloads)], probe.ttl), number
        return build_tcp_probe(
            *ends, number, question.port, random_seq(), question.flags,
            ack=random_seq() if question.flags & TcpFlags.ACK else 0,
            mss=1460 if question.flags & TcpFlags.SYN else None, ttl=probe.ttl,
        ), number

    def wait(self, timeout_s: float) -> list[Answer]:
        """Odpowiedzi, które przyszły; czeka na pierwszą najwyżej tyle sekund."""
        answers = []
        for key, _mask in self._selector.select(max(0.0, timeout_s)):
            for _ in range(self.max_waiting):
                try:
                    packet = key.fileobj.recv(65535)
                except OSError:
                    break                # bufor opróżniony
                answer = self._recognise(packet, clock())
                if answer:
                    answers.append(answer)
                    if self._trace:
                        self._trace.packet(RECEIVED, packet)
        return answers

    def _recognise(self, packet: bytes, now: float) -> Answer | None:
        """Czyja to odpowiedź i na którą sondę; None dla cudzych pakietów."""
        ip = parse_ip_header(packet)
        if ip is None:
            return None
        body, target, error = packet[ip.header_len:], ip.src, None
        if ip.proto == IPPROTO_ICMP:
            icmp = parse_icmp_header(body)
            if icmp is None:
                return None
            if icmp.type in (_ECHO_REPLY, _TIMESTAMP_REPLY):
                protocol, ports = IPPROTO_ICMP, struct.unpack("!HH", icmp.rest)
            else:
                error = icmp_error_reason(icmp.type, icmp.code)
                quote = parse_icmp_quote(body[ICMP_HEADER_LEN:])
                if quote is None or error is None or (
                    icmp.type == _TIME_EXCEEDED and icmp.code      # nie złożył fragmentów
                ):
                    return None
                target, protocol = quote.ip.dst, quote.ip.proto
                ports = (quote.icmp_ident, quote.icmp_seq) if protocol == IPPROTO_ICMP \
                    else quote.ports[::-1]
        elif len(body) >= 4:
            protocol, ports = ip.proto, struct.unpack("!HH", body[:4])
        else:
            return None

        name = {IPPROTO_TCP: "tcp", IPPROTO_UDP: "udp", IPPROTO_ICMP: "icmp"}.get(protocol)
        probe, sent_at = self._sent.get((target, name, ports[1]), (None, 0.0))
        if probe is None:
            return None
        question = probe.questions[0]
        if ports[0] != (self._ident if name == "icmp" else question.port):
            return None
        return Answer(probe, question, ip.src, (now - sent_at) * 1000, ip.ttl, error)


# ---------------------------------------------------------------------------
# Bez uprawnień
# ---------------------------------------------------------------------------


class ThreadTransport:
    """Każde pytanie to wywołanie, które czeka na odpowiedź, więc ma własny wątek."""

    max_waiting = 100                    # każda sonda zajmuje wątek i gniazdo

    def __init__(self, opts: ScanOptions):
        self._trace = opts.trace
        self._source_ip = opts.source_ip
        self._answers: queue.SimpleQueue[Answer] = queue.SimpleQueue()

    def close(self) -> None:
        """Wątki same skończą się najpóźniej po ANSWER_TIMEOUT_S."""

    def send(self, probe: Probe) -> None:
        for question in probe.questions:
            threading.Thread(target=self._ask, args=(probe, question), daemon=True).start()

    def wait(self, timeout_s: float) -> list[Answer]:
        answers = []
        try:
            answers.append(self._answers.get(timeout=max(0.0, timeout_s)))
            while True:
                answers.append(self._answers.get_nowait())
        except queue.Empty:
            return answers

    def _ask(self, probe: Probe, question: Question) -> None:
        port = f":{question.port}" if question.port else ""
        name = f"{question.protocol.upper()} {probe.target.ip}{port} ttl={probe.ttl}"
        if self._trace:
            self._trace.line(SENT, name)
        try:
            answer = ask(probe, question, self._source_ip)
        except OSError:
            return                       # np. brak trasy: jak zgubiony pakiet
        if answer:
            if self._trace:
                self._trace.line(RECEIVED, f"{answer.sender} {answer.error or 'reply'} to {name}")
            self._answers.put(answer)


def ask(probe: Probe, question: Question, source_ip: str | None = None) -> Answer | None:
    """Wysyła sondę zwykłym wywołaniem systemowym i czeka na odpowiedź."""
    if question.protocol == "icmp" and sys.platform == "win32":
        started = clock()
        found = icmp_echo(probe.target.ip, probe.ttl, ANSWER_TIMEOUT_S)
        return found and _answer(probe, question, started, *found)
    if question.protocol == "icmp" and not sys.platform.startswith("linux"):
        return _echo_with_ip_header(probe)

    with _open(probe, question) as sock:
        if source_ip:
            sock.bind((source_ip, 0))
        started = clock()
        code, ttl = sock.connect_ex((probe.target.ip, question.port or 0)), None
        if question.protocol == "tcp":
            answered = code == 0 or code in _REFUSED
        else:
            payloads = [build_icmp_message(_ICMPV6_ECHO if probe.target.is_ipv6 else 8, 0)] \
                if question.protocol == "icmp" else payloads_for(question.port)
            sock.send(payloads[probe.tryno % len(payloads)])
            code, ttl, _reply = read_datagram(sock)
            answered = code == 0
        sock.setblocking(False)                  # na błąd ICMP już się naczekaliśmy
        found = (None, probe.target.ip, ttl) if answered else read_icmp_error(sock)
        return found and _answer(probe, question, started, *found)


def _answer(
    probe: Probe, question: Question, started: float, error: Reason | None, sender: str,
    ttl: int | None,
) -> Answer:
    rtt_ms = (clock() - started) * 1000
    return Answer(probe, question, sender, rtt_ms, ttl,
                  None if error is Reason.ECHOREPLY else error)


def _open(probe: Probe, question: Question) -> socket.socket:
    """Gniazdo z ograniczonym TTL, które samo mówi, co się stało z pakietem."""
    v6 = probe.target.is_ipv6
    kind, protocol = socket.SOCK_DGRAM, 0
    if question.protocol == "tcp":
        kind = socket.SOCK_STREAM
    elif question.protocol == "icmp":
        protocol = socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP
    sock = socket.socket(probe.target.family, kind, protocol)
    try:
        if v6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, probe.ttl)
        else:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, probe.ttl)
        if question.protocol == "tcp":
            # Cel, który przyjął połączenie, dostanie RST zamiast czekać na nasze dane
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _LINGER_RST)
            disable_syn_retransmissions(sock)
        want_icmp_details(sock)
        sock.settimeout(ANSWER_TIMEOUT_S)
    except BaseException:
        sock.close()
        raise
    return sock


def _echo_with_ip_header(probe: Probe) -> Answer | None:
    """
    Echo przez gniazdo ICMP w systemach BSD, a więc i na macOS.

    Inaczej niż na Linuksie takie gniazdo dostaje cały pakiet, z nagłówkiem IP,
    i to każdy, który przyszedł, także błędy od routerów. Swoje wybieramy sami.
    """
    ident, number = os.getpid() & 0xFFFF, int.from_bytes(os.urandom(2), "big")
    deadline = clock() + ANSWER_TIMEOUT_S
    with _open(probe, ECHO) as sock:
        started = clock()
        sock.sendto(build_icmp_message(8, ident, number), (probe.target.ip, 0))
        while (left := deadline - clock()) > 0:
            sock.settimeout(left)
            try:
                packet = sock.recv(65535)
            except TimeoutError:
                break
            ip = parse_ip_header(packet)
            icmp = parse_icmp_header(packet[ip.header_len:]) if ip else None
            if icmp is None:
                continue
            if icmp.type == _ECHO_REPLY:
                if struct.unpack("!HH", icmp.rest) == (ident, number):
                    return _answer(probe, ECHO, started, None, ip.src, ip.ttl)
                continue
            error = icmp_error_reason(icmp.type, icmp.code)
            quote = parse_icmp_quote(packet[ip.header_len + ICMP_HEADER_LEN:])
            if error and quote and quote.ip.proto == IPPROTO_ICMP and (
                quote.ip.dst, quote.icmp_ident, quote.icmp_seq
            ) == (probe.target.ip, ident, number):
                return _answer(probe, ECHO, started, error, ip.src, ip.ttl)
    return None


def tracing_problem() -> str | None:
    """Dlaczego na tym systemie nie da się śledzić trasy; None, gdy się da."""
    if sys.platform == "win32" or sys.platform.startswith("linux"):
        return None
    if can_ping_without_privileges():
        return None
    return "ten system nie pozwala wysyłać echa ICMP przez zwykłe gniazdo"


def can_ping_without_privileges() -> bool:
    """
    Czy system daje gniazdo ICMP bez uprawnień.

    macOS każdemu, Linux grupom z net.ipv4.ping_group_range, Windows i FreeBSD nikomu.
    """
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP).close()
    except OSError:
        return False
    return True
