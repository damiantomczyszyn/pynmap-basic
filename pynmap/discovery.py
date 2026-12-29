"""
Wykrywanie hostów — odpowiednik massping() i arpping() z targets.cc.

Zanim zaczniemy skanować porty, sprawdzamy, które adresy żyją. W sieci /24
zwykle odpowiada kilkanaście z 256, a każdy martwy adres kosztowałby pełne
timeouty na każdym porcie. Przy okazji mierzymy RTT, więc skan portów od
początku wie, jak długo czekać.

To ten sam silnik co skan portów (UltraScan), tylko zamiast portów kolejkuje
sondy, a pierwsza odpowiedź kończy pracę nad hostem. Trzy sposoby pytania:

    ArpPing      sieć lokalna, własne ramki ARP. Na ARP host musi
                 odpowiedzieć, żeby w ogóle działać w sieci, więc firewall
                 go nie ukryje.
    RawPing      dalej niż sieć lokalna: ICMP echo (-PE), ICMP timestamp
                 (-PP), TCP SYN (-PS), TCP ACK (-PA)
    ConnectPing  gdy surowy pakiet nie dojdzie: zwykłe connect(). Odmowa też
                 dowodzi, że host żyje. Na Windowsie równolegle pytamy
                 o sieć lokalną przez systemowe ARP.
    UdpPing      -PU, też bez uprawnień: datagram na port, który zwykle jest
                 zamknięty. Przydaje się, gdy firewall filtruje tylko TCP.
"""

from __future__ import annotations

import errno
import socket
import struct
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from enum import Enum

from .constants import PortState, Reason, ScanType, TcpFlags
from .engine import (
    NO_ROUTE,
    HostScanStats,
    Launch,
    Probe,
    ScanOptions,
    UltraScan,
    clock,
)
from .scan_connect import ConnectScanner
from .scan_raw import RawScanner
from .scan_udp import UdpScanner
from .targets import Target
from .tcpip import build_icmp_query, get_source_address, random_seq
from .trace import RECEIVED, SENT
from .winsock import arp_lookup_all, best_route
from .wire import (
    ETH_P_ARP,
    ArpWire,
    ethernet_interface,
    open_arp,
    path_problem,
    raw_scan_available,
)


class PingKind(str, Enum):
    ECHO = "echo"              # -PE
    TIMESTAMP = "timestamp"    # -PP
    SYN = "syn"                # -PS
    ACK = "ack"                # -PA
    UDP = "udp"                # -PU


@dataclass(frozen=True)
class PingProbe:
    kind: PingKind
    port: int = 0


# Domyślny zestaw nmapa: -PE -PS443 -PA80 -PP. Cztery różne pytania, bo
# każde z osobna jakiś firewall blokuje.
DEFAULT_PROBES = (
    PingProbe(PingKind.ECHO),
    PingProbe(PingKind.SYN, 443),
    PingProbe(PingKind.ACK, 80),
    PingProbe(PingKind.TIMESTAMP),
)
DEFAULT_CONNECT_PORTS = (80, 443)

# Na ARP odpowiada się od razu, więc nie ma sensu czekać sekundy z -T3.
_ARP_INITIAL_TIMEOUT_MS = 200


# ---------------------------------------------------------------------------
# Wspólne dla wszystkich sposobów
# ---------------------------------------------------------------------------


class _StopAtFirstAnswer:
    """
    Dokładany do skanera: zmienia skan portów w pytanie "czy żyjesz".

    Stan `filtered` znaczy tu "nie dotarliśmy" i niczego nie rozstrzyga. Każdy
    inny to odpowiedź samego hosta.
    """

    def _answer(self, host, probe, state, reason, now, reason_ttl=None):
        super()._answer(host, probe, state, reason, now, reason_ttl=reason_ttl)
        if state is not PortState.FILTERED:
            host.target.answered = host.target.answered or self._question(probe.port)
            host.abandon()

    def _question(self, port) -> PingProbe | None:
        """O co pytała sonda; --traceroute użyje tego samego pytania."""
        return PingProbe(PingKind.SYN, port)

    def _host_done(self, host: HostScanStats) -> None:
        super()._host_done(host)
        target = host.target
        results = sorted(
            host.portlist.results.values(),
            key=lambda r: (r.state is PortState.FILTERED, r.reason is Reason.NORESPONSE),
        )
        target.up = bool(results) and results[0].state is not PortState.FILTERED
        if results:
            target.up_reason = results[0].reason
            target.up_reason_ttl = results[0].reason_ttl
        if target.up and host.to.srtt >= 0:
            target.rtt = replace(host.to)
        target.problem = host.skip_reason


def _ping_options(
    opts: ScanOptions, questions: Iterable, scan_type: ScanType = ScanType.SYN, **changes
) -> ScanOptions:
    """Opcje skanu portów przerobione na skan sond wykrywających."""
    return replace(
        opts,
        ports=list(questions),
        randomize_ports=False,
        scan_type=scan_type,
        tcp_flags=None,
        # --host-timeout i --defeat-icmp-ratelimit dotyczą skanu portów
        host_timeout_s=float("inf"),
        defeat_icmp_ratelimit=False,
        on_open=None,
        on_slow=None,
        **changes,
    )


class ConnectPing(_StopAtFirstAnswer, ConnectScanner):
    """connect() na kilka portów. Działa wszędzie i bez uprawnień."""


class UdpPing(_StopAtFirstAnswer, UdpScanner):
    """Datagramy na podane porty. Odmowa ICMP od celu dowodzi, że żyje."""

    default_state = PortState.FILTERED       # tu cisza niczego nie sugeruje

    def _answer(self, host, probe, state, reason, now, reason_ttl=None):
        if state is not PortState.FILTERED:  # błąd od routera, patrz RawPing
            super()._answer(host, probe, state, reason, now, reason_ttl=reason_ttl)

    def _icmp_verdict(self, reason: Reason, from_target: bool) -> PortState:
        return PortState.OPEN if from_target else PortState.FILTERED

    def _question(self, port) -> PingProbe:
        return PingProbe(PingKind.UDP, port)


class RawPing(_StopAtFirstAnswer, RawScanner):
    """Surowe pakiety ICMP i TCP. Elementem kolejki jest PingProbe."""

    icmp_types = (0, 3, 11, 14)

    def _question(self, port) -> PingProbe:
        return port

    def _build_packet(self, host: HostScanStats, probe: Probe) -> bytes:
        question: PingProbe = probe.port
        if question.kind is PingKind.SYN:
            return self._build_tcp(host, probe, question.port, TcpFlags.SYN)
        if question.kind is PingKind.ACK:
            return self._build_tcp(host, probe, question.port, TcpFlags.ACK)
        probe.seq = random_seq() & 0xFFFF    # tu: identyfikator ICMP
        icmp_type = 8 if question.kind is PingKind.ECHO else 13
        return build_icmp_query(
            host.source_ip, host.target.ip, icmp_type, probe.seq, ttl=self.ttl
        )

    def _probes_to(self, host: HostScanStats, port: int) -> list[Probe]:
        return [p for p in host.outstanding_probes() if p.port.port == port]

    def _handle_icmp(self, ip, icmp, body, now):
        kind, reason = {
            0: (PingKind.ECHO, Reason.ECHOREPLY),
            14: (PingKind.TIMESTAMP, Reason.TIMESTAMPREPLY),
        }.get(icmp.type, (None, None))
        if kind is None:
            super()._handle_icmp(ip, icmp, body, now)
            return
        host = self._host_at(ip.src)
        if host is None:
            return
        ident = struct.unpack("!H", icmp.rest[:2])[0]
        for probe in host.outstanding_probes():
            if probe.port.kind is kind and probe.seq == ident:
                self._answer(host, probe, PortState.OPEN, reason, now, reason_ttl=ip.ttl)
                return

    def _match_quote(self, host, quote):
        if quote.ip.proto != socket.IPPROTO_ICMP:
            return super()._match_quote(host, quote)
        for probe in host.outstanding_probes():
            if not probe.port.port and probe.seq == quote.icmp_ident:
                return probe
        return None

    def _icmp_error(self, host, probe, ip, icmp, reason, now):
        # Błąd wysłany przez SAM cel (np. firewall z REJECT) dowodzi, że cel
        # żyje. Ten sam błąd od routera niczego nie przesądza: odpowiedź może
        # jeszcze przyjść albo ponowiona sonda dojdzie. Dlatego czekamy dalej.
        if icmp.type == 3 and ip.src == host.target.ip:
            self._answer(host, probe, PortState.OPEN, reason, now, reason_ttl=ip.ttl)


# ---------------------------------------------------------------------------
# ARP
# ---------------------------------------------------------------------------

_ARP_REQUEST, _ARP_REPLY = 1, 2
_ARP_HEADER = struct.Struct("!HHBBH6s4s6s4s")


def build_arp_request(source_mac: bytes, source_ip: str, target_ip: str) -> bytes:
    """Ramka ethernetowa z pytaniem "kto ma target_ip?" do wszystkich."""
    return (
        b"\xff" * 6 + source_mac + struct.pack("!H", ETH_P_ARP)
        + _ARP_HEADER.pack(
            1, 0x0800, 6, 4, _ARP_REQUEST,
            source_mac, socket.inet_aton(source_ip),
            b"\x00" * 6, socket.inet_aton(target_ip),
        )
    )


def parse_arp_reply(frame: bytes) -> tuple[str, str] | None:
    """(adres IP, adres MAC) nadawcy odpowiedzi albo None."""
    if len(frame) < 14 + _ARP_HEADER.size or frame[12:14] != b"\x08\x06":
        return None
    hardware, protocol, hw_len, proto_len, operation, mac, ip, _tmac, _tip = (
        _ARP_HEADER.unpack_from(frame, 14)
    )
    if (hardware, protocol, hw_len, proto_len, operation) != (1, 0x0800, 6, 4, _ARP_REPLY):
        return None
    return socket.inet_ntoa(ip), mac.hex(":").upper()


class ArpPing(_StopAtFirstAnswer, UltraScan):
    """Pytania ARP w jednej sieci lokalnej."""

    late_replies = True

    def _question(self, port) -> None:
        return None

    def __init__(self, opts: ScanOptions, interface: str):
        super().__init__(opts)
        # W sieci lokalnej ćwierć sekundy ciszy to już długo (nmap: RLD_TIME / 4)
        self.perf.pingtime_us = 250_000
        self.interface = interface
        # Zostają tu też hosty ukończone, bo jeden z nich bywa pingowany.
        # Druga odpowiedź tego samego hosta nic nie zmienia.
        self._hosts: dict[str, HostScanStats] = {}
        self._wire: ArpWire | None = None

    def scan(self, targets: list[Target]) -> None:
        self._wire = open_arp(self.interface)
        try:
            self._run([self._make_host(target) for target in targets])
        finally:
            self._wire.close()

    def _make_host(self, target: Target) -> HostScanStats:
        host = super()._make_host(target)
        host.source_ip = self.opts.source_ip or get_source_address(target.ip)
        if host.source_ip is None:
            self._skip_host(host, NO_ROUTE)
        else:
            self._hosts[target.ip] = host
        return host

    def _launch(self, host, port, tryno, ping=False):
        probe = Probe(port=port, tryno=tryno, sent_at=clock(), ping=ping)
        request = build_arp_request(self._wire.mac, host.source_ip, host.target.ip)
        try:
            self._wire.send(request)
        except OSError as exc:
            if exc.errno in (errno.ENOBUFS, errno.EAGAIN):
                return Launch.DEFERRED
            self._skip_host(host, f"ARP na {self.interface}: {exc.strerror or exc}")
            return Launch.HOST_LOST
        host.register_sent(probe, probe.sent_at)
        if self.opts.trace:
            self.opts.trace.arp(SENT, request)
        return Launch.SENT

    def _ping_score(self, port, state) -> int:
        return 40

    def _poll(self, timeout: float) -> None:
        for frame in self._wire.receive(timeout):
            reply = parse_arp_reply(frame)
            host = self._hosts.get(reply[0]) if reply else None
            if host is None:
                continue
            if self.opts.trace:
                self.opts.trace.arp(RECEIVED, frame)
            # Odpowiedź ARP nie mówi, na którą próbę przyszła. Zakładamy
            # najnowszą: zawyżone RTT wydłużyłoby timeouty całego skanu.
            probes = host.find_probes(host.portlist.requested[0])
            if probes:
                host.target.mac = reply[1]
                self._answer(host, probes[-1], PortState.OPEN, Reason.ARPRESPONSE, clock())


def ask_system_arp(targets: list[Target]) -> Callable[[], None]:
    """
    Pytania ARP zadane przez system, gdy sami nie możemy wysłać ramki (Windows).

    Bez tego na Windowsie ginęłoby każde urządzenie, które blokuje porty 80
    i 443. Zwraca funkcję, która zbiera odpowiedzi; w międzyczasie działa
    connect(). Brak odpowiedzi nic nie zmienia, bo sieć lokalna bez adresów
    MAC (np. VPN) wygląda dla nas tak samo jak martwy host.
    """
    routes = [(target, best_route(target.ip)) for target in targets if not target.is_ipv6]
    local = [target for target, route in routes if route and route.direct]
    answers = arp_lookup_all(target.ip for target in local)

    def collect() -> None:
        found = answers()
        for target in local:
            if target.ip in found:
                target.mac = found[target.ip]
                if not target.up:
                    target.up, target.up_reason = True, Reason.ARPRESPONSE

    return collect


# ---------------------------------------------------------------------------
# Wejście
# ---------------------------------------------------------------------------


def connect_ports(probes: Iterable[PingProbe]) -> tuple[int, ...]:
    """
    Jak zapytać bez surowych socketów o to, o co prosił użytkownik.

    -PS i -PA stają się zwykłym connect() na te same porty. ICMP nie da się
    niczym zastąpić, więc samo -PE oznacza zestaw domyślny.
    """
    ports = tuple(dict.fromkeys(probe.port for probe in probes if probe.port))
    return ports or DEFAULT_CONNECT_PORTS


def discover(
    targets: list[Target],
    opts: ScanOptions,
    probes: Iterable[PingProbe] = (),
    use_arp: bool = True,
    ping: bool = True,
) -> None:
    """
    Sprawdza, które cele żyją, i zapisuje to w polach Target.up*, rtt i mac.

    Pusta lista `probes` oznacza zestaw domyślny. Przy `ping=False` (-Pn) cele
    uchodzą za żywe bez pytania, z wyjątkiem tych, które można sprawdzić przez
    ARP. W sieci lokalnej brak odpowiedzi ARP znaczy, że pod tym adresem
    nikogo nie ma, więc skanowanie portów byłoby czekaniem na nic.
    """
    probes = list(probes)
    udp_ports = [probe.port for probe in probes if probe.kind is PingKind.UDP]
    others = [probe for probe in probes if probe.kind is not PingKind.UDP]
    raw = raw_scan_available()
    by_connect: list[Target] = []
    by_raw: list[Target] = []
    by_arp: dict[str, list[Target]] = defaultdict(list)

    for target in targets:
        own_address = get_source_address(target.ip) == target.ip
        if use_arp and raw and not own_address and not target.is_ipv6:
            interface = ethernet_interface(target.ip)
            if interface:
                by_arp[interface].append(target)
                continue
        if not ping or own_address:
            target.up = True
            target.up_reason = Reason.LOCALHOST if ping else Reason.USERSET
        elif not raw or path_problem(target):
            by_connect.append(target)
        else:
            by_raw.append(target)

    # Samo -PU nie wyłącza pytań domyślnych po cichu, tylko je zastępuje
    ask_tcp_or_icmp = bool(others) or not udp_ports
    if by_connect:
        collect_arp = ask_system_arp(by_connect if use_arp else [])
        if ask_tcp_or_icmp:
            ConnectPing(_ping_options(opts, connect_ports(others))).scan(by_connect)
        collect_arp()
    if by_raw and ask_tcp_or_icmp:
        RawPing(_ping_options(opts, others or DEFAULT_PROBES)).scan(by_raw)
    if udp_ports:
        still_silent = [target for target in by_connect + by_raw if not target.up]
        UdpPing(_ping_options(opts, udp_ports, ScanType.UDP)).scan(still_silent)
    for interface, group in by_arp.items():
        timing = replace(
            opts.timing,
            initial_rtt_timeout_ms=max(
                opts.timing.min_rtt_timeout_ms,
                min(opts.timing.initial_rtt_timeout_ms, _ARP_INITIAL_TIMEOUT_MS),
            ),
        )
        ArpPing(_ping_options(opts, ["arp"], timing=timing), interface).scan(group)

