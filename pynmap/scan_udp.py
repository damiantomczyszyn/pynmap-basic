"""
Skan UDP (-sU), bez surowych pakietów i bez roota.

nmap wysyła tu surowe pakiety i podsłuchuje odpowiedzi, więc wymaga roota, a na
Windowsie Npcapa. Nie musi tak być. Gniazdo UDP po connect() dostaje od jądra
nie tylko datagramy z badanego portu, ale i błędy ICMP, które wywołało:

    odpowiedź UDP                      -> open            (udp-response)
    ICMP port unreachable od celu      -> closed          (port-unreach)
    inny ICMP unreachable, TTL         -> filtered        (powód z kodu)
    cisza                              -> open|filtered   (no-response)

Linux podaje pełny błąd (typ, kod, nadawca, TTL) w osobnej kolejce gniazda,
IP_RECVERR, więc wynik jest taki sam jak w nmapie. macOS zgłasza tylko sam kod
błędu gniazda, co wystarcza, żeby odróżnić port zamknięty.

Na Windowsie odmowy od innych komputerów zatrzymuje domyślnie zapora, więc
gniazdo o nich nie wie. Jeśli jest Npcap, słuchamy ich wprost na karcie, a jeśli
nie ma, zamknięte porty wyglądają na open|filtered i piszemy to przy wyniku.

Cisza jest tu zwykłym wynikiem. Odpowiada dopiero sama usługa, i to zwykle
tylko na poprawne pytanie, stąd udp_payloads.py.

Drugi kłopot to limit ICMP: Linux wysyła jednemu odbiorcy średnio jeden błąd na
sekundę, a reszta zamkniętych portów milczy, czyli wygląda na otwarte. Kiedy
i co ponawiać, liczy icmp_budget.py. Szybciej się nie da: 1000 zamkniętych
portów na Linuksie to kwadrans, tak samo jak w nmapie.
"""

from __future__ import annotations

import errno
import selectors
import socket
import struct
import sys

from .constants import PortState, Reason, ScanType
from .engine import HostReport, HostScanStats, Launch, Probe, ScanOptions, clock
from .scan_socket import SHARED_UDP_SOURCE_PORT, SocketScanner
from .targets import Target
from .tcpip import (
    ICMP_HEADER_LEN,
    icmp_error_reason,
    icmpv6_error_reason,
    parse_icmp_header,
    parse_icmp_quote,
    parse_ip_header,
)
from .timing import ScanPerformanceVars
from .trace import RECEIVED, SENT
from .udp_payloads import payloads_for
from .wire import Wire, open_icmp_ear, refusals_are_hidden

_OPEN = (PortState.OPEN, Reason.UDPRESPONSE)
_CLOSED = (PortState.CLOSED, Reason.PORTUNREACH)

# Co znaczy błąd gniazda, gdy system nie podaje szczegółów ICMP
_SOCKET_ERRORS: dict[int, tuple[PortState, Reason]] = {
    errno.ECONNREFUSED: _CLOSED,
    errno.ECONNRESET: _CLOSED,             # Windows (WSAECONNRESET)
    errno.EHOSTUNREACH: (PortState.FILTERED, Reason.HOSTUNREACH),
    errno.ENETUNREACH: (PortState.FILTERED, Reason.NETUNREACH),
    errno.ENETDOWN: (PortState.FILTERED, Reason.NETUNREACH),
    errno.EHOSTDOWN: (PortState.FILTERED, Reason.NORESPONSE),
    errno.ENOPROTOOPT: (PortState.FILTERED, Reason.PROTOUNREACH),
    errno.ENETRESET: (PortState.FILTERED, Reason.TIMEEXCEEDED),     # Windows: skończył się TTL
    # reguła lokalnego firewalla, jak przy surowych pakietach
    errno.EPERM: (PortState.FILTERED, Reason.ADMINPROHIBITED),
    errno.EACCES: (PortState.FILTERED, Reason.ADMINPROHIBITED),
}

_HIDDEN_REFUSALS = (
    "zapora Windows zwykle zatrzymuje odmowy z portów UDP, więc open|filtered może tu "
    "znaczyć closed; poza VPN-em pomaga Npcap (https://npcap.com)"
)

_BUSY = {errno.ENOBUFS, errno.ENOMEM, errno.EAGAIN, errno.EWOULDBLOCK}

# linux/in.h i linux/in6.h; moduł socket ich nie udostępnia
_IP_TTL, _IP_RECVERR, _IP_RECVTTL = 2, 11, 12
_IPV6_RECVERR, _IPV6_RECVHOPLIMIT, _IPV6_HOPLIMIT = 25, 51, 52
_FROM_ICMP, _FROM_ICMPV6 = 2, 3                 # ee_origin z linux/errqueue.h
_EXTENDED_ERROR = struct.Struct("=IBBBBII")     # struct sock_extended_err
_DETAILED_ERRORS = sys.platform.startswith("linux")

_MAX_DATAGRAM = 65535

# Tyle odpowiedzi zapamiętujemy dla -sV (cały datagram w sieci Ethernet)
MAX_KEPT_REPLY = 1500

# Co ile zaglądamy do podsłuchu ICMP: select() nie umie czekać na Npcapa
_EAR_PERIOD_S = 0.02


class UdpScanner(SocketScanner):
    """Sonda to jedno połączone gniazdo UDP i datagramy z udp_payloads.py."""

    socket_kind = socket.SOCK_DGRAM
    default_state = PortState.OPEN_FILTERED
    # Gniazdo zostaje otwarte po timeoucie: usługa może się namyślać dłużej
    # niż jądro, które odpowiada za zamknięte porty.
    late_replies = True
    # Najpierw po jednym pytaniu do każdego portu: otwarte odpowiedzą od razu,
    # bo limit ICMP ich nie dotyczy. Potem porty, których próba była stracona.
    send_order = ("ports_todo", "retry_stack", "waiting")

    def __init__(self, opts: ScanOptions, perf: ScanPerformanceVars | None = None):
        super().__init__(opts, perf)
        if opts.defeat_icmp_ratelimit:
            self.default_state = PortState.CLOSED_FILTERED
        if opts.source_port and not SHARED_UDP_SOURCE_PORT:
            self.max_sockets = 1
        self._ear: Wire | None = None

    def scan(self, targets: list[Target]) -> list[HostReport]:
        self._ear = open_icmp_ear(targets)
        try:
            return super().scan(targets)
        finally:
            if self._ear:
                self._ear.close()

    def _build_report(self, host: HostScanStats) -> HostReport:
        report = super()._build_report(host)
        states = {result.state for result in report.results}
        # Jedna usłyszana odmowa dowodzi, że zapora ich nie zatrzymuje
        if (self.default_state in states and PortState.CLOSED not in states
                and refusals_are_hidden(host.target)):
            report.notes.append(_HIDDEN_REFUSALS)
        return report

    # -- deskryptory --------------------------------------------------------

    def _resources_left(self) -> bool:
        return super()._resources_left() or self._oldest_timed_out() is not None

    def _oldest_timed_out(self) -> Probe | None:
        """Sonda, której gniazdo czeka już tylko na spóźnioną odpowiedź."""
        for host, probe in self._pending.values():
            if probe.key not in host.active:
                return probe
        return None

    # -- wysyłanie ----------------------------------------------------------

    def _launch(self, host: HostScanStats, port: int, tryno: int, ping: bool = False) -> Launch:
        if self.opts.source_port:
            # Dwa gniazda nie mogą mieć obu końców takich samych (na macOS to
            # EADDRINUSE), więc ponowienie zajmuje miejsce poprzedniej próby.
            for earlier in host.find_probes(port):
                self._release(earlier)
        if len(self._pending) >= self.max_sockets:
            self._release(self._oldest_timed_out())
        sock = self._open_socket(host)
        if isinstance(sock, Launch):
            return sock

        probe = Probe(port=port, tryno=tryno, sent_at=clock(), sock=sock, ping=ping)
        code = sock.connect_ex(self._sockaddr(host.target, port))    # wybiera tylko trasę
        for payload in payloads_for(port) if code == 0 else ():
            code = _send(sock, payload)
            if code:
                break
            if self.opts.trace:
                self.opts.trace.datagram(SENT, sock, len(payload))
        if code in _BUSY:
            sock.close()
            return Launch.DEFERRED
        if code and code not in _SOCKET_ERRORS:
            sock.close()
            self._skip_host(host, f"UDP: {errno.errorcode.get(code, code)}")
            return Launch.HOST_LOST

        host.register_sent(probe, probe.sent_at)
        self._watch(host, probe, selectors.EVENT_READ)
        if code:
            # Odmowa potrafi wrócić, zanim wyślemy drugi datagram, i wtedy
            # zgłasza ją send(). Szczegóły, jeśli są, czekają w kolejce błędów.
            self._ready(host, probe, clock(), code)
        return Launch.SENT

    def _configure_socket(self, sock: socket.socket, host: HostScanStats) -> None:
        # bez tego jądro odmawia wysłania na adres rozgłoszeniowy
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        want_icmp_details(sock)
        super()._configure_socket(sock, host)

    # -- odbiór -------------------------------------------------------------

    def _poll(self, timeout: float) -> None:
        if self._ear is None:
            super()._poll(timeout)
            return
        super()._poll(min(timeout, _EAR_PERIOD_S))
        for packet in self._ear.receive(0.0):
            self._overheard(packet, clock())

    def _overheard(self, packet: bytes, now: float) -> None:
        """Błąd ICMP z podsłuchu. O czyj datagram chodzi, mówi cytat w środku."""
        ip = parse_ip_header(packet)
        icmp = parse_icmp_header(packet[ip.header_len:]) if ip else None
        quote = parse_icmp_quote(packet[ip.header_len + ICMP_HEADER_LEN:]) if icmp else None
        reason = icmp_error_reason(icmp.type, icmp.code) if quote else None
        if reason is None or quote.ip.proto != socket.IPPROTO_UDP:
            return
        source, port = quote.ports
        for host, probe in self._pending.values():
            if (probe.port, host.target.ip) == (port, quote.ip.dst) \
                    and probe.sock.getsockname()[1] == source:
                if self.opts.trace:
                    self.opts.trace.packet(RECEIVED, packet)
                state = self._icmp_verdict(reason, ip.src == host.target.ip)
                self._answer(host, probe, state, reason, now, reason_ttl=ip.ttl)
                return

    def _ready(self, host: HostScanStats, probe: Probe, now: float, code: int = 0) -> None:
        """Gniazdo ma odpowiedź. `code` to błąd, który już odebrało send()."""
        ttl = reply = None
        icmp = read_icmp_error(probe.sock)
        if icmp is not None:
            reason, sender, ttl = icmp
            state = self._icmp_verdict(reason, sender == host.target.ip)
        else:
            if not code:
                code, ttl, reply = read_datagram(probe.sock)
            if code and code not in _SOCKET_ERRORS:
                return                           # fałszywy alarm albo błąd nie o porcie
            state, reason = _SOCKET_ERRORS[code] if code else _OPEN
        if self.opts.trace and (icmp or code):
            self.opts.trace.icmp_error(probe.sock, reason, icmp and icmp[1], ttl)
        elif self.opts.trace:
            self.opts.trace.datagram(RECEIVED, probe.sock, len(reply), ttl)
        self._answer(host, probe, state, reason, now, reason_ttl=ttl)
        if reply and not probe.ping:
            host.portlist.results[probe.port].reply = reply[:MAX_KEPT_REPLY]

    def _icmp_verdict(self, reason: Reason, from_target: bool) -> PortState:
        """
        "Port unreachable" dowodzi zamkniętego portu tylko wtedy, gdy wysłał go
        sam cel. Od kogokolwiek innego znaczy, że pakiet tam nie dotarł.
        """
        if reason is Reason.PORTUNREACH and from_target:
            return PortState.CLOSED
        return PortState.FILTERED

    def _ping_score(self, port: int, state: PortState) -> int:
        """
        Pingujemy tylko porty otwarte. Zamknięty odpowiada błędem ICMP, więc
        każdy ping odbierałby jedną odpowiedź portowi, który na nią czeka.
        """
        return 20 if state is PortState.OPEN else 0


def _send(sock: socket.socket, payload: bytes) -> int:
    try:
        sock.send(payload)
    except OSError as exc:
        return exc.errno or errno.EHOSTUNREACH
    return 0


def want_icmp_details(sock: socket.socket) -> None:
    """Prosi jądro o TTL odpowiedzi i o treść błędów ICMP. Poza Linuksem nic nie robi."""
    if not _DETAILED_ERRORS:
        return
    if sock.family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, _IPV6_RECVERR, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, _IPV6_RECVHOPLIMIT, 1)
    else:
        sock.setsockopt(socket.IPPROTO_IP, _IP_RECVERR, 1)
        sock.setsockopt(socket.IPPROTO_IP, _IP_RECVTTL, 1)


def read_datagram(sock: socket.socket) -> tuple[int, int | None, bytes]:
    """Odbiera odpowiedź usługi: (0, TTL, treść) albo (błąd gniazda, None, nic)."""
    try:
        if not _DETAILED_ERRORS:
            return 0, None, sock.recv(_MAX_DATAGRAM)
        data, ancillary, _flags, _address = sock.recvmsg(_MAX_DATAGRAM, 256)
        return 0, _ttl(ancillary), data
    except OSError as exc:
        return exc.errno or errno.EAGAIN, None, b""


def read_icmp_error(sock: socket.socket) -> tuple[Reason, str, int | None] | None:
    """Błąd ICMP z kolejki gniazda: (powód, nadawca, TTL). Tylko Linux."""
    while _DETAILED_ERRORS:
        try:
            _data, ancillary, _flags, _address = sock.recvmsg(1, 512, socket.MSG_ERRQUEUE)
        except OSError:
            break                                # kolejka pusta
        for level, kind, raw in ancillary:
            if (level, kind) not in ((socket.IPPROTO_IP, _IP_RECVERR),
                                     (socket.IPPROTO_IPV6, _IPV6_RECVERR)):
                continue
            _errno, origin, icmp_type, code, *_rest = _EXTENDED_ERROR.unpack_from(raw)
            if origin == _FROM_ICMP:
                reason = icmp_error_reason(icmp_type, code)
                sender = socket.inet_ntop(socket.AF_INET, raw[20:24])
            elif origin == _FROM_ICMPV6:
                reason = icmpv6_error_reason(icmp_type, code)
                sender = socket.inet_ntop(socket.AF_INET6, raw[24:40])
            else:
                continue                         # błąd lokalny, np. za duży pakiet
            if reason is not None:               # None = nie dotyczy portu
                return reason, sender, _ttl(ancillary)
    return None


def _ttl(ancillary: list[tuple[int, int, bytes]]) -> int | None:
    for level, kind, raw in ancillary:
        if (level, kind) in ((socket.IPPROTO_IP, _IP_TTL), (socket.IPPROTO_IPV6, _IPV6_HOPLIMIT)):
            return struct.unpack_from("=i", raw)[0]
    return None


def udp_scan(targets: list[Target], opts: ScanOptions) -> list[HostReport]:
    """Wygodny wrapper: jedno wywołanie = przeskanowana grupa celów."""
    opts.scan_type = ScanType.UDP
    return UdpScanner(opts).scan(targets)
