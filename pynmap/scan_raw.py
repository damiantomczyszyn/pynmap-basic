"""
Skany surowymi pakietami TCP — odpowiednik scan_engine_raw.cc.

Jeden skaner obsługuje siedem typów skanów. Różnią się tylko flagami sondy
i tym, co znaczy RST, a co cisza:

    opcja  flagi        RST           cisza            SYN/ACK
    -sS    SYN          closed        filtered         open
    -sA    ACK          unfiltered    filtered         -
    -sW    ACK          wg okna TCP   filtered         -
    -sF    FIN          closed        open|filtered    -
    -sN    (żadne)      closed        open|filtered    -
    -sX    FIN PSH URG  closed        open|filtered    -
    -sM    FIN ACK      closed        open|filtered    -

ICMP unreachable i przekroczony TTL znaczą zawsze `filtered`.

-sF, -sN i -sX korzystają z RFC 9293: na segment bez SYN, RST i ACK port
zamknięty odpowiada RST, a otwarty milczy. Dlatego cisza nie odróżnia tam
otwartego portu od firewalla. -sM liczy na to samo w części systemów BSD.
Windows odpowiada RST w obu przypadkach, więc wychodzi cały zamknięty.
-sA nie szuka otwartych portów, tylko sprawdza, które przepuszcza firewall.

Kolejkowaniem portów, retransmisjami i tempem zajmuje się UltraScan
(engine.py), a tym, którędy pakiety wychodzą i wracają, wire.py. Tutaj jest
tylko ich treść.
"""

from __future__ import annotations

import errno
import os
import socket
from dataclasses import dataclass

from .constants import PROBE_MSS, PROBE_WINDOW, PortState, Reason, ScanType, TcpFlags
from .engine import (
    NO_ROUTE,
    HostReport,
    HostScanStats,
    Launch,
    Probe,
    ScanOptions,
    UltraScan,
    clock,
    pick_source_port,
)
from .targets import Target
from .tcpip import (
    ICMP_HEADER_LEN,
    ICMPHeader,
    IcmpQuote,
    IPHeader,
    TCPHeader,
    build_tcp_probe,
    get_source_address,
    icmp_error_reason,
    parse_icmp_header,
    parse_icmp_quote,
    parse_ip_header,
    parse_tcp_header,
    random_seq,
)
from .timing import ScanPerformanceVars
from .trace import RECEIVED, SENT
from .wire import RawSocketError, Wire, open_wire, path_problem


@dataclass(frozen=True)
class RawScan:
    """Wiersz tabeli z nagłówka modułu. on_rst = None: decyduje okno TCP."""

    flags: TcpFlags
    on_rst: PortState | None
    on_silence: PortState


RAW_SCANS: dict[ScanType, RawScan] = {
    ScanType.SYN: RawScan(TcpFlags.SYN, PortState.CLOSED, PortState.FILTERED),
    ScanType.ACK: RawScan(TcpFlags.ACK, PortState.UNFILTERED, PortState.FILTERED),
    ScanType.WINDOW: RawScan(TcpFlags.ACK, None, PortState.FILTERED),
    ScanType.FIN: RawScan(TcpFlags.FIN, PortState.CLOSED, PortState.OPEN_FILTERED),
    ScanType.NULL: RawScan(TcpFlags(0), PortState.CLOSED, PortState.OPEN_FILTERED),
    ScanType.XMAS: RawScan(
        TcpFlags.FIN | TcpFlags.PSH | TcpFlags.URG, PortState.CLOSED, PortState.OPEN_FILTERED
    ),
    ScanType.MAIMON: RawScan(
        TcpFlags.FIN | TcpFlags.ACK, PortState.CLOSED, PortState.OPEN_FILTERED
    ),
}

# Numer próby kodujemy w porcie źródłowym, jak nmap: port + 0..15 to kolejne
# próby, port + 16..31 to pingi czasowe. Cel widzi każdą próbę jako nowe
# połączenie, więc na wpół otwarte połączenie po pierwszej (gdy zginął nasz
# RST) nie zepsuje odpowiedzi na drugą.
_TRIES_PER_PORT_RANGE = 16

# errno z sendto(), które rozstrzygają JEDEN port, a nie cały host.
_SEND_ERRORS: dict[int, Reason] = {
    errno.EHOSTUNREACH: Reason.HOSTUNREACH,
    errno.ENETUNREACH: Reason.NETUNREACH,
    errno.ENETDOWN: Reason.NETUNREACH,
    errno.EHOSTDOWN: Reason.NORESPONSE,
    # Netfilter odrzucił nasz własny pakiet (reguła OUTPUT na ten port).
    # -sT dla EACCES/EPERM z connect() odpowiada tak samo.
    errno.EPERM: Reason.ADMINPROHIBITED,
    errno.EACCES: Reason.ADMINPROHIBITED,
}

# Bufor nadawczy pełny. Nic nie mówi o porcie, trzeba chwilę odczekać.
_SEND_BUSY = {errno.ENOBUFS, errno.EAGAIN, errno.EWOULDBLOCK}

# Porty, na które RST często wysyła nie cel, lecz urządzenie po drodze
# (blokady SMTP, ident, SMB u operatorów). Słabo mierzą drogę do celu.
OFTEN_SPOOFED = frozenset({25, 113, 135, 139, 445})


class RawScanner(UltraScan):
    """Sondy to surowe pakiety TCP."""

    # słuchamy wszystkiego, więc odpowiedź po timeoucie też widać
    late_replies = True
    # które komunikaty ICMP nas interesują: unreachable i przekroczony TTL
    icmp_types: tuple[int, ...] = (3, 11)

    def __init__(self, opts: ScanOptions, perf: ScanPerformanceVars | None = None):
        super().__init__(opts, perf)
        self.kind = RAW_SCANS[opts.scan_type]
        self.flags = self.kind.flags if opts.tcp_flags is None else TcpFlags(opts.tcp_flags)
        self.default_state = self.kind.on_silence
        self.source_port = pick_source_port(opts.source_port)
        self.ttl = opts.ttl or 64
        self._hosts: dict[str, HostScanStats] = {}
        self._wire: Wire | None = None

    # -- cykl życia ---------------------------------------------------------

    def open(self, targets: list[Target]) -> None:
        """Rzuca RawSocketError, gdy tu nie da się wysyłać surowych pakietów."""
        ports = self.source_port, self.source_port + 2 * _TRIES_PER_PORT_RANGE - 1
        try:
            self._wire = open_wire(targets, (socket.IPPROTO_TCP,), ports, self.icmp_types)
        except RawSocketError as exc:
            raise RawSocketError(
                f"{self.opts.scan_type.option} nie zadziała, bo {exc}") from exc

    def close(self) -> None:
        self._wire.close()

    def scan(self, targets: list[Target]) -> list[HostReport]:
        self.open(targets)
        try:
            return self._run([self._make_host(t) for t in targets])
        finally:
            self.close()

    def _make_host(self, target: Target) -> HostScanStats:
        host = super()._make_host(target)
        problem = path_problem(target)
        if problem:
            self._skip_host(host, f"{self.opts.scan_type.option} {problem}; użyj -sT")
            return host

        host.source_ip = self.opts.source_ip or get_source_address(target.ip)
        if host.source_ip is None:
            self._skip_host(host, NO_ROUTE)
            return host

        self._hosts[target.ip] = host
        return host

    def _host_done(self, host: HostScanStats) -> None:
        self._hosts.pop(host.target.ip, None)

    def _host_at(self, ip: str) -> HostScanStats | None:
        """Host o tym adresie: skanowany albo ukończony, ale nadal pingowany."""
        host = self._hosts.get(ip)
        if host is None and self._ping_host and self._ping_host.target.ip == ip:
            return self._ping_host
        return host

    # -- wysyłanie ----------------------------------------------------------

    def _probe_source_port(self, tryno: int, ping: bool) -> int:
        if self.opts.source_port:
            return self.source_port   # wymuszony przez -g; próby rozróżnia ISN
        offset = tryno % _TRIES_PER_PORT_RANGE
        return self.source_port + offset + (_TRIES_PER_PORT_RANGE if ping else 0)

    def _build_packet(self, host: HostScanStats, probe: Probe) -> bytes:
        """Składa pakiet i zapisuje w sondzie to, po czym poznamy odpowiedź."""
        return self._build_tcp(host, probe, probe.port, self.flags)

    def _build_tcp(
        self, host: HostScanStats, probe: Probe, dport: int, flags: TcpFlags
    ) -> bytes:
        probe.flags = flags
        probe.sport = self._probe_source_port(probe.tryno, probe.ping)
        probe.seq = random_seq()
        probe.ack = random_seq() if flags & TcpFlags.ACK else 0
        return build_tcp_probe(
            src_ip=host.source_ip,
            dst_ip=host.target.ip,
            sport=probe.sport,
            dport=dport,
            seq=probe.seq,
            ack=probe.ack,
            flags=flags,
            window=PROBE_WINDOW,
            mss=PROBE_MSS if flags & TcpFlags.SYN else None,
            ttl=self.ttl,
            ip_id=int.from_bytes(os.urandom(2), "big"),
        )

    def _launch(self, host: HostScanStats, port: int, tryno: int, ping: bool = False) -> Launch:
        """Odpowiednik sendIPScanProbe()."""
        probe = Probe(port=port, tryno=tryno, sent_at=0.0, ping=ping)
        packet = self._build_packet(host, probe)
        probe.sent_at = clock()
        try:
            self._wire.send(packet, host.target.ip)
        except OSError as exc:
            return self._send_failed(host, port, exc)
        host.register_sent(probe, probe.sent_at)
        if self.opts.trace:
            self.opts.trace.packet(SENT, packet)
        return Launch.SENT

    def _send_failed(self, host: HostScanStats, port: int, exc: OSError) -> Launch:
        if exc.errno in _SEND_BUSY:
            return Launch.DEFERRED
        reason = _SEND_ERRORS.get(exc.errno)
        if reason is None:
            # Cokolwiek innego dotyczy hosta, nie portu. Wyjątek zabiłby tu
            # cały skan, razem z wynikami pozostałych celów.
            self._skip_host(host, f"nie udało się wysłać pakietu: {exc.strerror or exc}")
            return Launch.HOST_LOST
        host.portlist.update_state(port, PortState.FILTERED, reason=reason)
        return Launch.SENT

    # -- odbiór -------------------------------------------------------------

    def _poll(self, timeout: float) -> None:
        for packet in self._wire.receive(timeout):
            self._handle_packet(packet, clock())

    def _handle_packet(self, packet: bytes, now: float) -> None:
        ip = parse_ip_header(packet)
        if ip is None:
            return
        body = packet[ip.header_len:]
        if ip.proto == socket.IPPROTO_ICMP:
            self._trace_received(packet)
            icmp = parse_icmp_header(body)
            if icmp is not None:
                self._handle_icmp(ip, icmp, body[ICMP_HEADER_LEN:], now)
        elif ip.proto == socket.IPPROTO_TCP:
            host = self._host_at(ip.src)
            if host is None:
                return   # cudza rozmowa, której port mieści się w naszym zakresie
            self._trace_received(packet)
            tcp = parse_tcp_header(body)
            if tcp is not None:
                self._handle_tcp(host, ip, tcp, now)

    def _trace_received(self, packet: bytes) -> None:
        if self.opts.trace:
            self.opts.trace.packet(RECEIVED, packet)

    def _probes_to(self, host: HostScanStats, port: int) -> list[Probe]:
        """Sondy TCP do danego portu, na które może przyjść odpowiedź."""
        return host.find_probes(port)

    def _handle_tcp(
        self, host: HostScanStats, ip: IPHeader, tcp: TCPHeader, now: float
    ) -> None:
        probe = self._match_probe(self._probes_to(host, tcp.sport), tcp)
        verdict = self._interpret(probe, tcp) if probe else None
        if verdict is None:
            return
        state, reason = verdict
        self._answer(host, probe, state, reason, now, reason_ttl=ip.ttl)

        # RST-a nie wysyłamy sami, tak jak nmap: nasz port źródłowy nie jest
        # zabindowany, więc na SYN/ACK odpowiada nim system i na wpół otwarte
        # połączenie znika. Zapora Windows ten RST zatrzymuje, więc tam cel
        # porzuca połączenie dopiero po własnym limicie czasu.

    def _interpret(self, probe: Probe, tcp: TCPHeader) -> tuple[PortState, Reason] | None:
        """Co flagi odpowiedzi mówią o porcie."""
        if tcp.flags & TcpFlags.RST:
            state = self.kind.on_rst
            if state is None:
                # -sW: niektóre systemy w RST od otwartego portu zostawiają
                # niezerowe okno. Reszta daje wtedy same `closed`.
                state = PortState.OPEN if tcp.window else PortState.CLOSED
            return state, Reason.RESETPEER
        if tcp.flags & TcpFlags.SYN and self.opts.scan_type is ScanType.SYN:
            # goły SYN to "split handshake": też odpowiada ktoś, kto słucha
            return PortState.OPEN, Reason.SYNACK if tcp.flags & TcpFlags.ACK else Reason.SYN
        return None

    @staticmethod
    def _match_probe(probes: list[Probe], tcp: TCPHeader) -> Probe | None:
        """
        Wybiera sondę, na którą przyszła ta odpowiedź.

        Słuchamy całego ruchu TCP wchodzącego na maszynę, więc same adresy
        nie wystarczą: porty muszą się zgadzać, a odpowiedź powinna
        potwierdzać nasz numer sekwencyjny.
        """
        unproven = None
        for probe in probes:
            if tcp.dport != probe.sport:
                continue
            if tcp.flags == probe.flags and tcp.seq == probe.seq:
                # Nasz własny pakiet. Na pętli lokalnej wraca on jak
                # odpowiedź, a gdy badany port jest równy źródłowemu,
                # zgadzają się też porty: zamknięty port wychodził jako open.
                continue
            if tcp.flags & TcpFlags.ACK and tcp.ack == (probe.seq + 1) & 0xFFFFFFFF:
                return probe
            if tcp.flags & TcpFlags.RST and probe.ack and tcp.seq == probe.ack:
                return probe   # RST na segment z ACK przejmuje jego numer
            if tcp.flags & TcpFlags.RST or not tcp.flags & TcpFlags.ACK:
                # Proste stosy TCP (urządzenia wbudowane) wysyłają RST z ACK
                # równym ISN albo zerem. Port źródłowy jest losowy i osobny
                # dla każdej próby, więc to wystarcza za dowód. SYN/ACK
                # z błędnym ACK odrzucamy: może dotyczyć innego połączenia.
                unproven = probe
        return unproven

    def _handle_icmp(self, ip: IPHeader, icmp: ICMPHeader, body: bytes, now: float) -> None:
        reason = icmp_error_reason(icmp.type, icmp.code)
        quote = parse_icmp_quote(body) if reason else None
        host = self._host_at(quote.ip.dst) if quote else None
        probe = self._match_quote(host, quote) if host else None
        if probe is not None:
            self._icmp_error(host, probe, ip, icmp, reason, now)

    def _icmp_error(
        self, host: HostScanStats, probe: Probe, ip: IPHeader, icmp: ICMPHeader,
        reason: Reason, now: float,
    ) -> None:
        self._answer(host, probe, PortState.FILTERED, reason, now, reason_ttl=ip.ttl)

    def _match_quote(self, host: HostScanStats, quote: IcmpQuote) -> Probe | None:
        """Znajduje sondę, którą cytuje błąd ICMP."""
        if quote.ip.proto != socket.IPPROTO_TCP:
            return None
        sport, dport = quote.ports
        for probe in self._probes_to(host, dport):
            if (probe.sport, probe.seq) == (sport, quote.seq):
                return probe
        return None

    def _ping_score(self, port: int, state: PortState) -> int:
        """
        Najlepszy port do pingowania odpowiada RST: to kończy sprawę,
        a SYN/ACK zostawia celowi na wpół otwarte połączenie.
        """
        if state is PortState.FILTERED:
            return 20 if self.default_state is PortState.OPEN_FILTERED else 0
        if state is PortState.OPEN and self.flags & TcpFlags.SYN:
            return 30
        return 50 if port in OFTEN_SPOOFED else 60


def check_raw_access(scan_type: ScanType) -> None:
    """Rzuca RawSocketError, jeśli taki skan nie ma szans się udać."""
    scanner = RawScanner(ScanOptions(scan_type=scan_type))
    scanner.open([])
    scanner.close()


def raw_scan(targets: list[Target], opts: ScanOptions) -> list[HostReport]:
    """Wygodny wrapper: skan typu opts.scan_type (każdy poza CONNECT)."""
    return RawScanner(opts).scan(targets)


def syn_scan(targets: list[Target], opts: ScanOptions) -> list[HostReport]:
    """Skrót dla najczęstszego przypadku."""
    opts.scan_type = ScanType.SYN
    return raw_scan(targets, opts)
