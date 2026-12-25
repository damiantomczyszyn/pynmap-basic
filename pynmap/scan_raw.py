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

nmap wysyła pakiety przez libdnet i słucha przez libpcap. Tutaj robią to
surowe sockety, więc nie ma zależności, ale działa to tylko na Linuksie
i tylko z CAP_NET_RAW (powody: raw_socket_hint()).

Kolejkowaniem portów, retransmisjami i tempem zajmuje się UltraScan
(engine.py). Tutaj jest tylko to, co dotyczy pakietów.
"""

from __future__ import annotations

import errno
import os
import selectors
import socket
import sys
from dataclasses import dataclass

from .bpf import accept_only_icmp_types, accept_only_ports
from .constants import PROBE_MSS, PROBE_WINDOW, PortState, Reason, ScanType, TcpFlags
from .engine import (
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

RECV_BUFSIZE = 65535

# Ile pakietów czytamy z jednego gniazda, zanim wrócimy do pętli.
MAX_PACKETS_PER_POLL = 4096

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
_OFTEN_SPOOFED = frozenset({25, 113, 135, 139, 445})


class RawSocketError(RuntimeError):
    """Brak uprawnień lub wsparcia dla surowych socketów."""


def raw_socket_hint() -> str:
    """
    Co zrobić, gdy skan surowymi pakietami nie działa — zależnie od systemu.

    Tylko na Linuksie brakuje uprawnień. Gdzie indziej surowe sockety nie
    wystarczą nikomu, więc rada "uruchom jako root" prowadziłaby w ślepy
    zaułek albo, jak na macOS, do skanu, w którym każdy port jest filtered.
    """
    if sys.platform == "win32":
        reason = (
            "Windows blokuje wysyłanie segmentów TCP przez surowe sockety "
            "(od XP SP2), także Administratorowi. nmap używa tu sterownika Npcap."
        )
    elif not sys.platform.startswith("linux"):
        reason = (
            "Jądro macOS i systemów BSD nie przekazuje odebranych segmentów TCP "
            "surowym socketom, także rootowi, więc skaner nie zobaczyłby żadnej "
            "odpowiedzi. nmap czyta tu pakiety przez /dev/bpf."
        )
    else:
        return (
            "Uruchom jako root albo nadaj uprawnienie: "
            "sudo setcap cap_net_raw+ep \"$(readlink -f \"$(which python3)\")\". "
            "Alternatywa bez roota: -sT (connect scan)."
        )
    return f"{reason} Użyj -sT (connect scan), który na tym systemie działa normalnie."


class RawScanner(UltraScan):
    """
    Sondy to surowe pakiety TCP.

    Trzy sockety: jeden do wysyłania (IPPROTO_RAW + IP_HDRINCL), dwa do
    odbioru (IPPROTO_TCP i IPPROTO_ICMP).
    """

    # surowy socket odbiera wszystko, więc odpowiedź po timeoucie też widać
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

        self._send_sock: socket.socket | None = None
        self._tcp_sock: socket.socket | None = None
        self._icmp_sock: socket.socket | None = None
        self._selector = selectors.DefaultSelector()

    # -- cykl życia ---------------------------------------------------------

    def _open_sockets(self) -> None:
        if not sys.platform.startswith("linux"):
            # Gniazda by się otworzyły, ale skan albo wywróciłby się przy
            # wysyłce (Windows), albo skłamał (macOS). Lepiej odmówić od razu.
            raise RawSocketError(
                f"Skan {self.opts.scan_type.option} działa tylko na Linuksie. "
                f"{raw_socket_hint()}"
            )
        try:
            self._send_sock = socket.socket(
                socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW
            )
            self._send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            # bez tego jądro odmawia wysłania pakietu na adres rozgłoszeniowy
            self._send_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self._tcp_sock = socket.socket(
                socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP
            )
            self._icmp_sock = socket.socket(
                socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP
            )
        except OSError as exc:
            self._close_sockets()
            if exc.errno in (errno.EPERM, errno.EACCES):
                raise RawSocketError(
                    f"Skan {self.opts.scan_type.option} wymaga uprawnień do surowych "
                    f"socketów (CAP_NET_RAW). {raw_socket_hint()}"
                ) from exc
            raise RawSocketError(f"Nie udało się otworzyć surowych socketów: {exc}") from exc

        accept_only_ports(
            self._tcp_sock, self.source_port, self.source_port + 2 * _TRIES_PER_PORT_RANGE - 1
        )
        accept_only_icmp_types(self._icmp_sock, self.icmp_types)
        for sock, handler in (
            (self._tcp_sock, self._handle_tcp_packet),
            (self._icmp_sock, self._handle_icmp_packet),
        ):
            sock.setblocking(False)
            try:
                # przy szybkim skanie domyślny bufor łatwo przepełnić
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)
            except OSError:
                pass
            self._selector.register(sock, selectors.EVENT_READ, handler)

    def _close_sockets(self) -> None:
        self._selector.close()
        for sock in (self._send_sock, self._tcp_sock, self._icmp_sock):
            if sock is not None:
                sock.close()
        self._send_sock = self._tcp_sock = self._icmp_sock = None

    # -- API ----------------------------------------------------------------

    def scan(self, targets: list[Target]) -> list[HostReport]:
        self._open_sockets()
        try:
            return self._run([self._make_host(t) for t in targets])
        finally:
            self._close_sockets()

    def _make_host(self, target: Target) -> HostScanStats:
        host = super()._make_host(target)
        if target.is_ipv6:
            self._skip_host(
                host, f"{self.opts.scan_type.option} nie obsługuje IPv6; użyj -sT"
            )
            return host

        host.source_ip = self.opts.source_ip or get_source_address(target.ip)
        if host.source_ip is None:
            self._skip_host(host, "brak trasy do tego adresu")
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
            self._send_sock.sendto(packet, (host.target.ip, 0))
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
            self._skip_host(host, f"sendto(): {exc.strerror or exc}")
            return Launch.HOST_LOST
        host.portlist.update_state(port, PortState.FILTERED, reason=reason)
        return Launch.SENT

    # -- odbiór -------------------------------------------------------------

    def _poll(self, timeout: float) -> None:
        for key, _mask in self._selector.select(timeout):
            for _ in range(MAX_PACKETS_PER_POLL):
                try:
                    data = key.fileobj.recv(RECV_BUFSIZE)
                except OSError:
                    break   # zwykle BlockingIOError: bufor opróżniony
                now = clock()
                if self.opts.trace and not self._is_foreign(data):
                    self.opts.trace.packet(RECEIVED, data)
                key.data(data, now)

    def _is_foreign(self, data: bytes) -> bool:
        """Segment z cudzej rozmowy, której port przypadkiem mieści się w naszym zakresie."""
        ip = parse_ip_header(data)
        return (ip is not None and ip.proto == socket.IPPROTO_TCP
                and self._host_at(ip.src) is None)

    def _probes_to(self, host: HostScanStats, port: int) -> list[Probe]:
        """Sondy TCP do danego portu, na które może przyjść odpowiedź."""
        return host.find_probes(port)

    def _handle_tcp_packet(self, data: bytes, now: float) -> None:
        ip = parse_ip_header(data)
        if ip is None or ip.proto != socket.IPPROTO_TCP:
            return
        host = self._host_at(ip.src)
        if host is None:
            return
        tcp = parse_tcp_header(data[ip.header_len:])
        if tcp is None:
            return

        probe = self._match_probe(self._probes_to(host, tcp.sport), tcp)
        verdict = self._interpret(probe, tcp) if probe else None
        if verdict is None:
            return
        state, reason = verdict
        self._answer(host, probe, state, reason, now, reason_ttl=ip.ttl)

        # RST-a nie wysyłamy ręcznie: nasz port źródłowy nie jest zabindowany,
        # więc jądro samo odpowie RST-em na SYN/ACK i na wpół otwarte
        # połączenie zniknie. Na tym samym opiera się nmap.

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

        Surowy socket odbiera cały ruch TCP wchodzący na maszynę, więc same
        adresy nie wystarczą: porty muszą się zgadzać, a odpowiedź powinna
        potwierdzać nasz numer sekwencyjny.
        """
        unproven = None
        for probe in probes:
            if tcp.dport != probe.sport:
                continue
            if tcp.flags == probe.flags and tcp.seq == probe.seq:
                # Nasz własny pakiet. Na pętli lokalnej wraca on na surowy
                # socket jak odpowiedź, a gdy badany port jest równy
                # źródłowemu, zgadzają się też porty: zamknięty port
                # wychodził jako open.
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

    def _handle_icmp_packet(self, data: bytes, now: float) -> None:
        ip = parse_ip_header(data)
        if ip is None or ip.proto != socket.IPPROTO_ICMP:
            return
        icmp = parse_icmp_header(data[ip.header_len:])
        if icmp is not None:
            self._handle_icmp(ip, icmp, data[ip.header_len + 8:], now)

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
        return 50 if port in _OFTEN_SPOOFED else 60


def check_raw_access(scan_type: ScanType) -> None:
    """Rzuca RawSocketError, jeśli taki skan nie ma szans się udać."""
    scanner = RawScanner(ScanOptions(scan_type=scan_type))
    scanner._open_sockets()
    scanner._close_sockets()


def raw_scan(targets: list[Target], opts: ScanOptions) -> list[HostReport]:
    """Wygodny wrapper: skan typu opts.scan_type (każdy poza CONNECT)."""
    return RawScanner(opts).scan(targets)


def syn_scan(targets: list[Target], opts: ScanOptions) -> list[HostReport]:
    """Skrót dla najczęstszego przypadku."""
    opts.scan_type = ScanType.SYN
    return raw_scan(targets, opts)
