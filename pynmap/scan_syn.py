"""
TCP SYN scan (-sS) — odpowiednik fragmentu scan_engine_raw.cc.

Wysyłamy sam SYN i patrzymy, co wróci:

    SYN/ACK                 -> open      (jądro samo odeśle RST)
    RST                     -> closed
    ICMP unreachable / TTL  -> filtered
    cisza po retransmisji   -> filtered  (no-response)

nmap wysyła pakiety przez libdnet i słucha przez libpcap. Tutaj robią to
surowe sockety, więc nie ma zależności, ale działa to tylko na Linuksie
(i częściowo macOS), i tylko z CAP_NET_RAW.

Kolejkowaniem portów, retransmisjami i tempem zajmuje się UltraScan
(engine.py). Tutaj jest tylko to, co dotyczy pakietów.
"""

from __future__ import annotations

import errno
import os
import selectors
import socket
import sys

from .constants import SYN_PROBE_MSS, SYN_PROBE_WINDOW, PortState, Reason, ScanType, TcpFlags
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
    TCPHeader,
    build_syn_probe,
    get_source_address,
    icmp_error_reason,
    parse_icmp_header,
    parse_icmp_quote,
    parse_ip_header,
    parse_tcp_header,
    random_seq,
)
from .timing import ScanPerformanceVars

RECV_BUFSIZE = 65535

# Ile pakietów czytamy z jednego gniazda, zanim wrócimy do pętli. Surowy
# socket dostaje cały ruch TCP maszyny, więc na ruchliwym hoście czytanie
# "aż do pustego bufora" mogłoby się nie skończyć.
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


def _raw_socket_hint() -> str:
    """
    Podpowiedź zależna od systemu.

    Dotąd komunikat mówił "sudo setcap ..." na każdej platformie, więc
    użytkownik Windowsa dostawał radę, której nie da się wykonać — i, co
    gorsza, sugerującą, że po jej wykonaniu -sS zadziała. Nie zadziała.
    """
    if sys.platform == "win32":
        return (
            "Windows blokuje wysyłanie segmentów TCP przez surowe sockety "
            "(od XP SP2) — i nie zmienia tego uruchomienie jako Administrator. "
            "Użyj -sT (connect scan), który na Windowsie działa normalnie. "
            "Pełny -sS wymagałby sterownika Npcap, tak jak w nmapie; "
            "pynmap-basic go nie używa."
        )
    if sys.platform == "darwin":
        return (
            "macOS wymaga tu uprawnień roota: sudo python3 -m pynmap -sS ... "
            "Alternatywa bez roota: -sT (connect scan)."
        )
    return (
        "Uruchom jako root albo nadaj uprawnienie: "
        "sudo setcap cap_net_raw+ep \"$(readlink -f \"$(which python3)\")\". "
        "Alternatywa bez roota: -sT (connect scan)."
    )


class SynScanner(UltraScan):
    """
    Sondy to surowe pakiety SYN.

    Trzy sockety: jeden do wysyłania (IPPROTO_RAW + IP_HDRINCL), dwa do
    odbioru (IPPROTO_TCP i IPPROTO_ICMP).
    """

    # surowy socket odbiera wszystko, więc odpowiedź po timeoucie też widać
    late_replies = True

    def __init__(self, opts: ScanOptions, perf: ScanPerformanceVars | None = None):
        super().__init__(opts, perf)
        self.source_port = pick_source_port(opts.source_port)
        self._hosts: dict[str, HostScanStats] = {}

        self._send_sock: socket.socket | None = None
        self._tcp_sock: socket.socket | None = None
        self._icmp_sock: socket.socket | None = None
        self._selector = selectors.DefaultSelector()

    # -- cykl życia ---------------------------------------------------------

    def _open_sockets(self) -> None:
        if sys.platform == "win32":
            # Nie próbujemy nawet otwierać socketów: nawet gdy się otworzą
            # (z prawami Administratora), sendto() z segmentem TCP zwróci
            # WSAEACCES, bo Windows blokuje to celowo. Lepiej powiedzieć to
            # od razu, niż wywrócić się w połowie skanu.
            raise RawSocketError(f"SYN scan (-sS) nie jest wspierany. {_raw_socket_hint()}")

        try:
            self._send_sock = socket.socket(
                socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW
            )
            self._send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

            self._tcp_sock = socket.socket(
                socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP
            )
            self._tcp_sock.setblocking(False)

            self._icmp_sock = socket.socket(
                socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP
            )
            self._icmp_sock.setblocking(False)
        except PermissionError as exc:
            self._close_sockets()
            raise RawSocketError(
                "SYN scan (-sS) wymaga uprawnień do surowych socketów "
                f"(CAP_NET_RAW). {_raw_socket_hint()}"
            ) from exc
        except OSError as exc:
            self._close_sockets()
            if exc.errno in (errno.EPERM, errno.EACCES):
                raise RawSocketError(
                    f"Brak uprawnień do surowych socketów. {_raw_socket_hint()}"
                ) from exc
            raise RawSocketError(f"Nie udało się otworzyć surowych socketów: {exc}") from exc

        # powiększamy bufor odbiorczy — przy szybkim skanie łatwo go przepełnić
        for sock in (self._tcp_sock, self._icmp_sock):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)
            except OSError:
                pass

        self._selector.register(self._tcp_sock, selectors.EVENT_READ, self._handle_tcp_packet)
        self._selector.register(self._icmp_sock, selectors.EVENT_READ, self._handle_icmp_packet)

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
            # IPv6 w wersji basic obsługujemy tylko w -sT
            self._skip_host(host, "IPv6 nie jest wspierane w -sS; użyj -sT")
            return host

        host.source_ip = self.opts.source_ip or get_source_address(target.ip)
        if host.source_ip is None:
            self._skip_host(host, "brak trasy do tego adresu")
            return host

        self._hosts[target.ip] = host
        return host

    def _host_done(self, host: HostScanStats) -> None:
        self._hosts.pop(host.target.ip, None)

    # -- wysyłanie ----------------------------------------------------------

    def _probe_source_port(self, tryno: int, ping: bool) -> int:
        if self.opts.source_port:
            return self.source_port   # wymuszony przez -g; próby rozróżnia ISN
        offset = tryno % _TRIES_PER_PORT_RANGE
        return self.source_port + offset + (_TRIES_PER_PORT_RANGE if ping else 0)

    def _launch(self, host: HostScanStats, port: int, tryno: int, ping: bool = False) -> Launch:
        """Odpowiednik sendIPScanProbe()."""
        seq = random_seq()
        sport = self._probe_source_port(tryno, ping)
        packet = build_syn_probe(
            src_ip=host.source_ip,
            dst_ip=host.target.ip,
            sport=sport,
            dport=port,
            seq=seq,
            window=SYN_PROBE_WINDOW,
            mss=SYN_PROBE_MSS,
            ttl=self.opts.ttl,
            ip_id=int.from_bytes(os.urandom(2), "big"),
        )

        sent_at = clock()
        try:
            self._send_sock.sendto(packet, (host.target.ip, 0))
        except OSError as exc:
            return self._send_failed(host, port, exc)

        host.register_sent(
            Probe(port=port, tryno=tryno, sent_at=sent_at, seq=seq, sport=sport, ping=ping),
            sent_at,
        )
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
                key.data(data, clock())

    def _handle_tcp_packet(self, data: bytes, now: float) -> None:
        ip = parse_ip_header(data)
        if ip is None or ip.proto != socket.IPPROTO_TCP:
            return
        host = self._hosts.get(ip.src)
        if host is None:
            return
        tcp = parse_tcp_header(data[ip.header_len:])
        if tcp is None:
            return

        verdict = self._interpret(tcp.flags)
        probe = self._match_probe(host, tcp)
        if verdict is None or probe is None:
            return
        state, reason = verdict
        self._answer(host, probe, state, reason, now, reason_ttl=ip.ttl)

        # RST-a nie wysyłamy ręcznie: nasz port źródłowy nie jest zabindowany,
        # więc jądro samo odpowie RST-em na SYN/ACK i na wpół otwarte
        # połączenie zniknie. Na tym samym opiera się nmap.

    @staticmethod
    def _interpret(flags: int) -> tuple[PortState, Reason] | None:
        """Co flagi odpowiedzi mówią o porcie."""
        if flags & TcpFlags.RST:
            return PortState.CLOSED, Reason.RESETPEER
        if flags & TcpFlags.SYN:
            # goły SYN to "split handshake": też odpowiada ktoś, kto słucha
            return PortState.OPEN, Reason.SYNACK if flags & TcpFlags.ACK else Reason.SYN
        return None

    @staticmethod
    def _match_probe(host: HostScanStats, tcp: TCPHeader) -> Probe | None:
        """
        Znajduje sondę, na którą przyszła ta odpowiedź.

        Surowy socket odbiera cały ruch TCP wchodzący na maszynę, więc same
        adresy nie wystarczą: porty muszą się zgadzać, a ACK ma potwierdzać
        nasz ISN + 1.
        """
        unproven = None
        for probe in host.find_probes(tcp.sport):
            if tcp.dport != probe.sport:
                continue
            if tcp.flags & TcpFlags.ACK and tcp.ack == (probe.seq + 1) & 0xFFFFFFFF:
                return probe
            if not tcp.flags & TcpFlags.ACK and tcp.seq == probe.seq:
                # Nasz własny SYN. Na pętli lokalnej wraca on na surowy socket
                # jak odpowiedź, a gdy badany port jest równy źródłowemu,
                # zgadzają się też porty: zamknięty port wychodził jako open.
                continue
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
        if icmp is None:
            return
        reason = icmp_error_reason(icmp.type, icmp.code)
        if reason is None:
            return

        # Błąd ICMP cytuje początek pakietu, którego dotyczy
        quote = parse_icmp_quote(data[ip.header_len + 8:])
        if quote is None:
            return
        inner_ip, inner_tcp = quote
        host = self._hosts.get(inner_ip.dst)
        if host is None:
            return
        for probe in host.find_probes(inner_tcp.dport):
            if (probe.sport, probe.seq) == (inner_tcp.sport, inner_tcp.seq):
                self._answer(host, probe, PortState.FILTERED, reason, now, reason_ttl=ip.ttl)
                return

    def _ping_score(self, port: int, state: PortState) -> int:
        """
        Najlepszy port do pingowania jest zamknięty: RST kończy sprawę,
        a SYN/ACK zostawia celowi na wpół otwarte połączenie.
        """
        if state is PortState.OPEN:
            return 30
        return 50 if port in _OFTEN_SPOOFED else 60


def syn_scan(targets: list[Target], opts: ScanOptions) -> list[HostReport]:
    """Wygodny wrapper dla SYN scanu."""
    opts.scan_type = ScanType.SYN
    return SynScanner(opts).scan(targets)
