"""
TCP connect scan (-sT) — odpowiednik scan_engine_connect.cc.

Mechanizm jak w nmapie:
  1. dla każdego portu tworzymy nieblokujący socket i wołamy connect(),
  2. deskryptory rejestrujemy w selektorze (nmap: select(), my: selectors),
  3. gdy deskryptor staje się gotowy do zapisu, czytamy SO_ERROR,
  4. errno z SO_ERROR tłumaczymy na stan portu (tabela niżej),
  5. brak odpowiedzi w czasie probeTimeout() => retransmisja albo 'filtered'.

Kolejkowaniem portów, retransmisjami i tempem zajmuje się UltraScan
(engine.py). Tutaj jest tylko to, co dotyczy gniazd.

Tabela errno -> stan odtwarza decyzje handleConnectResult():

    0 / EISCONN      -> open       (ER_CONACCEPT)
    ECONNREFUSED     -> closed     (ER_CONREFUSED)
    EACCES / EPERM   -> filtered   (ER_ADMINPROHIBITED)
    ENOPROTOOPT      -> filtered   (ER_PROTOUNREACH)
    EHOSTUNREACH     -> filtered   (ER_HOSTUNREACH)
    ENETUNREACH      -> filtered   (ER_NETUNREACH)
    ENONET           -> filtered   (ER_DESTUNREACH)
    ETIMEDOUT        -> filtered   (ER_NORESPONSE)
    EHOSTDOWN        -> filtered   (ER_NORESPONSE)

i w jednym miejscu od nmapa odchodzi:

    ECONNRESET/EPIPE -> open       (nmap: "Strange read error" i ponowienie)

Jądro zgłasza ECONNRESET tylko dla połączenia, które już powstało; RST w
odpowiedzi na sam SYN to zawsze ECONNREFUSED. Port, który przyjął połączenie
i od razu je zerwał (TCP wrappers, proxy bez backendu), jest więc otwarty.
SYN scan mówi o takim porcie to samo.

Zaleta -sT: nie wymaga roota. Wada: zestawia pełny trzystopniowy
handshake, więc trafia do logów aplikacji.
"""

from __future__ import annotations

import errno
import os
import selectors
import socket
import struct
import sys
import time

from .constants import PortState, Reason, ScanType
from .engine import (
    HostReport,
    HostScanStats,
    Launch,
    Probe,
    ScanOptions,
    UltraScan,
    clock,
    max_sockets_allowed,
)
from .targets import Target
from .timing import ScanPerformanceVars
from .winsock import disable_syn_retransmissions

# ---------------------------------------------------------------------------
# Mapowanie errno -> (stan, powód)
# ---------------------------------------------------------------------------

_ERRNO_MAP: dict[int, tuple[PortState, Reason]] = {
    0: (PortState.OPEN, Reason.CONACCEPT),
    errno.EISCONN: (PortState.OPEN, Reason.CONACCEPT),
    errno.ECONNRESET: (PortState.OPEN, Reason.CONACCEPT),
    errno.EPIPE: (PortState.OPEN, Reason.CONACCEPT),
    errno.ECONNREFUSED: (PortState.CLOSED, Reason.CONREFUSED),
    errno.EACCES: (PortState.FILTERED, Reason.ADMINPROHIBITED),
    errno.EPERM: (PortState.FILTERED, Reason.ADMINPROHIBITED),
    errno.ENOPROTOOPT: (PortState.FILTERED, Reason.PROTOUNREACH),
    errno.EHOSTUNREACH: (PortState.FILTERED, Reason.HOSTUNREACH),
    errno.ENETUNREACH: (PortState.FILTERED, Reason.NETUNREACH),
    errno.ETIMEDOUT: (PortState.FILTERED, Reason.NORESPONSE),
    errno.EHOSTDOWN: (PortState.FILTERED, Reason.NORESPONSE),
}

# ENONET nie istnieje na wszystkich platformach (brak np. na macOS)
if hasattr(errno, "ENONET"):
    _ERRNO_MAP[errno.ENONET] = (PortState.FILTERED, Reason.DESTUNREACH)

# ---------------------------------------------------------------------------
# Kody Winsock (WSAE*)
# ---------------------------------------------------------------------------
# Na Windowsie connect_ex() i SO_ERROR zwracają kody Winsock z zakresu
# 10000+, a NIE wartości POSIX: połączenie odrzucone to 10061, nie 111.
# Bez tych wpisów każdy zamknięty port wpadał w gałąź "nieznane errno"
# i był raportowany jako `filtered` — czyli -sT na Windowsie dawał wynik
# wyglądający na poprawny, a będący nieprawdą.
#
# Kody są stałe i udokumentowane (Winsock2 error codes), a ich zakres nie
# koliduje z żadną wartością POSIX, więc wpisujemy je liczbowo i
# bezwarunkowo — na Linuksie są po prostu nieużywane.
_WSAEACCES = 10013
_WSAEWOULDBLOCK = 10035
_WSAEINPROGRESS = 10036
_WSAEALREADY = 10037
_WSAENETDOWN = 10050
_WSAENETUNREACH = 10051
_WSAECONNABORTED = 10053
_WSAECONNRESET = 10054
_WSAEISCONN = 10056
_WSAETIMEDOUT = 10060
_WSAECONNREFUSED = 10061
_WSAEHOSTDOWN = 10064
_WSAEHOSTUNREACH = 10065

_ERRNO_MAP.update(
    {
        _WSAEISCONN: (PortState.OPEN, Reason.CONACCEPT),
        # oba opisane przez Microsoft jako zerwanie ISTNIEJĄCEGO połączenia
        _WSAECONNRESET: (PortState.OPEN, Reason.CONACCEPT),
        _WSAECONNABORTED: (PortState.OPEN, Reason.CONACCEPT),
        _WSAECONNREFUSED: (PortState.CLOSED, Reason.CONREFUSED),
        _WSAEACCES: (PortState.FILTERED, Reason.ADMINPROHIBITED),
        _WSAEHOSTUNREACH: (PortState.FILTERED, Reason.HOSTUNREACH),
        _WSAENETUNREACH: (PortState.FILTERED, Reason.NETUNREACH),
        _WSAENETDOWN: (PortState.FILTERED, Reason.NETUNREACH),
        _WSAETIMEDOUT: (PortState.FILTERED, Reason.NORESPONSE),
        _WSAEHOSTDOWN: (PortState.FILTERED, Reason.NORESPONSE),
    }
)

# Kody "connect() w toku". EAGAIN (== EWOULDBLOCK) należy tylko tutaj, nigdy
# do tabeli stanów: nmap też nie przypisuje mu stanu portu, a na Windowsie to
# zwykły kod każdego nieblokującego connect(), więc wpis w tabeli oznaczałby
# każdy port jako otwarty.
_IN_PROGRESS = {
    errno.EINPROGRESS,
    errno.EALREADY,
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    _WSAEWOULDBLOCK,
    _WSAEINPROGRESS,
    _WSAEALREADY,
}

# Chwilowy brak zasobów po naszej stronie. Nic nie mówi o porcie.
_NO_DESCRIPTORS = {errno.EMFILE, errno.ENFILE}
_NO_BUFFERS = {errno.ENOBUFS, errno.ENOMEM}

# Ile razy pod rząd tolerujemy porażkę socket() przy pustym zbiorze sond
# w locie, zanim uznamy host za nieskanowalny. Bez takiego limitu nie ma
# nikogo, kto zwolniłby deskryptor, więc kolejne próby to pętla bez postępu.
_FD_FAILURE_LIMIT = 3

# struct linger: Windows ma dwa u_short, reszta świata dwa int. Pomyłka nie
# wywraca programu, tylko po cichu zostawia opcję nieustawioną.
_LINGER_RST = struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)


def classify_connect_errno(code: int) -> tuple[PortState, Reason]:
    """Tłumaczy errno z connect()/SO_ERROR na stan portu."""
    return _ERRNO_MAP.get(code, (PortState.UNKNOWN, Reason.UNKNOWN))


def read_connect_result(sock: socket.socket) -> int | None:
    """
    Wynik nieblokującego connect() na gnieździe zgłoszonym jako gotowe.

    Zwraca errno (0 = połączone) albo None, gdy gniazdo nie daje żadnej
    użytecznej odpowiedzi.

    `SO_ERROR == 0` znaczy tylko "nie ma błędu do odebrania", nie "jest
    połączenie", więc potwierdzamy je przez getpeername(). Drugi odczyt
    SO_ERROR też jest potrzebny: gdy cel zrywa połączenie tuż po jego
    przyjęciu, RST potrafi wejść dokładnie między te dwa wywołania. Zmierzone
    na Linuksie: 1 raz na 300 połączeń.
    """
    code = _so_error(sock)
    if code != 0:
        return code
    try:
        sock.getpeername()
    except OSError:
        return _so_error(sock) or None
    return 0


def is_self_connected(sock: socket.socket) -> bool:
    """
    Czy gniazdo połączyło się samo ze sobą.

    Przy skanowaniu własnej maszyny jądro może wybrać na port źródłowy
    dokładnie ten port, który badamy. Dwa SYN-y mijają się wtedy w locie
    ("simultaneous open", RFC 9293) i połączenie powstaje, choć nikt na tym
    porcie nie nasłuchuje. Bez tego sprawdzenia `-sT -p- localhost` co kilka
    przebiegów pokazywał otwarte porty, których nie ma.
    """
    try:
        return sock.getsockname() == sock.getpeername()
    except OSError:
        return False


def _so_error(sock: socket.socket) -> int:
    try:
        return sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    except OSError as exc:
        return exc.errno or errno.ETIMEDOUT


# ---------------------------------------------------------------------------
# Skaner
# ---------------------------------------------------------------------------


class ConnectScanner(UltraScan):
    """Sondy to zwykłe connect(); odpowiedzią jest gotowość gniazda do zapisu."""

    # po timeoucie zamykamy gniazdo, więc spóźniona odpowiedź nie ma dokąd trafić
    late_replies = False

    def __init__(self, opts: ScanOptions, perf: ScanPerformanceVars | None = None):
        super().__init__(opts, perf)
        self.max_sockets = max_sockets_allowed()
        # ile razy pod rząd socket() zawiódł, nie mając ani jednej sondy
        # w locie, która mogłaby zwolnić deskryptor
        self._fd_failures = 0
        self._selector = selectors.DefaultSelector()
        # fd -> (HostScanStats, Probe)
        self._pending: dict[int, tuple[HostScanStats, Probe]] = {}

    # -- API ----------------------------------------------------------------

    def scan(self, targets: list[Target]) -> list[HostReport]:
        try:
            return self._run([self._make_host(t) for t in targets])
        finally:
            for _host, probe in list(self._pending.values()):
                self._release(probe)
            self._selector.close()

    # -- wysyłanie ----------------------------------------------------------

    def _resources_left(self) -> bool:
        return len(self._pending) < self.max_sockets

    def _launch(self, host: HostScanStats, port: int, tryno: int, ping: bool = False) -> Launch:
        """Odpowiednik sendConnectScanProbe()."""
        try:
            sock = socket.socket(host.target.family, socket.SOCK_STREAM)
        except OSError as exc:
            return self._no_socket(host, exc)
        self._fd_failures = 0

        sock.setblocking(False)
        try:
            self._configure_socket(sock, host)
        except OSError as exc:
            # Użytkownik zażądał konkretnego źródła (-S / -g). Skan z innego
            # adresu lub portu to nie to samo, więc nie robimy go po cichu.
            sock.close()
            self._skip_host(host, f"nie da się użyć -S/-g: {exc.strerror or exc}")
            return Launch.HOST_LOST

        probe = Probe(port=port, tryno=tryno, sent_at=clock(), sock=sock, ping=ping)
        code = sock.connect_ex(self._sockaddr(host.target, port))

        if code in _NO_BUFFERS:
            sock.close()
            return Launch.DEFERRED

        if code not in _IN_PROGRESS and host.replies_received == 0:
            state, _reason = classify_connect_errno(code)
            if state is PortState.UNKNOWN:
                # Pierwsze słowo o tym hoście to błąd po NASZEJ stronie, np.
                # EINVAL dla fe80::1 bez interfejsu. Każdy port skończyłby
                # się tak samo, więc zamiast tabeli `filtered` podajemy powód.
                sock.close()
                self._skip_host(host, f"connect(): {os.strerror(code)}")
                return Launch.HOST_LOST

        host.register_sent(probe, probe.sent_at)
        if code in _IN_PROGRESS:
            self._selector.register(sock, selectors.EVENT_WRITE)
            self._pending[sock.fileno()] = (host, probe)
        else:
            # rozstrzygnięte od ręki (typowe dla localhost)
            self._handle_result(host, probe, code, clock())
        return Launch.SENT

    def _no_socket(self, host: HostScanStats, exc: OSError) -> Launch:
        """socket() zawiódł: albo brakuje deskryptorów, albo to wina hosta."""
        if exc.errno not in _NO_DESCRIPTORS:
            # Typowy przypadek to EAFNOSUPPORT na maszynie z wyłączonym IPv6.
            # Dotyczy całego hosta, ale nie pozostałych celów.
            self._skip_host(
                host, f"socket({self._family_name(host.target.family)}): {exc.strerror or exc}"
            )
            return Launch.HOST_LOST

        # Podłoga musi wynosić 1, a nie np. 8: gdy realna pojemność jest
        # mniejsza niż podłoga, bramka nigdy się nie zamyka i pętla kręci się
        # bez końca na 100% CPU (wystarczał `ulimit -n 10`).
        self.max_sockets = max(1, min(self.max_sockets, len(self._pending)))
        if not self._pending:
            # nie ma sondy, której koniec zwolniłby deskryptor
            self._fd_failures += 1
            if self._fd_failures >= _FD_FAILURE_LIMIT:
                self._skip_host(
                    host,
                    "brak wolnych deskryptorów: "
                    f"{exc.strerror or exc} (zwiększ ulimit -n)",
                )
                return Launch.HOST_LOST
        return Launch.DEFERRED

    def _configure_socket(self, sock: socket.socket, host: HostScanStats) -> None:
        """Odpowiednik init_socket(). Rzuca OSError, gdy nie da się zająć źródła."""
        # Zamknięcie z SO_LINGER = 0 wysyła RST zamiast FIN. Inaczej każdy
        # otwarty port zostawiałby u nas gniazdo w TIME_WAIT na minutę.
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _LINGER_RST)
        except OSError:
            pass
        disable_syn_retransmissions(sock)   # tylko Windows
        if self.opts.ttl:
            if host.target.is_ipv6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, self.opts.ttl)
            else:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, self.opts.ttl)

        if self.opts.source_ip or self.opts.source_port:
            # wiele gniazd naraz ma wychodzić z tego samego portu źródłowego
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            any_address = "::" if host.target.is_ipv6 else "0.0.0.0"
            sock.bind((self.opts.source_ip or any_address, self.opts.source_port or 0))

    @staticmethod
    def _sockaddr(target: Target, port: int):
        if target.is_ipv6:
            return (target.ip, port, 0, 0)
        return (target.ip, port)

    @staticmethod
    def _family_name(family: int) -> str:
        return {socket.AF_INET: "AF_INET", socket.AF_INET6: "AF_INET6"}.get(
            family, str(family)
        )

    # -- odbiór -------------------------------------------------------------

    def _poll(self, timeout: float) -> None:
        """Odpowiednik do_one_select_round()."""
        if not self._pending:
            # select() bez gniazd nie śpi, a na Windowsie zwraca błąd
            if timeout > 0:
                time.sleep(timeout)
            return

        events = self._selector.select(timeout)
        now = clock()
        for key, _mask in events:
            # gniazdo mogło zniknąć przy obsłudze wcześniejszego zdarzenia
            # z tej samej paczki (np. gdy pominęliśmy cały host)
            entry = self._pending.get(key.fd)
            if entry is not None:
                host, probe = entry
                self._handle_result(host, probe, read_connect_result(probe.sock), now)

    def _handle_result(
        self, host: HostScanStats, probe: Probe, code: int | None, now: float
    ) -> None:
        """Odpowiednik handleConnectResult()."""
        state, reason = PortState.UNKNOWN, Reason.UNKNOWN
        if code is not None and not (code == 0 and is_self_connected(probe.sock)):
            state, reason = classify_connect_errno(code)
        self._release(probe)

        if state is PortState.UNKNOWN:
            # Nie dowiedzieliśmy się niczego o porcie, więc nie zgadujemy:
            # port idzie zwykłą drogą retransmisji, a self-connect dostanie
            # w następnej próbie inny port źródłowy.
            if code:
                host.note(f"nietypowy błąd connect(): {os.strerror(code)}")
            host.register_timeout(probe, now)
            return
        self._answer(host, probe, state, reason, now)

    def _ping_score(self, port: int, state: PortState) -> int:
        # Każdy port, który odpowiedział, jest tak samo dobry, więc zostajemy
        # przy pierwszym zamiast zmieniać go przy każdej odpowiedzi.
        return 10

    def _release(self, probe: Probe) -> None:
        sock, probe.sock = probe.sock, None
        if sock is None:
            return
        if self._pending.pop(sock.fileno(), None) is not None:
            self._selector.unregister(sock)
        sock.close()


def connect_scan(targets: list[Target], opts: ScanOptions) -> list[HostReport]:
    """Wygodny wrapper: jedno wywołanie = przeskanowana grupa celów."""
    opts.scan_type = ScanType.CONNECT
    return ConnectScanner(opts).scan(targets)
