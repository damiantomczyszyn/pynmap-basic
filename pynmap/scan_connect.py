"""
TCP connect scan (-sT) — odpowiednik scan_engine_connect.cc.

Mechanizm jak w nmapie:
  1. dla każdego portu tworzymy nieblokujący socket i wołamy connect(),
  2. deskryptory rejestrujemy w selektorze (nmap: select(), my: selectors),
  3. gdy deskryptor staje się gotowy do zapisu, czytamy SO_ERROR,
  4. errno z SO_ERROR tłumaczymy na stan portu (tabela niżej),
  5. brak odpowiedzi w czasie probeTimeout() => retransmisja albo 'filtered'.

Kolejkowaniem portów, retransmisjami i tempem zajmuje się UltraScan
(engine.py), a otwieraniem i zamykaniem gniazd SocketScanner (scan_socket.py).
Tutaj zostaje to, co dotyczy samego connect().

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

from .constants import PortState, Reason, ScanType
from .engine import HostReport, HostScanStats, Launch, Probe, ScanOptions, clock
from .scan_socket import SocketScanner
from .targets import Target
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

# Po tych kodach wiadomo, że odpowiedział sam cel, a nie ktoś po drodze
ANSWERED = frozenset(
    code for code, (state, _reason) in _ERRNO_MAP.items() if state is not PortState.FILTERED)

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
_NO_BUFFERS = {errno.ENOBUFS, errno.ENOMEM}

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


class ConnectScanner(SocketScanner):
    """
    Sondy to zwykłe connect(); odpowiedzią jest gotowość gniazda do zapisu.

    Po timeoucie zamykamy gniazdo, więc spóźniona odpowiedź nie ma dokąd
    trafić (late_replies = False).
    """

    def _launch(self, host: HostScanStats, port: int, tryno: int, ping: bool = False) -> Launch:
        """Odpowiednik sendConnectScanProbe()."""
        sock = self._open_socket(host)
        if isinstance(sock, Launch):
            return sock

        probe = Probe(port=port, tryno=tryno, sent_at=clock(), sock=sock, ping=ping)
        code = sock.connect_ex(self._sockaddr(host.target, port))
        if self.opts.trace:
            self.opts.trace.connect(host.target.ip, port, code)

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
            self._watch(host, probe, selectors.EVENT_WRITE)
        else:
            # rozstrzygnięte od ręki (typowe dla localhost)
            self._handle_result(host, probe, code, clock())
        return Launch.SENT

    def _configure_socket(self, sock: socket.socket, host: HostScanStats) -> None:
        # Zamknięcie z SO_LINGER = 0 wysyła RST zamiast FIN. Inaczej każdy
        # otwarty port zostawiałby u nas gniazdo w TIME_WAIT na minutę.
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _LINGER_RST)
        except OSError:
            pass
        disable_syn_retransmissions(sock)   # tylko Windows
        super()._configure_socket(sock, host)

    def _ready(self, host: HostScanStats, probe: Probe, now: float) -> None:
        code = read_connect_result(probe.sock)
        if self.opts.trace and code is not None:
            self.opts.trace.connect(host.target.ip, probe.port, code)
        self._handle_result(host, probe, code, now)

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
        return 0 if state is PortState.FILTERED else 10


def connect_scan(targets: list[Target], opts: ScanOptions) -> list[HostReport]:
    """Wygodny wrapper: jedno wywołanie = przeskanowana grupa celów."""
    opts.scan_type = ScanType.CONNECT
    return ConnectScanner(opts).scan(targets)
