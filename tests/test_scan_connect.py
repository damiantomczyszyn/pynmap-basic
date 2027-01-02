"""
Testy connect scanu (-sT): tłumaczenie errno, obsługa gniazd i skany
prawdziwych lokalnych serwerów. Tempo i retransmisje: test_engine.py.
"""

import contextlib
import errno
import gc
import os
import socket
import struct
import sys
import threading
import time

import pytest

from pynmap.constants import PortState, Reason, ScanType
from pynmap.engine import Launch, ScanOptions, clock
from pynmap.scan_connect import (
    _IN_PROGRESS,
    ConnectScanner,
    classify_connect_errno,
    connect_scan,
    is_self_connected,
    read_connect_result,
)
from pynmap.scan_socket import _FD_FAILURE_LIMIT
from pynmap.targets import Target
from pynmap.timing import TIMING_TEMPLATES

LOCAL = Target(ip="127.0.0.1")


def _opts(ports, **options):
    options.setdefault("timing", TIMING_TEMPLATES[4])
    return ScanOptions(
        scan_type=ScanType.CONNECT,
        ports=list(ports),
        randomize_ports=False,
        **options,
    )

# ---------------------------------------------------------------------------
# Mapowanie errno -> stan (tabela z handleConnectResult)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code,expected_state,expected_reason",
    [
        (0, PortState.OPEN, Reason.CONACCEPT),
        (errno.EISCONN, PortState.OPEN, Reason.CONACCEPT),
        # połączenie powstało i dopiero potem zostało zerwane
        (errno.ECONNRESET, PortState.OPEN, Reason.CONACCEPT),
        (errno.EPIPE, PortState.OPEN, Reason.CONACCEPT),
        (errno.ECONNREFUSED, PortState.CLOSED, Reason.CONREFUSED),
        (errno.EACCES, PortState.FILTERED, Reason.ADMINPROHIBITED),
        (errno.EPERM, PortState.FILTERED, Reason.ADMINPROHIBITED),
        (errno.EHOSTUNREACH, PortState.FILTERED, Reason.HOSTUNREACH),
        (errno.ENETUNREACH, PortState.FILTERED, Reason.NETUNREACH),
        (errno.ETIMEDOUT, PortState.FILTERED, Reason.NORESPONSE),
        (errno.EHOSTDOWN, PortState.FILTERED, Reason.NORESPONSE),
        (errno.ENOPROTOOPT, PortState.FILTERED, Reason.PROTOUNREACH),
    ],
)
def test_errno_classification(code, expected_state, expected_reason):
    state, reason = classify_connect_errno(code)
    assert state is expected_state
    assert reason is expected_reason


def test_unknown_errno_is_unknown():
    state, reason = classify_connect_errno(12345)
    assert state is PortState.UNKNOWN
    assert reason is Reason.UNKNOWN


def test_in_progress_codes_are_never_port_states():
    """
    Kod "connect() w toku" nie może zarazem oznaczać stanu portu. Na Windowsie
    EWOULDBLOCK (10035) zwraca KAŻDY nieblokujący connect(), więc wpis
    EAGAIN -> open pokazywałby wszystkie porty jako otwarte. nmap też nie
    przypisuje EAGAIN stanu portu.
    """
    for code in _IN_PROGRESS:
        assert classify_connect_errno(code)[0] is PortState.UNKNOWN, code
    assert {errno.EINPROGRESS, errno.EAGAIN, 10035, 10036, 10037} <= _IN_PROGRESS


# ---------------------------------------------------------------------------
# Odczyt wyniku z gniazda
# ---------------------------------------------------------------------------


class _FakeSocket:
    """Gniazdo z zadanymi wynikami kolejnych odczytów SO_ERROR."""

    def __init__(self, so_errors, connected):
        self.so_errors = list(so_errors)
        self.connected = connected

    def getsockopt(self, *_args):
        return self.so_errors.pop(0)

    def getpeername(self):
        if not self.connected:
            raise OSError(errno.ENOTCONN, "not connected")
        return ("192.0.2.1", 80)


@pytest.mark.parametrize(
    "so_errors, connected, expected",
    [
        ([0], True, 0),
        ([errno.ECONNREFUSED], False, errno.ECONNREFUSED),
        # RST wszedł między odczyt SO_ERROR a getpeername()
        ([0, errno.ECONNRESET], False, errno.ECONNRESET),
        # brak błędu i brak połączenia: nic nie wiadomo
        ([0, 0], False, None),
    ],
)
def test_read_connect_result(so_errors, connected, expected):
    assert read_connect_result(_FakeSocket(so_errors, connected)) == expected


def test_write_ready_socket_without_connection_is_not_reported_open(monkeypatch):
    """
    Test miejsca wywołania: SO_ERROR == 0 na gnieździe, które nie jest
    połączone, nie może dać `open`. Tak wygląda gniazdo, którego connect()
    jądro w ogóle nie zaczęło (EAGAIN).
    """
    real_socket = socket.socket

    class NeverConnects(real_socket):
        def connect_ex(self, _address):
            return errno.EAGAIN

    monkeypatch.setattr(socket, "socket", NeverConnects)
    report = connect_scan([LOCAL], _opts([80], max_retries=1))[0]
    assert report.probes_sent == 2, "brak odpowiedzi musi iść drogą retransmisji"
    assert report.portlist.get(80).state is PortState.FILTERED
    assert report.portlist.get(80).reason is Reason.NORESPONSE


# ---------------------------------------------------------------------------
# Test end-to-end na lokalnym listenerze
# ---------------------------------------------------------------------------


def test_connect_scan_detects_open_and_closed(listener, closed_port):
    opts = ScanOptions(
        scan_type=ScanType.CONNECT,
        ports=[listener, closed_port],
        timing=TIMING_TEMPLATES[4],
        randomize_ports=False,
        max_retries=1,
    )

    reports = connect_scan([Target(ip="127.0.0.1")], opts)

    assert len(reports) == 1
    report = reports[0]

    assert report.portlist.get(listener).state is PortState.OPEN
    assert report.portlist.get(closed_port).state is PortState.CLOSED
    assert report.probes_sent >= 2
    assert report.replies_received >= 2


def test_connect_scan_records_rtt(listener):
    opts = ScanOptions(
        ports=[listener],
        timing=TIMING_TEMPLATES[4],
        randomize_ports=False,
    )
    report = connect_scan([Target(ip="127.0.0.1")], opts)[0]
    entry = report.portlist.get(listener)
    assert entry.rtt_us is not None
    assert entry.rtt_us >= 0


def test_connect_scan_many_ports_stays_within_socket_budget(listener):
    """Skan 300 portów nie może wyczerpać deskryptorów ani się zawiesić."""
    ports = list(range(listener, listener + 1)) + list(range(49000, 49300))
    opts = ScanOptions(
        ports=ports,
        timing=TIMING_TEMPLATES[5],
        randomize_ports=True,
        max_retries=0,
        seed=1234,
    )

    start = time.monotonic()
    report = connect_scan([Target(ip="127.0.0.1")], opts)[0]
    elapsed = time.monotonic() - start

    assert len(report.portlist.results) == len(set(ports))
    assert report.portlist.get(listener).state is PortState.OPEN
    assert elapsed < 60


def test_connect_scan_multiple_hosts(listener):
    opts = ScanOptions(
        ports=[listener],
        timing=TIMING_TEMPLATES[4],
        randomize_ports=False,
        max_retries=0,
    )
    targets = [Target(ip="127.0.0.1"), Target(ip="127.0.0.2")]
    reports = connect_scan(targets, opts)

    assert len(reports) == 2
    assert [r.target.ip for r in reports] == ["127.0.0.1", "127.0.0.2"]


# ---------------------------------------------------------------------------
# Fałszywe i przeoczone `open`
# ---------------------------------------------------------------------------


def test_self_connect_is_not_an_open_port(closed_port):
    """
    Port źródłowy równy badanemu: gniazdo łączy się samo ze sobą i connect()
    się udaje, choć nikt nie nasłuchuje. Przy `-sT -p- localhost` jądro samo
    trafiało na taki port co kilka przebiegów. Tu wymuszamy to przez -g.
    """
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", closed_port))
        if sock.connect_ex(("127.0.0.1", closed_port)) != 0:
            pytest.skip("ten system nie pozwala gniazdu połączyć się ze sobą")
        assert is_self_connected(sock)

    opts = _opts([closed_port], source_port=closed_port)
    report = connect_scan([LOCAL], opts)[0]
    assert report.portlist.get(closed_port).state is not PortState.OPEN


def test_real_connection_is_not_a_self_connect(listener):
    with socket.create_connection(("127.0.0.1", listener)) as sock:
        assert not is_self_connected(sock)


def test_port_that_accepts_and_resets_is_open():
    """
    Usługa, która przyjmuje połączenie i od razu je zrywa (TCP wrappers, proxy
    bez backendu). SO_ERROR daje wtedy ECONNRESET. SYN scan pokazuje taki port
    jako otwarty; -sT kiedyś pokazywał `filtered`.
    """
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = srv.getsockname()[1]
    layout = "hh" if sys.platform == "win32" else "ii"

    def reset_everyone():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with contextlib.suppress(OSError):   # macOS, gdy klient już się rozłączył
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(layout, 1, 0))
            conn.close()

    threading.Thread(target=reset_everyone, daemon=True).start()
    try:
        states = {
            connect_scan([LOCAL], _opts([port]))[0].portlist.get(port).state
            for _ in range(50)
        }
    finally:
        srv.close()
    assert states == {PortState.OPEN}


# ---------------------------------------------------------------------------
# Źródło wymuszone przez użytkownika (-S, -g)
# ---------------------------------------------------------------------------


def test_unusable_source_address_is_an_error_not_a_silent_change(listener):
    """
    Skan z innego adresu niż zamówiony to inny skan (reguły firewalla patrzą
    na źródło), więc nie wolno go wykonać po cichu.
    """
    report = connect_scan([LOCAL], _opts([listener], source_ip="192.0.2.77"))[0]
    assert "-S/-g" in report.skip_reason
    assert report.probes_sent == 0
    assert report.portlist.results == {}


def test_source_port_is_used(listener):
    """Serwer ma zobaczyć połączenie z portu podanego w -g."""
    with socket.socket() as tmp:
        tmp.bind(("127.0.0.1", 0))
        source_port = tmp.getsockname()[1]
    seen = []
    real_connect = socket.socket.connect_ex

    class Spy(socket.socket):
        def connect_ex(self, address):
            code = real_connect(self, address)
            seen.append(self.getsockname()[1])
            return code

    scanner = ConnectScanner(_opts([listener], source_port=source_port))
    original, socket.socket = socket.socket, Spy
    try:
        report = scanner.scan([LOCAL])[0]
    finally:
        socket.socket = original
    assert seen == [source_port]
    assert report.portlist.get(listener).state is PortState.OPEN


@pytest.mark.parametrize("ttl", [None, 5])
def test_ttl_applies_to_connect_scans_too(listener, monkeypatch, ttl):
    """Opcja, która w -sT nic nie robi i o tym milczy, wprowadza w błąd."""
    seen = []
    connect_ex = socket.socket.connect_ex

    class Spy(socket.socket):
        def connect_ex(self, address):
            seen.append(self.getsockopt(socket.IPPROTO_IP, socket.IP_TTL))
            return connect_ex(self, address)

    with socket.socket() as plain:
        system_default = plain.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
    monkeypatch.setattr(socket, "socket", Spy)
    connect_scan([LOCAL], _opts([listener], ttl=ttl))
    assert seen == [ttl or system_default]


def test_ipv6_scan(monkeypatch):
    """-sT obsługuje IPv6; na maszynie bez niego nie ma czego sprawdzać."""
    try:
        srv = socket.create_server(("::1", 0), family=socket.AF_INET6)
    except OSError:
        pytest.skip("brak IPv6")
    with srv:
        port = srv.getsockname()[1]
        target = Target(ip="::1", family=socket.AF_INET6)
        report = connect_scan([target], _opts([port], ttl=9))[0]
    assert report.skip_reason is None
    assert report.portlist.get(port).state is PortState.OPEN


# ---------------------------------------------------------------------------
# Błędy po naszej stronie
# ---------------------------------------------------------------------------


def test_local_error_on_the_first_probe_skips_the_host(monkeypatch):
    """
    EINVAL (np. fe80::1 bez interfejsu) spotkałby każdy port tak samo.
    Tabela pełna `filtered` udawałaby wtedy wynik skanu.
    """
    monkeypatch.setattr(socket.socket, "connect_ex", lambda *_a: errno.EINVAL, raising=False)
    report = connect_scan([LOCAL], _opts(range(1, 50)))[0]
    assert os.strerror(errno.EINVAL) in report.skip_reason
    assert report.portlist.results == {}


@pytest.mark.parametrize("limit", [{}, {"host_timeout_s": 0.2}])
def test_scan_closes_every_socket(listener, closed_port, silent_port, limit):
    """Gniazda po sukcesie, odmowie, timeoucie i porzuceniu hosta w pół skanu."""
    if not os.path.isdir("/proc/self/fd"):
        pytest.skip("wymaga /proc")
    gc.collect()                                 # resztki po innych testach nie są nasze
    before = len(os.listdir("/proc/self/fd"))
    report = connect_scan([LOCAL], _opts([listener, closed_port, silent_port], **limit))[0]
    assert report.timed_out is bool(limit)
    assert len(os.listdir("/proc/self/fd")) == before


def test_timed_out_socket_is_closed_right_away(silent_port, monkeypatch):
    """
    Gniazdo po timeoucie już nic nie wniesie, a zajmuje deskryptor. Trzymanie
    go do końca skanu zapychało limit i blokowało kolejne porty.
    """
    waiting = []
    launch = ConnectScanner._launch

    def spy(self, *args, **kwargs):
        waiting.append(len(self._pending))
        return launch(self, *args, **kwargs)

    monkeypatch.setattr(ConnectScanner, "_launch", spy)
    connect_scan([LOCAL], _opts([silent_port]))
    assert waiting == [0, 0]


def test_silent_port_is_filtered_after_one_retry(silent_port):
    report = connect_scan([LOCAL], _opts([silent_port]))[0]
    entry = report.portlist.get(silent_port)
    assert (entry.state, entry.reason) == (PortState.FILTERED, Reason.NORESPONSE)
    assert report.probes_sent == 2


# ---------------------------------------------------------------------------
# Błąd socket() nie może wywrócić całego skanu
# ---------------------------------------------------------------------------


def test_unsupported_address_family_skips_host_not_scan(monkeypatch):
    """
    Na maszynie z wyłączonym IPv6 socket(AF_INET6) rzuca EAFNOSUPPORT.
    Kiedyś leciał wtedy goły traceback i ginął cały skan — razem
    z celami IPv4, które dałyby się przeskanować. Wystarczyło podać
    nazwę DNS, bo getaddrinfo zwraca też adresy AAAA.
    """
    real_socket = socket.socket

    def fake_socket(family, *args, **kwargs):
        if family == socket.AF_INET6:
            raise OSError(
                errno.EAFNOSUPPORT, "Address family not supported by protocol"
            )
        return real_socket(family, *args, **kwargs)

    monkeypatch.setattr(socket, "socket", fake_socket)

    opts = ScanOptions(
        ports=[80],
        timing=TIMING_TEMPLATES[4],
        randomize_ports=False,
        max_retries=0,
    )
    targets = [
        Target(ip="::1", family=socket.AF_INET6),
        Target(ip="127.0.0.1"),
    ]
    reports = connect_scan(targets, opts)

    assert len(reports) == 2
    by_ip = {r.target.ip: r for r in reports}

    skipped = by_ip["::1"]
    assert skipped.host_up is False
    assert skipped.skip_reason is not None
    assert "AF_INET6" in skipped.skip_reason
    # Pominięty host nie może dostać widmowych portów filtered/no-response:
    # nie powstało dla niego ani jedno gniazdo.
    assert skipped.probes_sent == 0
    assert skipped.portlist.results == {}
    assert skipped.portlist.count_by_state() == {}

    # cel IPv4 w tym samym przebiegu musi zostać przeskanowany
    scanned = by_ip["127.0.0.1"]
    assert scanned.host_up is True
    assert scanned.portlist.get(80).state is not PortState.UNKNOWN


def test_fd_exhaustion_requeues_port_instead_of_skipping(monkeypatch, closed_port):
    """
    EMFILE dotyczy chwili, nie hosta — port musi wrocic do kolejki I ZOSTAC
    FAKTYCZNIE ZBADANY.

    Poprzednia asercja (`get(port).state is not PortState.UNKNOWN`) byla
    TAUTOLOGIA, i to szersza, niz wygladalo: `portlist.get(p).state` nie moze
    byc UNKNOWN dla ZADNEGO portu w zadnym raporcie z connect_scan(), bo albo
    finalize() wpisuje stan domyslny (FILTERED) wprost do results, albo
    fallback get() zwraca ten sam default. Test przechodzil wiec takze wtedy,
    gdy port zostal ZGUBIONY: po usunieciu `ports_todo.appendleft(port)`
    z galezi EMFILE wychodzilo probes_sent = 0 i falszywe
    'filtered / no-response' zamiast 'closed / conn-refused'.

    Rozrozniajacym polem jest rtt_us: ustawia je WYLACZNIE register_reply(),
    czyli prawdziwa odpowiedz. finalize() go nie dotyka.
    """
    real_socket = socket.socket
    calls = {"n": 0}

    def flaky_socket(family, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(errno.EMFILE, "Too many open files")
        return real_socket(family, *args, **kwargs)

    monkeypatch.setattr(socket, "socket", flaky_socket)

    opts = ScanOptions(
        ports=[closed_port],
        timing=TIMING_TEMPLATES[4],
        randomize_ports=False,
        max_retries=0,
    )
    report = connect_scan([Target(ip="127.0.0.1")], opts)[0]

    assert report.host_up is True
    assert report.skip_reason is None
    assert calls["n"] == 2, "port nie wrocil do kolejki — socket() wolany raz"
    assert report.probes_sent == 1

    entry = report.portlist.get(closed_port)
    assert entry.rtt_us is not None, "stan dopisany przez finalize(), nie zmierzony"
    assert entry.state is PortState.CLOSED
    assert entry.reason is Reason.CONREFUSED


# ---------------------------------------------------------------------------
# --host-timeout nie może wymyślać stanów portów
# ---------------------------------------------------------------------------


def test_host_timeout_end_to_end_never_invents_states(listener):
    """
    Ten sam niezmiennik na prawdziwym skanie, ale sformulowany warunkowo,
    zeby nie scigac sie z zegarem: albo host sie przerwal i wtedy KAZDY
    zaraportowany port ma prawdziwy pomiar, albo dobiegl do konca i wtedy
    raport jest kompletny. Obie galezie sa poprawne, zadna nie jest flaky.
    """
    ports = list(range(1, 4001))
    opts = ScanOptions(
        ports=ports,
        timing=TIMING_TEMPLATES[4],
        randomize_ports=False,
        host_timeout_s=0.1,
        max_retries=0,
    )
    report = connect_scan([Target(ip="127.0.0.1")], opts)[0]
    results = report.portlist.results

    if report.timed_out:
        assert results, "porzucony host nie zaraportowal ani jednego portu"
        assert all(r.rtt_us is not None for r in results.values())
        assert len(results) <= report.probes_sent
    else:
        assert len(results) == len(ports)


# ---------------------------------------------------------------------------
# Trwaly brak deskryptorow: skan musi sie SKONCZYC, a nie krecic
# ---------------------------------------------------------------------------


def _scanner_without_descriptors(monkeypatch, code):
    def no_descriptors(*_args, **_kwargs):
        raise OSError(code, "Too many open files")

    scanner = ConnectScanner(_opts([80, 443]))
    host = scanner._make_host(LOCAL)
    monkeypatch.setattr(socket, "socket", no_descriptors)
    return scanner, host


def test_persistent_fd_exhaustion_skips_host_instead_of_spinning(monkeypatch):
    """
    Gdy socket() zawodzi za każdym razem i nie ma sondy w locie, nikt nie
    zwolni deskryptora, więc kolejne próby to pętla bez postępu (wystarczał
    `ulimit -n 10`).
    """
    scanner, host = _scanner_without_descriptors(monkeypatch, errno.EMFILE)
    for _ in range(_FD_FAILURE_LIMIT - 1):
        assert scanner._launch(host, 80, 0) is Launch.DEFERRED
        assert host.skip_reason is None
    assert scanner._launch(host, 80, 0) is Launch.HOST_LOST
    assert "deskryptor" in host.skip_reason
    assert host.completed(), "kolejki niewyczyszczone, pętla główna się nie skończy"


def test_fd_exhaustion_does_not_keep_a_floor_above_real_capacity(monkeypatch):
    """
    max_sockets nie może zostać na wartości wyższej niż realna pojemność,
    bo wtedy bramka deskryptorów nigdy nie zatrzyma wysyłki.
    """
    scanner, host = _scanner_without_descriptors(monkeypatch, errno.ENFILE)
    scanner._launch(host, 80, 0)
    assert scanner.max_sockets == 1


def test_scan_survives_a_tiny_descriptor_limit(listener):
    """Prawdziwy mały limit zamiast podmienionego socket()."""
    resource = pytest.importorskip("resource")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if not os.path.isdir("/proc/self/fd"):
        pytest.skip("wymaga /proc")
    in_use = max(int(fd) for fd in os.listdir("/proc/self/fd"))
    resource.setrlimit(resource.RLIMIT_NOFILE, (in_use + 6, hard))
    try:
        started = clock()
        report = connect_scan([LOCAL], _opts([listener, *range(1, 200)]))[0]
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    assert clock() - started < 10
    assert report.portlist.get(listener).state is PortState.OPEN
    assert len(report.portlist.results) == 200


def test_single_fd_failure_still_only_requeues(monkeypatch):
    """Kontrola: JEDNA porazka to chwila, nie wyrok na hosta."""
    real_socket = socket.socket
    calls = {"n": 0}

    def flaky(*a, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError(errno.EMFILE, "Too many open files")
        return real_socket(*a, **kw)

    monkeypatch.setattr(socket, "socket", flaky)
    opts = ScanOptions(
        ports=[80],
        timing=TIMING_TEMPLATES[4],
        randomize_ports=False,
        max_retries=0,
    )
    report = connect_scan([Target(ip="127.0.0.1")], opts)[0]
    assert report.skip_reason is None
    assert report.host_up is True
    # `80 in results` bylo tautologia: finalize() wpisuje KAZDY zamowiony port.
    # rtt_us ustawia wylacznie register_reply(), wiec tylko ono dowodzi pomiaru.
    assert report.portlist.get(80).rtt_us is not None
    assert report.probes_sent == 1
