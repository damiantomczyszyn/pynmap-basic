"""
Testy zachowania zależnego od systemu.

CI chodzi na Linuksie, Windowsie i macOS. Tam, gdzie liczy się tylko decyzja
programu, test udaje platformę przez sys.platform, żeby przechodził wszędzie.
Zachowanie prawdziwych stosów TCP mierzy ci/platform_probe.py.
"""

import errno
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from pynmap import npcap
from pynmap.constants import WINDOWS_MAX_SOCKETS, PortState, Reason
from pynmap.engine import ScanOptions
from pynmap.scan_connect import ConnectScanner, connect_scan
from pynmap.scan_raw import syn_scan
from pynmap.scan_udp import udp_scan
from pynmap.targets import Target
from pynmap.winsock import (
    arp_lookup,
    arp_lookup_all,
    best_route,
    disable_syn_retransmissions,
    network_card,
)
from pynmap.wire import RawSocketError, raw_problem, raw_scan_available

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def as_platform(monkeypatch):
    """
    Udaje system na czas WYWOLANIA.

    Funkcje zalezne od platformy czytaja sys.platform w momencie wywolania,
    nie importu, wiec przeladowywanie modulu nic by nie dalo — wystarczy
    podmienic sys.platform wokol samego wywolania.
    """

    def _set(platform):
        monkeypatch.setattr(sys, "platform", platform)

    return _set


# ---------------------------------------------------------------------------
# Komunikat o surowych socketach musi pasować do systemu
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("platform, tool", [("win32", "Npcap"), ("darwin", "/dev/bpf"),
                                            ("freebsd14", "/dev/bpf")])
def test_no_privilege_helps_outside_linux(as_platform, monkeypatch, platform, tool):
    """
    Zmierzone w CI: macOS nie przekazuje surowym socketom żadnego segmentu
    TCP, także rootowi, więc `sudo pynmap -sS` pokazywał wszystkie porty jako
    filtered. Windows bez Npcapa blokuje samą wysyłkę. Rada "uruchom jako root"
    jest na obu bezużyteczna, a skan musi odmówić, zanim cokolwiek wyśle.
    """
    as_platform(platform)
    monkeypatch.setattr(npcap, "_library", lambda: None)
    npcap.npcap_problem.cache_clear()
    problem = raw_problem()
    assert "setcap" not in problem
    assert "sudo" not in problem
    assert tool in problem
    assert "-sT" in problem

    assert raw_scan_available() is False
    with pytest.raises(RawSocketError, match=f"-sS nie zadziała, bo .*{tool}"):
        syn_scan([Target(ip="127.0.0.1")], ScanOptions(ports=[80]))
    npcap.npcap_problem.cache_clear()


def test_root_without_the_capability_gets_a_connect_scan(monkeypatch):
    """Root w kontenerze zwykle nie ma CAP_NET_RAW; uid 0 o niczym nie świadczy."""
    def refuse(*_args, **_kwargs):
        raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("pynmap.wire.socket.socket", refuse)
    assert raw_scan_available() is False
    with pytest.raises(RawSocketError, match="(?s)-sS nie zadziała, bo .*setcap.*-sT"):
        syn_scan([Target(ip="127.0.0.1")], ScanOptions(ports=[80]))


# ---------------------------------------------------------------------------
# Windows ponawia SYN po odmowie
# ---------------------------------------------------------------------------


def test_every_probe_turns_off_kernel_syn_retries(monkeypatch, closed_port):
    """
    Bez tego Windows zgłasza odmowę dopiero po 2 s, a skaner tyle nie czeka
    i każdy zamknięty port wychodzi jako filtered. Skutek widać tylko na
    Windowsie (tam sprawdza go test_connect_scan_detects_open_and_closed);
    tu pilnujemy, że wywołanie w ogóle następuje, i to przed connect().
    """
    calls = []
    connect_ex = socket.socket.connect_ex

    class Spy(socket.socket):
        def connect_ex(self, address):
            calls.append("connect")
            return connect_ex(self, address)

    monkeypatch.setattr(socket, "socket", Spy)
    monkeypatch.setattr("pynmap.scan_connect.disable_syn_retransmissions",
                        lambda _sock: calls.append("bez ponowień"))
    connect_scan([Target(ip="127.0.0.1")], ScanOptions(ports=[closed_port], max_retries=0))
    assert calls == ["bez ponowień", "connect"]


@pytest.mark.parametrize("scan", [connect_scan, udp_scan])
@pytest.mark.parametrize("card, source_ip, expected", [
    (7, None, ["karta 7", "connect"]), (None, None, ["connect"]), (7, "127.0.0.1", ["connect"]),
])
def test_every_probe_goes_through_the_card_of_the_neighbour(
        monkeypatch, closed_port, scan, card, source_ip, expected):
    """
    Pakiety do sąsiada, który przed chwilą milczał, Windows wysyła przez bramę domyślną,
    więc kartę trzeba wskazać każdemu gniazdu, i to przed connect(). Skutek sprawdza na
    prawdziwym Windowsie ci/ethernet_lab.py. Przy -S kartę wyznacza podany adres.
    """
    calls = []

    class Spy(socket.socket):
        def connect(self, address):
            calls.append("connect")
            return super().connect(address)

        def connect_ex(self, address):
            calls.append("connect")
            return super().connect_ex(address)

    monkeypatch.setattr(socket, "socket", Spy)
    monkeypatch.setattr("pynmap.scan_socket.neighbour_card", lambda _ip: card)
    monkeypatch.setattr("pynmap.scan_socket.send_through",
                        lambda _sock, number: calls.append(f"karta {number}"))
    scan([Target(ip="127.0.0.1")],
         ScanOptions(ports=[closed_port], max_retries=0, source_ip=source_ip))
    assert calls == expected


def test_card_is_not_chosen_for_ipv6(monkeypatch):
    """Tablica tras, z której ją czytamy, jest tylko dla IPv4."""
    monkeypatch.setattr("pynmap.scan_socket.neighbour_card", lambda _ip: 7)
    scanner = ConnectScanner(ScanOptions(ports=[80]))
    assert scanner._make_host(Target(ip="10.0.0.1")).card == 7
    assert scanner._make_host(Target(ip="2001:db8::1", family=socket.AF_INET6)).card is None


@pytest.mark.skipif(sys.platform != "win32", reason="dotyczy tylko Windowsa")
def test_windows_accepts_the_option():
    with socket.socket() as sock:
        assert disable_syn_retransmissions(sock) is True


@pytest.mark.skipif(sys.platform != "win32", reason="dotyczy tylko Windowsa")
def test_windows_reaches_the_router_through_system_arp():
    """Pyta o router, bo to jedyny sąsiad, o którym wiadomo, że istnieje."""
    route = best_route("192.0.2.1")
    if route is None:
        pytest.skip("maszyna nie ma trasy domyślnej")
    assert not route.direct
    assert best_route(route.next_hop) == (True, route.next_hop, route.card)
    mac = arp_lookup(route.next_hop)
    assert mac is not None and re.fullmatch("([0-9A-F]{2}:){5}[0-9A-F]{2}", mac)
    # Tylko ten router odpowiada; adresu z sieci do dokumentacji nie ma nigdzie
    assert arp_lookup_all([route.next_hop, "192.0.2.1"])() == {route.next_hop: mac}


@pytest.mark.skipif(sys.platform != "win32", reason="dotyczy tylko Windowsa")
def test_windows_describes_its_network_cards():
    loopback = network_card(best_route("127.0.0.1").card)
    assert loopback.is_loopback and not loopback.is_ethernet and loopback.name
    assert re.fullmatch("{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}}", loopback.guid)
    route = best_route("192.0.2.1")
    if route is None:
        pytest.skip("maszyna nie ma trasy domyślnej")
    card = network_card(route.card)
    assert card.is_ethernet and len(card.mac) == 6 and any(card.mac)
    assert card.name and card.guid != loopback.guid
    assert network_card(987654) is None


@pytest.mark.skipif(sys.platform == "win32", reason="dotyczy pozostałych systemów")
def test_windows_functions_do_nothing_elsewhere():
    with socket.socket() as sock:
        assert disable_syn_retransmissions(sock) is False
    assert best_route("192.0.2.1") is None
    assert network_card(1) is None
    assert arp_lookup("192.0.2.1") is None
    assert arp_lookup_all(["192.0.2.1"])() == {}


# ---------------------------------------------------------------------------
# Kody Winsock w tabeli errno connect scanu
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code,state,reason",
    [
        (10061, PortState.CLOSED, Reason.CONREFUSED),      # WSAECONNREFUSED
        (10054, PortState.OPEN, Reason.CONACCEPT),         # WSAECONNRESET
        (10053, PortState.OPEN, Reason.CONACCEPT),         # WSAECONNABORTED
        (10056, PortState.OPEN, Reason.CONACCEPT),         # WSAEISCONN
        (10013, PortState.FILTERED, Reason.ADMINPROHIBITED),  # WSAEACCES
        (10065, PortState.FILTERED, Reason.HOSTUNREACH),   # WSAEHOSTUNREACH
        (10051, PortState.FILTERED, Reason.NETUNREACH),    # WSAENETUNREACH
        (10050, PortState.FILTERED, Reason.NETUNREACH),    # WSAENETDOWN
        (10060, PortState.FILTERED, Reason.NORESPONSE),    # WSAETIMEDOUT
        (10064, PortState.FILTERED, Reason.NORESPONSE),    # WSAEHOSTDOWN
    ],
)
def test_winsock_codes_are_classified(code, state, reason):
    """
    connect_ex() na Windowsie zwraca kody Winsock (10000+), a nie wartosci
    POSIX: odrzucone polaczenie to 10061, nie 111. Bez tych wpisow KAZDY
    zamkniety port wpadal w galez "nieznane errno" i byl raportowany jako
    filtered — wynik wygladajacy na poprawny, a bedacy nieprawda.
    """
    from pynmap.scan_connect import classify_connect_errno

    got_state, got_reason = classify_connect_errno(code)
    assert got_state is state
    assert got_reason is reason


def test_posix_codes_still_classified():
    """Kontrola: dolozenie kodow Winsock nie moze ruszyc sciezki POSIX."""
    from pynmap.scan_connect import classify_connect_errno

    assert classify_connect_errno(errno.ECONNREFUSED) == (
        PortState.CLOSED,
        Reason.CONREFUSED,
    )
    assert classify_connect_errno(0) == (PortState.OPEN, Reason.CONACCEPT)


def test_winsock_and_posix_ranges_do_not_collide():
    """Kody Winsock sa 10000+, wiec nie moga przyslonic zadnej wartosci POSIX."""
    from pynmap.scan_connect import _ERRNO_MAP

    posix = {c for c in _ERRNO_MAP if c < 10000}
    winsock = {c for c in _ERRNO_MAP if c >= 10000}
    assert posix and winsock
    assert not (posix & winsock)


# ---------------------------------------------------------------------------
# Limit gniazd: na Windowsie decyduje FD_SETSIZE w select(), nie RLIMIT
# ---------------------------------------------------------------------------


def test_windows_socket_limit_respects_fd_setsize(as_platform):
    """
    selectors.DefaultSelector to na Windowsie SelectSelector, a select()
    przyjmuje najwyzej FD_SETSIZE (512) gniazd na zbior. Przy domyslnym 1024
    select() rzucal ValueError("too many file descriptors in select()").
    """
    from pynmap.engine import max_sockets_allowed

    as_platform("win32")
    assert max_sockets_allowed() == WINDOWS_MAX_SOCKETS
    assert WINDOWS_MAX_SOCKETS < 512


def test_non_windows_limit_comes_from_rlimit(as_platform):
    from pynmap.engine import max_sockets_allowed

    as_platform("linux")
    assert max_sockets_allowed() > 0


def test_so_linger_layout_is_platform_specific():
    """Windows: struct linger to dwa u_short (4 bajty), POSIX: dwa int (8)."""
    import struct

    assert struct.calcsize("hh") == 4
    assert struct.calcsize("ii") == 8


# ---------------------------------------------------------------------------
# Aliasowanie errno w Pythonie na Windowsie
# ---------------------------------------------------------------------------


def test_errno_aliasing_does_not_break_posix_mapping():
    """
    Python na Windowsie aliasuje socketowe nazwy POSIX na wartosci Winsock
    (errno.ECONNREFUSED == 10061). Mapa musi dawac ten sam STAN niezaleznie
    od tego, ktora wartosc ma dana nazwa na danej platformie.
    """
    from pynmap.scan_connect import classify_connect_errno

    for code in (errno.ECONNREFUSED, 10061):
        assert classify_connect_errno(code) == (
            PortState.CLOSED,
            Reason.CONREFUSED,
        ), code


# ---------------------------------------------------------------------------
# Wyjście przekierowane do pliku
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("encoding", ["cp1252", "cp1250", "ascii", "utf-8"])
def test_report_survives_a_narrow_output_encoding(encoding, tmp_path):
    """
    `pynmap ... > plik.txt` na Windowsie używa strony kodowej systemu. Polska
    litera spoza niej kończyła program wyjątkiem już po skanie, więc raport
    przepadał.
    """
    command = [sys.executable, "-m", "pynmap", "-sT", "-n", "-p", "80", "127.0.0.1"]
    done = subprocess.run(
        [*command, "--services", str(tmp_path / "brak-żółtego-pliku")],
        capture_output=True, cwd=ROOT, env={**os.environ, "PYTHONIOENCODING": encoding},
        timeout=30,
    )
    assert b"Traceback" not in done.stderr, done.stderr.decode(errors="replace")
    assert done.returncode == 2          # zwykły komunikat o błędnej bazie usług

    done = subprocess.run(
        [*command[:3], "--help"],
        capture_output=True, cwd=ROOT, env={**os.environ, "PYTHONIOENCODING": encoding},
        timeout=30,
    )
    assert done.returncode == 0, done.stderr.decode(errors="replace")
