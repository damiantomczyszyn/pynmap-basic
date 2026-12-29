"""
Trasa i adres źródłowy na Windowsie, wybrane z tablic systemu.

Tablice są tu sztuczne, ale ułożone co do bajta jak w iphlpapi.dll, więc testy
przechodzą wszędzie. Na prawdziwym Windowsie dochodzi porównanie z systemem,
a sąsiadów, którzy najpierw milczeli, sprawdza ci/ethernet_lab.py.
"""

import ctypes
import socket
import struct
import sys
from types import SimpleNamespace

import pytest

from pynmap import winsock
from pynmap.tcpip import get_source_address
from pynmap.winsock import (
    NetworkCard,
    arp_lookup,
    best_route,
    neighbour_card,
    send_through,
    source_address,
)

# Laptop na kablu (karta 7), na Wi-Fi (karta 9) i z VPN-em (karta 12). Na kablu ma drugi
# adres, w sieci, z której router prowadzi do kolejnej. O karcie 13 system nic nie mówi.
#        sieć           maska            następny skok  karta  typ  metryka
ROUTES = """
         0.0.0.0        0.0.0.0          192.168.2.1    9      4    55
         0.0.0.0        0.0.0.0          192.168.1.1    7      4    35
         10.6.0.0       255.255.0.0      10.6.0.2       13     3    5
         10.7.0.0       255.255.0.0      10.7.0.2       12     3    5
         10.8.0.0       255.255.0.0      10.8.0.2       7      3    291
         10.9.0.0       255.255.0.0      10.8.0.1       7      4    36
         127.0.0.0      255.0.0.0        127.0.0.1      1      3    331
         192.168.1.0    255.255.255.0    192.168.1.5    7      3    291
         192.168.1.5    255.255.255.255  192.168.1.5    7      3    291
         192.168.1.255  255.255.255.255  192.168.1.5    7      3    291
         192.168.2.0    255.255.255.0    192.168.2.5    9      3    311
"""
ADDRESSES = """
         192.168.1.5    7  255.255.255.0
         10.6.0.2       13 255.255.0.0
         10.7.0.2       12 255.255.0.0
         10.8.0.2       7  255.255.0.0
         192.168.2.5    9  255.255.255.0
         127.0.0.1      1  255.0.0.0
"""
CARDS = {number: NetworkCard(name, "{…}", kind, mac) for number, name, kind, mac in (
    (7, "kabel", 6, b"\2laptp"), (9, "Wi-Fi", 71, b"\2lapwi"), (12, "VPN", 53, b""))}


class Iphlpapi:
    """iphlpapi.dll z tablicami spisanymi jak wyżej."""

    def __init__(self):
        self.routes, self.addresses = ROUTES, ADDRESSES
        self.calls = 0

    def GetIpForwardTable(self, buffer, size, _sort):  # noqa: N802
        self.calls += 1
        rows = []
        for line in self.routes.split("\n"):
            if line.strip():
                network, mask, hop, card, kind, metric = line.split()
                rows.append(struct.pack(
                    "=4s4sL4s10L", *map(socket.inet_aton, (network, mask)), 0, socket.inet_aton(hop),
                    int(card), int(kind), 3, 1234, 0, int(metric), 0, 0, 0, 0))
        return self._copy(rows, buffer, size)

    def GetIpAddrTable(self, buffer, size, _sort):  # noqa: N802
        rows = []
        for line in self.addresses.split("\n"):
            if line.strip():
                address, card, mask = line.split()
                rows.append(struct.pack("=4sL4sLLHH", socket.inet_aton(address), int(card),
                                        socket.inet_aton(mask), 1, 65535, 0, 5))
        return self._copy(rows, buffer, size)

    @staticmethod
    def _copy(rows, buffer, size):
        table = struct.pack("=L", len(rows)) + b"".join(rows)
        if not rows:
            return 232                               # ERROR_NO_DATA
        if size._obj.value < len(table):
            size._obj.value = len(table)
            return 122                               # ERROR_INSUFFICIENT_BUFFER
        ctypes.memmove(buffer, table, len(table))
        return 0


@pytest.fixture
def system(monkeypatch):
    fake = Iphlpapi()
    fake.now = 100.0
    winsock._routes.cache_clear()
    winsock._own_addresses.cache_clear()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(iphlpapi=fake), raising=False)
    monkeypatch.setattr(winsock, "time", SimpleNamespace(monotonic=lambda: fake.now))
    monkeypatch.setattr(winsock, "network_card", CARDS.get)
    yield fake
    winsock._routes.cache_clear()
    winsock._own_addresses.cache_clear()


@pytest.mark.parametrize("ip, route, source", [
    ("192.168.1.20", (True, "192.168.1.20", 7), "192.168.1.5"),
    ("192.168.2.20", (True, "192.168.2.20", 9), "192.168.2.5"),
    # dwie bramy domyślne: wygrywa ta z niższą metryką
    ("203.0.113.9", (False, "192.168.1.1", 7), "192.168.1.5"),
    # drugi adres tej samej karty, dla jego sieci i dla sieci za jej routerem
    ("10.8.3.4", (True, "10.8.3.4", 7), "10.8.0.2"),
    ("10.9.3.4", (False, "10.8.0.1", 7), "10.8.0.2"),
    # my sami
    ("192.168.1.5", (True, "192.168.1.5", 7), "192.168.1.5"),
    ("10.8.0.2", (True, "10.8.0.2", 7), "10.8.0.2"),
    ("127.0.0.5", (True, "127.0.0.5", 1), "127.0.0.1"),
])
def test_route_and_source(system, ip, route, source):
    assert best_route(ip) == route
    assert source_address(ip) == get_source_address(ip) == source


def test_no_default_route(system):
    system.routes = "192.168.1.0  255.255.255.0  192.168.1.5  7  3  291"
    assert best_route("192.168.1.20") == (True, "192.168.1.20", 7)
    assert best_route("203.0.113.9") is source_address("203.0.113.9") is None


def test_no_network_at_all(system):
    system.routes = system.addresses = ""
    assert best_route("192.168.1.20") is source_address("192.168.1.20") is None


def test_card_that_has_no_address_yet(system):
    system.addresses = "127.0.0.1  1  255.0.0.0"
    assert best_route("192.168.1.20") == (True, "192.168.1.20", 7)
    assert source_address("192.168.1.20") is None


def test_changed_network_is_noticed(system):
    """Tablicę czytamy raz na sekundę, a nie przy każdym z tysięcy celów."""
    for last in range(1, 255):
        assert best_route(f"192.168.1.{last}").card == 7
    assert system.calls == 2                         # rozmiar i zawartość
    system.routes = "0.0.0.0  0.0.0.0  192.168.2.1  9  4  55"
    system.now += 1
    assert best_route("192.168.1.20") == (False, "192.168.2.1", 9)


# ---------------------------------------------------------------------------
# Sąsiad, który przed chwilą milczał
# ---------------------------------------------------------------------------


@pytest.fixture
def events(system, monkeypatch):
    """Co po kolei zobaczył Windows: datagramy (numer karty, dokąd) i pytania SendARP()."""
    seen = []

    class Datagram(socket.socket):
        def setsockopt(self, *option):
            self.option = option

        def sendto(self, data, address):
            level, name, value = self.option
            assert (level, name) == (0, 31)          # IPPROTO_IP, IP_UNICAST_IF
            seen.append((int.from_bytes(value, "big"), address, data))
            if address[0].endswith(".255"):
                raise PermissionError(13, "adres rozgłoszeniowy")

    def send_arp(target, source, mac, length):
        ip, ours = (socket.inet_ntoa(struct.pack("=L", number.value)) for number in (target, source))
        seen.append((ours, ip, "SendARP"))
        if ip != "192.168.1.20":
            return 67                                # ERROR_BAD_NET_NAME: nikt nie odpowiedział
        ctypes.memmove(mac._obj, bytes.fromhex("A4CF12AABBCC"), 6)
        length._obj.value = 6
        return 0

    system.SendARP = send_arp
    monkeypatch.setattr(socket, "socket", Datagram)
    return seen


def test_neighbour_is_woken_before_the_system_asks(events):
    """
    Zmierzone na Windows Server 2025: gdy sąsiad raz nie odpowiedział, SendARP() bywa
    głuche przez blisko minutę, a datagram wysłany właściwą kartą od razu je budzi.
    """
    assert arp_lookup("192.168.1.20") == "A4:CF:12:AA:BB:CC"
    assert events == [(7, ("192.168.1.20", 9), b""),
                      ("192.168.1.5", "192.168.1.20", "SendARP")]


@pytest.mark.parametrize("ip", ["192.168.1.21", "192.168.1.255"])
def test_nobody_answers(events, ip):
    assert arp_lookup(ip) is None
    assert events[-1] == ("192.168.1.5", ip, "SendARP")


@pytest.mark.parametrize("ip, card", [
    ("192.168.1.20", 7), ("192.168.2.20", 9), ("10.8.3.4", 7),
    ("203.0.113.9", None), ("10.9.3.4", None),                       # za routerem
    ("192.168.1.5", None), ("10.8.0.2", None), ("127.0.0.5", None),  # my sami
    ("fe80::1", None),                                               # tablica tras jest dla IPv4
    ("10.7.3.4", None), ("10.6.3.4", 13),                            # w tunelu nie ma ARP
])
def test_only_neighbours_need_a_chosen_card(system, ip, card):
    """
    Trasę przez router zostawiamy systemowi: gdy jeden router padnie, umie on przejść na drugi.
    """
    assert neighbour_card(ip) == card


def test_system_without_this_option_still_scans():
    """Linux też nie zna opcji numer 31 dla IP, więc odmówi jak Wine."""
    with socket.socket() as sock:
        send_through(sock, 7)


# ---------------------------------------------------------------------------
# Prawdziwy Windows
# ---------------------------------------------------------------------------


def system_route(ip):
    """Trasa według GetBestRoute(): (czy bez routera, następny skok, karta)."""
    row = (ctypes.c_ulong * 14)()                    # MIB_IPFORWARDROW
    assert not ctypes.windll.iphlpapi.GetBestRoute(winsock._in_addr(ip), 0, ctypes.byref(row))
    direct = row[5] == 3
    return direct, ip if direct else socket.inet_ntoa(struct.pack("=L", row[3])), row[4]


def system_source(ip):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.connect((ip, 9))
        return sock.getsockname()[0]


@pytest.mark.skipif(sys.platform != "win32", reason="dotyczy tylko Windowsa")
def test_windows_says_the_same():
    """Różnica jest tylko przy sąsiadach, którzy milczą, a tych tu nie ma."""
    ours = system_source("192.0.2.1")
    router = system_route("192.0.2.1")[1]
    for ip in ("192.0.2.1", router, ours, "127.0.0.1", "127.0.0.5", "255.255.255.255"):
        assert (ip, *best_route(ip)) == (ip, *system_route(ip))
        assert (ip, source_address(ip)) == (ip, system_source(ip))
