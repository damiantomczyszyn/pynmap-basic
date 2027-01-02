"""
Funkcje sieciowe Windowsa, których moduł `socket` nie udostępnia.

Importowalne na każdym systemie, ale działają tylko na Windowsie. Gdzie
indziej zwracają odpowiedź "nie umiem": False albo None.
"""

from __future__ import annotations

import contextlib
import functools
import socket
import struct
import sys
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import NamedTuple

from .constants import Reason
from .targets import ask_in_background

# mstcpip.h: ustawia RTT i liczbę ponowień SYN dla jednego gniazda
_SIO_TCP_INITIAL_RTO = 0x98000011
_KEEP_DEFAULT_RTT = 0xFFFF
_NO_SYN_RETRANSMISSIONS = 0xFE


def disable_syn_retransmissions(sock: socket.socket) -> bool:
    """
    Każe Windowsowi nie ponawiać SYN dla tego gniazda.

    Windows, inaczej niż Linux, ponawia SYN także po odmowie (RST), więc
    connect() do zamkniętego portu zgłasza błąd dopiero po 2 sekundach
    (zmierzone: 2005-2030 ms, po wyłączeniu ponowień 0,1-0,2 ms). Skaner
    tyle nie czeka, więc KAŻDY zamknięty port wychodził jako `filtered`.
    Ponowieniami i tak zajmuje się silnik skanu.

    Zwraca False, gdy system tego nie obsługuje (przed Windows 10 1709,
    czyli buildem 16299; ten sam próg ma biblioteka standardowa Go).
    Skan działa wtedy dalej, tylko z gorszym rozróżnieniem stanów.
    """
    if sys.platform != "win32":
        return False

    import ctypes

    # struct TCP_INITIAL_RTO_PARAMETERS { USHORT Rtt; UCHAR MaxSynRetransmissions; }
    parameters = struct.pack("HBx", _KEEP_DEFAULT_RTT, _NO_SYN_RETRANSMISSIONS)
    returned = ctypes.c_ulong(0)
    status = ctypes.windll.ws2_32.WSAIoctl(
        ctypes.c_size_t(sock.fileno()),
        ctypes.c_ulong(_SIO_TCP_INITIAL_RTO),
        parameters,
        ctypes.c_ulong(len(parameters)),
        None,
        ctypes.c_ulong(0),
        ctypes.byref(returned),
        None,
        None,
    )
    return status == 0


# ---------------------------------------------------------------------------
# Trasy, karty sieciowe i ARP
# ---------------------------------------------------------------------------

_ROUTE_DIRECT = 3                    # ipmib.h: MIB_IPROUTE_TYPE_DIRECT
_ROUTE_ROW = "=4s4sL4s10L"           # MIB_IPFORWARDROW
_ADDRESS_ROW = "=4sL4s4sLHH"         # MIB_IPADDRROW
_BUFFER_TOO_SMALL = 122              # winerror.h: ERROR_INSUFFICIENT_BUFFER
_ETHERNET, _LOOPBACK, _WIFI = 6, 24, 71      # ipifcons.h: IF_TYPE_*
_IP_UNICAST_IF = 31                  # ws2ipdef.h: którą kartą wysyłać
_DISCARD = 9                         # port UDP, na którym z założenia nikt nie słucha


class BestRoute(NamedTuple):
    direct: bool                     # czy bez routera
    next_hop: str                    # adres routera, a bez niego samego celu
    card: int                        # numer karty dla network_card()


class _Route(NamedTuple):
    network: int                     # adresy są tu liczbami, np. 10.0.0.0 to 10 << 24
    mask: int
    metric: int
    router: str | None               # None: cele tej trasy to nasi sąsiedzi
    card: int


def _number(address: bytes) -> int:
    return int.from_bytes(address, "big")


def _in_addr(ip: str):
    import ctypes

    return ctypes.c_ulong(struct.unpack("=L", socket.inet_aton(ip))[0])


def _table(function: Callable, row: str) -> list[tuple]:
    """Tablica z iphlpapi.dll. Zaczyna się od liczby wierszy."""
    import ctypes

    size, status = ctypes.c_ulong(0), _BUFFER_TOO_SMALL
    while status == _BUFFER_TOO_SMALL:           # za pierwszym razem pytamy tylko o rozmiar
        buffer = ctypes.create_string_buffer(size.value)
        status = function(buffer, ctypes.byref(size), False)
    if status:
        return []
    count, = struct.unpack_from("=L", buffer)
    return list(struct.iter_unpack(row, buffer[4:4 + count * struct.calcsize(row)]))


# Trasy i adresy zmieniają się rzadko, a pytamy o nie przy każdym celu, więc
# wystarczy czytać je raz na sekundę.


@functools.lru_cache(maxsize=1)
def _routes(_second: int) -> list[_Route]:
    import ctypes

    return [
        _Route(_number(network), _number(mask), metric,
               None if kind == _ROUTE_DIRECT else socket.inet_ntoa(router), card)
        for network, mask, _policy, router, card, kind, _protocol, _age, _next_as, metric, *_unused
        in _table(ctypes.windll.iphlpapi.GetIpForwardTable, _ROUTE_ROW)
    ]


@functools.lru_cache(maxsize=1)
def _own_addresses(_second: int) -> list[tuple[int, int, int]]:
    """(numer karty, nasz adres na niej, maska)"""
    import ctypes

    return [(card, _number(address), _number(mask)) for address, card, mask, *_unused
            in _table(ctypes.windll.iphlpapi.GetIpAddrTable, _ADDRESS_ROW)]


def best_route(ip: str) -> BestRoute | None:
    """
    Trasa do adresu IPv4 z tablicy tras: najdłuższa maska, a potem najniższa metryka.

    GetBestRoute() i connect() zwykle mówią to samo, ale omijają sąsiada, który
    ostatnio nie odpowiedział na ARP. Przez blisko minutę podają wtedy trasę przez
    bramę domyślną, choćby to urządzenie właśnie się włączyło (zmierzone na
    Windows Server 2025), więc skan by go nie znalazł.
    """
    if sys.platform != "win32":
        return None
    address = _number(socket.inet_aton(ip))
    fitting = [route for route in _routes(int(time.monotonic()))
               if address & route.mask == route.network]
    if not fitting:
        return None
    route = max(fitting, key=lambda route: (route.mask, -route.metric))
    return BestRoute(route.router is None, route.router or ip, route.card)


def source_address(ip: str) -> str | None:
    """Nasz adres IPv4 na karcie, przez którą prowadzi best_route()."""
    route = best_route(ip)
    if route is None:
        return None
    # Na jednej karcie bywa kilka adresów. Do samego siebie pakiet idzie z tego
    # samego adresu, a poza tym najlepszy jest ten z sieci, w której stoi następny skok.
    hop = _number(socket.inet_aton(route.next_hop))
    candidates = [(address == hop, address & mask == hop & mask, address)
                  for card, address, mask in _own_addresses(int(time.monotonic()))
                  if card == route.card]
    if not candidates:
        return None
    *_fitness, address = max(candidates, key=lambda candidate: candidate[:2])
    return socket.inet_ntoa(address.to_bytes(4, "big"))


@dataclass(frozen=True)
class NetworkCard:
    name: str                        # np. "Intel(R) Wi-Fi 6 AX201 160MHz"
    guid: str                        # np. "{4D36E972-E325-11CE-BFC1-08002BE10318}"
    kind: int
    mac: bytes

    def __str__(self) -> str:
        return self.name

    @property
    def is_ethernet(self) -> bool:
        """Wi-Fi też: sterownik podaje je systemowi jako Ethernet."""
        return self.kind in (_ETHERNET, _WIFI) and len(self.mac) == 6

    @property
    def is_loopback(self) -> bool:
        return self.kind == _LOOPBACK


@functools.cache
def network_card(number: int) -> NetworkCard | None:
    """Karta o numerze, który podaje best_route()."""
    if sys.platform != "win32":
        return None

    import ctypes

    api = ctypes.windll.iphlpapi
    row = bytearray(860)             # MIB_IFROW: 256 znaków nazwy, liczby, 256 bajtów opisu
    struct.pack_into("=L", row, 512, number)
    luid, guid = ctypes.c_uint64(), (ctypes.c_ubyte * 16)()
    if (
        api.GetIfEntry((ctypes.c_ubyte * len(row)).from_buffer(row))
        or api.ConvertInterfaceIndexToLuid(ctypes.c_ulong(number), ctypes.byref(luid))
        or api.ConvertInterfaceLuidToGuid(ctypes.byref(luid), ctypes.byref(guid))
    ):
        return None
    kind, _mtu, _speed, mac_length = struct.unpack_from("=4L", row, 516)
    name_length, = struct.unpack_from("=L", row, 600)
    return NetworkCard(
        name=bytes(row[604:604 + name_length]).rstrip(b"\0").decode("mbcs", "replace"),
        guid=f"{{{uuid.UUID(bytes_le=bytes(guid))}}}".upper(),
        kind=kind,
        mac=bytes(row[532:532 + mac_length]),
    )


def neighbour_card(ip: str) -> int | None:
    """
    Numer karty, za którą stoi sąsiad; None dla celów za routerem, dla IPv6, dla nas
    samych i poza Windowsem.

    Także dla celów w tunelu (VPN), bo nie ma w nim adresów MAC, a SendARP() czekałoby
    na nie za każdym razem 4 sekundy (zmierzone).
    """
    if ":" in ip or ip.startswith("127."):
        return None
    route = best_route(ip)
    if route is None or not route.direct or source_address(ip) == ip:
        return None
    card = network_card(route.card)
    return None if card and not card.is_ethernet else route.card


def send_through(sock: socket.socket, card: int) -> None:
    """
    Każe gniazdu wysyłać tą kartą, zamiast zdawać się na system.

    Pakiety do sąsiada, który ostatnio nie odpowiedział na ARP, Windows wysyła przez
    bramę domyślną, patrz best_route(). Gniazdo z wybraną kartą nie ma dokąd zbłądzić,
    więc system od razu pyta przez ARP jeszcze raz (zmierzone na Windows Server 2025).

    Wystarczyłby też bind() do adresu karty, ale o gniazda UDP jawnie związane
    z adresem zapora Windows potrafi pytać użytkownika.
    """
    with contextlib.suppress(OSError):           # np. Wine tej opcji nie zna
        sock.setsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF, struct.pack("!L", card))


def arp_lookup(ip: str) -> str | None:
    """
    Adres MAC hosta z sieci lokalnej albo None, gdy nikt nie odpowiada.

    Własnej ramki ARP bez Npcapa nie wyślemy, ale SendARP() robi to w naszym
    imieniu. Czeka na odpowiedź do kilku sekund, a adres, który system już
    zna, podaje od razu. Bez adresu źródłowego wybrałby kartę tak samo mylnie
    jak GetBestRoute(), patrz best_route().

    O sąsiada, który ostatnio milczał, bywa jednak głuche: czeka, o nic nie pytając.
    Budzi je pusty datagram, bo jego wysłanie wymaga od systemu nowego pytania ARP.
    """
    if sys.platform != "win32":
        return None

    import ctypes

    card = neighbour_card(ip)
    if card is not None:
        with contextlib.suppress(OSError), socket.socket(type=socket.SOCK_DGRAM) as sock:
            send_through(sock, card)
            sock.sendto(b"", (ip, _DISCARD))
    mac = (ctypes.c_ubyte * 8)()
    length = ctypes.c_ulong(len(mac))
    status = ctypes.windll.iphlpapi.SendARP(
        _in_addr(ip), _in_addr(source_address(ip) or "0.0.0.0"),
        ctypes.byref(mac), ctypes.byref(length)
    )
    if status != 0 or length.value != 6:
        return None
    return ":".join(f"{byte:02X}" for byte in mac[:6])


# Ile pytań ARP naraz zadajemy systemowi i ile najdłużej trwa jedno
_ARP_WORKERS = 256
_ARP_ANSWER_S = 4.0


def arp_lookup_all(ips: Iterable[str]) -> Callable[[], dict[str, str]]:
    """
    Pyta o wszystkie adresy naraz i od razu wraca.

    Zwraca funkcję, która czeka na odpowiedzi i podaje {adres IP: adres MAC}.
    """
    ips = list(dict.fromkeys(ips))
    found: dict[str, str] = {}

    def ask(ip: str) -> None:
        mac = arp_lookup(ip)
        if mac:
            found[ip] = mac

    wait = ask_in_background(ips, ask, _ARP_WORKERS)

    def collect() -> dict[str, str]:
        wait(_ARP_ANSWER_S * (len(ips) // _ARP_WORKERS + 1))
        return dict(found)

    return collect


# ---------------------------------------------------------------------------
# Echo ICMP
# ---------------------------------------------------------------------------

# ipexport.h: status odpowiedzi na echo. Reszta kodów nie mówi nic o trasie.
_ECHO_STATUS = {
    0: Reason.ECHOREPLY,
    11002: Reason.NETUNREACH,
    11003: Reason.HOSTUNREACH,
    11004: Reason.PROTOUNREACH,
    11005: Reason.PORTUNREACH,
    11013: Reason.TIMEEXCEEDED,
}


def icmp_echo(ip: str, ttl: int, timeout_s: float) -> tuple[Reason, str, int] | None:
    """
    Ping z wybranym TTL: (co, od kogo, TTL odpowiedzi); None, gdy cisza.

    IcmpSendEcho() nie wymaga ani uprawnień, ani Npcapa. Tak działa tracert.
    Czeka na odpowiedź, więc przy wielu pytaniach naraz potrzeba wątków.
    """
    if sys.platform != "win32":
        return None

    import ctypes

    class Options(ctypes.Structure):             # IP_OPTION_INFORMATION
        _fields_ = [("ttl", ctypes.c_ubyte), ("tos", ctypes.c_ubyte), ("flags", ctypes.c_ubyte),
                    ("size", ctypes.c_ubyte), ("data", ctypes.c_void_p)]

    class Reply(ctypes.Structure):               # ICMP_ECHO_REPLY
        _fields_ = [("address", ctypes.c_ulong), ("status", ctypes.c_ulong),
                    ("rtt_ms", ctypes.c_ulong), ("size", ctypes.c_ushort),
                    ("reserved", ctypes.c_ushort), ("data", ctypes.c_void_p),
                    ("options", Options)]

    api = ctypes.WinDLL("iphlpapi")              # własna kopia, bo ustawiamy jej typy
    api.IcmpCreateFile.restype = ctypes.c_void_p
    api.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    api.IcmpSendEcho.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ushort, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
    ]
    handle = api.IcmpCreateFile()
    if handle in (None, ctypes.c_void_p(-1).value):
        return None
    options = Options(ttl=ttl)
    # Dokumentacja każe zostawić za strukturą miejsce na treść błędu ICMP
    buffer = ctypes.create_string_buffer(ctypes.sizeof(Reply) + 64)
    try:
        api.IcmpSendEcho(handle, _in_addr(ip), None, 0, ctypes.byref(options),
                         buffer, len(buffer), round(timeout_s * 1000))
    finally:
        api.IcmpCloseHandle(handle)
    reply = Reply.from_buffer(buffer)
    reason = _ECHO_STATUS.get(reply.status)
    if reason is None or not reply.address:      # bufor bez odpowiedzi to same zera
        return None
    return reason, socket.inet_ntoa(struct.pack("=L", reply.address)), reply.options.ttl
