"""
Surowe pakiety na Windowsie: sterownik Npcap i jego biblioteka wpcap.dll.

Windows nie wypuszcza TCP z surowych socketów, więc pakiety trafiają do karty
sieciowej niżej, jako gotowe ramki ethernetowe. To, co na Linuksie robi jądro,
robimy wtedy sami:

    przez którą kartę    pytamy tablicę tras (winsock.best_route)
    pod jaki adres MAC   celu albo routera; zna go ARP
    do samego siebie     przez osobną kartę Npcapa, na której zamiast nagłówka
                         ethernetowego są 4 bajty z rodziną adresów

Tak samo postępuje nmap (libdnet: route-win32.c, arp-win32.c i eth-win32.c).
Funkcje wpcap.dll to zwykła biblioteka libpcap, opisana na
https://www.tcpdump.org/manpages/
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import functools
import locale
import math
import os
import re
import socket
import struct
import time
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator
from ctypes import POINTER, byref, c_char_p, c_int, c_uint, c_void_p

from .targets import Target
from .tcpip import build_arp_request, get_source_address, parse_arp_reply
from .winsock import NetworkCard, best_route, network_card

_ETHERNET, _NULL = 1, 0                  # pcap-dlt.h: DLT_EN10MB i DLT_NULL
_IPV4_FRAME = struct.pack("!H", 0x0800)
_IPV4_LOOPBACK = struct.pack("=I", 2)    # AF_INET w kolejności bajtów maszyny
_LOOPBACK_CARD = "NPF_Loopback"          # tak nazywa ją Npcap od wersji 0.9983 (2019 r.)

# W tych wersjach (od, do) sterownik potrafi zawiesić cały system. Według jego listy
# zmian 1.81-1.84 czytały pamięć za filtrowanym pakietem, awarię przy odbiorze
# własnych wysłanych pakietów usunęła dopiero 1.86, a kolejne w odbiorze 1.87.
_CRASHING_VERSIONS = (1, 81), (1, 86)

# Ile ramek czytamy z jednej karty, zanim wrócimy do pętli skanera
_MAX_FRAMES_AT_ONCE = 4096

# Ile czekamy na odpowiedź ARP po pierwszym, drugim i trzecim pytaniu
_ARP_PATIENCE_S = 0.1, 0.4, 0.8


# ---------------------------------------------------------------------------
# wpcap.dll
# ---------------------------------------------------------------------------


class _FrameHeader(ctypes.Structure):    # pcap_pkthdr
    _fields_ = [("seconds", ctypes.c_long), ("microseconds", ctypes.c_long),
                ("captured", c_uint), ("length", c_uint)]


class _Program(ctypes.Structure):        # bpf_program
    _fields_ = [("length", c_uint), ("instructions", c_void_p)]


_FUNCTIONS = (
    # nazwa, wynik, argumenty
    ("pcap_lib_version", c_char_p),
    ("pcap_findalldevs", c_int, POINTER(c_void_p), c_char_p),
    ("pcap_freealldevs", None, c_void_p),
    ("pcap_create", c_void_p, c_char_p, c_char_p),
    ("pcap_set_snaplen", c_int, c_void_p, c_int),
    ("pcap_set_promisc", c_int, c_void_p, c_int),
    ("pcap_set_immediate_mode", c_int, c_void_p, c_int),
    ("pcap_set_buffer_size", c_int, c_void_p, c_int),
    ("pcap_activate", c_int, c_void_p),
    ("pcap_geterr", c_char_p, c_void_p),
    ("pcap_datalink", c_int, c_void_p),
    ("pcap_compile", c_int, c_void_p, POINTER(_Program), c_char_p, c_int, c_uint),
    ("pcap_setfilter", c_int, c_void_p, POINTER(_Program)),
    ("pcap_freecode", None, POINTER(_Program)),
    ("pcap_setnonblock", c_int, c_void_p, c_int, c_char_p),
    ("pcap_getevent", c_void_p, c_void_p),
    ("pcap_next_ex", c_int, c_void_p, POINTER(POINTER(_FrameHeader)), POINTER(c_void_p)),
    ("pcap_sendpacket", c_int, c_void_p, c_char_p, c_int),
    ("pcap_close", None, c_void_p),
)


@functools.cache
def _library() -> ctypes.CDLL | None:
    """wpcap.dll z typami funkcji albo None, gdy nie ma Npcapa."""
    system = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32")
    for folder in (os.path.join(system, "Npcap"), system):       # drugi: tryb zgodności z WinPcapem
        try:
            library = ctypes.CDLL(os.path.join(folder, "wpcap.dll"))
            for name, result, *arguments in _FUNCTIONS:
                function = getattr(library, name)
                function.restype, function.argtypes = result, arguments
        except (OSError, AttributeError):                        # brak pliku albo stary WinPcap
            continue
        return library
    return None


@functools.cache
def npcap_problem() -> str | None:
    """Dlaczego nie da się używać Npcapa; None, gdy się da."""
    library = _library()
    if library is None:
        return (
            "Windows nie wypuszcza segmentów TCP z surowych socketów, nawet "
            "administratorowi, a sterownika Npcap tu nie ma. Zainstaluj go ze strony "
            "https://npcap.com (nmap też go używa)."
        )
    version = re.search(r"Npcap\D* version (\d+)\.(\d+)", npcap_version())
    oldest, newest = _CRASHING_VERSIONS
    if version and oldest <= (int(version[1]), int(version[2])) <= newest:
        return (
            f"Npcap {version[1]}.{version[2]} potrafi wywołać niebieski ekran Windowsa, tak jak "
            "wszystkie wersje od 1.81 do 1.86. Zaktualizuj go ze strony https://npcap.com."
        )
    cards, error = c_void_p(), ctypes.create_string_buffer(256)
    if library.pcap_findalldevs(byref(cards), error) == 0 and cards:
        library.pcap_freealldevs(cards)
        return None
    details = f" ({_text(error.value)})" if error.value else ""
    return (
        f"Npcap jest zainstalowany, ale nie widzi żadnej karty sieciowej{details}. "
        "Uruchom konsolę jako administrator i sprawdź, czy działa jego usługa: sc query npcap."
    )


def npcap_version() -> str:
    """Np. "Npcap version 1.79, based on libpcap version 1.10.4"."""
    return _text(_library().pcap_lib_version())


def _text(message: bytes) -> str:
    return message.decode(locale.getpreferredencoding(False), "replace")


class Card:
    """Otwarta karta sieciowa: wysyła i odbiera całe ramki."""

    def __init__(self, name: str, capture: str):
        """`capture` to filtr odbioru w składni tcpdumpa."""
        self._library = _library()
        error = ctypes.create_string_buffer(256)
        self._handle = self._library.pcap_create(rf"\Device\{name}".encode(), error)
        if not self._handle:
            raise OSError(errno.ENODEV, _text(error.value))
        try:
            self._library.pcap_set_snaplen(self._handle, 65535)
            self._library.pcap_set_promisc(self._handle, 0)
            # Bez tego Npcap oddaje ramki dopiero, gdy uzbiera ich większą porcję
            self._library.pcap_set_immediate_mode(self._handle, 1)
            self._library.pcap_set_buffer_size(self._handle, 1 << 21)
            self._check(self._library.pcap_activate(self._handle) >= 0)
            self.link = self._library.pcap_datalink(self._handle)
            program = _Program()
            self._check(self._library.pcap_compile(
                self._handle, byref(program), capture.encode(), 1, 0xFFFFFFFF) == 0)
            try:
                self._check(self._library.pcap_setfilter(self._handle, byref(program)) == 0)
            finally:
                self._library.pcap_freecode(byref(program))
            self._check(self._library.pcap_setnonblock(self._handle, 1, error) == 0)
            self.arrived = self._library.pcap_getevent(self._handle)
        except BaseException:
            self.close()
            raise

    def _check(self, succeeded: bool) -> None:
        if not succeeded:
            raise OSError(errno.ENETDOWN, _text(self._library.pcap_geterr(self._handle)))

    def send(self, frame: bytes) -> None:
        self._check(self._library.pcap_sendpacket(self._handle, frame, len(frame)) == 0)

    def read(self) -> Iterator[bytes]:
        """Ramki, które już przyszły."""
        header, data = POINTER(_FrameHeader)(), c_void_p()
        for _ in range(_MAX_FRAMES_AT_ONCE):
            status = self._library.pcap_next_ex(self._handle, byref(header), byref(data))
            if status < 0:
                self.arrived = None      # karta zniknęła, więc nie ma na co czekać
            if status != 1:
                return
            yield ctypes.string_at(data, header.contents.captured)

    def close(self) -> None:
        self._library.pcap_close(self._handle)


def _receive(cards: Iterable[Card], timeout_s: float) -> Iterator[tuple[Card, bytes]]:
    """Ramki ze wszystkich kart. Na pierwszą czeka najwyżej tyle sekund."""
    cards, quiet = list(cards), True
    for card in cards:
        for frame in card.read():
            quiet = False
            yield card, frame
    if quiet and timeout_s > 0:
        _wait(cards, timeout_s)
        for card in cards:
            for frame in card.read():
                yield card, frame


def _wait(cards: list[Card], timeout_s: float) -> None:
    events = [card.arrived for card in cards if card.arrived]
    if events:
        ctypes.windll.kernel32.WaitForMultipleObjects(
            len(events), (c_void_p * len(events))(*events), False, math.ceil(timeout_s * 1000))
    else:
        time.sleep(timeout_s)


# ---------------------------------------------------------------------------
# Kable (wire.py)
# ---------------------------------------------------------------------------


class NpcapWire:
    """Pakiety IPv4 do celów, dla których path_problem() nie widzi przeszkód."""

    def __init__(
        self, targets: Iterable[Target], protocols: tuple[int, ...], ports: tuple[int, int],
        icmp_types: tuple[int, ...],
    ):
        names = {socket.IPPROTO_TCP: "tcp", socket.IPPROTO_UDP: "udp"}
        wanted = [f"{names[protocol]} dst portrange {ports[0]}-{ports[1]}" for protocol in protocols]
        wanted += [f"icmp[0] = {icmp_type}" for icmp_type in icmp_types]
        self._capture = f"ip and ({' or '.join(wanted)})"
        self._cards: dict[str, Card] = {}
        # adres IP celu -> karta i początek ramki
        self._ways: dict[str, tuple[Card, bytes]] = {}
        try:
            neighbours = self._open_cards(targets)
            if protocols:
                self._find_macs(neighbours)
        except OSError:
            self.close()
            raise

    def _open_cards(
        self, targets: Iterable[Target]
    ) -> list[tuple[Target, str, NetworkCard, Card]]:
        """Zwraca cele za kartami ethernetowymi: (cel, następny skok, opis karty, karta)."""
        by_ethernet = []
        for target in targets:
            route = best_route(target.ip)
            if is_own_address(target.ip):
                card = self._open(loopback_card())
                self._ways[target.ip] = card, _loopback_header(card)
            elif route:
                network = network_card(route.card)
                card = self._open(f"NPF_{network.guid}")
                by_ethernet.append((target, route.next_hop, network, card))
        return by_ethernet

    def _find_macs(self, by_ethernet: list[tuple[Target, str, NetworkCard, Card]]) -> None:
        # Sąsiadów znamy zwykle z wykrywania hostów, więc zostają głównie routery
        unknown: dict[NetworkCard, set[str]] = defaultdict(set)
        for target, next_hop, network, _card in by_ethernet:
            if not target.mac:
                unknown[network].add(next_hop)
        macs = {network: find_macs(network, ips) for network, ips in unknown.items()}
        for target, next_hop, network, card in by_ethernet:
            mac = target.mac or macs[network].get(next_hop)
            if mac:
                start = bytes.fromhex(mac.replace(":", "")) + network.mac + _IPV4_FRAME
                self._ways[target.ip] = card, start

    def _open(self, name: str) -> Card:
        if name not in self._cards:
            self._cards[name] = Card(name, self._capture)
        return self._cards[name]

    def send(self, packet: bytes, ip: str) -> None:
        if ip not in self._ways:
            raise OSError(errno.EHOSTUNREACH, "nikt nie odpowiada na ARP")
        card, start = self._ways[ip]
        card.send(start + packet)

    def receive(self, timeout_s: float) -> Iterator[bytes]:
        for card, frame in _receive(self._cards.values(), timeout_s):
            packet = frame[14 if card.link == _ETHERNET else 4:]
            # krótkie ramki karta dopełnia zerami do 60 bajtów
            yield packet[:int.from_bytes(packet[2:4], "big")]

    def close(self) -> None:
        for card in self._cards.values():
            card.close()


class NpcapArp:
    """Ramki ARP na jednej karcie."""

    def __init__(self, network: NetworkCard):
        self.mac = network.mac
        self._card = Card(f"NPF_{network.guid}", "arp[6:2] = 2")      # same odpowiedzi

    def send(self, frame: bytes) -> None:
        self._card.send(frame)

    def receive(self, timeout_s: float) -> Iterator[bytes]:
        for _card, frame in _receive([self._card], timeout_s):
            yield frame

    def close(self) -> None:
        self._card.close()


def find_macs(network: NetworkCard, ips: Collection[str]) -> dict[str, str]:
    """
    Adresy MAC sąsiadów za tą kartą: {adres IP: adres MAC}.

    Pytamy sami, jak nmap (doArp). SendARP() czeka na milczącego kilka sekund, a na
    tego, który milczał przed chwilą, bywa głuche jeszcze przez blisko minutę.
    """
    found: dict[str, str] = {}
    wire = NpcapArp(network)
    try:
        for patience_s in _ARP_PATIENCE_S:
            for ip in ips:
                if ip not in found:
                    source = get_source_address(ip) or "0.0.0.0"
                    with contextlib.suppress(OSError):       # karta właśnie zniknęła
                        wire.send(build_arp_request(network.mac, source, ip))
            deadline = time.monotonic() + patience_s
            left = patience_s
            while left >= 0:
                for frame in wire.receive(left):
                    reply = parse_arp_reply(frame)
                    if reply and reply[0] in ips:
                        found[reply[0]] = reply[1]
                if len(found) == len(ips):
                    return found
                left = deadline - time.monotonic()
    finally:
        wire.close()
    return found


# ---------------------------------------------------------------------------
# Przez co Npcap nie wyśle
# ---------------------------------------------------------------------------


def path_problem(ip: str) -> str | None:
    """Patrz path_problem() w wire.py."""
    if is_own_address(ip):
        return None if loopback_card() else "nie sięga własnego adresu (Npcap bez karty loopback)"
    route = best_route(ip)
    if route is None:
        return None                      # to skaner zgłosi po swojemu
    network = network_card(route.card)
    if network is None or not network.is_ethernet:
        return f"nie działa przez kartę „{network or route.card}”, bo to nie Ethernet ani Wi-Fi"
    problem = _opening_problem(f"NPF_{network.guid}")
    return problem and f"nie działa przez kartę „{network}” ({problem})"


def is_own_address(ip: str) -> bool:
    return ip.startswith("127.") or get_source_address(ip) == ip


@functools.cache
def _opening_problem(name: str) -> str | None:
    """Npcapa można odłączyć od pojedynczej karty w jej ustawieniach."""
    try:
        Card(name, "ip").close()
    except OSError as exc:
        return exc.strerror
    return None


@functools.cache
def loopback_card() -> str | None:
    """
    Karta Npcapa, przez którą komputer rozmawia sam ze sobą; None, gdy jej nie ma.

    Dziś jest zawsze i ma stałą nazwę. Starsze wersje tworzyły ją na życzenie jako
    zwykłą kartę i zapisywały jej nazwę w rejestrze (\\Device\\{GUID}).
    """
    import winreg

    names = [_LOOPBACK_CARD]
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as key:
            name = winreg.QueryValueEx(key, "LoopbackAdapter")[0].rpartition("\\")[2]
        names.append(f"NPF_{name.removeprefix('NPF_')}")
    except OSError:
        pass
    return next((name for name in names if _opening_problem(name) is None), None)


def _loopback_header(card: Card) -> bytes:
    if card.link == _NULL:
        return _IPV4_LOOPBACK
    return bytes(12) + _IPV4_FRAME       # stara karta udaje ethernetową, a adresów nie używa
