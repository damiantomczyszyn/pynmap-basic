"""
Surowe pakiety: jak je wysłać i jak odebrać odpowiedzi.

Skanery (scan_raw.py, discovery.py, route_probes.py) same budują pakiety i same
rozumieją odpowiedzi. Stąd dostają tylko „kabel”, bo każdy system ma własny:

    Linux     surowe sockety dla pakietów IP, AF_PACKET dla ramek ARP
    Windows   sterownik Npcap (npcap.py)
    macOS     jeszcze brak: trzeba czytać /dev/bpf

nmap ma to samo podzielone między libdnet (wysyłka) i libpcap (odbiór).
"""

from __future__ import annotations

import contextlib
import functools
import select
import socket
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Protocol

from .bpf import accept_only_icmp_types, accept_only_ports
from .targets import Target
from .winsock import NetworkCard, best_route, network_card

ETH_P_ARP = 0x0806

# Ile pakietów czytamy z jednego gniazda, zanim wrócimy do pętli skanera
MAX_PACKETS_AT_ONCE = 4096


# --unprivileged: zachowuj się tak, jakby ten proces nie miał dostępu do surowych pakietów
unprivileged = False


class RawSocketError(RuntimeError):
    """Nie da się wysyłać surowych pakietów."""


class Wire(Protocol):
    """Pakiety IPv4, od nagłówka IP, w obie strony."""

    def send(self, packet: bytes, ip: str) -> None:
        """Błąd wysyłki to OSError z takim errno, jakie daje sendto()."""

    def receive(self, timeout_s: float) -> Iterator[bytes]:
        """Co przyszło. Na pierwszy pakiet czeka najwyżej tyle sekund."""

    def close(self) -> None: ...


class ArpWire(Protocol):
    """Całe ramki ethernetowe, tylko z ARP, na jednej karcie sieciowej."""

    mac: bytes                           # adres naszej karty

    def send(self, frame: bytes) -> None: ...
    def receive(self, timeout_s: float) -> Iterator[bytes]: ...
    def close(self) -> None: ...


# ---------------------------------------------------------------------------
# Wybór dla tego systemu
# ---------------------------------------------------------------------------


def raw_problem() -> str | None:
    """
    Dlaczego ten proces nie może wysyłać surowych pakietów; None, gdy może.

    Poza Linuksem surowe sockety nie wystarczą nikomu, więc rada "uruchom jako
    root" prowadziłaby w ślepy zaułek albo, jak na macOS, do skanu, w którym
    każdy port jest filtered.
    """
    if unprivileged:
        return "opcja --unprivileged wyłącza surowe pakiety. Bez nich działa -sT (connect scan)."
    problem = None
    if sys.platform == "win32":
        from .npcap import npcap_problem

        problem = npcap_problem()
    elif not sys.platform.startswith("linux"):
        problem = (
            "jądro macOS i systemów BSD nie przekazuje odebranych segmentów TCP "
            "surowym socketom, także rootowi, więc skaner nie zobaczyłby żadnej "
            "odpowiedzi. nmap czyta tu pakiety przez /dev/bpf."
        )
    else:
        # Sprawdzamy wprost, a nie przez uid 0: root w kontenerze często nie ma
        # CAP_NET_RAW, a zwykły użytkownik może je dostać przez setcap.
        try:
            socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP).close()
        except OSError:
            problem = (
                "brakuje uprawnień do surowych socketów (CAP_NET_RAW). "
                "Uruchom jako root albo nadaj uprawnienie: "
                "sudo setcap cap_net_raw+ep \"$(readlink -f \"$(which python3)\")\"."
            )
    return problem and f"{problem} Bez tego działa -sT (connect scan)."


def raw_scan_available() -> bool:
    """Czy ten proces może skanować surowymi pakietami."""
    return raw_problem() is None


def path_problem(target: Target) -> str | None:
    """
    Dlaczego surowy pakiet nie dojdzie do tego celu, choć do innych dochodzi.

    Odpowiedź jest dalszym ciągiem zdania "-sS ...". None, gdy dojdzie.
    """
    if target.is_ipv6:
        return "nie obsługuje IPv6"
    if sys.platform == "win32":
        from . import npcap

        return npcap.path_problem(target.ip)
    return None


def open_wire(
    targets: Iterable[Target], protocols: tuple[int, ...], ports: tuple[int, int],
    icmp_types: tuple[int, ...],
) -> Wire:
    """
    Kabel do podanych celów, z którego wychodzi tylko to, co może nas dotyczyć.

    To pakiety wymienionych protokołów na nasze porty (od, do włącznie)
    i wymienione typy ICMP. Filtr jest tylko dla szybkości, więc skaner i tak
    sprawdza każdy pakiet. Bez protokołów kabel tylko słucha. Cele, dla których
    path_problem() widzi przeszkodę, są pomijane.
    """
    problem = raw_problem()
    if problem:
        raise RawSocketError(problem)
    try:
        if sys.platform == "win32":
            from .npcap import NpcapWire

            reachable = [target for target in targets if not path_problem(target)]
            return NpcapWire(reachable, protocols, ports, icmp_types)
        return RawSockets(protocols, ports, icmp_types)
    except OSError as exc:
        raise RawSocketError(f"nie udało się otworzyć karty sieciowej: {exc}") from exc


def open_icmp_ear(targets: Iterable[Target]) -> Wire | None:
    """
    Podsłuch błędów ICMP, o których system nie mówi gniazdom; None, gdy się nie da
    albo nie ma po co. Npcap widzi je na karcie, zanim zajmie się nimi zapora.
    """
    if sys.platform != "win32":
        return None
    try:
        return open_wire(targets, (), (0, 0), (3, 11))
    except RawSocketError:
        return None


def refusals_are_hidden(target: Target) -> bool:
    """
    Czy odmowy ICMP od tego celu mogą do nas nie docierać.

    Zapora Windows domyślnie zatrzymuje odmowy od innych komputerów, zanim gniazdo
    się o nich dowie (zmierzone na Windows Server 2025, dla IPv4). Słychać je
    wtedy tylko przez open_icmp_ear().
    """
    if sys.platform != "win32" or target.is_ipv6:
        return False
    from .npcap import is_own_address

    return not is_own_address(target.ip) and bool(raw_problem() or path_problem(target))


def open_arp(interface: str | NetworkCard) -> ArpWire:
    """Kabel do karty, którą wskazał ethernet_interface()."""
    if sys.platform == "win32":
        from .npcap import NpcapArp

        return NpcapArp(interface)
    return ArpSocket(interface)


# ---------------------------------------------------------------------------
# Linux
# ---------------------------------------------------------------------------


class RawSockets:
    """
    Pakiety IP przez surowe sockety. Potrzebne CAP_NET_RAW.

    Jeden socket wysyła (IPPROTO_RAW + IP_HDRINCL), a na odbiór trzeba po
    jednym na protokół. Trasę i adresy MAC załatwia jądro.
    """

    def __init__(
        self, protocols: tuple[int, ...], ports: tuple[int, int], icmp_types: tuple[int, ...]
    ):
        self._sockets: list[socket.socket] = []
        self._inputs: list[socket.socket] = []               # najpierw ICMP
        try:
            self._out = self._open(socket.IPPROTO_RAW)
            self._out.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            # bez tego jądro odmawia wysłania pakietu na adres rozgłoszeniowy
            self._out.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for protocol in (socket.IPPROTO_ICMP, *protocols):
                sock = self._open(protocol)
                sock.setblocking(False)
                # przy szybkim skanie domyślny bufor łatwo przepełnić
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)
                if protocol == socket.IPPROTO_ICMP:
                    accept_only_icmp_types(sock, icmp_types)
                else:
                    accept_only_ports(sock, *ports)
                self._inputs.append(sock)
        except OSError:
            self.close()
            raise

    def _open(self, protocol: int) -> socket.socket:
        self._sockets.append(socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol))
        return self._sockets[-1]

    def send(self, packet: bytes, ip: str) -> None:
        self._out.sendto(packet, (ip, 0))

    def receive(self, timeout_s: float) -> Iterator[bytes]:
        # epoll z modułu selectors czekałby zawsze do pełnej milisekundy
        if not select.select(self._inputs, [], [], max(0.0, timeout_s))[0]:
            return
        # Co przyszło pierwsze do różnych socketów, tego już nie wiadomo. Przy wykrywaniu
        # hostów echo wychodzi przed pytaniami TCP, więc ICMP oddajemy na początku. Czytamy
        # je na końcu, bo mogło przyjść w trakcie czytania TCP, a i tak przed odpowiedzią TCP.
        waiting = [_read_waiting(sock) for sock in reversed(self._inputs)]
        for packets in reversed(waiting):
            yield from packets

    def close(self) -> None:
        for sock in self._sockets:
            sock.close()


def _read_waiting(sock: socket.socket) -> list[bytes]:
    """Pakiety, które już czekają w sockecie."""
    packets: list[bytes] = []
    with contextlib.suppress(OSError):           # zwykle BlockingIOError: więcej nie ma
        while len(packets) < MAX_PACKETS_AT_ONCE:
            packets.append(sock.recv(65535))
    return packets


class ArpSocket:
    """Ramki ARP na jednej karcie. Potrzebne CAP_NET_RAW."""

    def __init__(self, interface: str):
        self._sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
        try:
            self._sock.bind((interface, ETH_P_ARP))
        except OSError:
            self._sock.close()
            raise
        self.mac: bytes = self._sock.getsockname()[4]

    def send(self, frame: bytes) -> None:
        self._sock.send(frame)

    def receive(self, timeout_s: float) -> Iterator[bytes]:
        while select.select([self._sock], [], [], timeout_s)[0]:
            timeout_s = 0.0
            yield self._sock.recv(2048)

    def close(self) -> None:
        self._sock.close()


# ---------------------------------------------------------------------------
# Kto jest w tej samej sieci
# ---------------------------------------------------------------------------


def ethernet_interface(ip: str) -> str | NetworkCard | None:
    """
    Karta ethernetowa, przez którą adres IPv4 jest osiągalny bez routera.

    Trasa bez bramy to za mało: tak samo wygląda tunel VPN, w którym nie ma
    adresów MAC, a za nim może być i dziesięć routerów. None znaczy też "nie
    wiadomo".
    """
    if sys.platform == "win32":
        route = best_route(ip)
        card = network_card(route.card) if route and route.direct else None
        return card if card and card.is_ethernet else None
    interface = local_interface(ip)
    return interface if interface and _is_ethernet(interface) else None


def crosses_no_router(target: Target) -> bool:
    """Czy pakiet dojdzie do celu bez routera po drodze. False znaczy też "nie wiadomo"."""
    return bool(target.mac) or (
        not target.is_ipv6 and ethernet_interface(target.ip) is not None)


def local_interface(ip: str, routes: str | None = None) -> str | None:
    """
    Interfejs, do którego należy sieć z tym adresem; None, gdy jest za routerem.

    Czyta /proc/net/route i wybiera trasę o najdłuższej masce, a przy równej
    o najniższej metryce, jak jądro.
    """
    if routes is None:
        try:
            with open("/proc/net/route", encoding="ascii") as handle:
                routes = handle.read()
        except OSError:
            return None

    address = int.from_bytes(socket.inet_aton(ip), "big")
    best: tuple[int, int, str, bool] | None = None
    for line in routes.splitlines()[1:]:
        fields = line.split()
        # jądro drukuje adresy jako liczby w kolejności bajtów maszyny
        network, gateway, mask = (
            int.from_bytes(int(fields[i], 16).to_bytes(4, sys.byteorder), "big")
            for i in (1, 2, 7)
        )
        if address & mask != network:
            continue
        candidate = (mask, -int(fields[6]), fields[0], gateway == 0)
        if best is None or candidate[:2] > best[:2]:
            best = candidate
    return best[2] if best and best[3] else None


_NETWORK_CARDS = Path("/sys/class/net")
_ETHERNET, _NO_ARP = 1, 0x80             # wartość pliku type i bit w flags (IFF_NOARP)


@functools.cache
def _is_ethernet(interface: str) -> bool:
    try:
        kind, flags = (
            int((_NETWORK_CARDS / interface / name).read_text(), 0)
            for name in ("type", "flags")
        )
    except (OSError, ValueError):
        return False
    return kind == _ETHERNET and not flags & _NO_ARP
