"""
Wspólna część skanów przez zwykłe gniazda: -sT (scan_connect.py) i -sU
(scan_udp.py).

Jedna sonda to jedno gniazdo, więc oba skany mają te same zmartwienia: limit
deskryptorów, opcje -S, -g i --ttl oraz to, żeby każde gniazdo kiedyś zamknąć.
"""

from __future__ import annotations

import errno
import selectors
import socket
import sys
import time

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
from .tcpip import get_source_address
from .timing import ScanPerformanceVars
from .winsock import neighbour_card, send_through

# Chwilowy brak zasobów po naszej stronie. Nic nie mówi o porcie.
_NO_DESCRIPTORS = {errno.EMFILE, errno.ENFILE}

# Ile razy pod rząd tolerujemy porażkę socket() przy pustym zbiorze sond
# w locie, zanim uznamy host za nieskanowalny. Bez takiego limitu nie ma
# nikogo, kto zwolniłby deskryptor, więc kolejne próby to pętla bez postępu.
_FD_FAILURE_LIMIT = 3


class SocketScanner(UltraScan):
    """Podklasa dostarcza `_launch` i `_ready` (gniazdo ma coś do powiedzenia)."""

    socket_kind = socket.SOCK_STREAM

    def __init__(self, opts: ScanOptions, perf: ScanPerformanceVars | None = None):
        super().__init__(opts, perf)
        self.max_sockets = max_sockets_allowed()
        # ile razy pod rząd socket() zawiódł, nie mając ani jednej sondy
        # w locie, która mogłaby zwolnić deskryptor
        self._fd_failures = 0
        self._selector = selectors.DefaultSelector()
        # fd -> (HostScanStats, Probe), od najdawniej wysłanych
        self._pending: dict[int, tuple[HostScanStats, Probe]] = {}

    def scan(self, targets: list[Target]) -> list[HostReport]:
        try:
            return self._run([self._make_host(t) for t in targets])
        finally:
            for _host, probe in list(self._pending.values()):
                self._release(probe)
            self._selector.close()

    def _make_host(self, target: Target) -> HostScanStats:
        host = super()._make_host(target)
        if not target.is_ipv6 and not self.opts.source_ip:
            host.card = neighbour_card(target.ip)
        return host

    def _resources_left(self) -> bool:
        return len(self._pending) < self.max_sockets

    # -- otwieranie ---------------------------------------------------------

    def _open_socket(self, host: HostScanStats) -> socket.socket | Launch:
        """Nieblokujące gniazdo dla sondy albo powód, dla którego go nie ma."""
        try:
            sock = socket.socket(host.target.family, self.socket_kind)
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
        return sock

    def _no_socket(self, host: HostScanStats, exc: OSError) -> Launch:
        """socket() zawiódł: albo brakuje deskryptorów, albo to wina hosta."""
        if exc.errno not in _NO_DESCRIPTORS:
            # Typowy przypadek to EAFNOSUPPORT na maszynie z wyłączonym IPv6.
            # Dotyczy całego hosta, ale nie pozostałych celów.
            family = {socket.AF_INET: "AF_INET", socket.AF_INET6: "AF_INET6"}.get(
                host.target.family, host.target.family
            )
            self._skip_host(host, f"socket({family}): {exc.strerror or exc}")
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
        """--ttl, karta, -S i -g. Rzuca OSError, gdy nie da się zająć źródła."""
        if self.opts.ttl:
            if host.target.is_ipv6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, self.opts.ttl)
            else:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, self.opts.ttl)

        if host.card is not None:
            send_through(sock, host.card)

        if self.opts.source_ip or self.opts.source_port:
            # wiele gniazd naraz ma wychodzić z tego samego portu źródłowego
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if host.source_ip is None:
                host.source_ip = self.opts.source_ip or self._own_address(host.target)
            sock.bind((host.source_ip, self.opts.source_port or 0))

    @staticmethod
    def _own_address(target: Target) -> str:
        """
        Adres, z którego i tak wyjdą pakiety do celu.

        Port źródłowy zajmujemy tylko na nim. Na wszystkich adresach naraz
        przeszkadzałby byle lokalny serwer DNS (-g 53 to najczęstsze użycie).
        """
        address = get_source_address(target.ip)
        if address is None or address.startswith("fe80:"):   # ten wymaga numeru interfejsu
            return "::" if target.is_ipv6 else "0.0.0.0"
        return address

    @staticmethod
    def _sockaddr(target: Target, port: int):
        return (target.ip, port, 0, 0) if target.is_ipv6 else (target.ip, port)

    # -- nasłuch i zamykanie ------------------------------------------------

    def _watch(self, host: HostScanStats, probe: Probe, events: int) -> None:
        self._selector.register(probe.sock, events)
        self._pending[probe.sock.fileno()] = (host, probe)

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
                self._ready(*entry, now)

    def _ready(self, host: HostScanStats, probe: Probe, now: float) -> None:
        raise NotImplementedError

    def _release(self, probe: Probe) -> None:
        sock, probe.sock = probe.sock, None
        if sock is None:
            return
        if self._pending.pop(sock.fileno(), None) is not None:
            self._selector.unregister(sock)
        sock.close()


# Windows przy wspólnym porcie źródłowym oddaje wszystkie datagramy jednemu
# z gniazd (zmierzone), więc -g dopuszcza tam jedną sondę UDP naraz.
SHARED_UDP_SOURCE_PORT = sys.platform != "win32"
