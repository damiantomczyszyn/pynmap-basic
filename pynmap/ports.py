"""
Parsowanie listy portów i przechowywanie wyników — odpowiednik
getpts() z nmap.cc oraz klasy PortList z portlist.cc.

Obsługiwane formaty -p (jak w nmapie):
  -p 80
  -p 1-1024
  -p 22,80,443
  -p -            -> 1-65535
  -p -1024        -> 1-1024
  -p 8000-        -> 8000-65535
  -p http,ssh     -> nazwy usług z bazy services, także z gwiazdką: http*
  -p T:80,U:53    -> osobne porty dla TCP i UDP (-sS razem z -sU)
"""

from __future__ import annotations

import random
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .constants import PortState, Protocol, Reason
from .services import POPULAR_PORTS, ServiceInfo


class PortSpecError(ValueError):
    """Niepoprawna specyfikacja portów."""


MIN_PORT = 1
MAX_PORT = 65535


# Litera przed dwukropkiem w -p. S: (SCTP) i P: (protokoły IP) są poprawne, ale
# nie ma tu skanów, których by dotyczyły.
_PREFIXES = {"T": Protocol.TCP, "U": Protocol.UDP, "S": None, "P": None}


def parse_port_spec(
    spec: str,
    service_lookup: Callable[[str, Protocol], Iterable[int]] | None = None,
    protocols: Iterable[Protocol] = (Protocol.TCP,),
) -> dict[Protocol, list[int]]:
    """
    Zamienia tekst z -p na posortowane listy portów, osobno dla protokołów.

    Bez prefiksu port należy do wszystkich podanych protokołów, więc
    `-sS -sU -p 53` pyta i o 53/tcp, i o 53/udp. Prefiks jest "lepki": w
    `-p U:53,161` oba porty są UDP. Lista protokołu, dla którego nic nie
    podano, jest pusta; błędem jest dopiero brak jakiegokolwiek portu.

    service_lookup zamienia nazwę usługi na porty (ServiceDB.ports_for_name).
    """
    protocols = tuple(protocols)
    text = (spec or "").strip()
    if not text:
        # nmap też odrzuca puste -p; wcześniej zwracaliśmy tu cały zakres,
        # co cicho zamieniało literówkę w skan 65535 portów.
        raise PortSpecError("Pusta specyfikacja portów (-p). Użyj '-' dla 1-65535.")

    ports: dict[Protocol, set[int]] = {protocol: set() for protocol in protocols}
    current = protocols
    for raw in text.split(","):
        chunk = raw.strip()
        if not chunk:
            raise PortSpecError(f"Pusty element w '{text}'")
        if len(chunk) > 1 and chunk[1] == ":":
            letter = chunk[0].upper()
            if letter not in _PREFIXES:
                raise PortSpecError(f"Nieznany prefiks protokołu: {letter}:")
            current = tuple(p for p in protocols if p is _PREFIXES[letter])
            chunk = chunk[2:]
        if chunk and current:
            for protocol, found in _parse_chunk(chunk, service_lookup, current).items():
                ports[protocol] |= found

    if not any(ports.values()):
        names = " ani ".join(protocol.value.upper() for protocol in protocols)
        raise PortSpecError(f"Specyfikacja '{text}' nie dała żadnego portu {names}")
    return {protocol: sorted(found) for protocol, found in ports.items()}


def _parse_chunk(
    chunk: str, service_lookup, protocols: tuple[Protocol, ...]
) -> dict[Protocol, set[int]]:
    """Jeden element z listy -p: port, zakres albo nazwa usługi."""
    # Nazwę sprawdzamy przed zakresem: 'http-proxy' albo 'ms-wbt-server' mają
    # w środku myślnik, ale zakresem nie są.
    if service_lookup and not chunk.isdigit():
        named = {protocol: set(service_lookup(chunk, protocol)) for protocol in protocols}
        if any(named.values()):
            _check_range(chunk, named)
            return named
    if chunk == "-":
        found = range(MIN_PORT, MAX_PORT + 1)
    elif "-" in chunk:
        low_text, _, high_text = chunk.partition("-")      # '-1024' i '8000-' też
        low = _port_number(low_text) if low_text else MIN_PORT
        high = _port_number(high_text) if high_text else MAX_PORT
        if low > high:
            raise PortSpecError(f"Zakres odwrócony: {chunk}")
        found = range(low, high + 1)
    else:
        found = (_port_number(chunk),)
    return {protocol: set(found) for protocol in protocols}


def format_port_ranges(ports: Iterable[int]) -> str:
    """[22, 80, 81, 82] -> "22,80-82" — odwrotność parse_port_spec()."""
    ranges: list[list[int]] = []
    for port in sorted(ports):
        if ranges and port == ranges[-1][1] + 1:
            ranges[-1][1] = port
        else:
            ranges.append([port, port])
    return ",".join(f"{lo}" if lo == hi else f"{lo}-{hi}" for lo, hi in ranges)


def _check_range(name: str, named: dict[Protocol, set[int]]) -> None:
    """
    Baza usług może pochodzić z pliku podanego przez użytkownika (--services),
    więc jej zawartość jest wejściem jak każde inne.
    """
    for port in set().union(*named.values()):
        if not MIN_PORT <= port <= MAX_PORT:
            raise PortSpecError(
                f"usługa '{name}' wskazuje port poza zakresem {MIN_PORT}-{MAX_PORT}: {port}"
            )


def _port_number(text: str) -> int:
    text = text.strip()
    if not text.isdigit():
        raise PortSpecError(f"'{text}' nie jest numerem portu ani znaną usługą")
    value = int(text)
    if not MIN_PORT <= value <= MAX_PORT:
        raise PortSpecError(f"Port poza zakresem {MIN_PORT}-{MAX_PORT}: {value}")
    return value


def order_ports(
    ports: list[int],
    randomize: bool = True,
    rng: random.Random | None = None,
    protocol: Protocol = Protocol.TCP,
) -> list[int]:
    """
    Kolejność wysyłania: losowa, ale z popularnymi portami na początku.

    Losowanie utrudnia wykrycie skanu przez proste IDS-y oparte o sekwencję.
    Popularne porty idą pierwsze, bo do pierwszej odpowiedzi nie znamy RTT,
    więc każda dziesiątka cichych portów kosztuje pełne timeouty z -T. Na
    hoście za firewallem (1100 portów, odpowiada 98) czysto losowa kolejność
    dawała od 3,7 do 15 s, zależnie od szczęścia. nmap robi to samo.

    Przy UDP jest drugi powód: Linux odpowiada od razu tylko na kilka pierwszych
    pytań o zamknięte porty, a potem na jedno w ciągu sekundy. Niech te szybkie
    odpowiedzi dostaną porty, które kogoś interesują.

    -r (randomize=False) zostawia porty po kolei.
    """
    out = list(ports)
    if randomize:
        (rng or random).shuffle(out)
        popular = POPULAR_PORTS[protocol]
        out.sort(key=lambda port: port not in popular)   # sort jest stabilny
    return out


# ---------------------------------------------------------------------------
# PortList — odpowiednik portlist.cc
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScriptResult:
    """Co powiedział skrypt."""

    id: str
    output: str
    data: object = None                      # słownik albo lista; None = był tylko tekst

    @classmethod
    def of(cls, script_id: str, value: object) -> ScriptResult | None:
        """Z tego, co zwrócił skrypt: tekstu, danych, pary (dane, tekst) albo niczego."""
        data, text = value if isinstance(value, tuple) and len(value) == 2 else (value, None)
        data, text = _plain(data), _plain(text)
        if isinstance(data, str) and text is None:
            data, text = None, data
        output = "" if data is text is None else as_text(data if text is None else text)
        return cls(script_id, output, data) if output.strip() else None


def as_text(value: object, indent: str = "  ") -> str:
    """Słowniki i listy jako wcięte wiersze, tak jak układa je nmap."""
    if isinstance(value, dict):
        return "".join(f"\n{indent}{name}: {as_text(item, indent + '  ')}"
                       for name, item in value.items())
    if isinstance(value, list):
        return "".join(f"\n{indent}{as_text(item, indent + '  ')}" for item in value)
    return str(value).lower() if isinstance(value, bool) else str(value)


def _plain(value: object) -> object:
    """
    Tylko to, co da się zapisać i w XML-u, i w JSON-ie: słowniki, listy, liczby i napisy.

    Pustych miejsc (None) nie ma. Połówki znaków, które obcy serwer może przemycić
    w JSON-ie ("\\ud800"), stają się zwykłym tekstem, bo nie dałoby się ich zapisać do pliku.
    """
    if isinstance(value, dict):
        return {str(_plain(name)): _plain(item) for name, item in value.items() if item is not None}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item) for item in value if item is not None]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = value.decode("utf-8", "backslashreplace") if isinstance(value, bytes) else str(value)
    return text.encode("utf-8", "backslashreplace").decode()


@dataclass
class PortResult:
    """Jeden wynik: stan + powód + ile prób zużyliśmy."""

    port: int
    state: PortState = PortState.UNKNOWN
    reason: Reason = Reason.UNKNOWN
    reason_ttl: int | None = None
    tryno: int = 0
    rtt_us: int | None = None
    protocol: Protocol = Protocol.TCP
    reply: bytes | None = None               # co odpisał port UDP; -sV zaczyna od tego
    service: ServiceInfo | None = None       # tylko po -sV
    scripts: tuple[ScriptResult, ...] = ()   # tylko po --script


# Co zostaje, gdy na jeden port przyszły dwie różne odpowiedzi — odpowiednik
# decyzji z ultrascan_port_pspec_update(). Wygrywa odpowiedź, która mówi
# więcej: SYN/ACK od samego portu przebija błąd ICMP od routera po drodze,
# a cokolwiek przebija brak odpowiedzi.
_STATE_PRECEDENCE = {
    PortState.UNKNOWN: 0,
    PortState.OPEN_FILTERED: 1,
    PortState.CLOSED_FILTERED: 1,
    PortState.FILTERED: 2,
    PortState.UNFILTERED: 3,
    PortState.CLOSED: 4,
    PortState.OPEN: 5,
}


@dataclass
class PortList:
    """
    Wyniki jednego skanu jednego hosta.

    nmap trzyma to w tablicach indeksowanych numerem portu (szybko, ale
    65536 wpisów na host); my używamy dicta, bo skanujemy zwykle podzbiór.
    """

    results: dict[int, PortResult] = field(default_factory=dict)
    default_state: PortState = PortState.UNKNOWN
    default_reason: Reason = Reason.NORESPONSE
    protocol: Protocol = Protocol.TCP
    requested: list[int] = field(default_factory=list)   # o które porty proszono

    def set_state(
        self,
        port: int,
        state: PortState,
        reason: Reason = Reason.UNKNOWN,
        reason_ttl: int | None = None,
        rtt_us: int | None = None,
        tryno: int = 0,
    ) -> None:
        entry = self.results.get(port)
        if entry is None:
            entry = PortResult(port=port, protocol=self.protocol)
            self.results[port] = entry
        entry.state = state
        entry.reason = reason
        entry.reason_ttl = reason_ttl
        entry.tryno = tryno
        if rtt_us is not None:
            entry.rtt_us = rtt_us

    def has_result(self, port: int) -> bool:
        return port in self.results

    def update_state(self, port: int, state: PortState, **details) -> bool:
        """
        Jak set_state(), ale nie pozwala gorszej odpowiedzi nadpisać lepszej.

        Potrzebne, odkąd przyjmujemy odpowiedzi spóźnione: na jeden port mogą
        przyjść dwie, w dowolnej kolejności. Zwraca True, jeśli stan zapisano.
        """
        known = self.results.get(port)
        if known and _STATE_PRECEDENCE[state] <= _STATE_PRECEDENCE[known.state]:
            return False
        self.set_state(port, state, **details)
        return True

    def get(self, port: int) -> PortResult:
        return self.results.get(port) or PortResult(
            port=port, state=self.default_state, reason=self.default_reason,
            protocol=self.protocol,
        )

    def finalize(self) -> None:
        """
        Porty bez odpowiedzi dostają stan domyślny.

        To odpowiednik set_default_port_state() z scan_engine.cc: dla SYN
        i connect scanu nmap przyjmuje 'filtered', gdy nie przyszło nic.
        """
        for port in self.requested:
            if port not in self.results:
                self.set_state(port, self.default_state, reason=self.default_reason)

    def count_by_state(self) -> dict[PortState, int]:
        counts: dict[PortState, int] = {}
        for entry in self.results.values():
            counts[entry.state] = counts.get(entry.state, 0) + 1
        return counts

    def sorted_results(self) -> list[PortResult]:
        return [self.results[p] for p in sorted(self.results)]
