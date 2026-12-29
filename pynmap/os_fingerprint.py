"""
Odcisk palca systemu: co wynika z odpowiedzi na sondy -O.

Standard TCP/IP zostawia dużo swobody: jak duże jest okno, w jakiej kolejności
stoją opcje, jak losowane są numery sekwencyjne, co odesłać na pakiet bez sensu.
Każdy system rozstrzygnął to po swojemu, więc 16 odpowiedzi zapisanych jako
nazwane wartości wskazuje go zwykle dość dokładnie:

    SEQ(SP=101%GCD=1%ISR=10A%TI=Z%CI=Z%II=I%TS=A)       jak zmieniają się liczniki
    OPS(O1=M5B4ST11NW7%O2=...)                          opcje w odpowiedziach na SYN
    WIN(W1=FE88%W2=...)                                 okna
    T5(R=Y%DF=Y%T=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)      odpowiedź na SYN do zamkniętego portu

Liczby są szesnastkowe, a zapis jest taki sam jak w nmapie (osscan2.cc), więc
odcisk można porównać z jego bazą. Znaczenie każdej wartości opisuje
docs/wykrywanie-systemu.md.
"""

from __future__ import annotations

import math
import struct
import zlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from itertools import pairwise

from .constants import TcpFlags
from .tcpip import (
    ICMP_HEADER_LEN,
    IP_HEADER_LEN,
    TCP_HEADER_LEN,
    UDP_HEADER_LEN,
    IPHeader,
    TCPHeader,
    checksum,
    parse_ip_header,
    parse_tcp_header,
)

Tests = dict[str, str]                   # nazwa -> wartość, np. {"R": "Y", "DF": "N"}
Fingerprint = dict[str, Tests]           # nazwa linii -> testy, np. {"T5": {...}}

SEQUENCE_PROBES = ("S1", "S2", "S3", "S4", "S5", "S6")


@dataclass
class Exchange:
    """
    Jedna runda pytań. Klucze to nazwy sond: S1–S6, IE1, IE2, U1, ECN i T2–T7.

    Pakiety są w całości, od nagłówka IP. Przy sondzie wysłanej kilka razy liczy
    się ta, na którą przyszła odpowiedź.
    """

    sent: dict[str, bytes] = field(default_factory=dict)
    sent_at: dict[str, float] = field(default_factory=dict)          # sekundy
    replies: dict[str, bytes] = field(default_factory=dict)
    # sondy, przy których milczenie nic nie znaczy, bo port był zgadnięty
    uncertain: frozenset[str] = frozenset()

    def distance(self) -> int | None:
        """
        Ile skoków dzieli nas od celu: 1 to sąsiad, 2 to jeden router po drodze.

        W cytacie z naszego datagramu widać TTL, z jakim doszedł do celu. None, gdy
        cytatu nie ma albo ktoś po drodze TTL podniósł.
        """
        quote = self._quoted_datagram()
        if quote is None:
            return None
        hops = parse_ip_header(self.sent["U1"]).ttl - quote[0].ttl + 1
        return hops if hops > 0 else None

    def _quoted_datagram(self) -> tuple[IPHeader, bytes] | None:
        reply = self.replies.get("U1")
        if reply is None:
            return None
        ip = parse_ip_header(reply)
        quoted = reply[ip.header_len + ICMP_HEADER_LEN:]
        return parse_ip_header(quoted), quoted

    def fingerprint(self) -> Fingerprint:
        """Wszystkie testy, które da się policzyć z tych odpowiedzi."""
        distance = self.distance()
        found = {"SEQ": self._sequence_tests()}
        first = [self._tcp(name) for name in SEQUENCE_PROBES]
        if all(first):
            found["OPS"] = {f"O{n}": reply.options_text for n, reply in enumerate(first, 1)}
            found["WIN"] = {f"W{n}": f"{reply.tcp.window:X}" for n, reply in enumerate(first, 1)}
        if self._means_something("ECN"):
            found["ECN"] = self._ecn_tests(distance)
        for name in ("T1", "T2", "T3", "T4", "T5", "T6", "T7"):
            if self._means_something("S1" if name == "T1" else name):
                found[name] = self._tcp_tests(name, distance)
        found["U1"] = self._udp_tests(distance)
        found["IE"] = self._echo_tests(distance)
        return found

    def _means_something(self, probe: str) -> bool:
        return probe in self.replies or probe in self.sent and probe not in self.uncertain

    # -- SEQ: liczniki ----------------------------------------------------------

    def _opened(self) -> list[str]:
        """Które z sond S1–S6 cel przyjął, w kolejności wysłania (powtórzona idzie później)."""
        accepted = [name for name in SEQUENCE_PROBES
                    if (reply := self._tcp(name)) and reply.accepts]
        return sorted(accepted, key=self.sent_at.__getitem__)

    def _sequence_tests(self) -> Tests:
        opened, counted = self._opened(), self.counters()
        tests: Tests = {}
        if len(counted.numbers) >= 4:
            tests |= initial_sequence_tests(counted.numbers, counted.times)

        ids = {"TI": self._ip_ids(opened), "CI": self._ip_ids(("T5", "T6", "T7")),
               "II": self._ip_ids(("IE1", "IE2"))}
        kinds = {name: ip_id_class(ids[name]) for name, needed in (("TI", 3), ("CI", 2), ("II", 2))
                 if len(ids[name]) >= needed}
        for name, kind in kinds.items():
            letters = f"{ids[name][0]:X}" if kind is IpIds.CONSTANT else kind.letters
            if letters:
                tests[name] = letters
        if kinds.get("TI") in _COUNTING and kinds.get("II") in _COUNTING:
            tests["SS"] = "S" if shared_ip_ids(ids["TI"], ids["II"]) else "O"
        unusual = [stamp for name in opened if not (stamp := self._tcp(name).timestamp)]
        kind = timestamp_class(unusual or counted.stamps, counted.times)
        if kind:
            tests["TS"] = kind
        return tests

    def _ip_ids(self, probes: Sequence[str]) -> list[int]:
        return [parse_ip_header(self.replies[name]).ip_id for name in probes if name in self.replies]

    def counters(self) -> Counters:
        """Tempo liczników. Odpowiedzi z numerem 0 się nie liczą: tak samo robi nmap."""
        opened = [name for name in self._opened() if self._tcp(name).tcp.seq]
        replies = [self._tcp(name) for name in opened]
        return Counters([reply.tcp.seq for reply in replies], self._ip_ids(opened),
                        [reply.timestamp for reply in replies],
                        [self.sent_at[name] for name in opened])

    # -- TCP --------------------------------------------------------------------

    def _tcp(self, probe: str) -> TcpReply | None:
        packet = self.replies.get(probe)
        return TcpReply(packet) if packet else None

    def _ecn_tests(self, distance: int | None) -> Tests:
        reply = self._tcp("ECN")
        if reply is None:
            return {"R": "N"}
        flags = reply.tcp.flags & (TcpFlags.ECE | TcpFlags.CWR)
        return {
            "R": "Y", **_ip_tests(reply.ip, distance), "W": f"{reply.tcp.window:X}",
            "O": reply.options_text,
            "CC": {0: "N", TcpFlags.ECE: "Y", TcpFlags.CWR: "O"}.get(flags, "S"),
            "Q": reply.quirks,
        }

    def _tcp_tests(self, name: str, distance: int | None) -> Tests:
        probe = "S1" if name == "T1" else name
        reply = self._tcp(probe)
        if reply is None:
            return {"R": "N"}
        ip, tcp = reply.ip, reply.tcp
        asked = parse_tcp_header(self.sent[probe][IP_HEADER_LEN:])
        tests = {"R": "Y", **_ip_tests(ip, distance)}
        if name != "T1":
            tests["W"] = f"{tcp.window:X}"
        tests["S"] = _relation(tcp.seq, asked.ack, "A")
        tests["A"] = _relation(tcp.ack, asked.seq, "S")
        tests["F"] = "".join(letter for flag, letter in _FLAGS if tcp.flags & flag)
        if name != "T1":
            tests["O"] = reply.options_text
        tests["RD"] = f"{zlib.crc32(reply.data):X}" if tcp.flags & TcpFlags.RST and reply.data else "0"
        tests["Q"] = reply.quirks
        return tests

    # -- UDP i ICMP ----------------------------------------------------------------

    def _udp_tests(self, distance: int | None) -> Tests:
        if "U1" not in self.replies:
            return {"R": "N"}
        reply, asked = self.replies["U1"], self.sent["U1"]
        ip = parse_ip_header(reply)
        quote, quoted = self._quoted_datagram()
        ours = parse_ip_header(asked)
        udp = quoted[quote.header_len:]
        checksum_sent = asked[IP_HEADER_LEN + 6:IP_HEADER_LEN + 8]
        return {
            "R": "Y", **_ip_tests(ip, distance), "IPL": f"{ip.total_length:X}",
            "UN": f"{int.from_bytes(reply[ip.header_len + 4:ip.header_len + 8], 'big'):X}",
            "RIPL": _returned(quote.total_length, ours.total_length),
            "RID": _returned(quote.ip_id, ours.ip_id),
            "RIPCK": "Z" if not quote.checksum else "I" if checksum(quoted[:IP_HEADER_LEN]) else "G",
            "RUCK": _returned(int.from_bytes(udp[6:8], "big"), int.from_bytes(checksum_sent, "big")),
            "RUD": "G" if asked[IP_HEADER_LEN + UDP_HEADER_LEN:].startswith(udp[UDP_HEADER_LEN:])
                   else "I",
        }

    def _echo_tests(self, distance: int | None) -> Tests:
        if not {"IE1", "IE2"} <= self.replies.keys():
            return {"R": "N"}
        first, second = (self.replies[name] for name in ("IE1", "IE2"))
        ip = parse_ip_header(first)
        fragments = tuple(bool(parse_ip_header(packet).flags & 2) for packet in (first, second))
        codes = tuple(packet[parse_ip_header(packet).header_len + 1] for packet in (first, second))
        ttl = {name: value for name, value in _ip_tests(ip, distance).items() if name != "DF"}
        return {
            "R": "Y",
            "DFI": {(True, True): "Y", (True, False): "S", (False, False): "N"}.get(fragments, "O"),
            **ttl,
            "CD": "S" if codes == (9, 0) else "O" if codes[0] != codes[1]
                  else f"{codes[0]:X}" if codes[0] else "Z",
        }


# ---------------------------------------------------------------------------
# Odpowiedź TCP
# ---------------------------------------------------------------------------

_FLAGS = ((TcpFlags.ECE, "E"), (TcpFlags.URG, "U"), (TcpFlags.ACK, "A"), (TcpFlags.PSH, "P"),
          (TcpFlags.RST, "R"), (TcpFlags.SYN, "S"), (TcpFlags.FIN, "F"))


class TcpReply:
    """Pakiet TCP rozłożony na części."""

    def __init__(self, packet: bytes):
        self.ip: IPHeader = parse_ip_header(packet)
        body = packet[self.ip.header_len:self.ip.total_length]
        self.tcp: TCPHeader = parse_tcp_header(body)
        self.options = parse_options(body[TCP_HEADER_LEN:self.tcp.header_len])
        self.data = body[self.tcp.header_len:]
        self._reserved = body[12] & 15

    @property
    def accepts(self) -> bool:
        """Czy to zgoda na połączenie, czyli SYN/ACK."""
        wanted = TcpFlags.SYN | TcpFlags.ACK
        return self.tcp.flags & (wanted | TcpFlags.RST) == wanted

    @property
    def options_text(self) -> str:
        """Np. "M5B4ST11NW7"."""
        return "".join(_option_text(kind, value) for kind, value in self.options or ())

    @property
    def quirks(self) -> str:
        """Dziwactwa: R = użyte bity zarezerwowane, U = pilne dane bez flagi URG."""
        return ("R" if self._reserved else "") + (
            "U" if self.tcp.urgent and not self.tcp.flags & TcpFlags.URG else "")

    @property
    def timestamp(self) -> int | None:
        """Zegar z opcji timestamp; None, gdy jej nie ma. Za EOL już jej nie szukamy."""
        for kind, value in self.options or ():
            if kind == _TIMESTAMP:
                return struct.unpack("!I", value[:4])[0]
            if kind == _EOL:
                break
        return None


_EOL, _NOP, _MSS, _WINDOW_SCALE, _SACK_PERMITTED, _TIMESTAMP = 0, 1, 2, 3, 4, 8
_OPTION_SIZES = {_MSS: 4, _WINDOW_SCALE: 3, _SACK_PERMITTED: 2, _TIMESTAMP: 10}


def parse_options(data: bytes) -> list[tuple[int, bytes]] | None:
    """
    Kolejne opcje TCP: (numer, treść); None, gdy długość którejś się nie zgadza.

    EOL kończy listę, więc śmieci za nim nie świadczą o uszkodzonym pakiecie. Tak samo
    jak nmap nie pokazujemy wtedy żadnej opcji.
    """
    found: list[tuple[int, bytes]] = []
    at = 0
    while at < len(data):
        kind = data[at]
        size = 1 if kind in (_EOL, _NOP) else data[at + 1] if at + 1 < len(data) else 0
        if not size or at + size > len(data) or size != _OPTION_SIZES.get(kind, size):
            return [] if (_EOL, b"") in found else None
        found.append((kind, data[at + 2:at + size]))
        at += size
    return found


def _option_text(kind: int, value: bytes) -> str:
    if kind == _MSS:
        return f"M{int.from_bytes(value, 'big'):X}"
    if kind == _WINDOW_SCALE:
        return f"W{value[0]:X}"
    if kind == _TIMESTAMP:                  # czy oba zegary, nasz i jego, są niezerowe
        return f"T{int(any(value[:4]))}{int(any(value[4:]))}"
    return {_EOL: "L", _NOP: "N", _SACK_PERMITTED: "S"}.get(kind, "")


def _relation(value: int, ours: int, letter: str) -> str:
    """Czy numer jest zerem, naszym numerem, następnym po nim, czy jeszcze czymś innym."""
    if not value:
        return "Z"
    return {ours: letter, (ours + 1) & 0xFFFFFFFF: letter + "+"}.get(value, "O")


def _returned(value: int, sent: int) -> str:
    return "G" if value == sent else f"{value:X}"


def _ip_tests(ip: IPHeader, distance: int | None) -> Tests:
    """
    DF oraz początkowy TTL: dokładny, gdy znamy odległość, a inaczej zgadnięty.

    Systemy zaczynają od jednej z kilku okrągłych liczb, a po drodze każdy router
    odejmuje jeden.
    """
    tests = {"DF": "Y" if ip.flags & 2 else "N"}
    if distance is None:
        tests["TG"] = f"{initial_ttl(ip.ttl):X}"
    else:
        tests["T"] = f"{ip.ttl + distance - 1:X}"
    return tests


def initial_ttl(ttl: int) -> int:
    return next(start for start in (32, 64, 128, 255) if ttl <= start)


# ---------------------------------------------------------------------------
# Liczniki
# ---------------------------------------------------------------------------


def _distances(values: Sequence[int]) -> list[int]:
    """Odległości między kolejnymi wartościami 32-bitowego licznika, wszystko jedno w którą stronę."""
    steps = ((after - before) % 2**32 for before, after in pairwise(values))
    return [min(step, 2**32 - step) for step in steps]


def _log8(value: float) -> int:
    """Skala, w której podwojenie wartości to 8 kroków."""
    return int(8 * math.log2(value) + 0.5)


def initial_sequence_tests(numbers: Sequence[int], times: Sequence[float]) -> Tests:
    """
    Jak cel wybiera numer sekwencyjny nowego połączenia: SP, GCD, ISR.

    GCD to największy wspólny dzielnik przyrostów, ISR tempo wzrostu, a SP jego
    nieregularność. Im większe SP, tym trudniej zgadnąć następny numer.
    """
    steps = _distances(numbers)
    seconds = [max(after - before, 1e-6) for before, after in pairwise(times)]
    rates = [step / time for step, time in zip(steps, seconds, strict=True)]
    divisor = math.gcd(*steps)
    if not divisor:
        return {"SP": "0", "GCD": "0", "ISR": "0"}
    average = sum(rates) / len(rates)
    scale = divisor if divisor > 9 else 1
    spread = math.sqrt(sum((rate - average) ** 2 for rate in rates) / (len(rates) - 1)) / scale
    return {"SP": f"{_log8(spread) if spread > 1 else 0:X}", "GCD": f"{divisor:X}",
            "ISR": f"{_log8(average):X}"}


class IpIds(Enum):
    """Jak cel numeruje pakiety IP: skrót z odcisku i opis z wyników nmapa."""

    ZERO = "Z", "All zeros"
    RANDOM = "RD", "Randomized"
    CONSTANT = "", "Duplicated ipid (!)"                 # skrótem jest sam numer
    RANDOM_STEPS = "RI", "Random positive increments"
    SWAPPED_BYTES = "BI", "Broken little-endian incremental"
    BY_TWO = "I", "Incrementing by 2"
    BY_ONE = "I", "Incremental"
    UNKNOWN = "", "Busy server or unknown class"

    def __init__(self, letters: str, description: str):
        self.letters, self.description = letters, description


# Liczniki, które rosną razem z liczbą wysłanych pakietów. Tylko dla nich ma sens
# pytanie, czy TCP i ICMP mają wspólny. BY_TWO nmap tu pomija, choć nie wiadomo czemu.
_COUNTING = (IpIds.BY_ONE, IpIds.SWAPPED_BYTES, IpIds.RANDOM_STEPS)


def ip_id_class(ids: Sequence[int]) -> IpIds:
    """
    Według jakiej reguły zmieniają się numery kolejnych pakietów.

    Licznik ma 16 bitów i nieraz się przewija. nmap 7.94 bierze takie przewinięcie za
    losowe numery, a tutaj liczy się prawdziwy przyrost.
    """
    steps = [(after - before) % 2**16 for before, after in pairwise(ids)]
    if not any(ids):
        return IpIds.ZERO
    if len(ids) > 2 and any(step > 20000 for step in steps):
        return IpIds.RANDOM
    if not any(steps):
        return IpIds.CONSTANT
    if any(step > 1000 and (step % 256 or step >= 25600) for step in steps):
        return IpIds.RANDOM_STEPS
    if all(step % 256 == 0 and step <= 5120 for step in steps):
        return IpIds.SWAPPED_BYTES
    if all(step % 2 == 0 for step in steps):
        return IpIds.BY_TWO
    if all(step < 10 for step in steps):
        return IpIds.BY_ONE
    return IpIds.UNKNOWN


def shared_ip_ids(tcp: Sequence[int], icmp: Sequence[int]) -> bool:
    """Czy TCP i ICMP korzystają z jednego licznika."""
    average = (tcp[-1] - tcp[0]) // (len(tcp) - 1)
    return icmp[0] < tcp[-1] + 3 * average


def timestamp_class(stamps: Sequence[int | None], times: Sequence[float]) -> str | None:
    """Jak szybko chodzi zegar w opcji timestamp: logarytm dwójkowy tyknięć na sekundę."""
    unusual = [stamp for stamp in stamps if not stamp]
    if unusual:
        return "U" if unusual[-1] is None else "0"
    hertz = clock_rate(stamps, times)
    if not hertz:
        return None                      # za mało odpowiedzi albo zegar stoi
    if hertz <= 5.66:
        return "1"
    if 70 < hertz <= 150:
        return "7"
    if 150 < hertz <= 350:
        return "8"
    return f"{int(0.5 + math.log2(hertz)):X}"


def clock_rate(stamps: Sequence[int], times: Sequence[float]) -> float:
    """Średnia liczba tyknięć na sekundę; 0, gdy nie ma z czego jej policzyć."""
    seconds = [max(after - before, 1e-6) for before, after in pairwise(times)]
    rates = [step / time for step, time in zip(_distances(stamps), seconds, strict=True)]
    return sum(rates) / len(rates) if rates else 0.0


# (od, do, ile naprawdę tyka na sekundę, nazwa w XML-u nmapa)
_USUAL_CLOCKS = ((0, 5.66, 2, "2HZ"), (70, 150, 100, "100HZ"), (724, 1448, 1000, "1000HZ"))
_FASTEST_CLOCK = 2**21
_TWO_YEARS_S = 2 * 365 * 24 * 3600


@dataclass(frozen=True)
class Counters:
    """Liczniki celu widoczne w odpowiedziach na S1–S6, do pokazania obok odcisku."""

    numbers: list[int]                   # numery sekwencyjne nowych połączeń
    ip_ids: list[int]
    stamps: list[int | None]             # zegar z opcji timestamp; None = brak opcji
    times: list[float]                   # kiedy wysłaliśmy sondy

    @property
    def ip_id_name(self) -> str | None:
        """Opis numerowania pakietów tak, jak nazywa je nmap; None, gdy odpowiedzi jest za mało."""
        return ip_id_class(self.ip_ids).description if len(self.ip_ids) >= 3 else None

    @property
    def clock_name(self) -> str:
        """Tempo zegara tak, jak nazywa je nmap."""
        unusual = [stamp for stamp in self.stamps if not stamp]
        if unusual:
            return "none returned (unsupported)" if unusual[-1] is None else "zero timestamp"
        hertz = clock_rate(self.stamps, self.times)
        if not hertz:
            return "unknown class"
        return next((name for low, high, _, name in _USUAL_CLOCKS if low < hertz < high), "other")

    def uptime_s(self) -> float | None:
        """
        Jak długo cel działa, o ile jego zegar liczy od startu.

        Linux od wersji 4.10 zaczyna w każdym połączeniu od innej losowej liczby, więc
        wychodzą mu miliony tyknięć na sekundę i z takiego zegara nic nie wynika.
        """
        if len(self.stamps) < 2 or not all(self.stamps):
            return None
        hertz = clock_rate(self.stamps, self.times)
        if not 0 < hertz < _FASTEST_CLOCK:
            return None
        hertz = next((real for low, high, real, _ in _USUAL_CLOCKS if low < hertz < high),
                     int(0.5 + hertz))
        uptime = self.stamps[0] / hertz
        return uptime if uptime <= _TWO_YEARS_S else None
