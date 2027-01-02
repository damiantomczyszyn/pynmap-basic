"""
Host, który udaje dowolny system: na sondy -O odpowiada tak, jak każe mu wpis z bazy.

Testy pytają go bez żadnej sieci, a ci/nmap_diff.py wpuszcza do laboratorium całe ich
stado, żeby nmap i pynmap zobaczyły te same odpowiedzi.

    host = Impostor({"T5": {"R": "Y", "W": "0", ...}, ...}, "10.1.2.3")
    odcisk = interrogate(host).fingerprint()
"""

from __future__ import annotations

import math
import random
import re
import struct
import zlib
from collections.abc import Mapping, Sequence

from pynmap.constants import TcpFlags
from pynmap.os_db import _ALTERNATIVE, _NESTED, satisfies
from pynmap.os_fingerprint import SEQUENCE_PROBES, Exchange, initial_sequence_tests
from pynmap.os_probes import OsPorts, ProbeSet
from pynmap.tcpip import checksum

Tests = Mapping[str, Mapping[str, str]]     # linia -> test -> wyrażenie, jak we wpisie z bazy

TCP, UDP, ICMP = 6, 17, 1
SYN_ACK = TcpFlags.SYN | TcpFlags.ACK

# (flagi, okno) -> sonda. S3 i S4 mają takie same, różnią się pierwszą opcją.
_TCP_PROBES = {
    (0x02, 1): "S1", (0x02, 63): "S2", (0x02, 4): "S3", (0x02, 16): "S5", (0x02, 512): "S6",
    (0xC2, 3): "ECN", (0x00, 128): "T2", (0x2B, 256): "T3", (0x10, 1024): "T4",
    (0x02, 31337): "T5", (0x10, 32768): "T6", (0x29, 65535): "T7",
}
_FLAGS = {"E": TcpFlags.ECE, "U": TcpFlags.URG, "A": TcpFlags.ACK, "P": TcpFlags.PSH,
          "R": TcpFlags.RST, "S": TcpFlags.SYN, "F": TcpFlags.FIN}
_CONGESTION = {"N": 0, "Y": TcpFlags.ECE, "O": TcpFlags.CWR, "S": TcpFlags.ECE | TcpFlags.CWR}
_GAP_S = 0.1                             # co tyle przychodzą sondy S1–S6
_OTHER = 0x5EED5EED                      # numer, który nie ma związku z naszym pytaniem


def probe_name(packet: bytes) -> str | None:
    """Która to z szesnastu sond; None dla zwykłych pakietów."""
    protocol, body = packet[9], packet[20:]
    if protocol == ICMP:
        return {295: "IE1", 296: "IE2"}.get(int.from_bytes(body[6:8], "big"))
    if protocol == UDP:
        return "U1" if body[8:] == b"C" * 300 else None
    flags, window = body[13], int.from_bytes(body[14:16], "big")
    name = _TCP_PROBES.get((flags, window))
    return "S4" if name == "S3" and body[20] == 4 else name


def example(expression: str, rand: random.Random) -> str:
    """Losowa wartość, która spełnia wyrażenie z bazy."""
    option = _NESTED.sub(lambda found: example(found[1], rand),
                         rand.choice(_ALTERNATIVE.split(expression)))
    if option[:1] in ("<", ">"):
        step = rand.randint(1, 5) * (1 if option[0] == ">" else -1)
        return f"{max(int(option[1:], 16) + step, 0):X}"
    limits = re.fullmatch("([0-9A-F]+)-([0-9A-F]+)", option)
    return f"{rand.randint(int(limits[1], 16), int(limits[2], 16)):X}" if limits else option


class Impostor:
    """
    Jeden host. `tests` to linie wpisu z bazy, np. {"T5": {"R": "Y", "W": "0|5"}, ...}.

    Każdy pytający ma u niego osobne liczniki, a z każdą próbą (S1) zaczynają się one od
    nowa. Dzięki temu dwa programy widzą to samo, choć pytają jeden po drugim.
    """

    def __init__(self, tests: Tests, address: str, seed: object = 0,
                 open_port: int | None = 22, closed_port: int = 81, hops: int = 0):
        self._rand = random.Random(f"{seed}/{address}")
        self.values = {line: {test: example(expression, self._rand)
                              for test, expression in found.items()}
                       for line, found in tests.items()}
        self._steps = _isn_steps(tests.get("SEQ", {}), self._rand)
        self.address = bytes(map(int, address.split(".")))
        self.open_port, self.closed_port, self.hops = open_port, closed_port, hops
        self._clients: dict[bytes, _Counters] = {}

    def answer(self, packet: bytes, now: float) -> bytes | None:
        """Odpowiedź na pakiet IP; None, gdy host milczy."""
        client, name = packet[12:16], probe_name(packet)
        if client not in self._clients or name == "S1":
            self._clients[client] = _Counters(self.values.get("SEQ", {}), self._steps, self._rand)
        counters = self._clients[client]
        if name is None:
            return self._ordinary(packet, client)
        if name == "U1":
            return self._udp(packet, client, counters)
        if name in ("IE1", "IE2"):
            return self._echo(packet, client, name, counters)
        return self._tcp(packet, client, name, counters, now)

    # -- zwykły ruch ------------------------------------------------------------

    def _ordinary(self, packet: bytes, client: bytes) -> bytes | None:
        """Skan portów i ping."""
        protocol, body = packet[9], packet[20:]
        if protocol == ICMP and body[0] == 8:
            return self._packet(client, ICMP, _icmp(0, 0, body[4:8], body[8:]))
        if protocol != TCP or body[13] & TcpFlags.RST:
            return None
        source, port, seq, ack = struct.unpack("!HHII", body[:12])
        if port not in (self.open_port, self.closed_port):
            return None
        if port == self.closed_port or not body[13] & TcpFlags.SYN:
            seq, ack, flags = (ack, 0, TcpFlags.RST) if body[13] & TcpFlags.ACK \
                else (0, seq + 1, TcpFlags.RST | TcpFlags.ACK)
        else:
            seq, ack, flags = _OTHER, seq + 1, SYN_ACK
        return self._packet(client, TCP, self._segment(client, port, source, seq, ack, flags))

    # -- TCP --------------------------------------------------------------------

    def _tcp(self, packet: bytes, client: bytes, name: str, counters: _Counters,
             now: float) -> bytes | None:
        first = name in SEQUENCE_PROBES
        tests = self.values.get("T1" if first else name, {"R": "N"})
        if tests.get("R") == "N":
            return None
        source, port, asked_seq, asked_ack = struct.unpack("!HHII", packet[20:32])
        if port != (self.closed_port if name in ("T5", "T6", "T7") else self.open_port):
            return None
        number = name[1:] if first else ""
        window = self.values.get("WIN", {}).get(f"W{number}") if first else tests.get("W")
        options = self.values.get("OPS", {}).get(f"O{number}", "") if first else tests.get("O", "")
        flags = _CONGESTION[tests.get("CC", "N")] | SYN_ACK if name == "ECN" \
            else sum(_FLAGS[letter] for letter in tests.get("F", "R"))
        isn = counters.next_isn(int(number), now) if first else _OTHER
        seq = {"Z": 0, "A": asked_ack, "A+": asked_ack + 1}.get(tests.get("S", "O"), isn)
        ack = {"Z": 0, "S": asked_seq, "S+": asked_seq + 1}.get(
            tests.get("A", "S+" if name == "ECN" else "O"), _OTHER)
        quirks, crc = tests.get("Q", ""), int(tests.get("RD", "0"), 16)
        segment = self._segment(
            client, port, source, seq, ack, flags, int(window or "0", 16),
            _options(options, counters.timestamp(now)), reserved="R" in quirks,
            urgent="U" in quirks, data=_four_bytes(crc) if crc else b"")
        ip_id = counters.closed.next(counters.kinds["CI"]) if name in ("T5", "T6", "T7") \
            else counters.tcp.next(counters.kinds["TI"])
        return self._packet(client, TCP, segment, tests, ip_id)

    def _segment(self, client: bytes, port: int, receiver: int, seq: int, ack: int, flags: int,
                 window: int = 1024, options: bytes = b"", reserved: bool = False,
                 urgent: bool = False, data: bytes = b"") -> bytes:
        size = 20 + len(options)
        segment = struct.pack(
            "!HHIIHHHH", port, receiver, seq % 2**32, ack % 2**32,
            size // 4 << 12 | reserved << 11 | flags, window, 0, 5 if urgent else 0,
        ) + options + data
        pseudo = self.address + client + struct.pack("!HH", TCP, len(segment))
        return _with_checksum(segment, 16, pseudo)

    # -- UDP i ICMP ----------------------------------------------------------------

    def _udp(self, packet: bytes, client: bytes, counters: _Counters) -> bytes | None:
        """Odmowa z cytatem naszego datagramu, czasem przekręconym."""
        tests = self.values.get("U1", {"R": "N"})
        if tests.get("R") == "N":
            return None
        quote = bytearray(packet)
        quote[8] -= self.hops
        for test, at in (("RIPL", 2), ("RID", 4), ("RUCK", 26)):
            if tests.get(test, "G") != "G":
                quote[at:at + 2] = int(tests[test], 16).to_bytes(2, "big")
        quote[10:12] = bytes(2)
        kind = tests.get("RIPCK", "G")
        if kind != "Z":
            quote[10:12] = (checksum(bytes(quote[:20])) ^ (kind == "I")).to_bytes(2, "big")
        length = max(int(tests.get("IPL", "38"), 16) - 28, 28)
        if tests.get("RUD") == "I" and length > 28:
            quote[28] ^= 1
        body = _icmp(3, 3, bytes.fromhex(tests.get("UN", "0").zfill(8)),
                     bytes(quote[:length]).ljust(length, b"\0"))
        return self._packet(client, ICMP, body, tests, counters.next_icmp())

    def _echo(self, packet: bytes, client: bytes, name: str, counters: _Counters) -> bytes | None:
        tests = self.values.get("IE", {"R": "N"})
        if tests.get("R") == "N":
            return None
        first = name == "IE1"
        code = {"Z": 0, "S": 9 if first else 0, "O": 1 if first else 2}.get(tests.get("CD", "Z"))
        code = int(tests["CD"], 16) if code is None else code
        df = tests.get("DFI", "N") in ("Y", "S" if first else "O")
        body = _icmp(0, code, packet[24:28], packet[28:])
        return self._packet(client, ICMP, body, tests | {"DF": "Y" if df else "N"},
                            counters.next_icmp())

    def _packet(self, client: bytes, protocol: int, body: bytes,
                tests: Mapping[str, str] | None = None, ip_id: int = 0) -> bytes:
        tests = tests or {}
        ttl = min((int(tests[test], 16) for test in ("T", "TG") if test in tests), default=64)
        header = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ip_id,
            0x4000 if tests.get("DF") == "Y" else 0, max(min(ttl, 255) - self.hops, 1), protocol, 0,
            self.address, client)
        return _with_checksum(header, 10) + body


class _IpId:
    def __init__(self, first: int, rand: random.Random):
        self._value, self._rand = first, rand

    def next(self, kind: str) -> int:
        steps = {"Z": (0, 0), "I": (1, 1), "BI": (256, 256), "RI": (1100, 1200),
                 "RD": (21_000, 44_000)}
        if kind not in steps:
            return int(kind, 16)                     # zawsze ten sam numer
        step = self._rand.randint(*steps[kind])
        if kind == "RI" and step % 256 == 0:
            step += 1
        self._value = (self._value + step) % 2**16
        return 0 if kind == "Z" else self._value


def _isn_steps(tests: Mapping[str, str], rand: random.Random) -> list[int]:
    """O ile rosną numery kolejnych połączeń, żeby wyszły z nich podane SP, GCD i ISR."""
    wanted = {test: tests[test] for test in ("SP", "GCD", "ISR") if test in tests}
    if not wanted:
        return [1] * 5
    steps = [0] * 5
    for _ in range(300):
        spread, divisor, average = (int(example(wanted.get(test, "0"), rand), 16)
                                    for test in ("SP", "GCD", "ISR"))
        if not divisor:
            return [0] * 5
        scale = divisor if divisor > 9 else 1
        rates = [rand.gauss(2 ** (average / 8), 2 ** (spread / 8) * scale if spread else 0)
                 for _ in range(5)]
        steps = [divisor * max(round(rate * _GAP_S / divisor), 1) for rate in rates]
        numbers = [sum(steps[:count]) for count in range(6)]
        found = initial_sequence_tests(numbers, [n * _GAP_S for n in range(6)])
        if all(satisfies(found[test], expression) for test, expression in wanted.items()):
            break
    return steps


class _Counters:
    """Liczniki, które widzi jeden pytający: numery połączeń, IP ID i zegar."""

    def __init__(self, tests: Mapping[str, str], steps: Sequence[int], rand: random.Random):
        self.kinds = {name: tests.get(name, "Z") for name in ("TI", "CI", "II")}
        self.tcp, self.closed = _IpId(1000, rand), _IpId(2000, rand)
        self._icmp = self.tcp if tests.get("SS") == "S" else _IpId(30_000, rand)
        self._clock = tests.get("TS", "U")
        self._isn, self._steps = rand.getrandbits(32), steps
        self._is_steady = max(steps) < 1.1 * min(steps)      # rosną z zegarem, a nie losowo
        self._asked_at = 0.0
        self._started: float | None = None
        self._first_stamp = rand.randint(1, 2**24)

    def next_icmp(self) -> int:
        return self._icmp.next(self.kinds["II"])

    def next_isn(self, number: int, now: float) -> int:
        """Numer dla odpowiedzi na n-tą z sond S1–S6."""
        if number > 1:
            step = self._steps[number - 2]
            if self._is_steady:
                unit = math.gcd(*self._steps)
                step = unit * round(step / unit * (now - self._asked_at) / _GAP_S)
            self._isn += step
        self._asked_at = now
        return self._isn

    def timestamp(self, now: float) -> int:
        """Stan zegara, nigdy zero: o zerach mówi zapis opcji, np. "T01"."""
        self._started = self._started or now
        hertz = {"1": 2, "7": 100, "8": 200, "U": 1000, "0": 1000}.get(self._clock) \
            or 2 ** int(self._clock, 16)
        ticks = int((now - self._started) * hertz + 0.5)     # nie tyka dokładnie w chwili sondy
        return (self._first_stamp + ticks) % 2**32 or 1


# ---------------------------------------------------------------------------
# Pakiety
# ---------------------------------------------------------------------------


def _options(text: str, stamp: int) -> bytes:
    """Bajty opcji zapisanych jak w odcisku, np. "M5B4ST11NW7"."""
    simple = {"N": b"\x01", "L": b"\x00", "S": b"\x04\x02"}
    data = b""
    for token in re.findall("[MW][0-9A-F]+|T[01][01]|[NSL]", text):
        kind, value = token[0], token[1:]
        if kind == "M":
            data += struct.pack("!BBH", 2, 4, int(value, 16))
        elif kind == "W":
            data += bytes((3, 3, int(value, 16)))
        elif kind == "T":
            data += struct.pack("!BBII", 8, 10, stamp * int(value[0]), 0xFFFFFFFF * int(value[1]))
        else:
            data += simple[kind]
    return data + bytes(-len(data) % 4)


def _icmp(kind: int, code: int, rest: bytes, data: bytes) -> bytes:
    return _with_checksum(bytes((kind, code, 0, 0)) + rest + data, 2)


def _with_checksum(data: bytes, at: int, pseudo: bytes = b"") -> bytes:
    return data[:at] + checksum(pseudo + data).to_bytes(2, "big") + data[at + 2:]


def _four_bytes(crc: int) -> bytes:
    """Cztery bajty o podanym CRC32: rejestr cofnięty krok po kroku."""
    register = crc ^ 0xFFFFFFFF
    for _ in range(4):
        index = next(byte for byte in range(256) if _CRC_TABLE[byte] >> 24 == register >> 24)
        register = ((register ^ _CRC_TABLE[index]) << 8 | index) & 0xFFFFFFFF
    return (register ^ 0xFFFFFFFF).to_bytes(4, "little")


# Co bajt zostawia w pustym rejestrze CRC
_CRC_TABLE = [zlib.crc32(bytes((byte ^ 0xFF,))) ^ 0xFF000000 for byte in range(256)]


# ---------------------------------------------------------------------------
# Przesłuchanie bez sieci
# ---------------------------------------------------------------------------

ME = "10.1.2.4"
PORTS = OsPorts(open_tcp=22, closed_tcp=81, closed_udp=40_000)


def interrogate(host: Impostor, ports: OsPorts = PORTS, started: float = 1000.0) -> Exchange:
    """Jedna próba -O na idealnym łączu: nic nie ginie, a odpowiedź jest od razu."""
    probes = ProbeSet(ME, ".".join(map(str, host.address)), ports, 50_000)
    exchange, now = Exchange(), started
    for name, packet in probes.packets.items():
        exchange.sent[name], exchange.sent_at[name] = packet, now
        reply = host.answer(packet, now)
        if reply is not None:
            assert probes.recognise(reply) == name
            exchange.replies[name] = reply
        now += _GAP_S if name in SEQUENCE_PROBES else 0.025
    return exchange


def random_system(rand: random.Random) -> Tests:
    """Zmyślony system, w którym wszystko jest możliwe: linie jak we wpisie z bazy."""
    def number(limit: int) -> str:
        return f"{rand.randrange(limit):X}"

    def answers(tests: dict[str, str]) -> dict[str, str]:
        return {"R": "Y", **tests} if rand.random() < 0.85 else {"R": "N"}

    def packet() -> dict[str, str]:
        return {"DF": rand.choice("YN"), "T": f"{rand.randint(5, 255):X}"}

    def options(clock: str = "") -> str:
        found = [f"M{number(65536)}", f"W{number(256)}", "S", "N", "N"]
        found = rand.sample(found, rand.randint(0, len(found)))
        if clock:
            found.insert(rand.randint(0, len(found)), f"{clock}{rand.randrange(2)}")
        size = sum({"M": 4, "W": 3, "S": 2, "N": 1, "T": 10}[text[0]] for text in found)
        return "".join(found) + rand.choice("NL") * (-size % 4)

    def segment() -> dict[str, str]:
        flags = "".join(letter for letter in _FLAGS if rand.random() < 0.4)
        return answers(packet() | {
            "W": number(65536), "S": rand.choice(("Z", "A", "A+", "O")),
            "A": rand.choice(("Z", "S", "S+", "O")), "F": flags, "O": options(),
            "RD": number(2**32) if "R" in flags and rand.random() < 0.5 else "0",
            "Q": rand.choice(("", "R")) + ("" if "U" in flags else rand.choice(("", "U"))),
        })

    def changed(limit: int) -> str:
        return "G" if rand.random() < 0.7 else number(limit)

    clock = rand.choice(("T1", "T1", "T0", ""))
    counting = rand.choice(("I", "BI", "RI"))
    fixed = f"{rand.randrange(1, 65536):X}"
    shares = rand.random() < 0.3                         # TCP i ICMP mają jeden licznik
    constant = {"SP": "0", "GCD": "0", "ISR": "0"}
    numbers = rand.choice((constant, {"SP": "F0-110", "GCD": "1-6", "ISR": "100-118"},
                           {"SP": "0", "GCD": f"{rand.randint(10, 99_999):X}", "ISR": ">0"},
                           {"SP": "8-60", "GCD": f"{rand.randint(1, 99_999):X}", "ISR": ">8"}))
    first = packet() | {"S": rand.choice(("Z", "A", "A+")) if numbers is constant else "O",
                        "A": "S+", "F": "AS", "RD": "0", "Q": rand.choice(("", "R", "U", "RU"))}
    return {
        "SEQ": numbers | {
            "TI": counting if shares else rand.choice(("Z", "I", "BI", "RI", "RD", fixed)),
            "CI": rand.choice(("Z", "I", "BI", "RI", fixed)),
            "II": counting if shares else rand.choice(("Z", "I", "BI", "RI", fixed)),
            **({"SS": "S"} if shares else {}),
            "TS": {"T1": rand.choice(("1", "7", "8", "9", "A", "B", "11")), "T0": "0"}.get(clock, "U"),
        },
        "OPS": {f"O{n}": options(clock) for n in range(1, 7)},
        "WIN": {f"W{n}": number(65536) for n in range(1, 7)},
        "ECN": answers(packet() | {"W": number(65536), "O": options(), "CC": rand.choice("YNSO"),
                                   "Q": rand.choice(("", "R", "U", "RU"))}),
        "T1": answers(first),
        **{f"T{n}": segment() for n in range(2, 8)},
        "U1": answers(packet() | {
            "IPL": rand.choice(("39", "70", "164", f"{rand.randint(60, 356):X}")),
            "UN": rand.choice(("0", number(2**32))),
            "RIPL": changed(65536), "RID": changed(65536), "RIPCK": rand.choice("GGZI"),
            "RUCK": changed(65536), "RUD": rand.choice("GGI")}),
        "IE": answers({"DFI": rand.choice("NSYO"), "T": packet()["T"],
                       "CD": rand.choice(("Z", "S", "O", "5", "FF"))}),
    }
