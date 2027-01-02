#!/usr/bin/env python3
"""
Stado udawanych systemów dla ci/nmap_diff.py: pod każdym adresem inny stos TCP/IP.

Połowa to losowe wpisy z bazy nmapa, który jest akurat zainstalowany, a połowa systemy
całkiem zmyślone (tests/impostor.py). nmap i pynmap mają wyliczyć z ich odpowiedzi ten sam
odcisk i tak samo dopasować go do bazy. Ją też tu wymyślamy, bo nmap 7.94 myli się przy
wyrażeniach takich jak "S|A".

    impostor_host.py INTERFEJS SIEĆ
"""

from __future__ import annotations

import functools
import random
import socket
import sys
import time
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from impostor import Impostor, Tests, interrogate, random_system  # noqa: E402

from pynmap.os_db import (  # noqa: E402
    BUILTIN_OS_DB,
    Reference,
    TestLine,
    generalised,
    load_os_database,
)

NMAP_OS_DB = Path("/usr/share/nmap/nmap-os-db")

# Numer sieci -> ilu ma sąsiadów skanera (od 198.18.<sieć>.10), a ile hostów za udawanym
# routerem (od 198.19.<sieć>.10), od jednego do trzech skoków dalej
HERDS = {86: (40, 20), **dict.fromkeys(range(87, 93), (8, 6)), 93: (0, 3)}
UNKNOWN = 92                             # dla nich w bazie nie ma idealnych wpisów
NOISY = 93                               # zanim odpowiedzą, ktoś po drodze zgłasza błąd

_ARP, _IPV4 = b"\x08\x06", b"\x08\x00"
_EVERYTHING = 3                          # ETH_P_ALL
_DEVICES = ("general purpose", "router", "phone")


def router(net: int) -> str:
    return f"198.18.{net}.9"


def targets(net: int) -> str:
    """Całe stado z jednej sieci w zapisie nmapa."""
    return " ".join(f"198.{area}.{net}.10-{count + 9}"
                    for area, count in zip((18, 19), HERDS[net], strict=True) if count)


def herd(net: int) -> list[Impostor]:
    """Za każdym razem te same systemy, więc każdą różnicę da się powtórzyć."""
    rand = random.Random(net)
    near, far = HERDS[net]
    count = near + far
    systems = [{line.name: dict(line.tests) for line in reference.tests}
               for reference in rand.sample(_nmap_references(), count // 2)]
    systems += [random_system(rand) for _ in range(count - len(systems))]
    rand.shuffle(systems)
    return [Impostor(_without_known_differences(tests), f"198.18.{net}.{10 + number}" if number < near
                     else f"198.19.{net}.{10 + number - near}", net,
                     hops=0 if number < near else rand.randint(1, 3))
            for number, tests in enumerate(systems)]


@functools.cache
def _nmap_references() -> list[Reference]:
    return load_os_database(str(NMAP_OS_DB)).references


def _without_known_differences(tests: Tests) -> Tests:
    """
    Numery pakietów, które liczymy inaczej niż nmap, i to celowo.

    Dwie odpowiedzi o tym samym IP ID bierze on za kopie jednego pakietu, a przewinięcie
    16-bitowego licznika za losowe numery.
    """
    counters = {test: value if value in ("Z", "I", "BI", "RI") else "I"
                for test, value in tests.get("SEQ", {}).items() if test in ("TI", "CI", "II")}
    return {**tests, "SEQ": {**tests.get("SEQ", {}), **counters}}


def database() -> str:
    """
    Baza, w której każdy system ma wpis idealny i dwa z pomyłkami.

    Pierwszy w sieci ma dziewięć idealnych, czyli o jeden za dużo, żeby wskazać go z nazwy.
    """
    entries = [BUILTIN_OS_DB.read_text(encoding="utf-8").split("\n\n")[1]]
    for net in HERDS:
        rand = random.Random(net)
        for number, host in enumerate(herd(net)):
            lines = generalised(interrogate(host).fingerprint().items())
            copies = (1, 2, 4) if net == UNKNOWN else (0, 1, 3) if number else (0,) * 9
            for copy, mistakes in enumerate(copies):
                kind = f"V{number % 7} | F{number % 5} | {copy}.X | {rand.choice(_DEVICES)}"
                entries.append("\n".join((
                    f"Fingerprint System {net}.{number} wersja {copy}", f"Class {kind}",
                    f"CPE cpe:/o:v{number % 7}:f{number % 5}:{copy}", *_spoiled(lines, mistakes, rand))))
    return "\n\n".join(entries) + "\n"


def _spoiled(lines: list[str], mistakes: int, rand: random.Random) -> list[str]:
    """Ten sam odcisk, w którym kilka testów ma wartość, jakiej nikt nie zwróci."""
    tests = {line.name: dict(line.tests) for line in map(TestLine, lines)}
    places = [(name, test) for name, found in tests.items() for test in found if test != "R"]
    for name, test in rand.sample(places, mistakes):
        tests[name][test] = "BAD"
    return [f"{name}({'%'.join(f'{test}={value}' for test, value in found.items())})"
            for name, found in tests.items()]


def serve(interface: str, net: int) -> None:
    card = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(_EVERYTHING))
    card.bind((interface, 0))
    mac = card.getsockname()[4]
    by_address = {host.address: host for host in herd(net)}
    neighbours = {address for address in by_address if address[1] == 18} | {socket.inet_aton(router(net))}
    print("gotowe", flush=True)
    for sender, kind, data in _frames(card, mac):
        answer = None
        if kind == _ARP and data[6:8] == b"\0\x01" and data[24:28] in neighbours:
            answer = data[:6] + b"\0\x02" + mac + data[24:28] + data[8:18]
        elif kind == _IPV4 and data[16:20] in by_address:
            packet = data[:int.from_bytes(data[2:4], "big")]
            answer = by_address[data[16:20]].answer(packet, time.monotonic())
        if answer:
            card.send(sender + mac + kind + answer)


def _frames(card: socket.socket, mac: bytes) -> Iterator[tuple[bytes, bytes, bytes]]:
    """(MAC nadawcy, rodzaj, treść); bez ramek, które wysyłamy sami."""
    while True:
        frame = card.recv(65535)
        if frame[6:12] != mac:
            yield frame[6:12], frame[12:14], frame[14:]


if __name__ == "__main__":
    serve(sys.argv[1], int(sys.argv[2]))
