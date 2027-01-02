"""
SNMP: urządzenie jako drzewo wartości, w którym każda ma numer.

Opis urządzenia to 1.3.6.1.2.1.1.1.0, a nazwa jego drugiej karty sieciowej 1.3.6.1.2.1.2.2.1.2.2.
Hasłem w wersji 1 jest słowo („community”), wysyłane otwartym tekstem i często zostawione
fabryczne: "public". Kto je zna, pyta o wartość pod numerem (GET) albo o pierwszą za nim
(GETNEXT), więc może obejść całe drzewo, nie znając go wcześniej.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager

from . import asn1
from .links import Connection, NoAnswer
from .scripting import Net, ask_udp

GET, GET_NEXT, RESPONSE = 0xA0, 0xA1, 0xA2

PATIENCE_S = 60.0                  # na urządzenie wolne albo takie, którego drzewo nie ma końca

Row = dict[str, asn1.Element]


@asynccontextmanager
async def agent(net: Net) -> AsyncIterator[Agent]:
    """Rozmowa z badanym portem. Słowo to argument `community` albo, jak w nmapie, creds.snmp=:słowo."""
    community = net.arg("community") or net.arg("creds.snmp", ":public").partition(":")[2]
    async with net.connect() as connection:
        yield Agent(connection, community)


class Agent:
    """Rozmowa z urządzeniem w SNMP v1."""

    def __init__(self, connection: Connection, community: str):
        self._connection, self._community = connection, community
        self._clock = asyncio.get_running_loop().time
        self._deadline = self._clock() + PATIENCE_S
        self._number = 0                                   # ostatniego pytania
        self._answered = False
        self.fell_silent = False                           # zaczęło odpowiadać i przestało

    async def get(self, *names: str) -> list[asn1.Element | None]:
        """Wartości o tych numerach. None tam, gdzie urządzenie jej nie ma."""
        return [found and found[1] for found in await self._ask(GET, names)]

    async def table(self, *columns: str) -> dict[tuple[int, ...], Row]:
        """
        Wiersze tabeli: numer wiersza -> {kolumna: wartość}.

        Jedno pytanie dotyczy całego wiersza. Kolumny mogą mieć luki, więc każda idzie swoim
        tempem, aż jej następna wartość okaże się należeć do innej kolumny. Gdy urządzenie
        zamilknie w połowie, zostaje to, co już powiedziało.
        """
        rows: dict[tuple[int, ...], Row] = {}
        places = {column: column for column in columns}
        while places and not self.fell_silent:
            try:
                answers = await self._ask(GET_NEXT, list(places.values()))
            except (NoAnswer, OSError):
                if not self._answered:
                    raise
                self.fell_silent = True
                break
            for (column, place), found in zip(list(places.items()), answers, strict=True):
                name, value = found or ("", None)
                # Numery muszą rosnąć, inaczej zepsute urządzenie wodziłoby nas w kółko
                if name.startswith(f"{column}.") and _numbers(name) > _numbers(place):
                    places[column] = name
                    rows.setdefault(_numbers(name[len(column) + 1:]), {})[column] = value
                else:
                    del places[column]
        return dict(sorted(rows.items()))

    async def _ask(self, kind: int, names: Sequence[str]) -> list[tuple[str, asn1.Element] | None]:
        """
        Numer i wartość dla każdego pytania.

        Odmowa dotyczy zawsze całej wiadomości, choćby brakowało jednej wartości albo odpowiedź
        była za długa. Wtedy pytamy osobno o każdą połowę.
        """
        if self._clock() > self._deadline:
            raise NoAnswer(f"rozmowa trwa ponad {PATIENCE_S:g} s")
        self._number += 1
        question = _message(self._community, kind, self._number, names)
        answer = await ask_udp(self._connection, question, self._is_answer)
        self._answered = True
        _number, error, _index, found = _response(answer)
        if not error.integer:
            pairs = [pair.children(2) for pair in found.children(len(names))]
            return [(name.oid, value) for name, value, *_rest in pairs[:len(names)]]
        if len(names) == 1:
            return [None]
        half = len(names) // 2
        return await self._ask(kind, names[:half]) + await self._ask(kind, names[half:])

    def _is_answer(self, datagram: bytes) -> bool:
        """Spóźniona odpowiedź na poprzednie pytanie ma jego numer."""
        return _response(datagram)[0].integer == self._number


def _message(community: str, kind: int, number: int, names: Sequence[str]) -> bytes:
    asked = [asn1.encode(asn1.SEQUENCE, asn1.encode_oid(name), asn1.encode(asn1.NULL)) for name in names]
    zero = asn1.encode_integer(0)
    request = asn1.encode(kind, asn1.encode_integer(number), zero, zero, asn1.encode(asn1.SEQUENCE, *asked))
    return asn1.encode(asn1.SEQUENCE, zero, asn1.encode(asn1.OCTET_STRING, community.encode()), request)


def _response(datagram: bytes) -> list[asn1.Element]:
    """Numer pytania, błąd, miejsce błędu i znalezione wartości."""
    _version, _community, response = asn1.parse(datagram).children(3)[:3]
    if response.tag != RESPONSE:
        raise NoAnswer("to nie odpowiedź SNMP")
    return response.children(4)[:4]


def _numbers(name: str) -> tuple[int, ...]:
    return tuple(map(int, name.split(".")))


def text(value: asn1.Element) -> str:
    """Napis z urządzenia, zawsze w jednym wierszu. Windows kończy swoje bajtem zero."""
    return " ".join(value.content.rstrip(b"\0").decode("utf-8", "replace").splitlines())


def number(value: asn1.Element) -> int:
    """Licznik jest bez znaku, ale niejedno urządzenie zapomina o zerze na początku."""
    return int.from_bytes(value.content, "big")


def duration(amount: int, per_second: int = 1) -> str:
    """Czas zapisany jak w nmapie: 1d02h03m04s. W SNMP bywa w sekundach albo w setnych sekundy."""
    minutes, rest = divmod(amount, 60 * per_second)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    decimals, width = (0, 2) if per_second == 1 else (2, 5)
    seconds = f"{rest / per_second:0{width if amount >= 60 * per_second else 0}.{decimals}f}s"
    if days:
        return f"{days}d{hours:02}h{minutes:02}m{seconds}"
    if hours:
        return f"{hours}h{minutes:02}m{seconds}"
    return f"{minutes}m{seconds}" if minutes else seconds
