"""
Wiadomości DNS i mDNS: zadawanie pytań i czytanie odpowiedzi.

Moduł `socket` umie tylko zapytać o adres serwery z ustawień systemu. Tu pytamy wprost
badany host, i to o wszystko: usługi (PTR, SRV), ich opisy (TXT) i adresy.
"""

from __future__ import annotations

import ipaddress
import struct
from typing import NamedTuple

from .links import NoAnswer

A, PTR, TXT, AAAA, SRV = 1, 12, 16, 28, 33
RECURSION_WANTED, RECURSION_AVAILABLE = 0x0100, 0x0080
REFUSED = 5

_HEADER = struct.Struct(">6H")


class Record(NamedTuple):
    name: str
    type: int
    # PTR: nazwa, SRV: (port, nazwa), TXT: lista napisów, A i AAAA: adres, reszta: bajty
    data: object


class Message(NamedTuple):
    number: int
    flags: int
    records: list[Record]              # odpowiedzi i to, co serwer dołączył z własnej woli

    @property
    def error(self) -> int:
        """0 = w porządku, 3 = nie ma takiej nazwy, 5 = odmowa."""
        return self.flags & 0x000F

    def of(self, kind: int) -> list[Record]:
        return [record for record in self.records if record.type == kind]


def question(name: str, kind: int, number: int = 0x7079, flags: int = RECURSION_WANTED) -> bytes:
    """Jedno pytanie, gotowe do wysłania przez UDP."""
    labels = b"".join(bytes([len(part)]) + part for part in name.encode().split(b".") if part)
    return _HEADER.pack(number, flags, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", kind, 1)


def parse(message: bytes) -> Message:
    """Rozbiera odpowiedź; NoAnswer, gdy to nie DNS."""
    try:
        number, flags, questions, *counts = _HEADER.unpack_from(message)
        position = _HEADER.size
        for _ in range(questions):
            position = _name(message, position)[1] + 4
        records = []
        for _ in range(sum(counts)):
            name, position = _name(message, position)
            kind, _class, _ttl, size = struct.unpack_from(">HHIH", message, position)
            position += 10
            if position + size > len(message):
                raise NoAnswer("urwana odpowiedź DNS")
            records.append(Record(name, kind, _data(message, kind, position, size)))
            position += size
    except (struct.error, IndexError) as exc:
        raise NoAnswer("urwana odpowiedź DNS") from exc
    return Message(number, flags, records)


def _data(message: bytes, kind: int, position: int, size: int) -> object:
    data = message[position:position + size]
    if kind == PTR:
        return _name(message, position)[0]
    if kind == SRV:
        _priority, _weight, port = struct.unpack_from(">HHH", data)
        return port, _name(message, position + 6)[0]
    if kind == TXT:
        texts = []
        while data:
            texts.append(data[1:1 + data[0]].decode("utf-8", "replace"))
            data = data[1 + data[0]:]
        return texts
    if kind in (A, AAAA):
        try:
            return str(ipaddress.ip_address(data))
        except ValueError:
            raise NoAnswer("zły adres w odpowiedzi DNS") from None
    return data


def _name(message: bytes, position: int) -> tuple[str, int]:
    """
    Nazwa i miejsce, w którym się kończy.

    Powtarzające się końcówki są zapisane jako wskaźnik do wcześniejszego miejsca.
    Złośliwa odpowiedź może tak zrobić pętlę, dlatego skoki liczymy.
    """
    parts, after = [], None
    for _ in range(128):
        size = message[position]
        if size >= 0xC0:                              # wskaźnik: dwa bity i 14 bitów miejsca
            after = after or position + 2
            position = struct.unpack_from(">H", message, position)[0] & 0x3FFF
        elif size:
            parts.append(message[position + 1:position + 1 + size].decode("utf-8", "replace"))
            position += 1 + size
        else:
            return ".".join(parts), after or position + 1
    raise NoAnswer("nazwa DNS bez końca")
