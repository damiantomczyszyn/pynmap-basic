"""
ASN.1 w kodowaniu BER i DER: certyfikaty, SNMP, LDAP.

Każdy element to znacznik, długość i treść. Treść jest liczbą, napisem albo ciągiem
następnych elementów, więc całość to drzewo. Gdy coś się nie zgadza, dostajemy
NoAnswer: dane przychodzą od obcego serwera.
"""

from __future__ import annotations

from typing import NamedTuple

from .links import Connection, NoAnswer

BOOLEAN, INTEGER, BIT_STRING, OCTET_STRING, NULL, OID = 1, 2, 3, 4, 5, 6
SEQUENCE, SET = 0x30, 0x31

_MAX_SIZE = 1 << 20                            # dłuższego nikt nam uczciwie nie wyśle


class Element(NamedTuple):
    tag: int
    content: bytes
    raw: bytes                 # razem ze znacznikiem i długością

    def children(self, at_least: int = 0) -> list[Element]:
        """Elementy w środku. NoAnswer, gdy jest ich mniej, niż musi być."""
        found = parse_all(self.content)
        if len(found) < at_least:
            raise NoAnswer("za mało elementów ASN.1")
        return found

    @property
    def integer(self) -> int:
        return int.from_bytes(self.content, "big", signed=True)

    @property
    def oid(self) -> str:
        """Identyfikator, np. "2.5.4.3": po siedem bitów na bajt, najstarszy znaczy „ciąg dalszy”."""
        if not self.content or self.content[-1] & 0x80:
            raise NoAnswer("urwany identyfikator")
        numbers, number = [], 0
        for byte in self.content:
            number = number << 7 | byte & 0x7F
            if not byte & 0x80:
                numbers.append(number)
                number = 0
        first = min(numbers[0] // 40, 2)       # dwie pierwsze liczby są sklejone w jedną
        return ".".join(map(str, [first, numbers[0] - 40 * first, *numbers[1:]]))


def _parse_at(data: bytes, start: int) -> tuple[Element, int]:
    if len(data) < start + 2:
        raise NoAnswer("urwany element ASN.1")
    tag, length, position = data[start], data[start + 1], start + 2
    if length & 0x80:                          # długa postać: tyle bajtów ma sama długość
        size = length & 0x7F
        if not 1 <= size <= 4 or len(data) < position + size:
            raise NoAnswer("zła długość elementu ASN.1")
        length = int.from_bytes(data[position:position + size], "big")
        position += size
    end = position + length
    if end > len(data):
        raise NoAnswer("element ASN.1 dłuższy niż dane")
    return Element(tag, data[position:end], data[start:end]), end


def parse(data: bytes) -> Element:
    """Pierwszy element z danych."""
    return _parse_at(data, 0)[0]


async def read(connection: Connection) -> Element:
    """Następny element, choćby przychodził po kawałku."""
    header = await connection.read_exactly(2)
    size = header[1]
    if size & 0x80:
        long_size = await connection.read_exactly(size & 0x7F)
        header, size = header + long_size, int.from_bytes(long_size, "big")
    if size > _MAX_SIZE:
        raise NoAnswer("za długi element ASN.1")
    return parse(header + await connection.read_exactly(size))


def parse_all(data: bytes) -> list[Element]:
    found, position = [], 0
    while position < len(data):
        element, position = _parse_at(data, position)
        found.append(element)
    return found


def encode(tag: int, *parts: bytes) -> bytes:
    content = b"".join(parts)
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    size = (len(content).bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + len(content).to_bytes(size, "big") + content


def encode_integer(value: int) -> bytes:
    return encode(INTEGER, value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True))


def encode_oid(text: str) -> bytes:
    first, second, *rest = map(int, text.split("."))
    content = b""
    for number in (40 * first + second, *rest):
        group = [number & 0x7F]
        while number := number >> 7:
            group.append(number & 0x7F | 0x80)
        content += bytes(reversed(group))
    return encode(OID, content)
