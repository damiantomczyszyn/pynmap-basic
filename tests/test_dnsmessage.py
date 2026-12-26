"""Czytanie wiadomości DNS. Odpowiedzi pochodzą z prawdziwych serwerów."""

import struct

import pytest

from pynmap.dnsmessage import AAAA, PTR, SRV, TXT, A, Record, parse, question
from pynmap.links import NoAnswer

# python-zeroconf (biblioteka Home Assistanta) zapytany o _home-assistant._tcp.local
ZEROCONF = (
    b"py\x84\x00\x00\x01\x00\x01\x00\x00\x00\x04\x0f_home-assistant\x04_tcp\x05local\x00\x00\x0c"
    b"\x00\x01\xc0\x0c\x00\x0c\x00\x01\x00\x00\x11\x94\x00\x06\x03Dom\xc0\x0c\xc08\x00!\x00\x01\x00"
    b"\x00\x00x\x00\x16\x00\x00\x00\x00\x1f\xbb\rhomeassistant\xc0!\xc0P\x00\x01\x00\x01\x00\x00\x00x"
    b"\x00\x04\nb\x00\x02\xc08\x00\x10\x00\x01\x00\x00\x11\x94\x00$\x11location_name=Dom"
    b"\x11version=2026.12.3\xc08\x00/\x00\x01\x00\x00\x00x\x00\x08\xc08\x00\x04\x00\x00\x00\x08")


def test_question():
    assert question("www.wikipedia.org", A, number=7) == (
        b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x03www\x09wikipedia\x03org\x00\x00\x01\x00\x01")


def test_real_answer():
    message = parse(ZEROCONF)
    name = "Dom._home-assistant._tcp.local"
    assert (message.number, message.error) == (0x7079, 0)
    assert message.records[:4] == [
        Record("_home-assistant._tcp.local", PTR, name),
        Record(name, SRV, (8123, "homeassistant.local")),
        Record("homeassistant.local", A, "10.98.0.2"),
        Record(name, TXT, ["location_name=Dom", "version=2026.12.3"]),
    ]
    assert [record.data for record in message.of(SRV)] == [(8123, "homeassistant.local")]


def _answer(name, kind, data):
    return struct.pack(">6H", 7, 0x8180, 0, 1, 0, 0) + name + struct.pack(
        ">HHIH", kind, 1, 60, len(data)) + data


def test_ipv6_address_and_unknown_type():
    assert parse(_answer(b"\0", AAAA, bytes(15) + b"\1")).records[0].data == "::1"
    assert parse(_answer(b"\0", 99, b"abc")).records == [Record("", 99, b"abc")]


def test_error_code():
    assert parse(struct.pack(">6H", 7, 0x8185, 0, 0, 0, 0)).error == 5


@pytest.mark.parametrize("message", [
    b"", b"HTTP/1.1 400 Bad Request\r\n\r\n",
    *(ZEROCONF[:size] for size in range(12, len(ZEROCONF), 7)),
    _answer(b"\xc0\x0c", A, b"\1\2\3\4"),                  # nazwa wskazuje na samą siebie
    _answer(b"\x01a\xc0\x0c", A, b"\1\2\3\4"),             # pętla, która po drodze rośnie
    _answer(b"\0", A, b"\1\2\3"),                         # adres z trzech bajtów
    _answer(b"\0", SRV, b"\0\0"),
], ids=lambda message: f"{len(message)} B")
def test_garbage(message):
    with pytest.raises(NoAnswer):
        parse(message)
