"""
Serwer, który zna tylko początek TLS: wybiera szyfr, pokazuje certyfikat i klucz.

Na tym kończą się pytania ssl-enum-ciphers, więc szyfrować nie trzeba. Za to można udawać
serwery, których nikt już nie skompiluje: z RC4, kompresją albo kluczem na 512 bitów.
"""

import re
import struct
from dataclasses import dataclass, field
from typing import NamedTuple

from servers import certificate

from pynmap.ciphers import known_ciphers

SSL3, TLS10, TLS11, TLS12, TLS13 = range(0x0300, 0x0305)

REFUSED, WRONG_VERSION = b"\x15\3\1\0\2\2\x28", b"\x15\3\1\0\2\2\x46"      # alerty 40 i 70


def with_length(size, *parts):
    content = b"".join(parts)
    return len(content).to_bytes(size, "big") + content


def u16(number):
    return number.to_bytes(2, "big")


def record(*messages, version=TLS10, kind=22):
    return bytes([kind]) + u16(version) + with_length(2, *messages)


class Hello(NamedTuple):
    """ClientHello przeczytany osobnym kodem, a nie tym, który go ułożył."""

    version: int
    written_versions: tuple[int, int]          # w rekordzie i w treści; TLS 1.3 udaje tam starszą
    ciphers: list[int]
    compressors: list[int]
    extensions: dict[int, bytes]
    size: int                                  # wiadomości, bez nagłówka rekordu

    @classmethod
    def parse(cls, data):
        kind, record_version, size = struct.unpack_from(">BHH", data)
        assert (kind, len(data)) == (22, 5 + size)
        message, place = data[5:], 4 + 2 + 32
        assert (message[0], int.from_bytes(message[1:4], "big")) == (1, size - 4)

        def vector(width):
            nonlocal place
            length = int.from_bytes(message[place:place + width], "big")
            place += width + length
            assert place <= size
            return message[place - length:place]

        vector(1)                              # numer sesji
        ciphers = vector(2)
        compressors, extensions = vector(1), {}
        if place < size:
            end = place + 2 + int.from_bytes(message[place:place + 2], "big")
            assert end == size
            place += 2
            while place < end:
                number = int.from_bytes(message[place:place + 2], "big")
                place += 2
                assert number not in extensions
                extensions[number] = vector(2)
        written = record_version, int.from_bytes(message[4:6], "big")
        version = TLS13 if b"\3\4" in extensions.get(43, b"") else written[1]
        return cls(version, written, [code for code, in struct.iter_unpack(">H", ciphers)],
                   list(compressors), extensions, size)


def server_hello(version, cipher, compressor=0, group=None):
    extensions = u16(43) + with_length(2, u16(TLS13)) + u16(51) + with_length(2, u16(group or 0x1D))
    return b"\2" + with_length(3, u16(min(version, TLS12)), bytes(32), with_length(1), u16(cipher),
                               bytes([compressor]),
                               with_length(2, extensions) if version == TLS13 else b"")


def server_certificate(*chain):
    return b"\x0b" + with_length(3, with_length(3, *(with_length(3, der) for der in chain)))


def ecdhe_key(group=0x17):
    """Krzywa o tym numerze i punkt na niej."""
    return b"\3" + u16(group) + with_length(1, b"\4" * 65)


def dhe_key(bits=2048):
    """Liczba p tej wielkości, generator i klucz serwera."""
    prime = (1 << bits) - 1
    return b"".join(with_length(2, number) for number in (
        prime.to_bytes((bits + 7) // 8, "big"), b"\2", b"\3"))


def server_key(version, key):
    """Podpisany klucz. Podpis ma dobry kształt i nic więcej."""
    signature = with_length(2, bytes(256))
    return b"\x0c" + with_length(3, key, b"\4\1" if version == TLS12 else b"", signature)


DONE = b"\x0e\0\0\0"


@dataclass
class TlsServer:
    """Rozmowa do network.tcp albo servers.tcp."""

    versions: dict[int, list[int]]             # szyfry, od najbardziej lubianego
    own_order: bool = True                     # False = decyduje kolejność klienta
    compressors: tuple[int, ...] = (0,)
    certificate: bytes = field(default_factory=lambda: certificate("rsa.pem"))
    key: bytes = field(default_factory=ecdhe_key)
    group: int = 0x1D                          # w TLS 1.3
    no_cipher: bytes | None = REFUSED          # None = cisza, b"" = rozłączenie bez słowa
    no_version: bytes | None = WRONG_VERSION
    answers: int = 10 ** 6                     # po tylu pytaniach rozłącza się bez słowa
    heard: list[Hello] = field(default_factory=list)

    async def __call__(self, say, listen):
        self.heard.append(Hello.parse(await listen()))
        answer = self.answer(self.heard[-1]) if len(self.heard) <= self.answers else b""
        if answer is None:
            await listen()
        if answer:
            await say(answer)
            await listen()

    def answer(self, hello):
        known = self.versions.get(hello.version)
        if known is None:
            return self.no_version
        order, other = (known, hello.ciphers) if self.own_order else (hello.ciphers, known)
        cipher = next((code for code in order if code in other), None)
        if cipher is None:
            return self.no_cipher
        if hello.version == TLS13:
            return record(server_hello(TLS13, cipher, group=self.group))
        compressor = next(one for one in self.compressors if one in hello.compressors)
        # Klucz na tę jedną rozmowę. Przy pozostałych szyfrach wystarcza ten z certyfikatu.
        fresh_key = re.search("DHE|anon|EXPORT", known_ciphers()[cipher].exchange)
        return record(
            server_hello(hello.version, cipher, compressor), server_certificate(self.certificate),
            server_key(hello.version, self.key) if fresh_key else b"", DONE, version=hello.version)
