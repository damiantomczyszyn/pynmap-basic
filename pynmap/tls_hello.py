"""
Początek rozmowy TLS ułożony ręcznie: ClientHello i to, co odpowie serwer.

Moduł `ssl` proponuje tylko to, co zna OpenSSL w tym Pythonie, a nas ciekawi, co zna
serwer: także SSLv3, RC4 i szyfry eksportowe. Żeby się tego dowiedzieć, niczego nie
trzeba szyfrować, bo serwer zaczyna otwartym tekstem:

    ClientHello  ->                       wersja i lista szyfrów do wyboru
                 <-  ServerHello          wybrany szyfr
                 <-  Certificate
                 <-  ServerKeyExchange    liczby, z których powstanie klucz
                 <-  ServerHelloDone      i tu się rozłączamy

W TLS 1.3 otwarty jest już tylko ServerHello.
"""

from __future__ import annotations

import ipaddress
import os
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .links import Connection, NoAnswer

SSL3, TLS10, TLS11, TLS12, TLS13 = range(0x0300, 0x0305)
VERSION_NAMES = {SSL3: "SSLv3", TLS10: "TLSv1.0", TLS11: "TLSv1.1", TLS12: "TLSv1.2",
                 TLS13: "TLSv1.3"}

_ALERT, _HANDSHAKE = 21, 22             # rodzaje rekordów, z których składa się rozmowa
_FATAL = 2                              # waga alertu; 1 to samo ostrzeżenie
_CLOSE_NOTIFY, _PROTOCOL_VERSION = 0, 70            # i jego powód
_SERVER_HELLO, _CERTIFICATE, _KEY_EXCHANGE, _HELLO_DONE = 2, 11, 12, 14
_MAX_RECORD, _MAX_MESSAGE = 16384 + 2048, 256 * 1024

_SERVER_NAME, _GROUPS, _POINTS, _SIGNATURES, _PADDING, _MASTER_SECRET = 0, 10, 11, 13, 21, 23
_VERSIONS, _KEY_SHARE, _RENEGOTIATION = 43, 51, 0xFF01

# Krzywe i gotowe grupy, na których umiemy uzgodnić klucz. Najpierw te, o które pyta nmap,
# w jego kolejności: serwer, który słucha klienta, wybierze wtedy tę samą.
_OFFERED_GROUPS = (0x17, 0x18, 0x19, 0x1D, 0x100, 0x11EC, 0x1E, 0x1A, 0x1B, 0x1C, 0x15, 0x13, 0x16)
_OFFERED_GROUPS_13 = (0x17, 0x18, 0x19, 0x1D, 0x100, 0x11EC, 0x29, 0x1E, 0x101, 0x102, 0x11EB, 0x11ED)
# Podpisy: ECDSA, Ed25519, Ed448, RSA-PSS, RSA i DSA; na końcu z SHA-1 dla starych serwerów
_OFFERED_SIGNATURES = (0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0809, 0x0401, 0x0501,
                       0x0601, 0x0402, 0x0203, 0x0201)


class WrongVersion(NoAnswer):
    """Serwer nie mówi w tej wersji TLS albo nie mówi w żadnej."""


@dataclass
class ServerHello:
    """Co serwer wybrał i co przy okazji pokazał."""

    version: int
    cipher: int
    compressor: int = 0
    group: int | None = None             # krzywa; tylko w TLS 1.3
    certificate: bytes | None = None     # DER; w TLS 1.3 już zaszyfrowany
    key_exchange: bytes = b""            # treść ServerKeyExchange


class Reader:
    """Pola wiadomości, czytane po kolei. NoAnswer, gdy wiadomość skończyła się za wcześnie."""

    def __init__(self, data: bytes):
        self.rest = data

    def take(self, size: int) -> bytes:
        if len(self.rest) < size:
            raise NoAnswer("urwana wiadomość TLS")
        part, self.rest = self.rest[:size], self.rest[size:]
        return part

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def vector(self, size: int) -> bytes:
        """Dane, przed którymi stoi ich długość zapisana na tylu bajtach."""
        return self.take(self.number(size))


# ---------------------------------------------------------------------------
# Pytanie
# ---------------------------------------------------------------------------


def _vector(size: int, content: bytes) -> bytes:
    return len(content).to_bytes(size, "big") + content


def _numbers(numbers: Iterable[int]) -> bytes:
    return b"".join(number.to_bytes(2, "big") for number in numbers)


def client_hello(
    version: int, ciphers: Iterable[int], compressors: Iterable[int] = (0,), server: str = ""
) -> bytes:
    """
    Propozycja rozmowy dokładnie w tej wersji TLS, jednym z tych szyfrów.

    `server` to nazwa serwera, na wypadek gdyby pod jednym adresem było ich kilka.
    """
    body = (_numbers([min(version, TLS12)]) + os.urandom(32) + _vector(1, b"")
            + _vector(2, _numbers(ciphers)) + _vector(1, bytes(compressors)))
    if version > SSL3:
        extensions = b"".join(_extensions(version, server))
        size = 4 + len(body) + 2 + len(extensions)
        if 256 <= size < 512:            # na takiej długości zawieszały się urządzenia F5 (RFC 7685)
            extensions += _extension(_PADDING, bytes(max(0, 512 - size - 4)))
        body += _vector(2, extensions)
    message = b"\x01" + _vector(3, body)
    # Serwer pozna wersję z treści. W nagłówku rekordu najbezpieczniej wpisać starszą.
    return bytes([_HANDSHAKE]) + _numbers([min(version, TLS10)]) + _vector(2, message)


def _extension(kind: int, content: bytes) -> bytes:
    return _numbers([kind]) + _vector(2, content)


def _extensions(version: int, server: str) -> Iterator[bytes]:
    if server and not _is_address(server):
        name = server.rstrip(".").encode("idna")
        yield _extension(_SERVER_NAME, _vector(2, b"\0" + _vector(2, name)))
    groups = _OFFERED_GROUPS_13 if version == TLS13 else _OFFERED_GROUPS
    yield _extension(_GROUPS, _vector(2, _numbers(groups)))
    yield _extension(_POINTS, b"\1\0")
    yield _extension(_MASTER_SECRET, b"")
    yield _extension(_RENEGOTIATION, b"\0")
    if version >= TLS12:
        yield _extension(_SIGNATURES, _vector(2, _numbers(_OFFERED_SIGNATURES)))
    if version == TLS13:
        yield _extension(_VERSIONS, _vector(1, _numbers([TLS13])))
        # Bez własnego klucza: serwer odpowie, na której krzywej go chce, i to nam wystarczy
        yield _extension(_KEY_SHARE, _vector(2, b""))


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------
# Odpowiedź
# ---------------------------------------------------------------------------


async def read_server_hello(connection: Connection, version: int) -> ServerHello:
    """
    Odpowiedź na ClientHello w tej wersji. WrongVersion, gdy serwer jej nie zna, a NoAnswer,
    gdy z innego powodu odmówił albo po prostu się rozłączył.
    """
    hello, waiting = None, bytearray()
    try:
        while True:
            kind, body = await _message(connection, waiting)
            if hello is None:
                if kind != _SERVER_HELLO:
                    raise WrongVersion(f"zamiast ServerHello wiadomość {kind}")
                hello = _server_hello(Reader(body))
                if version == TLS13 or hello.version != version:
                    break
            elif kind == _CERTIFICATE:
                chain = Reader(Reader(body).vector(3))
                hello.certificate = chain.vector(3) if chain.rest else None
            elif kind == _KEY_EXCHANGE:
                hello.key_exchange = body
            elif kind == _HELLO_DONE:
                break
    except (NoAnswer, OSError):
        if hello is None:
            raise                        # a gdy wybór szyfru już znamy, reszta to szczegóły
    if hello.version != version:
        raise WrongVersion(f"serwer wybrał wersję {hello.version:#x}")
    return hello


async def _message(connection: Connection, waiting: bytearray) -> tuple[int, bytes]:
    """Następna wiadomość. Bywa rozcięta na kilka rekordów albo jest ich kilka w jednym."""
    while len(waiting) < 4:                  # rodzaj i długość na trzech bajtach
        waiting += await _record(connection)
    end = 4 + int.from_bytes(waiting[1:4], "big")
    if end > _MAX_MESSAGE:
        raise NoAnswer("za długa wiadomość TLS")
    while len(waiting) < end:
        waiting += await _record(connection)
    message = waiting[0], bytes(waiting[4:end])
    del waiting[:end]
    return message


async def _record(connection: Connection) -> bytes:
    """Treść następnego rekordu z uzgadnianiem."""
    while True:
        kind, major, _minor, size = struct.unpack(">BBBH", await connection.read_exactly(5))
        if major != 3 or kind not in (_ALERT, _HANDSHAKE) or size > _MAX_RECORD:
            raise WrongVersion("to nie TLS")
        content = await connection.read_exactly(size)
        if kind == _HANDSHAKE:
            return content
        level, reason = content[:2] if size >= 2 else (_FATAL, 0)
        if reason == _PROTOCOL_VERSION:
            raise WrongVersion("serwer nie zna tej wersji")
        if level == _FATAL or reason == _CLOSE_NOTIFY:
            raise NoAnswer(f"serwer odmówił, alert {reason}")
        # Samo ostrzeżenie, np. o nieznanej nazwie serwera, nie kończy rozmowy


def _server_hello(fields: Reader) -> ServerHello:
    version = fields.number(2)
    fields.take(32)                      # liczba losowa
    fields.vector(1)                     # numer sesji
    hello = ServerHello(version, fields.number(2), fields.number(1))
    extensions = Reader(fields.vector(2) if fields.rest else b"")
    while extensions.rest:
        kind, content = extensions.number(2), Reader(extensions.vector(2))
        if kind == _VERSIONS:            # tu TLS 1.3 podaje prawdziwą wersję
            hello.version = content.number(2)
        elif kind == _KEY_SHARE:
            hello.group = content.number(2)
    return hello
