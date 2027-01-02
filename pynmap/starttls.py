"""
Szyfrowanie, o które trzeba najpierw poprosić (STARTTLS). Wspólne dla skryptów o TLS.

Poczta, FTP, PostgreSQL i pulpit zdalny (RDP) zaczynają rozmowę otwartym tekstem,
a na TLS przechodzą w połowie, na tym samym porcie.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager

from .links import Connection, NoAnswer
from .scripting import Host, Net, Port, port_or_service, tls

# usługa: (przywitanie, prośba o szyfrowanie, początek zgody)
_IN_TEXT = {
    "smtp": (b"EHLO pynmap\r\n", b"STARTTLS\r\n", b"220"),
    "imap": (b"", b"a1 STARTTLS\r\n", b"a1 OK"),
    "pop3": (b"", b"STLS\r\n", b"+OK"),
    "ftp": (b"", b"AUTH TLS\r\n", b"234"),
}
# To samo w protokołach binarnych: (prośba, długość odpowiedzi, który bajt i co oznacza zgodę)
_IN_BINARY = {
    "postgresql": ("0000000804d2162f", 1, 0, ord("S")),
    "ms-wbt-server": ("030000130ee000000000000100080003000000", 19, 11, 2),
}
_PORTS = {21: "ftp", 25: "smtp", 110: "pop3", 143: "imap", 587: "smtp", 3389: "ms-wbt-server",
          5432: "postgresql"}
_starttls = port_or_service(_PORTS, [*_IN_TEXT, *_IN_BINARY, "submission"])


class NoEncryption(NoAnswer):
    """Na tym porcie na pewno nie da się porozmawiać przez TLS."""


def can_encrypt(host: Host, port: Port) -> bool:
    """Port, na którym da się porozmawiać przez TLS: od razu albo po prośbie."""
    return tls(host, port) or _starttls(host, port)


def _service_to_ask(net: Net) -> str | None:
    """Jakim protokołem poprosić tu o szyfrowanie. None, gdy rozmowa od razu zaczyna się od TLS."""
    port = net.port
    if port.protocol != "tcp":
        raise NoEncryption("szyfrowanie datagramów to DTLS, a tego nie znamy")
    if tls(net.host, port) or not _starttls(net.host, port):
        return None
    known = port.service in _IN_TEXT or port.service in _IN_BINARY
    return port.service if known else _PORTS.get(port.number, "smtp")


@asynccontextmanager
async def encrypted_connection(
    net: Net, alpn: Sequence[str] = (), service: str | None = None
) -> AsyncIterator[Connection]:
    """
    Szyfrowane połączenie z badanym portem. NoAnswer, gdy serwer odmówi.

    Kto wie, jaka usługa tam działa, może podać ją w `service`. Inaczej decydują -sV i numer portu.
    """
    service = service or _service_to_ask(net)
    async with net.connect(encrypted=service is None, alpn=alpn) as connection:
        if service:
            await _ask(connection, service)
            await connection.start_tls(alpn)
        yield connection


@asynccontextmanager
async def connection_before_tls(net: Net) -> AsyncIterator[Connection]:
    """Zwykłe połączenie, na którym serwer czeka już na początek TLS, czyli ClientHello."""
    service = _service_to_ask(net)
    async with net.connect(encrypted=False) as connection:
        if service:
            await _ask(connection, service)
        yield connection


async def _ask(connection: Connection, service: str) -> None:
    if service in _IN_TEXT:
        hello, question, consent = _IN_TEXT[service]
        await _reply(connection)                             # powitanie serwera
        if hello:
            await connection.send(hello)
            await _reply(connection)
        await connection.send(question)
        agreed = (await _reply(connection)).startswith(consent)
    else:
        question, size, position, consent = _IN_BINARY[service]
        await connection.send(bytes.fromhex(question))
        agreed = (await connection.read_exactly(size))[position] == consent
    if not agreed:
        raise NoEncryption("serwer nie chce szyfrować")


async def _reply(connection: Connection) -> bytes:
    """Ostatni wiersz odpowiedzi. Wcześniejsze poznaje się po kresce ("250-") albo gwiazdce."""
    line = await connection.read_line()
    while line[3:4] == b"-" or line.startswith(b"* CAPABILITY"):
        line = await connection.read_line()
    return line
