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


def can_encrypt(host: Host, port: Port) -> bool:
    """Port, na którym da się porozmawiać przez TLS: od razu albo po prośbie."""
    return tls(host, port) or _starttls(host, port)


@asynccontextmanager
async def encrypted_connection(net: Net, alpn: Sequence[str] = ()) -> AsyncIterator[Connection]:
    """Szyfrowane połączenie z badanym portem. NoAnswer, gdy serwer odmówi."""
    at_once = tls(net.host, net.port)
    async with net.connect(encrypted=at_once, alpn=alpn) as connection:
        if not at_once:
            await _ask(connection, net.port)
            await connection.start_tls(alpn)
        yield connection


async def _ask(connection: Connection, port: Port) -> None:
    known = port.service in _IN_TEXT or port.service in _IN_BINARY
    service = port.service if known else _PORTS.get(port.number, "smtp")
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
        raise NoAnswer("serwer nie chce szyfrować")


async def _reply(connection: Connection) -> bytes:
    """Ostatni wiersz odpowiedzi. Wcześniejsze poznaje się po kresce ("250-") albo gwiazdce."""
    line = await connection.read_line()
    while line[3:4] == b"-" or line.startswith(b"* CAPABILITY"):
        line = await connection.read_line()
    return line
