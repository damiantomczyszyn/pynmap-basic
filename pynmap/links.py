"""
Połączenia TCP, TLS i UDP dla -sV i skryptów.

W nmapie robi to nsock, własna biblioteka zdarzeń. Tu wystarcza asyncio. Wszystkie
połączenia mają ten sam kształt: send(), receive(), close(). Connection dokłada do
nich to, czego potrzebują skrypty: limit czasu i czytanie po wierszu.
"""

from __future__ import annotations

import asyncio
import contextlib
import signal
import ssl
import sys
import threading
from collections.abc import Awaitable, Callable, Coroutine, Sequence
from typing import Any, TypeVar

from .engine import ScanOptions
from .targets import Target

# Tyle nieodebranych danych trzymamy, zanim każemy drugiej stronie poczekać
BUFFER_LIMIT = 256 * 1024

_T = TypeVar("_T")


def run_conversations(work: Coroutine[Any, Any, None]) -> None:
    """
    asyncio.run(), w którym Ctrl+C anuluje rozmowy, zamiast urwać je byle gdzie.

    Od Pythona 3.11 asyncio.run() robi to samo. W 3.10 KeyboardInterrupt potrafi wypaść
    między utworzeniem korutyny a czekaniem na nią i na ekranie zostaje ślad stosu.
    """
    if (sys.version_info >= (3, 11)
            or threading.current_thread() is not threading.main_thread()
            or signal.getsignal(signal.SIGINT) is not signal.default_int_handler):
        asyncio.run(work)
        return
    interrupted = False

    async def cancellable() -> None:
        loop, task = asyncio.get_running_loop(), asyncio.current_task()

        def interrupt(*_signal: object) -> None:
            nonlocal interrupted
            interrupted = True
            signal.signal(signal.SIGINT, signal.default_int_handler)     # drugie działa od razu
            loop.call_soon_threadsafe(task.cancel)

        signal.signal(signal.SIGINT, interrupt)
        try:
            await work
        except asyncio.CancelledError:
            if not interrupted:
                raise
        finally:
            signal.signal(signal.SIGINT, signal.default_int_handler)

    asyncio.run(cancellable())
    if interrupted:
        raise KeyboardInterrupt


async def in_time(work: Awaitable[_T], limit_s: float | None) -> _T:
    """
    Wynik pracy albo asyncio.TimeoutError po tylu sekundach (None = bez limitu).

    To samo robi asyncio.wait_for(), ale w Pythonie 3.10 i 3.11 potrafi zgubić
    anulowanie, gdy praca kończy się w tej samej chwili. Po Ctrl+C rozmowa trwała dalej.
    """
    if sys.version_info >= (3, 11):
        async with asyncio.timeout(limit_s):
            return await work
    task, expired = asyncio.current_task(), False

    def expire() -> None:
        nonlocal expired
        expired = True
        task.cancel()

    timer = None if limit_s is None else asyncio.get_running_loop().call_later(limit_s, expire)
    try:
        return await work
    except asyncio.CancelledError:
        if expired:
            raise asyncio.TimeoutError from None
        raise
    finally:
        if timer:
            timer.cancel()


def tls_context(alpn: Sequence[str] = ()) -> ssl.SSLContext:
    """
    TLS bez sprawdzania czegokolwiek: chcemy porozmawiać z każdym, także ze starą
    kamerą, która zna tylko TLS 1.0 i ma certyfikat sprzed dekady.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    with contextlib.suppress(ssl.SSLError):                 # LibreSSL nie zna SECLEVEL
        context.set_ciphers("ALL:@SECLEVEL=0")
    if alpn:                                                # protokoły do wyboru dla serwera
        context.set_alpn_protocols(list(alpn))
    return context


def tls_name(target: Target) -> str:
    """Serwer z wieloma stronami wybiera certyfikat po nazwie, o którą pytamy."""
    return target.hostname or target.ip.partition("%")[0]


class Link:
    """Wspólny kształt połączeń."""

    tls: ssl.SSLObject | None = None

    async def send(self, payload: bytes) -> None:
        raise NotImplementedError

    async def receive(self, limit: int = BUFFER_LIMIT) -> bytes | None:
        """Następna porcja danych; None = druga strona zakończyła połączenie."""
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError


class TcpLink(Link, asyncio.Protocol):
    """
    Połączenie TCP, od początku albo od pewnej chwili szyfrowane.

    Nie używamy strumieni z asyncio, bo po zerwanym połączeniu gubią to, co druga
    strona zdążyła powiedzieć. A usługa, która odpisuje i od razu zrywa, to codzienność.
    """

    def __init__(self) -> None:
        self._transport: asyncio.Transport | None = None
        self._buffer = bytearray()
        self._news = asyncio.Event()             # dane albo koniec
        self._ended = False
        self._error: Exception | None = None

    @classmethod
    async def open(
        cls, target: Target, port: int, opts: ScanOptions, tls: ssl.SSLContext | None = None
    ) -> TcpLink:
        _transport, link = await asyncio.get_running_loop().create_connection(
            cls, target.ip, port, family=target.family, ssl=tls,
            server_hostname=tls_name(target) if tls else None,
            local_addr=(opts.source_ip, 0) if opts.source_ip else None,
        )
        return link

    async def start_tls(self, context: ssl.SSLContext, name: str) -> None:
        """Dalszy ciąg tej samej rozmowy już szyfrujemy (STARTTLS)."""
        self._transport = await asyncio.get_running_loop().start_tls(
            self._transport, self, context, server_hostname=name)

    @property
    def tls(self) -> ssl.SSLObject | None:
        """Szczegóły szyfrowania; None w zwykłym połączeniu."""
        return self._transport.get_extra_info("ssl_object")

    async def send(self, payload: bytes) -> None:
        if self._error:
            raise self._error
        if payload:
            self._transport.write(payload)

    async def receive(self, limit: int = BUFFER_LIMIT) -> bytes | None:
        while not self._buffer:
            if self._error:
                raise self._error
            if self._ended:
                return None
            self._news.clear()
            await self._news.wait()
        data = bytes(self._buffer[:limit])
        del self._buffer[:limit]
        if len(self._buffer) < BUFFER_LIMIT and not self._transport.is_closing():
            self._transport.resume_reading()
        return data

    def close(self) -> None:
        self._transport.abort()

    # -- wołane przez asyncio -----------------------------------------------

    def connection_made(self, transport: asyncio.Transport) -> None:
        self._transport = transport

    def data_received(self, data: bytes) -> None:
        self._buffer += data
        if len(self._buffer) >= BUFFER_LIMIT:
            self._transport.pause_reading()
        self._news.set()

    def eof_received(self) -> None:
        self._ended = True
        self._news.set()

    def connection_lost(self, exc: Exception | None) -> None:
        self._ended, self._error = True, exc
        self._news.set()


class UdpLink(Link, asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self._transport: asyncio.DatagramTransport | None = None
        self._replies: asyncio.Queue[bytes | Exception] = asyncio.Queue()

    @classmethod
    async def open(cls, target: Target, port: int, opts: ScanOptions) -> UdpLink:
        _transport, link = await asyncio.get_running_loop().create_datagram_endpoint(
            cls, remote_addr=(target.ip, port), family=target.family,
            local_addr=(opts.source_ip, 0) if opts.source_ip else None,
        )
        return link

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self._transport = transport

    def datagram_received(self, data: bytes, _address: object) -> None:
        self._replies.put_nowait(data)

    def error_received(self, exc: Exception) -> None:       # odmowa ICMP
        self._replies.put_nowait(exc)

    async def send(self, payload: bytes) -> None:
        self._transport.sendto(payload)

    async def receive(self, limit: int = BUFFER_LIMIT) -> bytes:
        reply = await self._replies.get()
        if isinstance(reply, Exception):
            raise reply
        return reply[:limit]

    def close(self) -> None:
        self._transport.abort()


# ---------------------------------------------------------------------------
# Rozmowa z punktu widzenia skryptu
# ---------------------------------------------------------------------------


class NoAnswer(Exception):
    """Usługa rozłączyła się w pół słowa albo mówi innym protokołem."""


class Silence(NoAnswer):
    """Usługa nie odpowiedziała w wyznaczonym czasie."""


class Connection:
    """Połączenie z limitem czasu i czytaniem po wierszu albo po N bajtów."""

    def __init__(
        self, link: Link, name: str, timeout_s: float,
        trace: Callable[[str, bytes], None] | None = None,
    ):
        self.name, self.timeout_s = name, timeout_s         # nazwa serwera albo jego adres
        self._link, self._trace = link, trace
        self._ahead = b""                       # odebrane, a jeszcze nieprzeczytane

    @property
    def certificate(self) -> bytes | None:
        """Certyfikat serwera w postaci DER; None, gdy połączenie nie jest szyfrowane."""
        return self._link.tls.getpeercert(binary_form=True) if self._link.tls else None

    @property
    def alpn(self) -> str | None:
        """Protokół, który serwer wybrał z zaproponowanych przy nawiązywaniu TLS."""
        return self._link.tls.selected_alpn_protocol() if self._link.tls else None

    async def start_tls(self, alpn: Sequence[str] = ()) -> None:
        """Od tej chwili rozmowa jest szyfrowana (STARTTLS)."""
        await self._in_time(self._link.start_tls(tls_context(alpn), self.name))

    async def send(self, data: bytes | str) -> None:
        data = data.encode() if isinstance(data, str) else data
        if self._trace:
            self._trace(">", data)
        await self._in_time(self._link.send(data))

    async def receive(self) -> bytes:
        """Następna porcja danych, ile przyszło; pusta = druga strona się rozłączyła."""
        if self._ahead:
            data, self._ahead = self._ahead, b""
            return data
        return await self._more()

    async def read_until(self, end: bytes, limit: int = 65536) -> bytes:
        """Czyta do znacznika końca, razem z nim."""
        while end not in self._ahead:
            if len(self._ahead) > limit:
                raise NoAnswer(f"ponad {limit} bajtów bez końca wiadomości")
            await self._read_ahead()
        size = self._ahead.index(end) + len(end)
        return self._take(size)

    async def read_line(self) -> bytes:
        """Jeden wiersz, bez znaków końca."""
        return (await self.read_until(b"\n")).rstrip(b"\r\n")

    async def read_exactly(self, size: int) -> bytes:
        while len(self._ahead) < size:
            await self._read_ahead()
        return self._take(size)

    def close(self) -> None:
        self._link.close()

    def _take(self, size: int) -> bytes:
        data, self._ahead = self._ahead[:size], self._ahead[size:]
        return data

    async def _read_ahead(self) -> None:
        data = await self._more()
        if not data:
            raise NoAnswer("rozmowa urwana")
        self._ahead += data

    async def _more(self) -> bytes:
        data = await self._in_time(self._link.receive()) or b""
        if self._trace and data:
            self._trace("<", data)
        return data

    async def _in_time(self, work: Awaitable[_T]) -> _T:
        try:
            return await in_time(work, self.timeout_s)
        except asyncio.TimeoutError:
            raise Silence(f"cisza przez {self.timeout_s:g} s") from None
