"""
Mały klient HTTP dla skryptów — odpowiednik nselib/http.lua.

urllib się tu nie nadaje: nie działa z asyncio, chodzi za przekierowaniami do
obcych hostów i poprawia to, co właśnie chcemy obejrzeć (nagłówki, status, błędy).

Odpowiedź układa obca strona, więc wszystko ma granice: nagłówki, treść i to, co
powstaje z jej rozpakowania.
"""

from __future__ import annotations

import asyncio
import json
import re
import ssl
import zlib
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from .links import Connection, NoAnswer, Silence

MAX_BODY = 1024 * 1024
MAX_REDIRECTS = 5
AT_ONCE = 2                    # ESP8266 obsługuje ledwie kilka połączeń, a skryptów jest dużo
USER_AGENT = "Mozilla/5.0 (compatible; pynmap-basic)"

_STATUS_LINE = re.compile(rb"HTTP/\d(?:\.\d)? (\d{3})(?: |\r?\n)")
_META_CHARSET = re.compile(rb"<meta[^>]+charset=[\"']?([\w-]+)", re.I)
# Tak serwery odpisują na zwykłe HTTP wysłane do portu z TLS
_WANTS_TLS = re.compile(rb"HTTPS|SSL-enabled", re.I)


@dataclass
class Response:
    """Odpowiedź serwera WWW."""

    status: int
    status_line: str                       # "HTTP/1.1 200 OK"
    headers: list[tuple[str, str]]         # w kolejności, w jakiej przyszły
    body: bytes = b""
    # adresy z nagłówków Location, także ten, za którym już nie poszliśmy
    redirects: list[str] = field(default_factory=list)
    path: str = "/"                        # skąd ostatecznie jest ta strona

    def header(self, name: str) -> str | None:
        """Wartość nagłówka bez względu na wielkość liter; powtórzony jest sklejony przecinkami."""
        return ", ".join(self.all_headers(name)) or None

    def all_headers(self, name: str) -> list[str]:
        return [value for known, value in self.headers if known.lower() == name.lower()]

    @property
    def text(self) -> str:
        """Treść jako tekst, w kodowaniu z nagłówka albo ze znacznika <meta>."""
        found = (re.search(r"charset=[\"']?([\w-]+)", self.header("Content-Type") or "", re.I)
                 or _META_CHARSET.search(self.body[:2048]))
        name = found[1] if found else "utf-8"
        try:
            return self.body.decode(name if isinstance(name, str) else name.decode(), "replace")
        except LookupError:                 # kodowanie, którego nie ma
            return self.body.decode("latin-1")

    def json(self) -> object:
        """Treść odczytana jako JSON; None, gdy to nie JSON."""
        try:
            return json.loads(self.text)
        except (ValueError, RecursionError):
            return None


class Website:
    """Serwer WWW na jednym porcie. Pamięta strony, bo o „/” pyta pół tuzina skryptów."""

    def __init__(
        self,
        connect: Callable[[bool], AbstractAsyncContextManager[Connection]],
        name: str, port: int, tls: bool | None, guess_tls: bool, user_agent: str = USER_AGENT,
    ):
        self._connect = connect
        self.name, self.port, self.user_agent = name, port, user_agent
        self.tls = tls                      # None = jeszcze nie wiadomo
        self._guess = guess_tls
        self._turn = asyncio.Semaphore(AT_ONCE)
        self._pages: dict[str, asyncio.Future[Response]] = {}

    @property
    def scheme(self) -> str:
        return "https" if self.tls else "http"

    async def request(
        self, method: str, path: str = "/", headers: dict[str, str] | None = None, body: bytes = b""
    ) -> Response:
        """Jedno zapytanie, bez pamięci i bez przekierowań."""
        question = method, path, headers, body
        if self.tls is None:
            # Czy to w ogóle HTTP i czy szyfrowane, rozstrzyga strona główna. Gdy jej nie ma,
            # pamiętamy i to: następne pytania kończą się od razu.
            if (method, path) == ("GET", "/"):
                return await self._first_request(*question)
            await self._remembered("/")
        return await self._ask(self.tls, *question)

    async def get(self, path: str = "/", redirects: int = MAX_REDIRECTS) -> Response:
        """
        GET z pamięcią i przekierowaniami, ale tylko w obrębie tego samego portu.

        Dokąd prowadziło ostatnie, mówi `redirects` w odpowiedzi. Za adresem w innym
        miejscu nie idziemy, bo nikt nie kazał go skanować.
        """
        visited: list[str] = []
        while True:
            page = await self._remembered(path)
            target = page.header("Location") if page.status in (301, 302, 303, 307, 308) else None
            if target is None:
                break
            visited.append(target)
            following = self._inside(path, target)
            if following is None or len(visited) > redirects:
                break
            path = following
        return Response(page.status, page.status_line, page.headers, page.body, visited, path)

    def _inside(self, path: str, target: str) -> str | None:
        """Ścieżka, do której prowadzi przekierowanie, albo None, gdy to inny serwer."""
        here = f"{self.scheme}://{self.name}:{self.port}"
        try:
            url = urlsplit(urljoin(here + path, target))
            port = url.port or {"http": 80, "https": 443}.get(url.scheme)
        except ValueError:                  # np. port 99999
            return None
        if "@" in url.netloc or (url.scheme, url.hostname, port) != (
            self.scheme, self.name.strip("[]").lower(), self.port
        ):
            return None
        where = (url.path or "/") + (f"?{url.query}" if url.query else "")
        return None if where == path else where

    async def _remembered(self, path: str) -> Response:
        if path not in self._pages:
            page = self._pages[path] = asyncio.ensure_future(self.request("GET", path))
            page.add_done_callback(lambda done: done.cancelled() or done.exception())
        # shield: strona przyda się innym, nawet gdy temu skryptowi skończył się czas
        return await asyncio.shield(self._pages[path])

    async def _first_request(self, *question) -> Response:
        """Bez -sV nie wiadomo, czy port jest szyfrowany. Rozstrzyga pierwsza odpowiedź."""
        try:
            page = await self._ask(self._guess, *question)
            if self._guess or page.status != 400 or not _WANTS_TLS.search(page.body):
                self.tls = self._guess
                return page
        except Silence:
            raise                           # serwer TLS na zwykłe HTTP coś by odpowiedział
        except (NoAnswer, ssl.SSLError, ConnectionResetError):
            pass
        page = await self._ask(not self._guess, *question)
        self.tls = not self._guess
        return page

    async def _ask(
        self, tls: bool, method: str, path: str, headers: dict[str, str] | None, body: bytes
    ) -> Response:
        default = 443 if tls else 80
        fields = {
            "Host": self.name if self.port == default else f"{self.name}:{self.port}",
            "User-Agent": self.user_agent, "Connection": "close",
        }
        if body or method in ("POST", "PUT", "PATCH"):
            fields["Content-Length"] = str(len(body))
        fields |= headers or {}
        lines = [f"{method} {path} HTTP/1.1", *(f"{name}: {value}" for name, value in fields.items())]
        async with self._turn, self._connect(tls) as connection:
            await connection.send("\r\n".join(lines).encode() + b"\r\n\r\n" + body)
            page = await _read_head(connection)
            if method != "HEAD" and page.status not in (204, 304):
                page.body = _unpack(page, await _read_body(connection, page))
            return page


class _NotHttp(NoAnswer):
    """Odpowiedź nie zaczyna się jak HTTP."""


async def _read_head(connection: Connection) -> Response:
    while True:
        status_line = await connection.read_until(b"\n")
        found = _STATUS_LINE.match(status_line)
        if found is None:
            raise _NotHttp(f"to nie HTTP: {status_line[:40]!r}")
        headers: list[tuple[str, str]] = []
        while line := (await connection.read_line()).decode("latin-1"):
            name, colon, value = line.partition(":")
            if line[0] in " \t" and headers:          # ciąg dalszy poprzedniego
                headers[-1] = headers[-1][0], f"{headers[-1][1]} {line.strip()}"
            elif colon:
                headers.append((name.strip(), value.strip()))
            if len(headers) > 200:
                raise _NotHttp("nagłówki bez końca")
        if int(found[1]) >= 200:                      # 100 Continue zapowiada właściwą
            return Response(int(found[1]), status_line.decode("latin-1").strip(), headers)


async def _read_body(connection: Connection, page: Response) -> bytes:
    """Treść, najwyżej MAX_BODY bajtów. Urwana też się przyda."""
    body = bytearray()
    length = page.header("Content-Length") or ""
    try:
        if "chunked" in (page.header("Transfer-Encoding") or "").lower():
            while len(body) < MAX_BODY:
                size = int((await connection.read_line()).split(b";")[0], 16)
                if size <= 0:
                    break
                body += await connection.read_exactly(min(size, MAX_BODY))
                await connection.read_line()
        else:
            wanted = min(int(length), MAX_BODY) if length.isdecimal() else MAX_BODY
            while len(body) < wanted:
                data = await connection.receive()
                if not data:
                    break
                body += data
            del body[wanted:]
    except (NoAnswer, OSError, ValueError):
        pass
    return bytes(body[:MAX_BODY])


def _unpack(page: Response, body: bytes) -> bytes:
    """O kompresję nie prosimy, ale strony w pamięci ESP32 bywają spakowane i tak przychodzą."""
    bits = {"gzip": 16 + zlib.MAX_WBITS, "x-gzip": 16 + zlib.MAX_WBITS, "deflate": zlib.MAX_WBITS}.get(
        (page.header("Content-Encoding") or "").lower())
    if bits is None:
        return body
    try:
        return zlib.decompressobj(bits).decompress(body, MAX_BODY)
    except zlib.error:
        return body
