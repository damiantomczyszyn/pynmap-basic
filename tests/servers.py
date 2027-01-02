"""
Małe serwery dla testów -sV i skryptów: prawdziwe gniazda na localhost i połączenia
udawane w pamięci, na dowolnym porcie.
"""

import asyncio
import contextlib
import selectors
import socket
import ssl
import threading
from pathlib import Path
from unittest import mock

from pynmap import links, script_engine
from pynmap.constants import PortState, Protocol, Reason
from pynmap.engine import HostReport, ScanOptions
from pynmap.links import Connection, Link
from pynmap.ports import PortList
from pynmap.targets import Target

CERTS = Path(__file__).with_name("certs")


def server_tls(alpn=()):
    """TLS od strony serwera. Klucz w serwer.pem powstał tylko dla testów."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERTS / "serwer.pem")
    if alpn:
        context.set_alpn_protocols(list(alpn))
    return context


def certificate(name):
    """Certyfikat z pliku tests/certs, w postaci DER."""
    pem = (CERTS / name).read_text()
    return ssl.PEM_cert_to_DER_cert(pem[pem.index("-----BEGIN CERTIFICATE"):])


class Servers:
    """Serwery asyncio w osobnym wątku. Zapamiętują połączenia i to, co usłyszały."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.heard: dict[int, list[bytes]] = {}      # port -> po jednym wpisie na połączenie
        self.busy = self.most_busy = 0
        self._listening = []

    def tcp(self, talk, tls=None):
        """talk(powiedz, posłuchaj) to przebieg jednej rozmowy; po nim serwer się rozłącza."""
        async def handle(reader, writer):
            number = len(self.heard[port])
            self.heard[port].append(b"")
            self.busy += 1
            self.most_busy = max(self.busy, self.most_busy)

            async def listen():
                data = await reader.read(1000)
                self.heard[port][number] += data
                return data

            async def say(data):
                writer.write(data)
                await writer.drain()

            try:
                with contextlib.suppress(OSError):
                    await talk(say, listen)
            finally:
                self.busy -= 1
                writer.close()

        async def start():
            return await asyncio.start_server(handle, "127.0.0.1", 0, ssl=tls)

        server = asyncio.run_coroutine_threadsafe(start(), self.loop).result(5)
        self._listening.append(server)
        port = server.sockets[0].getsockname()[1]
        self.heard[port] = []
        return port

    def close(self):
        async def cancel_all():
            for server in self._listening:
                server.close()
            for task in asyncio.all_tasks():
                if task is not asyncio.current_task():
                    task.cancel()

        asyncio.run_coroutine_threadsafe(cancel_all(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()


# ---------------------------------------------------------------------------
# Sieć w pamięci
# ---------------------------------------------------------------------------


class _SkipsSilence(selectors.DefaultSelector):
    now = 0.0

    def select(self, timeout=None):
        assert timeout is not None, "każdy czeka na kogoś innego i nikt tego nie przerwie"
        self.now += timeout
        return super().select(0)


class MemoryLoop(asyncio.SelectorEventLoop):
    """
    Pętla dla rozmów w pamięci, ze swoim zegarem. Gdy nikt nie ma już nic do zrobienia, od razu
    jest pora na najbliższy termin: minuta ciszy nie trwa nic, a zajęty komputer nikogo nie spóźni.
    """

    def __init__(self):
        self._clock = _SkipsSilence()
        super().__init__(self._clock)

    def time(self):
        return self._clock.now


class MemoryLink(Link):
    """Połączenie z talk(powiedz, posłuchaj) bez żadnych gniazd."""

    def __init__(self, talk, tls=None, later=None):
        self._heard, self._said = asyncio.Queue(), asyncio.Queue()
        self.tls, self._later = tls, later or MemoryTls()
        self._server = asyncio.ensure_future(self._serve(talk))

    async def _serve(self, talk):
        async def say(data):
            self._said.put_nowait(data)

        try:
            await talk(say, self._heard.get)
        finally:
            self._said.put_nowait(None)              # rozłączenie

    async def start_tls(self, context, _name):
        self.tls = self._later.agree(context)

    async def send(self, payload):
        self._heard.put_nowait(payload)

    async def receive(self, limit=None):
        data = await self._said.get()
        if data is None:
            self._said.put_nowait(None)                  # rozłączony zostaje rozłączony
        if isinstance(data, Exception):                  # np. odmowa ICMP na datagram
            raise data
        return data

    def close(self):
        self._server.cancel()


def converse(talk, conversation):
    """Wynik conversation(połączenie), po którego drugiej stronie jest talk."""
    async def run():
        link = MemoryLink(talk)
        try:
            return await conversation(Connection(link, "", timeout_s=10))
        finally:
            link.close()

    with mock.patch("asyncio.events.new_event_loop", MemoryLoop):
        return asyncio.run(run())


def says(*parts):
    """Rozmowa z kimś, kto nie słucha: mówi to po kolei i się rozłącza. Przy None milczy."""
    async def talk(say, listen):
        for part in parts:
            if part is None:
                await listen()
            else:
                await say(part)

    return talk


class MemoryTls:
    """To, o co skrypty pytają szyfrowane połączenie."""

    def __init__(self, der=None, alpn=()):
        self._der, self._known = der or certificate("serwer.pem"), alpn
        self._chosen = None

    def agree(self, offered):
        """Serwer wybiera pierwszy ze swoich protokołów, który zaproponował klient."""
        tls = MemoryTls(self._der, self._known)
        if self._known and isinstance(offered, list):
            tls._chosen = next((name for name in self._known if name in offered), None)
        return tls

    def getpeercert(self, binary_form):
        assert binary_form
        return self._der

    def selected_alpn_protocol(self):
        return self._chosen


def page(body=b"", status="200 OK", **headers):
    """Gotowa odpowiedź HTTP. Podkreślenia w nazwach nagłówków stają się kreskami."""
    body = body.encode() if isinstance(body, str) else body
    lines = [f"HTTP/1.1 {status}", f"Content-Length: {len(body)}",
             *(f"{name.replace('_', '-')}: {value}" for name, value in headers.items())]
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


class Web:
    """
    Rozmowa serwera WWW: `pages` to gotowe odpowiedzi dla ścieżek albo "METODA ścieżka".

    Zapamiętuje pytania. O czym nie wie, na to odpowiada 404.
    """

    def __init__(self, pages):
        self.pages = pages
        self.asked: list[str] = []
        self.requests: list[bytes] = []

    async def __call__(self, say, listen):
        request = b""
        while b"\r\n\r\n" not in request:
            if not (data := await listen()):
                return
            request += data
        question = request.split(b" HTTP/")[0].decode()
        self.asked.append(question)
        self.requests.append(request)
        method, path = question.split(" ", 1)
        known = self.pages.get(question, self.pages.get(path) if method == "GET" else None)
        await say(page("nie ma", "404 Not Found") if known is None else
                  page(known) if isinstance(known, str) else known)


async def _expects_tls(_say, listen):
    """Serwer szyfrowanej usługi, do którego ktoś mówi otwartym tekstem: rozłącza się."""
    await listen()


class Network:
    """
    Host w pamięci. `tcp` i `udp` to rozmowy na poszczególnych portach, a reszta
    portów jest zamknięta. Porty z `encrypted` mówią tylko przez TLS, a `starttls`
    mówi, jakiego TLS używają te, które szyfrują dopiero na prośbę.

    Zegar jest z MemoryLoop. Skrypt, który liczy w osobnym wątku, potrzebuje prawdziwego:
    network.new_loop = asyncio.new_event_loop.
    """

    def __init__(self, monkeypatch):
        self.tcp, self.udp = {}, {}
        self.encrypted: dict[int, MemoryTls] = {}
        self.starttls: dict[int, MemoryTls] = {}
        self.opened: list[tuple[int, bool]] = []       # (port, czy z TLS)
        self.new_loop = MemoryLoop
        monkeypatch.setattr(asyncio.events, "new_event_loop", self._start)
        for module in (script_engine, links):
            monkeypatch.setattr(module, "tls_context", lambda alpn=(): list(alpn) or True)
        monkeypatch.setattr(script_engine.TcpLink, "open", self._open_tcp)
        monkeypatch.setattr(script_engine.UdpLink, "open", self._open_udp)

    def _start(self):
        self._loop = self.new_loop()
        return self._loop

    async def _open_tcp(self, _target, port, _opts, tls=None):
        self.opened.append((port, tls is not None))
        if port not in self.tcp:
            raise ConnectionRefusedError("port zamknięty")
        ready = self.encrypted.get(port)
        if ready and tls is None:
            return MemoryLink(_expects_tls)
        if tls and ready is None:
            raise ConnectionResetError("serwer nie rozumie TLS")
        return MemoryLink(self.tcp[port], ready and ready.agree(tls), self.starttls.get(port))

    async def _open_udp(self, _target, port, _opts):
        if port not in self.udp:
            raise ConnectionRefusedError("port zamknięty")
        return MemoryLink(self.udp[port])

    def scan(self, *scripts, args="", verbose=0, services=None, host="10.0.0.5", name=None,
             state=PortState.OPEN, opts=None, known=None, **options):
        """
        Uruchamia skrypty (nazwy wbudowanych albo gotowe obiekty) na wszystkich portach.
        Zwraca raport hosta. `known` to ServiceInfo, które wcześniej ustaliło -sV.
        """
        chosen = [script for wanted in scripts for script in (
            script_engine.choose(wanted) if isinstance(wanted, str) else [wanted])]
        self.report = report = report_of(
            host, {Protocol.TCP: self.tcp, Protocol.UDP: self.udp}, state, name)
        for result in report.results:
            result.service = known
        names = services or {}
        script_engine.script_scan([report], opts or ScanOptions(), script_engine.ScriptOptions(
            chosen, lambda port, _protocol: names.get(port),
            script_engine.parse_arguments(args), verbose=verbose, **options))
        return report

    @property
    def waited_s(self):
        """Ile trwał ostatni skan na zegarze tej sieci."""
        return self._loop.time()

    @property
    def service(self):
        """Jedyna usługa po ostatnim skanie, zapisana jak w tabeli: "ssl/http Kamera 1.0 (HD)"."""
        (result,) = self.report.results
        info = result.service
        return info and f"{'ssl/' * info.tls}{info.name} {info.full_version()}".rstrip()

    def run(self, script, **options):
        """Jeden skrypt i jego jedyny wynik: ScriptResult albo None."""
        report = self.scan(script, **options)
        found = [*report.scripts, *(one for port in report.results for one in port.scripts)]
        assert len(found) <= 1, found
        return found[0] if found else None


def report_of(ip, ports, state=PortState.OPEN, name=None):
    """Raport ze skanu, w którym wszystkie te porty miały ten sam stan."""
    lists = []
    for protocol, numbers in ports.items():
        if numbers:
            lists.append(PortList(protocol=protocol, requested=list(numbers)))
            for port in numbers:
                lists[-1].set_state(port, state, Reason.SYNACK, reason_ttl=64)
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return HostReport(target=Target(ip=ip, hostname=name, family=family), portlists=lists)
