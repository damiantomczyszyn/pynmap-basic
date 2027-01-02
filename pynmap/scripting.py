'''
Wszystko, czego potrzebuje autor skryptu. Odpowiednik bibliotek z nselib.

Skrypt to zwykły plik Pythona. Ten pyta stację pogodową o wersję:

    """
    Wersja oprogramowania stacji pogodowej.
    """

    from pynmap.scripting import port_or_service

    CATEGORIES = ("discovery", "safe")

    portrule = port_or_service(5000)


    async def action(host, port, net):
        answer = await net.ask(b"WERSJA\\n")
        return {"version": answer.decode().strip()}

`portrule` mówi, na których portach go uruchomić, a `action` robi resztę. Wynikiem
może być tekst, słownik albo lista (wtedy ładnie wyglądają i w tabeli, i w XML-u)
albo None, gdy nie ma nic do powiedzenia. Gdy w tabeli ma być co innego niż w XML-u,
wynikiem jest para (dane, tekst). Skrypt z `hostrule` zamiast `portrule` uruchamia się
raz na hosta.

Gdy usługa milczy, zrywa połączenie albo mówi czymś innym, skrypt po prostu się
kończy, bez wyniku. Nie trzeba tego obsługiwać.
'''

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, replace

from .links import Connection, NoAnswer, Silence
from .services import ServiceInfo, cpe_escape, field_text, printable
from .timing import seconds
from .webclient import MAX_REDIRECTS, Response, Website

__all__ = [
    "Connection", "Host", "Net", "NoAnswer", "Port", "Response", "ask_udp", "http", "pick",
    "port_or_service", "tls",
]


@dataclass(frozen=True)
class Port:
    """Port, który dostaje skrypt."""

    number: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"          # np. "http"; pewna po -sV, inaczej z numeru portu
    product: str | None = None        # np. "nginx", tylko po -sV
    version: str | None = None
    tls: bool = False                 # -sV rozmawiało z usługą wewnątrz TLS
    identified: bool = False          # czy usługa przedstawiła się w -sV


@dataclass(frozen=True)
class Host:
    ip: str
    name: str | None = None           # nazwa z wiersza poleceń albo z DNS
    mac: str | None = None
    ports: tuple[Port, ...] = ()      # otwarte i być może otwarte

    def port(self, number: int, protocol: str = "tcp") -> Port | None:
        """Otwarty port o tym numerze albo None."""
        return next((port for port in self.ports
                     if (port.number, port.protocol) == (number, protocol)), None)


# ---------------------------------------------------------------------------
# Reguły: na których portach uruchomić skrypt (nselib/shortport.lua)
# ---------------------------------------------------------------------------

Rule = Callable[[Host, Port], bool]


def port_or_service(
    ports: int | Iterable[int] = (), services: str | Iterable[str] = (), protocol: str = "tcp"
) -> Rule:
    """
    Port o jednym z tych numerów albo usługa o jednej z tych nazw.

    Numer to tylko przypuszczenie, więc jeśli -sV rozpoznało usługę, liczy się nazwa.
    """
    numbers = {ports} if isinstance(ports, int) else set(ports)
    names = {services} if isinstance(services, str) else set(services)

    def rule(_host: Host, port: Port) -> bool:
        if port.protocol != protocol:
            return False
        if port.identified and names:
            return port.service in names
        return port.number in numbers or port.service in names

    return rule


HTTP_SERVICES = {
    "http", "https", "http-alt", "https-alt", "http-proxy", "http-mgmt", "ipp", "webdav",
    "caldav", "carddav", "home-assistant", "node-red", "homebridge", "esphome-dashboard",
}
HTTP_PORTS = {
    80, 81, 443, 591, 631, 1880, 3000, 5000, 5001, 5800, 6052, 7080, 8000, 8006, 8008, 8080, 8081,
    8088, 8096, 8123, 8180, 8443, 8581, 8888, 9000, 9090, 9443, 10000, 32400,
}
TLS_SERVICES = {"https", "https-alt", "ftps", "imaps", "ircs", "ircs-u", "ldapssl", "mqtts",
                "pop3s", "sip-tls", "smtps", "telnets"}
TLS_PORTS = {
    443, 465, 563, 636, 853, 990, 992, 993, 994, 995, 2376, 3269, 4443, 5001, 5061, 5671, 5986,
    6380, 6443, 6697, 7443, 8006, 8007, 8443, 8834, 8883, 9443, 10443,
}

http: Rule = port_or_service(HTTP_PORTS, HTTP_SERVICES)


def tls(_host: Host, port: Port) -> bool:
    """Port, na którym rozmowa zaczyna się od TLS."""
    if port.protocol != "tcp":
        return False
    if port.identified:
        return port.tls or port.service in TLS_SERVICES
    return port.number in TLS_PORTS or port.service in TLS_SERVICES


# ---------------------------------------------------------------------------
# Sieć
# ---------------------------------------------------------------------------

_UDP_WAITS_S = (1.0, 2.0, 4.0)


async def ask_udp(connection: Connection, question: bytes | str,
                  fits: Callable[[bytes], bool] | None = None) -> bytes:
    """Odpowiedź na datagram, w ciszy powtarzany. `fits` odrzuca spóźnione odpowiedzi na inne pytania."""
    for connection.timeout_s in _UDP_WAITS_S:
        await connection.send(question)
        try:
            answer = await connection.receive()
            while fits and not fits(answer):
                answer = await connection.receive()
            return answer
        except Silence:
            continue
    raise Silence("cisza mimo powtórzeń")


def pick(data: object, *path: str) -> object:
    """
    Wartość z zagnieżdżonych słowników: pick(answer, "wifi", "ssid"). None, gdy po drodze
    czegoś brakuje albo jest inne, niż powinno, bo odpowiedź układa obcy serwer.
    """
    for name in path:
        data = data.get(name) if isinstance(data, dict) else None
    return data


def _described(cpe: str | None, **fields: object) -> ServiceInfo:
    """Opis usługi. Podał go obcy serwer, więc bez znaków sterujących i nie dłuższy niż w -sV."""
    known = {name: text for name, value in fields.items()
             if value and (text := field_text(name, printable(str(value))))}
    if cpe and "version" in known:
        cpe = field_text("cpe", f"{cpe}:{cpe_escape(known['version'])}")
    return ServiceInfo(**known, cpe=(cpe,) if cpe else ())


class Net:
    """Sieć i ustawienia widziane przez skrypt."""

    def __init__(
        self,
        script: str,
        host: Host,
        port: Port | None,
        open_connection: Callable[..., AbstractAsyncContextManager[Connection]],
        website: Callable[[int], Website],
        describe: Callable[[Callable[[ServiceInfo], ServiceInfo]], None],
        arguments: dict,
        verbose: int = 0,
    ):
        self.script, self.host, self.port, self.verbose = script, host, port, verbose
        self._open, self._website, self._arguments = open_connection, website, arguments
        self._describe = describe

    def arg(self, name: str, default=None):
        """
        Wartość z --script-args. Najpierw szuka `skrypt.nazwa`, potem samej `nazwa`.
        """
        return self._arguments.get(f"{self.script}.{name}", self._arguments.get(name, default))

    def seconds(self, name: str, default: float) -> float:
        """Argument, który jest czasem: 500ms, 30s, 5m albo sama liczba sekund."""
        return seconds(str(self.arg(name, default)))

    @asynccontextmanager
    async def connect(
        self, port: int | None = None, protocol: str | None = None,
        encrypted: bool | None = None, alpn: Sequence[str] = (),
    ) -> AsyncIterator[Connection]:
        """
        Połączenie z badanym portem (albo podanym), zamykane samo:

            async with net.connect() as conversation:
                await conversation.send("HELP\\r\\n")
                line = await conversation.read_line()

        `encrypted` włącza TLS; bez tego decyduje wynik -sV i numer portu. `alpn` to
        protokoły, z których serwer ma wybrać podczas nawiązywania szyfrowania.
        """
        known = self.port if port in (None, self.port and self.port.number) else None
        number = port or self.port.number
        protocol = protocol or (self.port.protocol if self.port else "tcp")
        if encrypted is None:
            encrypted = protocol == "tcp" and tls(self.host, known or Port(number, protocol))
        async with self._open(number, protocol, encrypted, alpn) as connection:
            yield connection

    async def ask(self, question: bytes | str = b"", port: int | None = None,
                  protocol: str | None = None, encrypted: bool | None = None) -> bytes:
        """
        Wysyła pytanie (puste = samo słuchanie) i zwraca pierwszą porcję odpowiedzi.

        Datagram UDP może po drodze zginąć, więc w ciszy powtarzamy go dwa razy.
        """
        async with self.connect(port, protocol, encrypted) as connection:
            if (protocol or (self.port and self.port.protocol)) == "udp":
                return await ask_udp(connection, question)
            if question:
                await connection.send(question)
            answer = await connection.receive()
            if not answer:
                raise NoAnswer("rozłączenie bez odpowiedzi")
            return answer

    async def http_get(self, path: str = "/", redirects: int = MAX_REDIRECTS,
                       port: int | None = None) -> Response:
        """
        Strona WWW z badanego portu. Druga prośba o tę samą nie idzie już do serwera,
        także gdy pyta inny skrypt.
        """
        return await self._website(port or self.port.number).get(path, redirects)

    async def http_request(self, method: str, path: str = "/", headers: dict[str, str] | None = None,
                           body: bytes = b"", port: int | None = None) -> Response:
        """Dowolne zapytanie HTTP, za każdym razem naprawdę wysłane."""
        return await self._website(port or self.port.number).request(method, path, headers, body)

    def identify(self, name: str | None = None, product: str | None = None, version: str | None = None,
                 extrainfo: str | None = None, cpe: str | None = None) -> None:
        """
        Mówi, co to za usługa, jeśli skrypt wie o niej więcej niż -sV. Trafia to do kolumn
        SERVICE i VERSION oraz do -oX, -oG i -oJ:

            net.identify("redis", version="8.0.5", cpe="cpe:/a:redis:redis")

        Puste pola niczego nie zmieniają, a `cpe` podaje się bez wersji.
        """
        told = _described(cpe, name=name, product=product, version=version, extrainfo=extrainfo)
        if told.name or told.details:
            self._describe(lambda known: known.updated(told))

    def identify_app(self, product: str | None, version: str | None = None, extrainfo: str | None = None,
                     cpe: str | None = None) -> None:
        """
        Mówi, jaki program stoi za stroną WWW: net.identify_app("Zigbee2MQTT", "2.15.0").

        Jeśli -sV rozpoznało tam inny program, zostają oba: `nginx 1.24.0 (Zigbee2MQTT 2.15.0)`.
        """
        app = _described(cpe, name="http", product=product, version=version, extrainfo=extrainfo)
        if app.product:
            self._describe(lambda known: known.with_app(replace(app, tls=self.https())))

    def https(self, port: int | None = None) -> bool:
        """Czy strona na tym porcie jest szyfrowana. Wiadomo to po pierwszym zapytaniu."""
        return bool(self._website(port or self.port.number).tls)
