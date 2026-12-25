"""
Wykrywanie usług i ich wersji (-sV) — odpowiednik service_scan.cc.

Numer portu mówi tylko, co zwykle na nim działa. Tu pytamy samą usługę:

  1. łączymy się i nic nie wysyłamy. SSH, FTP czy SMTP przedstawiają się same
     (sonda NULL). Kto od razu się rozłącza, ten jest "tcpwrapped": ktoś słucha,
     ale z nami nie rozmawia,
  2. wysyłamy sondy przypisane do tego portu, np. zapytanie HTTP na 80,
  3. potem resztę, od najczęściej skutecznych do --version-intensity.

W UDP nikt nie mówi pierwszy, ale odpowiedź zebrał już zwykle sam skan -sU, więc
zaczynamy od niej.

Po każdej porcji danych sprawdzamy wzorce z bazy (service_probes.py). Dokładne
dopasowanie kończy pracę. Ogólne ("to jakieś HTTP") zawęża dalsze pytania. Jeśli
odpowiedziało TLS, zaczynamy od nowa wewnątrz szyfrowanego połączenia i stamtąd
bierze się `ssl/http`.

Rozmowa z jednym portem to jedna korutyna (_Interview), a naraz trwa ich
kilkadziesiąt. nmap ma w tym miejscu własną bibliotekę zdarzeń, nsock.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import ssl
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, replace

from .constants import PortState, Protocol, Reason
from .engine import HostReport, ScanOptions
from .ports import PortResult
from .progress import CHECK_EVERY_S
from .service_probes import Finding, ProbeDB, ServiceProbe
from .services import ServiceInfo
from .targets import Target
from .udp_payloads import payloads_for

CONNECT_TIMEOUT_S = 5.0
TLS_TIMEOUT_S = 8.0          # razem z uzgadnianiem szyfrowania

# Po tylu bajtach bez dopasowania nie ma co czekać na więcej. Bez granicy
# chargen (port 19) nadawałby aż do timeoutu.
MAX_REPLY = 4096

# Host zniknął w trakcie: dalsze sondy nic nie dadzą
_UNREACHABLE = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN}


@dataclass
class VersionOptions:
    """Opcje samego wykrywania wersji; reszta jest w ScanOptions."""

    probes: ProbeDB
    intensity: int = 7
    all_ports: bool = False                          # pytaj też drukarki (--allports)
    trace: Callable[[str], None] | None = None       # --version-trace


class ServiceScanner:
    """Rozpoznaje usługi na otwartych portach i dopisuje je do raportów."""

    def __init__(self, opts: ScanOptions, version: VersionOptions):
        self.opts = opts
        self.version = version
        parallel = {3: 20, 4: 30, 5: 40}.get(opts.timing.level, 1)
        self.parallelism = max(
            opts.min_parallelism, min(parallel, opts.max_parallelism or parallel), 1
        )
        self._tls: ssl.SSLContext | None = None
        # kiedy zaczęliśmy rozpoznawać usługi danego hosta: id(raportu) -> chwila
        self._started: dict[int, float] = {}

    def scan(self, reports: list[HostReport]) -> None:
        asyncio.run(self._scan(reports))

    @property
    def tls(self) -> ssl.SSLContext:
        """
        TLS bez sprawdzania czegokolwiek: chcemy porozmawiać z każdym, także ze
        starą kamerą, która zna tylko TLS 1.0 i ma certyfikat sprzed dekady.
        """
        if self._tls is None:
            self._tls = context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            context.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
            with contextlib.suppress(ssl.SSLError):         # LibreSSL nie zna SECLEVEL
                context.set_ciphers("ALL:@SECLEVEL=0")
        return self._tls

    async def _scan(self, reports: list[HostReport]) -> None:
        turn = asyncio.Semaphore(self.parallelism)
        # najpierw porty na pewno otwarte, potem open|filtered
        tasks = [
            asyncio.ensure_future(self._identify(turn, report, result))
            for state in (PortState.OPEN, PortState.OPEN_FILTERED)
            for report in reports for result in report.results if result.state is state
        ]
        watcher = asyncio.ensure_future(self._report_progress(tasks))
        try:
            await asyncio.gather(*tasks)
        finally:
            watcher.cancel()

    async def _report_progress(self, tasks: list[asyncio.Future]) -> None:
        while self.opts.on_progress:
            await asyncio.sleep(CHECK_EVERY_S)
            self.opts.on_progress(lambda: sum(task.done() for task in tasks) / len(tasks))

    async def _identify(
        self, turn: asyncio.Semaphore, report: HostReport, result: PortResult
    ) -> None:
        excluded = self.version.probes.is_excluded(result.port, result.protocol)
        if excluded and not self.version.all_ports:
            result.service = ServiceInfo(product="Excluded from version scan", confidence=3)
            return
        async with turn:
            now = asyncio.get_running_loop().time()
            used = report.elapsed_s + now - self._started.setdefault(id(report), now)
            # --host-timeout obejmuje wszystko, co robimy z hostem
            limit = self.opts.effective_host_timeout_s()
            left = max(0.0, limit - used) if limit > 0 else None
            try:
                result.service = await asyncio.wait_for(
                    _Interview(self, report.target, result).run(), left
                )
            except asyncio.TimeoutError:
                note = "--host-timeout przerwał rozpoznawanie usług"
                if note not in report.notes:
                    report.notes.append(note)


class _Closed(Exception):
    """Druga strona się rozłączyła."""


class _Interview:
    """Rozmowa z jednym portem — odpowiednik ServiceNFO."""

    def __init__(self, scanner: ServiceScanner, target: Target, result: PortResult):
        self.scanner = scanner
        self.target = target
        self.result = result
        self.tls = False
        self.soft: Finding | None = None
        # Dopóki port nie powie ani słowa i sam się rozłącza
        self.wrapped = result.protocol is Protocol.TCP
        self.unknown_reply: tuple[str, bytes] | None = None

    async def run(self) -> ServiceInfo:
        found = self._recall() or await self._ask_all()
        if found and found.name == "ssl" and self.result.protocol is Protocol.TCP:
            self.tls, self.soft, self.unknown_reply = True, None, None
            found = await self._ask_all()
        if found:
            info = found
        elif self.wrapped:
            return ServiceInfo("tcpwrapped", confidence=8)
        elif self.soft:
            # bez produktu warto pokazać, co usługa powiedziała
            unknown = None if self.soft.info.details else self.unknown_reply
            info = replace(self.soft.info, unknown_reply=unknown)
        else:
            info = ServiceInfo(confidence=3, unknown_reply=self.unknown_reply)
        if info.name and info.name.startswith("ssl/"):
            return replace(info, name=info.name[4:], tls=True)
        return replace(info, tls=self.tls)

    def _recall(self) -> ServiceInfo | None:
        """
        Skan UDP dostał już odpowiedź, więc najpierw próbujemy rozpoznać ją.

        Oszczędza pytań, a niektóre usługi (OpenVPN) drugi raz nie odpiszą.
        """
        if not self.result.reply:
            return None
        probes = [probe for probe in self.scanner.version.probes.probes
                  if probe.protocol is Protocol.UDP and probe.expects(self.result.port, tls=False)]
        # Najpierw wzorce do dokładnie tych pytań, które zadał skan
        asked = payloads_for(self.result.port)
        for probe in sorted(probes, key=lambda probe: probe.payload not in asked):
            finding = probe.recognise(self.result.reply)
            if finding:
                self._trace_finding("odpowiedź ze skanu", self.result.reply, finding)
                if not finding.soft:
                    return finding.info
                self._note_general(finding)
        if self.soft is None:
            self.unknown_reply = "skan UDP", self.result.reply
        return None

    def _probes(self) -> Iterator[ServiceProbe]:
        """Kolejne pytania. Po ogólnym dopasowaniu już tylko te, które mogą je uściślić."""
        port, protocol = self.result.port, self.result.protocol
        version = self.scanner.version
        # -sU zadało te pytania dwa razy i nikt nie odpowiedział
        in_vain: tuple[bytes, ...] = ()
        if protocol is Protocol.UDP and self.result.state is PortState.OPEN_FILTERED:
            in_vain = payloads_for(port)
        if protocol is Protocol.TCP and version.probes.null:
            yield version.probes.null
        for expected in (True, False):
            for probe in version.probes.probes:
                if probe.protocol is not protocol or probe.expects(port, self.tls) != expected:
                    continue
                if probe.payload in in_vain:
                    continue
                if self.soft:
                    useful = version.intensity >= 9 or probe.can_detect(self.soft.info.name)
                else:
                    useful = expected or probe.rarity <= version.intensity
                if useful:
                    yield probe

    async def _ask_all(self) -> ServiceInfo | None:
        """Zadaje pytania aż do dokładnego dopasowania. None = nikt nie rozpoznał."""
        link: _Link | None = None
        data = b""
        try:
            for probe in self._probes():
                if link is None:
                    data = b""
                    link = await self._connect()
                    if link is None:
                        return None
                asked_at = asyncio.get_running_loop().time()
                self._trace(f"wysyłam {probe.name}")
                try:
                    await link.send(probe.payload)
                    found, data = await self._listen(link, probe, data)
                    closed = False
                except _Closed as exc:
                    found, data, closed = None, exc.args[0], True
                if found:
                    return found
                if data and self.unknown_reply is None:
                    self.unknown_reply = probe.name, data
                if closed and probe.is_null and self.wrapped:
                    waited = asyncio.get_running_loop().time() - asked_at
                    if waited < probe.wrapped_s:
                        return None
                # Po sondzie NULL usługa wciąż czeka na nasze pierwsze słowo,
                # więc następne pytanie idzie tym samym połączeniem
                if closed or not probe.is_null:
                    link.close()
                    link = None
        except OSError as exc:                # host przestał być osiągalny
            self._trace(f"przerywam: {exc.strerror or exc}")
            self.wrapped = False
        finally:
            if link is not None:
                link.close()
        return None

    async def _listen(
        self, link: _Link, probe: ServiceProbe, data: bytes
    ) -> tuple[ServiceInfo | None, bytes]:
        """
        Czyta odpowiedź i po każdej porcji sprawdza wzorce.

        `data` to baner, który przyszedł jeszcze po sondzie NULL. Zwraca dokładne
        dopasowanie (albo None) i wszystko, co usługa powiedziała.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + probe.wait_s
        while True:
            try:
                chunk = await asyncio.wait_for(link.receive(), max(0.0, deadline - loop.time()))
            except asyncio.TimeoutError:
                self.wrapped = False
                break
            except (ConnectionError, ssl.SSLError):
                raise _Closed(data) from None
            except OSError as exc:
                if exc.errno in _UNREACHABLE:
                    raise
                raise _Closed(data) from None
            if chunk is None:
                raise _Closed(data)
            self.wrapped = False
            self._port_is_open()
            data += chunk
            finding = probe.recognise(data)
            if finding:
                self._trace_finding(probe.name, data, finding)
                if not finding.soft:
                    return self._merge(finding.info), data
                self._note_general(finding)
            if len(data) >= MAX_REPLY:
                break
        return None, data

    def _note_general(self, finding: Finding) -> None:
        """Zostaje pierwsza rozpoznana nazwa, ale im więcej o niej wiadomo, tym lepiej."""
        if self.soft is None or (
            finding.info.name == self.soft.info.name and finding.better_than(self.soft)
        ):
            self.soft = finding

    def _merge(self, info: ServiceInfo) -> ServiceInfo:
        """Dokładne dopasowanie uzupełnia to, co wiadomo z ogólnego."""
        if self.soft is None:
            return info
        known = {
            name: value for name in ("product", "version", "extrainfo", "hostname",
                                     "ostype", "devicetype", "cpe")
            if (value := getattr(info, name))
        }
        return replace(self.soft.info, name=info.name, **known)

    def _port_is_open(self) -> None:
        """Skoro ktoś odpowiada, `open|filtered` było po prostu otwarte."""
        result = self.result
        if result.state is PortState.OPEN:
            return
        result.state = PortState.OPEN
        udp = result.protocol is Protocol.UDP
        result.reason = Reason.UDPRESPONSE if udp else Reason.TCPRESPONSE
        result.reason_ttl = None
        if self.scanner.opts.on_open:
            self.scanner.opts.on_open(self.target.ip, result.port, result.protocol)

    async def _connect(self) -> _Link | None:
        """Nowe połączenie albo None, gdy port nas nie wpuszcza."""
        opening: Awaitable[_Link]
        if self.result.protocol is Protocol.UDP:
            opening = _UdpLink.open(self.target, self.result.port, self.scanner.opts)
        else:
            opening = _TcpLink.open(self.target, self.result.port, self.scanner.opts,
                                    self.scanner.tls if self.tls else None)
        try:
            link = await asyncio.wait_for(
                opening, TLS_TIMEOUT_S if self.tls else CONNECT_TIMEOUT_S
            )
        except (OSError, asyncio.TimeoutError, ValueError) as exc:     # ValueError: nazwa w TLS
            self._trace(f"nie da się połączyć: {exc or type(exc).__name__}")
            return None
        if self.result.protocol is Protocol.TCP:
            self._port_is_open()
        return link

    def _trace_finding(self, source: str, data: bytes, finding: Finding) -> None:
        info = finding.info
        self._trace(f"{source}: {len(data)} B, wiersz {finding.line} -> {info.name} "
                    f"{info.full_version()}{' (ogólnie)' if finding.soft else ''}")

    def _trace(self, text: str) -> None:
        if self.scanner.version.trace:
            tunnel = " (TLS)" if self.tls else ""
            self.scanner.version.trace(
                f"{self.target.ip} {self.result.port}/{self.result.protocol}{tunnel}: {text}"
            )


# ---------------------------------------------------------------------------
# Połączenia
# ---------------------------------------------------------------------------


class _Link:
    """Wspólny kształt połączeń TCP, TLS i UDP."""

    async def send(self, payload: bytes) -> None:
        raise NotImplementedError

    async def receive(self) -> bytes | None:
        """Następna porcja danych; None = druga strona zamknęła połączenie."""
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError


class _TcpLink(_Link):
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self._reader, self._writer = reader, writer

    @classmethod
    async def open(
        cls, target: Target, port: int, opts: ScanOptions, tls: ssl.SSLContext | None
    ) -> _TcpLink:
        # Serwer z wieloma stronami wybiera certyfikat po nazwie, o którą pytamy
        name = (target.hostname or target.ip.partition("%")[0]) if tls else None
        return cls(*await asyncio.open_connection(
            target.ip, port, family=target.family, ssl=tls, server_hostname=name,
            local_addr=(opts.source_ip, 0) if opts.source_ip else None,
        ))

    async def send(self, payload: bytes) -> None:
        if payload:
            self._writer.write(payload)

    async def receive(self) -> bytes | None:
        return await self._reader.read(MAX_REPLY) or None

    def close(self) -> None:
        self._writer.transport.abort()


class _UdpLink(_Link, asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self._transport: asyncio.DatagramTransport | None = None
        self._replies: asyncio.Queue[bytes | Exception] = asyncio.Queue()

    @classmethod
    async def open(cls, target: Target, port: int, opts: ScanOptions) -> _UdpLink:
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

    async def receive(self) -> bytes:
        reply = await self._replies.get()
        if isinstance(reply, Exception):
            raise reply
        return reply

    def close(self) -> None:
        self._transport.abort()


def service_scan(reports: list[HostReport], opts: ScanOptions, version: VersionOptions) -> None:
    """Wygodny wrapper: rozpoznaje usługi w gotowych raportach."""
    ServiceScanner(opts, version).scan(reports)
