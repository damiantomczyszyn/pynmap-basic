"""
Wykrywanie systemu (-O) — odpowiednik osscan2.cc.

Jedna próba to szesnaście sond do hosta, w dwóch turach:

    S1 ─100 ms─ S2 ─ S3 ─ S4 ─ S5 ─ S6         z tych odpowiedzi liczymy, jak szybko
                                               rosną liczniki, stąd równe odstępy
    IE1 ─25 ms─ IE2 ─ U1 ─ ECN ─ T2 ─ ... ─ T7

Sonda bez odpowiedzi idzie ponownie, najwyżej trzy razy. Druga tura czeka na koniec
pierwszej, bo inaczej jej pakiety mieszałyby się do tych samych liczników.

Z odpowiedzi powstaje odcisk (os_fingerprint.py), który szukamy w bazie (os_db.py). Gdy
nic nie pasuje idealnie, po sekundzie pytamy od nowa: razem pięć razy, a gdy warunki są
złe, na przykład host nie ma otwartego portu, tylko dwa.
"""

from __future__ import annotations

import os
import time
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass

from .constants import PortState, Protocol
from .engine import NO_ROUTE, HostReport, ScanOptions, StageClock, clock, pick_source_port
from .os_db import OsDatabase
from .os_fingerprint import SEQUENCE_PROBES, Exchange
from .os_probes import ICMP_REPLIES, SOURCE_PORTS, OsPorts, ProbeSet
from .os_report import Attempt, OsReport
from .progress import CHECK_EVERY_S
from .tcpip import IPPROTO_TCP, get_source_address
from .timing import TimeoutInfo
from .trace import RECEIVED, SENT
from .wire import crosses_no_router, open_wire, path_problem

SEQUENCE_GAP_S = 0.1
PROBE_GAP_S = 0.025
MAX_RESENDS = 3

MAX_TRIES = 5
TRIES_IF_NOT_IDEAL = 2
PAUSE_S = 1.0                            # przed kolejną próbą...
LONG_PAUSE_S = 2.5                       # ...a przed czwartą taka
MOST_TRIES = 50                          # tyle najwięcej przyjmuje --max-os-tries

# Tyle hostów pytamy jednocześnie. Przy większej liczbie trudno utrzymać równe odstępy.
HOSTS_AT_ONCE = 40

# Od tego momentu warunki nie są idealne
MAX_IDEAL_DELAY_S = 0.5
MAX_IDEAL_DISTANCE = 5
MAX_IDEAL_STRETCH = 1.4

OUT_OF_TIME = "--host-timeout przerwał wykrywanie systemu"


@dataclass
class OsOptions:
    """Opcje samego wykrywania systemu; reszta jest w ScanOptions."""

    database: OsDatabase
    max_tries: int = MAX_TRIES
    guess: bool = False                  # --osscan-guess
    only_promising: bool = False         # --osscan-limit


def os_scan(reports: list[HostReport], opts: ScanOptions, options: OsOptions) -> None:
    """Dopisuje do raportów, co to za systemy (HostReport.os)."""
    hosts = [host for report in reports if (host := _prepare(report, opts, options))]
    if not hosts:
        return
    first_port = pick_source_port()
    wire = open_wire([host.report.target for host in hosts], (IPPROTO_TCP,),
                     (first_port, first_port + SOURCE_PORTS * options.max_tries - 1), ICMP_REPLIES)
    try:
        _Scanner(wire, opts, options, first_port).run(hosts)
    finally:
        wire.close()


# ---------------------------------------------------------------------------
# Kogo i o co pytać
# ---------------------------------------------------------------------------


def _prepare(report: HostReport, opts: ScanOptions, options: OsOptions) -> _Host | None:
    target, ports = report.target, choose_ports(report)
    if options.only_promising and (ports.open_tcp is None or not ports.closed_tcp_is_known):
        return None
    own_address = get_source_address(target.ip)
    problem = path_problem(target)
    problem = NO_ROUTE if own_address is None else problem and f"-O {problem}"
    if problem:
        if problem not in report.notes:
            report.notes.append(problem)
        return None
    hops = 0 if own_address == target.ip or target.ip.startswith("127.") \
        else 1 if crosses_no_router(target) else None
    if report.rtt is None:
        report.rtt = TimeoutInfo.from_template(opts.timing, opts.effective_scan_delay_s())
    return _Host(report, opts.source_ip or own_address,
                 OsReport(ports, hops, guess=options.guess))


def choose_ports(report: HostReport) -> OsPorts:
    """
    Po jednym porcie każdego rodzaju, o najniższym numerze.

    Zamknięty można zgadnąć: na losowym wysokim porcie mało kto słucha. Najpierw
    próbujemy jednak takiego, o którym wiadomo, że zapora przepuszcza do niego pakiety.
    """
    def lowest(protocol: Protocol, state: PortState) -> int | None:
        numbers = [result.port for result in report.results
                   if (result.protocol, result.state) == (protocol, state)]
        return min(numbers, key=lambda port: (port == 0, port), default=None)

    # Port, który od razu się rozłącza, pilnuje zwykle ktoś inny niż sam system
    genuine = [result.port for result in report.results
               if (result.protocol, result.state) == (Protocol.TCP, PortState.OPEN)
               and not (result.service and result.service.name == "tcpwrapped")]
    closed = lowest(Protocol.TCP, PortState.CLOSED)
    return OsPorts(
        open_tcp=min(genuine, default=lowest(Protocol.TCP, PortState.OPEN)),
        closed_tcp=closed if closed is not None
        else lowest(Protocol.TCP, PortState.UNFILTERED) or _unused_port(),
        closed_udp=lowest(Protocol.UDP, PortState.CLOSED) or _unused_port(),
        closed_tcp_is_known=closed is not None,
    )


def _unused_port() -> int:
    return 30_000 + int.from_bytes(os.urandom(2), "big") % 14_781


# ---------------------------------------------------------------------------
# Jeden host
# ---------------------------------------------------------------------------


class _Host:
    """Jeden host w trakcie próby: co wysłać, kiedy i na co jeszcze czekamy."""

    def __init__(self, report: HostReport, source: str, result: OsReport):
        self.report, self.source, self.result = report, source, result
        self.give_up_at = float("inf")
        self.wake_at = 0.0
        self.finished = False

    def begin(self, probes: ProbeSet, now: float, tries: int, delay_s: float,
              left_s: float | None) -> None:
        """Nowa próba z nowym kompletem sond."""
        ports = self.result.ports
        self.probes = probes
        self.exchange = Exchange(uncertain=frozenset() if ports.closed_tcp_is_known
                                 else frozenset(("T5", "T6", "T7")))
        self.finished = False
        self.give_up_at = float("inf") if left_s is None else now + left_s
        self._tries = tries
        self._delay_s = delay_s
        self._tried: dict[str, int] = {}
        self._waiting: dict[str, float] = {}         # sonda -> kiedy uznamy ją za zgubioną
        # Bez otwartego portu pierwszej tury nie ma
        first = [name for name in probes.packets if name in SEQUENCE_PROBES]
        others = [name for name in probes.packets if name not in SEQUENCE_PROBES]
        self._turns = [(others, PROBE_GAP_S), *([(first, SEQUENCE_GAP_S)] if first else [])]
        self._queue: deque[str] = deque()
        self._gap_s, self._last_sent = 0.0, float("-inf")
        self.wake_at = now

    @property
    def is_out_of_time(self) -> bool:
        return clock() >= self.give_up_at

    def next_probe(self, now: float) -> str | None:
        """Sonda do wysłania w tej chwili. Przy okazji odlicza te, które przepadły."""
        for name in [name for name, deadline in self._waiting.items() if deadline <= now]:
            del self._waiting[name]
            if self._tried[name] < self._tries:
                self._queue.append(name)
        if not self._queue and not self._waiting:
            self._begin_turn()
        probe = None
        if self._queue and self._last_sent + self._gap_s <= now:
            probe = self._queue.popleft()
            self._tried[probe] = self._tried.get(probe, 0) + 1
            self._waiting[probe] = now + self.report.rtt.timeout_s
            self._last_sent = now
        next_send = [self._last_sent + self._gap_s] if self._queue else []
        self.wake_at = min((self.give_up_at, *self._waiting.values(), *next_send))
        self.finished = self.finished or now >= self.give_up_at
        return probe

    def _begin_turn(self) -> None:
        self.finished = not self._turns
        if self._turns:
            names, gap_s = self._turns.pop()
            self._queue.extend(names)
            self._gap_s = max(gap_s, self._delay_s)

    def sent(self, name: str, now: float) -> None:
        self.exchange.sent[name], self.exchange.sent_at[name] = self.probes.packets[name], now
        self.report.probes_sent += 1

    def note(self, packet: bytes, now: float) -> bool:
        """Zapisuje odpowiedź; False, gdy to nie jest odpowiedź na naszą sondę."""
        name = self.probes.recognise(packet)
        if name not in self.exchange.sent:
            return False
        if name not in self.exchange.replies:        # pierwsza odpowiedź wygrywa
            self.exchange.replies[name] = packet
            self.report.replies_received += 1
            if self._tried[name] == 1:               # inaczej nie wiadomo, na którą to odpowiedź
                self.report.rtt.adjust(round((now - self.exchange.sent_at[name]) * 1e6))
            self._waiting.pop(name, None)
            if name in self._queue:
                self._queue.remove(name)
            self.wake_at = now                       # może to była ostatnia w tej turze
        return True

    def completion(self) -> float:
        return 1.0 if self.finished else len(self._tried) / (len(self.probes.packets) + 1)


# ---------------------------------------------------------------------------
# Wszystkie hosty
# ---------------------------------------------------------------------------


class _Scanner:
    """Prowadzi próby na wielu hostach naraz, a liczy dopiero, gdy wszystkie się skończą."""

    def __init__(self, wire, opts: ScanOptions, options: OsOptions, first_port: int):
        self._wire, self._opts, self._options = wire, opts, options
        self._first_port = first_port
        self._clock = StageClock(opts)
        self._tries = 1 + min(MAX_RESENDS, opts.effective_max_retries())
        self._delay_s = opts.effective_scan_delay_s()

    def run(self, hosts: list[_Host]) -> None:
        # Szukanie w bazie nmapa trwa do 0,1 s na host. W trakcie próby rozjechałyby się od
        # tego odstępy między sondami do pozostałych, więc szukamy w przerwach.
        for number in range(self._options.max_tries):
            pause_until = clock() + (LONG_PAUSE_S if number == 3 else PAUSE_S if number else 0)
            hosts = [host for host in hosts if self._needs_another(host, number)]
            if not hosts:
                return
            self._sleep(pause_until)
            self._try(hosts, number)
            hosts = [host for host in hosts if self._judge(host)]

    def _needs_another(self, host: _Host, tries: int) -> bool:
        result = host.result
        return not tries or not result.perfect and (
            tries < TRIES_IF_NOT_IDEAL or not result.problems)

    def _sleep(self, until: float) -> None:
        while (left := until - clock()) > 0:
            time.sleep(min(left, CHECK_EVERY_S))

    # -- jedna próba --------------------------------------------------------------

    def _try(self, hosts: list[_Host], number: int) -> None:
        first_port = self._first_port + number * SOURCE_PORTS
        waiting = deque(hosts)
        active: dict[str, _Host] = {}                # adres -> host
        while True:
            now = clock()
            while waiting and len(active) < HOSTS_AT_ONCE:
                host = waiting.popleft()
                probes = ProbeSet(host.source, host.report.target.ip, host.result.ports,
                                  first_port, self._opts.ttl or 64)
                host.begin(probes, now, self._tries, self._delay_s,
                           self._clock.left(host.report))
                active[host.report.target.ip] = host
            for ip, host in list(active.items()):
                if host.wake_at <= now:
                    self._send(host)
                    if host.finished:
                        del active[ip]
            if not active and not waiting:
                return
            wake_at = min((host.wake_at for host in active.values()), default=now)
            self._receive(active, min(wake_at - clock(), CHECK_EVERY_S))
            if self._opts.on_progress:       # liczymy, jakby miały być potrzebne wszystkie próby
                self._opts.on_progress(lambda: (
                    number + sum(host.completion() for host in hosts) / len(hosts)
                ) / self._options.max_tries)

    def _send(self, host: _Host) -> None:
        name = host.next_probe(clock())  # nie wspólny czas, bo tu liczą się równe odstępy
        if name is None:
            return
        packet = host.probes.packets[name]
        host.sent(name, clock())
        try:
            self._wire.send(packet, host.report.target.ip)
        except OSError:
            return                       # pełny bufor albo reguła firewalla: jak zgubiony pakiet
        if self._opts.trace:
            self._opts.trace.packet(SENT, packet)

    def _receive(self, active: dict[str, _Host], timeout_s: float) -> None:
        for packet in self._wire.receive(max(0.0, timeout_s)):
            host = active.get(".".join(map(str, packet[12:16])))
            if host and host.note(packet, clock()) and self._opts.trace:
                self._opts.trace.packet(RECEIVED, packet)

    # -- po próbie ------------------------------------------------------------------

    def _judge(self, host: _Host) -> bool:
        """Dopisuje próbę do wyniku; False, gdy zabrakło czasu i nie ma czego liczyć."""
        if host.is_out_of_time:
            if OUT_OF_TIME not in host.report.notes:
                host.report.notes.append(OUT_OF_TIME)
            return False
        exchange, result = host.exchange, host.result
        fingerprint = exchange.fingerprint()
        started = min(exchange.sent_at.values())
        result.attempts.append(Attempt(
            fingerprint, self._options.database.match(fingerprint), exchange.counters(),
            exchange.distance(), time.time() - (clock() - started),
        ))
        result.problems = tuple(self._problems(host))
        host.report.os = result
        return True

    def _problems(self, host: _Host) -> Iterable[str]:
        """Dlaczego odcisk może się nie zgadzać z bazą, choć system w niej jest. Jak w nmapie."""
        result, attempt = host.result, host.result.attempts[-1]
        if self._delay_s > MAX_IDEAL_DELAY_S:
            yield f"Scan delay ({self._delay_s * 1000:.0f}) is greater than 500"
        timing = self._opts.timing
        if timing.level > 4:
            yield f"Timing level {timing.level} ({timing.name.capitalize()}) used"
        if result.ports.open_tcp is None:
            yield "Missing an open TCP port so results incomplete"
        if not result.ports.closed_tcp_is_known:
            yield "Missing a closed TCP port so results incomplete"
        distance = result.hops if result.hops is not None else attempt.distance
        if distance is not None and distance > MAX_IDEAL_DISTANCE:
            yield f"Host distance ({distance} network hops) is greater than five"
        times = attempt.counters.times
        stretch = (times[-1] - times[0]) / (SEQUENCE_GAP_S * 5) if times else 0.0
        if stretch > MAX_IDEAL_STRETCH:
            yield f"maxTimingRatio ({stretch:e}) is greater than {MAX_IDEAL_STRETCH}"
        if attempt.fingerprint["U1"]["R"] == "N":
            yield "Didn't receive UDP response. Please try again with -sSU"
