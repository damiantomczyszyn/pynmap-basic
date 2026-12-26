"""
Śledzenie trasy — odpowiednik traceroute.cc.

Każdy router zmniejsza TTL pakietu o jeden, a gdy wyjdzie zero, wyrzuca pakiet
i odsyła "time exceeded". Pakiet z TTL=3 zdradza więc adres trzeciego routera
na drodze do celu.

Klasyczny traceroute liczy od 1 w górę. Tu, jak w nmapie, zaczynamy od
przypuszczalnej odległości celu i schodzimy w dół, bo hosty w jednej sieci mają
wspólny początek trasy:

          ┌─ r3 ─ A       A pyta o TTL 4 3 2 1     cała trasa
    r1 ─ r2     └ B       B            4 3         r3 znamy, więc i drogę do niego
          └─ r4 ─ C       C            4 3 2       r2 znamy

Przy 64 hostach za tymi samymi dziesięcioma routerami to ok. 140 pakietów
zamiast 700. Ważniejsze jest jednak to, że typowy router odpowiada w ten sposób
najwyżej raz na sekundę i odpytywany o każdy host z osobna głównie by milczał.
"""

from __future__ import annotations

import sys
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .constants import PortState, Protocol, Reason, ScanType, TcpFlags
from .discovery import PingKind, PingProbe, crosses_no_router
from .engine import NO_ROUTE, HostReport, ScanOptions, clock, raw_scan_available
from .ports import PortResult
from .progress import CHECK_EVERY_S
from .route_probes import (
    ANSWER_TIMEOUT_S,
    ECHO,
    Answer,
    Probe,
    Question,
    RawTransport,
    ThreadTransport,
    can_ping_without_privileges,
)
from .scan_raw import OFTEN_SPOOFED, RAW_SCANS
from .targets import Target, reverse_lookup
from .tcpip import get_source_address
from .udp_payloads import payloads_for

MAX_TTL = 30
MAX_RESENDS = 2                          # jak w nmapie, chyba że --max-retries każe mniej
FIRST_TTL = 10                           # od tego zaczynamy, gdy nic nie wiemy o odległości

# Tyle świeżych sond może być w drodze, na całą grupę hostów. nmap liczy każdą, dopóki
# nie minie jej sekunda, więc na trasie bez odpowiedzi stoi. Tu miejsce zwalnia się po
# czterech najdłuższych czasach odpowiedzi, a na samą odpowiedź czekamy dalej.
MAX_IN_FLIGHT = 10
MIN_PATIENCE_S = 0.1

# Większą pamięć routerów czyścimy przed następną grupą hostów
MAX_REMEMBERED_HOPS = 1000

# Klasyczny port traceroute: prawie na pewno nikt na nim nie słucha
_UNUSED_UDP_PORT = 33434


@dataclass
class Hop:
    ttl: int
    address: str | None = None           # None = nikt się nie odezwał
    rtt_ms: float | None = None
    name: str | None = None              # z odwrotnego DNS


@dataclass
class Route:
    question: Question | None            # None = cel jest w naszej sieci i nie pytaliśmy
    hops: list[Hop]
    stopped_by: Reason | None = None     # ostatni router odmówił i powiedział dlaczego


@dataclass
class TraceOptions:
    """Ustawienia oraz to, czego kolejne grupy hostów uczą się od poprzednich."""

    scans: tuple[ScanOptions, ...] = ()              # skany portów, które były przed nami
    resolve: bool = True                             # False = -n
    first_ttl: int = FIRST_TTL
    names: dict[str, str | None] = field(default_factory=dict)
    # (TTL, adres routera) -> trasy, które przez niego przechodzą
    through: dict[tuple[int, str], list[Trace]] = field(
        default_factory=lambda: defaultdict(list))


# ---------------------------------------------------------------------------
# Jeden host
# ---------------------------------------------------------------------------


class Trace:
    """Trasa do jednego hosta w trakcie ustalania."""

    def __init__(
        self, target: Target, source: str | None, questions: tuple[Question, ...],
        first_ttl: int = FIRST_TTL,
    ):
        self.target = target
        self.source = source
        self.questions = questions
        self.answered: Question | None = None        # pytanie, na które odpowiedział sam cel
        self.hops: dict[int, Hop] = {}               # tylko to, co sami ustaliliśmy
        self.last: int | None = None                 # z takim TTL odpowiedział cel (albo odmowa)
        self.stopped_by: Reason | None = None
        self.leader: Trace | None = None             # kto ustala bliższą część wspólnej trasy
        self.waiting: dict[int, Probe] = {}          # TTL -> próba, na którą czekamy
        self.again: deque[tuple[int, int]] = deque() # (TTL, która próba) do ponowienia
        self.queued = True                           # czy może mieć coś do wysłania
        self.sent = self.received = 0
        self.going_down = True
        self._ttl = min(max(first_ttl, 1), MAX_TTL)
        self._asked: set[int] = set()

    def next_probe(self) -> Probe | None:
        """Następna sonda; ponowienia mają pierwszeństwo."""
        if self.again:
            ttl, tryno = self.again.popleft()
        else:
            ttl, tryno = self._next_ttl(), 0
            if ttl is None:
                return None
            self._asked.add(ttl)
        probe = Probe(self.target, self.questions, ttl, number=self.sent, tryno=tryno,
                      source=self.source, owner=self)
        self.sent += 1
        self.waiting[ttl] = probe
        return probe

    def _next_ttl(self) -> int | None:
        """Najpierw w dół od przypuszczalnej odległości, potem w górę, aż do celu."""
        furthest = self.last - 1 if self.last else MAX_TTL
        if self.going_down:
            for ttl in range(min(self._ttl, furthest), 0, -1):
                if ttl not in self._asked:
                    return ttl
            self.going_down = False
        return next((ttl for ttl in range(1, furthest + 1) if ttl not in self._asked), None)

    @property
    def finished(self) -> bool:
        return not self.waiting and not self.again and self._next_ttl() is None

    def completion(self) -> float:
        return 1.0 if self.finished else len(self._asked) / (MAX_TTL + 1)

    def stop_at(self, answer: Answer, refused: bool) -> None:
        """Pakiety z większym TTL doszłyby najwyżej tutaj, więc o dalsze nie pytamy."""
        self.last = answer.probe.ttl
        self.stopped_by = answer.error if refused else None
        self.hops = {ttl: hop for ttl, hop in self.hops.items() if ttl <= self.last}
        self._forget(lambda ttl: ttl > self.last)
        if answer.ttl:
            # Odpowiedź mówi, ile skoków przeszła, więc wiadomo, gdzie szukać celu.
            # Router odmawia pakietom, które mają iść dalej, czyli o jeden skok za sobą.
            self._ttl = min(self._ttl, distance(answer.ttl) + refused)

    def follow(self, leader: Trace, ttl: int) -> None:
        """Bliżej niż `ttl` idziemy tą samą drogą co `leader` i on ją ustala."""
        self.leader = leader
        self.going_down = False
        self._asked.update(range(1, ttl))
        self._forget(lambda other: other < ttl)

    def responsible(self) -> Trace:
        """Kto w końcu odpowiada za początek naszej trasy; bywa, że my sami."""
        trace = self
        while trace.leader:
            trace = trace.leader
        return trace

    def settle(self, ttl: int) -> None:
        """O tym TTL już wszystko wiadomo."""
        self._forget(lambda other: other == ttl)

    def _forget(self, unwanted: Callable[[int], bool]) -> None:
        self.waiting = {ttl: probe for ttl, probe in self.waiting.items() if not unwanted(ttl)}
        self.again = deque(entry for entry in self.again if not unwanted(entry[0]))


def distance(ttl_left: int) -> int:
    """Ile skoków przeszedł pakiet: systemy zaczynają od TTL 32, 64, 128 albo 255."""
    return next(start for start in (32, 64, 128, 255) if ttl_left <= start) - ttl_left + 1


# ---------------------------------------------------------------------------
# Cała grupa
# ---------------------------------------------------------------------------


class Tracer:
    """Pyta o trasy wielu hostów naraz, po jednej sondzie na zmianę."""

    def __init__(
        self, transport: RawTransport | ThreadTransport, opts: ScanOptions, options: TraceOptions
    ):
        self._transport = transport
        self._on_progress = opts.on_progress
        self._options = options
        self._tries = 1 + min(MAX_RESENDS, opts.effective_max_retries())
        self._gap_s = max(opts.effective_scan_delay_s(),
                          1 / opts.max_rate if opts.max_rate else 0.0)
        self._next_send = float("-inf")
        self._outstanding: list[tuple[float, Probe]] = []      # w kolejności wysłania
        self._slowest_s = 0.0
        self._queue: deque[Trace] = deque()

    def run(self, traces: Iterable[Trace]) -> None:
        self._queue = deque(traces)
        everyone = list(self._queue)
        while True:
            now = clock()
            self._expire(now)
            self._send(now)
            if not self._queue and not self._outstanding:
                return
            for answer in self._transport.wait(self._wake_at(now) - now):
                self._note(answer)
            if self._on_progress:
                self._on_progress(
                    lambda: sum(trace.completion() for trace in everyone) / len(everyone))

    # -- wysyłanie ----------------------------------------------------------

    def _send(self, now: float) -> None:
        while self._queue and max(self._next_send, self._room_at(now)) <= now:
            trace = self._queue.popleft()
            probe = trace.next_probe()
            if probe is None:
                trace.queued = False
                continue
            self._queue.append(trace)
            self._transport.send(probe)
            self._outstanding.append((now, probe))
            self._next_send = max(self._next_send, now) + self._gap_s

    def _room_at(self, now: float) -> float:
        """Kiedy zwolni się miejsce na następną sondę; `now`, gdy już jest."""
        if len(self._outstanding) >= self._transport.max_waiting:
            return self._outstanding[0][0] + ANSWER_TIMEOUT_S
        patience = ANSWER_TIMEOUT_S
        if self._slowest_s:
            patience = min(patience, max(MIN_PATIENCE_S, 4 * self._slowest_s))
        fresh = [sent_at for sent_at, _probe in self._outstanding if sent_at + patience > now]
        return now if len(fresh) < MAX_IN_FLIGHT else fresh[-MAX_IN_FLIGHT] + patience

    def _wake_at(self, now: float) -> float:
        wake = now + (CHECK_EVERY_S if self._on_progress else ANSWER_TIMEOUT_S)
        if self._outstanding:
            wake = min(wake, self._outstanding[0][0] + ANSWER_TIMEOUT_S)
        if self._queue:
            wake = min(wake, max(self._next_send, self._room_at(now)))
        return wake

    def _expire(self, now: float) -> None:
        """Sondy, na które nikt nie odpowiedział w porę, wracają do kolejki."""
        still_waiting = []
        for sent_at, probe in self._outstanding:
            trace, ttl = probe.owner, probe.ttl
            if trace.waiting.get(ttl) is not probe:
                continue                         # odpowiedź już jest albo stała się zbędna
            if sent_at + ANSWER_TIMEOUT_S > now:
                still_waiting.append((sent_at, probe))
                continue
            del trace.waiting[ttl]
            if probe.tryno + 1 < self._tries:
                trace.again.append((ttl, probe.tryno + 1))
                if not trace.queued:
                    trace.queued = True
                    self._queue.append(trace)
        self._outstanding = still_waiting

    # -- odpowiedzi ---------------------------------------------------------

    def _note(self, answer: Answer) -> None:
        """Zapisuje odpowiedź, także spóźnioną: skok bez adresu jest gorszy niż późny."""
        ttl, trace = answer.probe.ttl, answer.probe.owner
        if answer.sender == trace.source:
            return                               # to nasze własne jądro, nie router
        trace.received += 1
        if ttl in trace.hops or trace.last and ttl > trace.last:
            return
        trace.settle(ttl)
        self._slowest_s = max(self._slowest_s, min(answer.rtt_ms / 1000, ANSWER_TIMEOUT_S))
        trace.hops[ttl] = Hop(ttl, answer.sender, answer.rtt_ms)
        if answer.sender == trace.target.ip:
            trace.answered = answer.question
            trace.stop_at(answer, refused=False)
        elif answer.error is not Reason.TIMEEXCEEDED:
            trace.stop_at(answer, refused=True)
        else:
            self._share(trace, ttl, answer.sender)

    def _share(self, trace: Trace, ttl: int, router: str) -> None:
        """Do routera, którego znamy z innej trasy, prowadzi ta sama droga."""
        others = self._options.through[ttl, router]
        others.append(trace)
        if len(others) > 1 and trace.going_down:
            leader = others[0].responsible()
            if leader is not trace:
                trace.follow(leader, ttl)


# ---------------------------------------------------------------------------
# Składanie tras
# ---------------------------------------------------------------------------


class _Map:
    """Łączy to, czego dowiedziały się poszczególne hosty."""

    def __init__(self, through: dict[tuple[int, str], list[Trace]]):
        self._through = through
        self._known: dict[tuple[int, str], dict[int, Hop]] = {}

    def route(self, trace: Trace) -> Route:
        hops = self._extended(trace)
        if trace.last:
            end = trace.last
        elif trace.finished:
            end = MAX_TTL                        # cel milczy
        else:
            end = max(hops, default=0)           # Ctrl+C: o dalsze nie zdążyliśmy zapytać
        if trace.stopped_by:
            # Odmówił pakietowi, który miał iść o skok dalej, a swoje miejsce już zdradził
            end = min(ttl for ttl, hop in hops.items() if hop.address == hops[end].address)
        return Route(trace.answered or trace.questions[0],
                     [hops.get(ttl) or Hop(ttl) for ttl in range(1, end + 1)], trace.stopped_by)

    def _extended(self, trace: Trace) -> dict[int, Hop]:
        """Skoki hosta uzupełnione o to, co wiadomo o drodze do nich."""
        hops = dict(trace.hops)
        for ttl in sorted(trace.hops):           # bliższy skok mówi o swojej okolicy pewniej
            for hop in self._way_to(ttl, trace.hops[ttl].address).values():
                hops.setdefault(hop.ttl, hop)
        return hops

    def _way_to(self, ttl: int, router: str) -> dict[int, Hop]:
        """
        Skoki przed tym routerem, znane któremukolwiek hostowi, który przez niego idzie.

        Rekurencja zawsze się kończy, bo pyta tylko o mniejsze TTL.
        """
        key = ttl, router
        if key not in self._known:
            way = self._known[key] = {}
            for trace in self._through.get(key, ()):
                for hop in sorted(trace.hops.values(), key=lambda hop: -hop.ttl):
                    if hop.ttl < ttl:
                        way.setdefault(hop.ttl, hop)
                        for nearer in self._way_to(hop.ttl, hop.address).values():
                            way.setdefault(nearer.ttl, nearer)
        return self._known[key]


# ---------------------------------------------------------------------------
# Czym pytać
# ---------------------------------------------------------------------------


def _usefulness(result: PortResult) -> int:
    """
    Jak dobrze port nadaje się do śledzenia trasy; skala z nmapa (pingprobe_score).

    Najlepszy jest zamknięty port TCP: RST kończy sprawę, a otwarty zostaje z na wpół
    nawiązanym połączeniem. Zero dostają porty, od których nic nie przyszło.
    """
    if result.protocol is Protocol.UDP:
        if result.state not in (PortState.OPEN, PortState.CLOSED):
            return 0
        payloads = len(payloads_for(result.port))    # przy kilku nie wiadomo, która zadziałała
        return 20 if payloads == 1 else 20 - payloads
    if result.reason in (Reason.RESETPEER, Reason.CONREFUSED):
        return 50 if result.port in OFTEN_SPOOFED else 60
    return 30 if result.state is PortState.OPEN else 0


def choose_questions(
    report: HostReport, scans: tuple[ScanOptions, ...], raw: bool
) -> tuple[tuple[Question, ...], int | None]:
    """
    Pakiet, na który cel już raz odpowiedział, i TTL tamtej odpowiedzi, jeśli jest znany.

    Trasę do milczącego celu też da się prześledzić, tylko nie wiadomo wtedy, gdzie się
    kończy.
    """
    tcp_scan = next((scan for scan in scans if scan.scan_type.protocol is Protocol.TCP), None)
    flags = TcpFlags.SYN
    if tcp_scan and tcp_scan.scan_type is not ScanType.CONNECT:
        flags = RAW_SCANS[tcp_scan.scan_type].flags if tcp_scan.tcp_flags is None \
            else TcpFlags(tcp_scan.tcp_flags)

    found: list[tuple[Question, int | None]] = []
    port = max(report.results, key=lambda result: (_usefulness(result), -result.port),
               default=None)
    if port and _usefulness(port):
        found.append((Question(port.protocol.value, port.port, flags), port.reason_ttl))
    ping = report.target.answered
    if ping:
        found.append((_from_ping(ping), report.target.up_reason_ttl))
        if raw and tcp_scan and tcp_scan.scan_type is ScanType.CONNECT:
            found.reverse()                      # connect() to ostateczność, jak w nmapie

    if sys.platform.startswith("linux"):
        # Bez uprawnień do ICMP zostaje datagram na port, na którym nikt nie słucha
        last_resort = ECHO if raw or can_ping_without_privileges() \
            else Question("udp", _UNUSED_UDP_PORT)
        question, ttl = (*found, (last_resort, None))[0]
        return (question,), ttl
    # Gdzie indziej echo pokazuje routery, a connect() znajdzie cel, który na echo milczy
    tcp = [entry for entry in found if entry[0].protocol == "tcp"]
    return (ECHO, *(question for question, _ttl in tcp[:1])), None


def _from_ping(ping: PingProbe) -> Question:
    if ping.kind is PingKind.UDP:
        return Question("udp", ping.port)
    if ping.kind in (PingKind.SYN, PingKind.ACK):
        flags = TcpFlags.ACK if ping.kind is PingKind.ACK else TcpFlags.SYN
        return Question("tcp", ping.port, flags)
    return Question("icmp", icmp_type=13 if ping.kind is PingKind.TIMESTAMP else 8)


# ---------------------------------------------------------------------------
# Wejście
# ---------------------------------------------------------------------------


def traceroute(reports: list[HostReport], opts: ScanOptions, options: TraceOptions) -> None:
    """Dopisuje do raportów trasy (HostReport.route). Własne adresy mają pustą."""
    raw = raw_scan_available()
    waiting: dict[type, list[tuple[HostReport, Trace]]] = defaultdict(list)
    for report in reports:
        target, report.route = report.target, Route(None, [])
        own_address = get_source_address(target.ip)
        if own_address == target.ip or target.ip.startswith("127."):
            continue
        if crosses_no_router(target):
            rtt_ms = report.srtt_us / 1000 if report.srtt_us is not None else None
            report.route.hops.append(Hop(1, target.ip, rtt_ms))
            continue
        problem = None
        if own_address is None:
            problem = NO_ROUTE
        elif target.is_ipv6 and not sys.platform.startswith("linux"):
            problem = "--traceroute dla IPv6 działa tylko na Linuksie"
        if problem:
            if problem not in report.notes:
                report.notes.append(problem)
            continue
        by_raw = raw and not target.is_ipv6
        questions, ttl = choose_questions(report, options.scans, by_raw)
        first_ttl = distance(ttl) if ttl and distance(ttl) <= MAX_TTL else options.first_ttl
        trace = Trace(target, opts.source_ip or own_address, questions, first_ttl)
        waiting[RawTransport if by_raw else ThreadTransport].append((report, trace))

    traced = [pair for pairs in waiting.values() for pair in pairs]
    try:
        for make_transport, pairs in waiting.items():
            transport = make_transport(opts)
            try:
                Tracer(transport, opts, options).run(trace for _report, trace in pairs)
            finally:
                transport.close()
    finally:                                     # także po Ctrl+C: pokażemy, co już wiadomo
        routes = _Map(options.through)
        for report, trace in traced:
            report.route = routes.route(trace)
            report.probes_sent += trace.sent
            report.replies_received += trace.received
    if options.resolve:
        _name_hops(reports, options.names)

    reached = [trace.last for _report, trace in traced if trace.answered]
    options.first_ttl = max(reached, default=options.first_ttl)
    if len(options.through) > MAX_REMEMBERED_HOPS:
        options.through.clear()


def _name_hops(reports: list[HostReport], names: dict[str, str | None]) -> None:
    # O nazwy celów już pytaliśmy, chyba że to użytkownik podał nazwę zamiast adresu
    names.update((report.target.ip, report.target.reverse_dns) for report in reports
                 if not report.target.hostname)
    hops = [hop for report in reports for hop in report.route.hops if hop.address]
    unknown = [Target(ip) for ip in dict.fromkeys(hop.address for hop in hops) if ip not in names]
    reverse_lookup(unknown)
    names.update((router.ip, router.reverse_dns) for router in unknown)
    for hop in hops:
        hop.name = names[hop.address]
