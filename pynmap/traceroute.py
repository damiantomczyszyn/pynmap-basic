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

Przy 64 hostach za tymi samymi dziesięcioma routerami to ok. 150 pakietów
zamiast 700. Ważniejsze jest jednak to, że typowy router odpowiada w ten sposób
najwyżej raz na sekundę i odpytywany o każdy host z osobna głównie by milczał.
"""

from __future__ import annotations

import sys
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from itertools import chain

from .constants import PortState, Protocol, Reason, ScanType, TcpFlags
from .discovery import PingKind, PingProbe
from .engine import NO_ROUTE, HostReport, ScanOptions, clock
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
from .wire import ethernet_interface, path_problem, raw_scan_available

MAX_TTL = 30
MAX_RESENDS = 2                          # jak w nmapie, chyba że --max-retries każe mniej
FIRST_TTL = 10                           # od tego zaczynamy, gdy nic nie wiemy o odległości

# Tyle świeżych sond może być w drodze, na całą grupę hostów. nmap liczy każdą, dopóki
# nie minie jej sekunda, więc na trasie bez odpowiedzi stoi. Tu miejsce zwalnia się po
# czterokrotności najdłuższego czasu odpowiedzi, a na samą odpowiedź czekamy dalej.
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
    # (TTL, adres routera) -> pierwsza trasa, która przez niego przeszła
    routers: dict[tuple[int, str], Trace] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Jeden host
# ---------------------------------------------------------------------------


class Trace:
    """
    Trasa do jednego hosta w trakcie ustalania.

    Gdy trafi na router znany z innej trasy, dalej już nie pyta. Zapamiętuje tylko,
    za kim i od którego skoku idzie, a bliższe skoki ustala tamten host albo ten, za
    kim z kolei idzie on.
    """

    def __init__(
        self, target: Target, source: str | None, questions: tuple[Question, ...],
        first_ttl: int = FIRST_TTL,
    ):
        self.target = target
        self.source = source
        self.questions = questions
        self.hops: dict[int, Hop] = {}               # bez tych, które ustala prowadzący
        self.reached: int | None = None              # najmniejszy TTL, z którym dotarliśmy do celu
        self.answered: Question | None = None        # pytanie, na które wtedy odpowiedział
        self.refusal: Answer | None = None           # od routera, który dalej nie przesyła
        self.leader: Trace | None = None             # za kim idziemy...
        self.shared_below = 0                        # ...na skokach bliższych niż ten
        self.waiting: dict[int, Probe] = {}          # TTL -> próba, na którą czekamy
        self.again: deque[tuple[int, int]] = deque() # (TTL, która próba) do ponowienia
        self.sent = self.received = 0
        self._first_ttl = first_ttl
        self._asked: set[int] = set()

    def next_probe(self) -> Probe | None:
        """Następna sonda. Najpierw każde pytanie raz, bo na nowe ktoś może odpowiedzieć od ręki."""
        ttl, tryno = self._next_ttl(), 0
        if ttl is None:
            if not self.again:
                return None
            ttl, tryno = self.again.popleft()
        self._asked.add(ttl)
        probe = Probe(self.target, self.questions, ttl, number=self.sent, tryno=tryno,
                      source=self.source, owner=self)
        self.sent += 1
        self.waiting[ttl] = probe
        return probe

    def _next_ttl(self) -> int | None:
        """Najpierw w dół od przypuszczalnej odległości, potem w górę, aż do celu."""
        furthest = self.furthest()
        order = chain(range(min(self._first_ttl, furthest), 0, -1), range(1, furthest + 1))
        return next((ttl for ttl in order if ttl not in self._asked), None)

    def furthest(self) -> int:
        """Największy TTL, o który warto pytać."""
        if self.reached:
            return self.reached
        return self.refusal.probe.ttl if self.refusal else MAX_TTL

    @property
    def finished(self) -> bool:
        return not self.waiting and not self.again and self._next_ttl() is None

    def completion(self) -> float:
        return 1.0 if self.finished else len(self._asked) / (MAX_TTL + 1)

    def record(self, answer: Answer) -> bool:
        """Zapisuje skok. False, gdy już go znamy: pierwsza odpowiedź wygrywa."""
        ttl = answer.probe.ttl
        if ttl in self.hops or self.reached and ttl > self.reached:
            return False
        self.hops[ttl] = Hop(ttl, answer.sender, answer.rtt_ms)
        self._asked.add(ttl)
        self._forget(lambda other: other == ttl)
        return True

    def reach(self, answer: Answer) -> None:
        """Odpowiedział sam cel, więc sondy z większym TTL niczego już nie powiedzą."""
        if self.record(answer):
            self.reached, self.answered = answer.probe.ttl, answer.question
            self._forget(lambda ttl: ttl > answer.probe.ttl)
            self._start_from(answer)

    def refuse(self, answer: Answer) -> None:
        """
        Router odmówił, więc dalej nie pytamy. Na sondy, które już są w drodze, jeszcze
        czekamy: bywa, że odmawia tylko niektórym pakietom, a cel mimo to odpowiada.
        """
        ttl = answer.probe.ttl
        self._forget(lambda other: other == ttl)
        if not self.refusal or ttl < self.refusal.probe.ttl:
            self.refusal = answer
            self._start_from(answer)

    def _start_from(self, answer: Answer) -> None:
        if answer.ttl:                           # mówi, ile skoków przeszła odpowiedź
            self._first_ttl = distance(answer.ttl)

    def follow(self, leader: Trace, ttl: int) -> None:
        """Skoki bliższe niż `ttl` zostawia prowadzącemu, chyba że to on idzie za nami."""
        ahead: Trace | None = leader
        while ahead:
            if ahead is self:
                return
            ahead = ahead.leader
        self.leader, self.shared_below = leader, ttl
        self._asked.update(range(1, ttl))
        self._forget(lambda other: other < ttl)

    def owner(self, ttl: int) -> Trace:
        """Kto ustala ten skok: my albo ktoś, za kim idziemy."""
        trace = self
        while trace.leader and ttl < trace.shared_below:
            trace = trace.leader
        return trace

    def route(self) -> Route:
        """To, co wiadomo o całej trasie, także od innych hostów."""
        hops = [self._hop(ttl) for ttl in range(1, self.furthest() + 1)]
        refusal = None if self.reached else self.refusal
        if refusal:
            # Odmówił pakietowi, który miał iść o skok dalej, a swoje miejsce zwykle już zdradził
            addresses = [hop.address for hop in hops]
            if refusal.sender in addresses:
                del hops[addresses.index(refusal.sender) + 1:]
            else:
                hops[-1] = Hop(len(hops), refusal.sender, refusal.rtt_ms)
        elif not self.reached and not self.finished:
            # Ctrl+C: o dalsze nie zdążyliśmy zapytać, więc nie wiadomo, czy milczą
            while hops and hops[-1].address is None:
                del hops[-1]
        return Route(self.answered or self.questions[0], hops, refusal and refusal.error)

    def _hop(self, ttl: int) -> Hop:
        trace: Trace | None = self
        while trace and ttl not in trace.hops:
            trace = trace.leader if ttl < trace.shared_below else None
        return trace.hops[ttl] if trace else Hop(ttl)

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
        self._queue: OrderedDict[Trace, None] = OrderedDict()  # kto ma o co pytać, każdy raz

    def run(self, traces: Iterable[Trace]) -> None:
        self._queue = OrderedDict.fromkeys(traces)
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
            trace, _ = self._queue.popitem(last=False)
            probe = trace.next_probe()
            if probe is None:
                continue                         # wróci, jeśli trzeba będzie coś ponowić
            self._queue[trace] = None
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
            if probe.tryno + 1 < self._tries and ttl <= trace.furthest():
                trace.again.append((ttl, probe.tryno + 1))
                self._queue[trace] = None
        self._outstanding = still_waiting

    # -- odpowiedzi ---------------------------------------------------------

    def _note(self, answer: Answer) -> None:
        """Zapisuje odpowiedź, także spóźnioną: skok bez adresu jest gorszy niż późny."""
        ttl, trace = answer.probe.ttl, answer.probe.owner
        if answer.sender == trace.source:
            return                               # to nasze własne jądro, nie router
        trace.received += 1
        if answer.error not in (None, Reason.TIMEEXCEEDED) and answer.sender != trace.target.ip:
            # O tempie nic nie mówi: router, który szuka hosta przez ARP, odmawia po 3 s
            trace.refuse(answer)
            return
        self._slowest_s = max(self._slowest_s, min(answer.rtt_ms / 1000, ANSWER_TIMEOUT_S))
        if answer.sender == trace.target.ip:
            trace.reach(answer)
        else:
            trace = trace.owner(ttl)
            if trace.record(answer):
                # Do routera, którego znamy z innej trasy, prowadzi ta sama droga
                known = self._options.routers.setdefault((ttl, answer.sender), trace)
                trace.follow(known, ttl)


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

    if raw or sys.platform.startswith("linux"):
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
    waiting: dict[bool, list[tuple[HostReport, Trace]]] = {True: [], False: []}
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
        by_raw = raw and not path_problem(target)
        questions, ttl = choose_questions(report, options.scans, by_raw)
        first_ttl = distance(ttl) if ttl and distance(ttl) <= MAX_TTL else options.first_ttl
        trace = Trace(target, opts.source_ip or own_address, questions, first_ttl)
        waiting[by_raw].append((report, trace))

    traced = [pair for pairs in waiting.values() for pair in pairs]
    try:
        for by_raw, pairs in waiting.items():
            if not pairs:
                continue
            traces = [trace for _report, trace in pairs]
            transport = RawTransport(opts, [trace.target for trace in traces]) if by_raw \
                else ThreadTransport(opts)
            try:
                Tracer(transport, opts, options).run(traces)
            finally:
                transport.close()
    finally:                                     # także po Ctrl+C: pokażemy, co już wiadomo
        for report, trace in traced:
            report.route = trace.route()
            report.probes_sent += trace.sent
            report.replies_received += trace.received
    if options.resolve:
        _name_hops(reports, options.names)

    lengths = [trace.reached for _report, trace in traced if trace.reached]
    options.first_ttl = max(lengths, default=options.first_ttl)
    if len(options.routers) > MAX_REMEMBERED_HOPS:
        options.routers.clear()


def crosses_no_router(target: Target) -> bool:
    """Czy pakiet dojdzie do celu bez routera po drodze. False znaczy też "nie wiadomo"."""
    return bool(target.mac) or (
        not target.is_ipv6 and ethernet_interface(target.ip) is not None)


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
