"""
Silnik skanowania — odpowiednik scan_engine.cc / scan_engine.h.

W nmapie ultra_scan() jest jedną funkcją dla wszystkich typów skanów. Tutaj
też jest jeden silnik (UltraScan), a rodzaje skanów różnią się wyłącznie tym,
jak wysłać sondę i jak zrozumieć odpowiedź:

    ScanOptions     <- podzbiór klasy NmapOps
    Probe           <- UltraProbe (jedna wysłana sonda)
    GroupScanStats  <- GroupScanStats (okno i RTT całej grupy, tempo wysyłki)
    HostScanStats   <- HostScanStats (kolejki portów i stan jednego hosta)
    UltraScan       <- pętla ultra_scan(); podklasy w scan_connect.py i scan_raw.py

Droga portu przez kolejki jednego hosta:

    ports_todo ──wysłany──> active ──odpowiedź──> portlist
                              │
                           timeout
                              │
              tryno < limit   │   tryno == limit
            ┌─────────────────┴──────────────────┐
            v                                    v
         waiting ──ponowiony──> active        parked ──> bench
            (stara próba czeka w `late`)         │
                                                 ├─ limit wzrósł: jeszcze jedna próba
                                                 └─ koniec skanu: "no-response"
"""

from __future__ import annotations

import os
import random
import socket
import sys
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import TYPE_CHECKING

from .constants import (
    DEFAULT_MAX_SOCKETS,
    MAX_EPHEMERAL_PORT,
    MIN_EPHEMERAL_PORT,
    WINDOWS_MAX_SOCKETS,
    PortState,
    Protocol,
    Reason,
    ScanType,
)
from .icmp_budget import IcmpBudget
from .ports import PortList, PortResult, ScriptResult, order_ports
from .targets import Target
from .timing import (
    ScanPerformanceVars,
    TimeoutInfo,
    TimingTemplate,
    UltraTimingVals,
)
from .trace import PacketTrace

if TYPE_CHECKING:
    from .traceroute import Route

NO_ROUTE = "brak trasy do tego adresu"      # uwaga przy hoście w raporcie

# getrlimit istnieje tylko na Uniksach; na Windowsie bierzemy stałą
try:  # pragma: no cover - zależne od systemu
    import resource
except ImportError:  # pragma: no cover
    resource = None

# perf_counter, a nie monotonic: do Pythona 3.12 włącznie monotonic() ma na
# Windowsie ziarno ~16 ms, czyli więcej niż cały RTT w sieci lokalnej. Na
# Linuksie i macOS to ten sam zegar.
clock = time.perf_counter

# Zanim host dostanie pierwszą retransmisję, milczymy sekundę
# (scan_engine.cc: RLD_TIME_MS). Cel, który limituje liczbę odpowiedzi
# do jednej na sekundę, zdąży wtedy odzyskać prawo do kolejnej.
RATE_LIMIT_WAIT_S = 1.0

# Tyle sond wolno wysłać, zanim wrócimy do nasłuchiwania. Bez tego seria
# odpowiedzi przepełnia bufor odbiorczy, a zmierzone RTT rośnie o czas
# spędzony na wysyłaniu.
MAX_BURST = 50

# Nad tyloma hostami pracujemy naraz; następne wchodzą w miejsce ukończonych.
# Pętla ogląda każdy z nich przy każdym obrocie, więc bez tej granicy koszt
# rósł z kwadratem liczby hostów: przy 4096 procesor nie nadążał za siecią.
MAX_ACTIVE_HOSTS = 512

# Najdłuższy pojedynczy sen pętli, gdy nic konkretnego się nie szykuje.
MAX_WAIT_S = 1.0
# Gdy ktoś może zapytać o postęp, sen jest krótszy
MAX_WAIT_WITH_PROGRESS_S = 0.25

# Jak długo po timeoucie przyjmujemy jeszcze spóźnioną odpowiedź.
MAX_LATE_REPLY_S = 10.0

# Skan UDP: ile najwyżej czekamy po ostatniej sondzie, zanim uznamy ciszę.
MAX_FINAL_WAIT_S = 1.0

# Przerwa po chwilowym braku zasobów (pełny bufor nadawczy itp.).
DEFER_S = 0.01

_FOREVER = float("inf")


# ---------------------------------------------------------------------------
# Opcje skanowania
# ---------------------------------------------------------------------------


@dataclass
class ScanOptions:
    """Zestaw opcji jednego uruchomienia. Odpowiednik globalnego `o` w nmapie."""

    scan_type: ScanType = ScanType.CONNECT
    ports: list[int] = field(default_factory=list)
    timing: TimingTemplate = field(default_factory=lambda: TimingTemplate(3, "normal"))
    max_retries: int | None = None
    host_timeout_s: float = 0.0
    scan_delay_s: float | None = None
    randomize_ports: bool = True
    source_port: int | None = None
    source_ip: str | None = None
    ttl: int | None = None           # None = 64 w sondach surowych, w -sT jak system
    min_parallelism: int = 0
    max_parallelism: int = 0
    min_rate: float = 0.0            # sondy na sekundę, 0 = bez wymuszenia
    max_rate: float = 0.0
    tcp_flags: int | None = None     # --scanflags; None = zależnie od typu skanu
    defeat_icmp_ratelimit: bool = False    # -sU: nie czekaj na cele, które limitują ICMP
    seed: int | None = None
    # wołane od razu, gdy znajdzie się otwarty port: (adres, port, protokół)
    on_open: Callable[[str, int, Protocol], None] | None = None
    # wołane co jakiś czas, gdy cel odpowiada na sondy UDP ok. raz na sekundę:
    # (adres, ile portów zostało, ile sekund to jeszcze potrwa)
    on_slow: Callable[[str, int, float], None] | None = None
    # wołane kilka razy na sekundę z funkcją liczącą ułamek zrobionej pracy
    on_progress: Callable[[Callable[[], float]], None] | None = None
    trace: PacketTrace | None = None       # --packet-trace

    def effective_max_retries(self) -> int:
        return self.timing.max_retries if self.max_retries is None else self.max_retries

    def effective_scan_delay_s(self) -> float:
        if self.scan_delay_s is not None:
            return self.scan_delay_s
        return self.timing.scan_delay_ms / 1000.0

    def effective_max_scan_delay_s(self) -> float:
        """Do ilu silnik może sam wydłużyć przerwę między sondami."""
        limit_ms = (
            self.timing.max_udp_scan_delay_ms if self.scan_type is ScanType.UDP
            else self.timing.max_scan_delay_ms
        )
        return max(limit_ms / 1000.0, self.effective_scan_delay_s())

    def effective_host_timeout_s(self) -> float:
        return self.host_timeout_s or (self.timing.host_timeout_ms / 1000.0)

    def conversations_at_once(self) -> int:
        """Z iloma usługami naraz rozmawiają -sV i skrypty."""
        usual = {3: 20, 4: 30, 5: 40}.get(self.timing.level, 1)
        return max(self.min_parallelism, min(usual, self.max_parallelism or usual), 1)

    def build_perf(self) -> ScanPerformanceVars:
        perf = ScanPerformanceVars.from_template(
            self.timing,
            min_parallelism=self.min_parallelism,
            max_parallelism=self.max_parallelism,
        )
        perf.tryno_cap = self.effective_max_retries()
        return perf


# ---------------------------------------------------------------------------
# Sonda — odpowiednik UltraProbe
# ---------------------------------------------------------------------------


@dataclass(eq=False)
class Probe:
    """
    Jedna wysłana sonda.

    nmapowy UltraProbe trzyma unię danych na każdy typ skanu; tutaj wystarczą
    opcjonalne pola (sock dla -sT, seq/sport dla surowych pakietów).

    Chwila timeoutu celowo NIE jest zapisana w sondzie. Zależy od bieżącej
    estymaty RTT, a ta zmienia się w trakcie: gdy pierwsza odpowiedź pokaże
    RTT 1 ms, sondy wysłane wcześniej z domyślnym timeoutem 1 s też nie mają
    już na co czekać.
    """

    port: int
    tryno: int
    sent_at: float
    sock: object | None = None       # tylko connect scan
    seq: int = 0                     # surowe sockety; dla ICMP identyfikator
    ack: int = 0
    flags: int = 0
    sport: int = 0
    ping: bool = False               # ping czasowy, tryno to jego numer

    @property
    def key(self) -> int:
        """Rozróżnia sondy, także dwie do tego samego portu z tym samym numerem próby."""
        return id(self)


# ---------------------------------------------------------------------------
# Statystyki grupy — odpowiednik GroupScanStats
# ---------------------------------------------------------------------------


class GroupScanStats:
    """
    Stan wspólny dla wszystkich hostów skanowanych naraz.

    Host, który sam jeszcze nie odpowiedział, korzysta z estymaty RTT
    i z okna grupy, bo to najlepsze, co o tej sieci wiadomo.
    """

    def __init__(
        self, opts: ScanOptions, perf: ScanPerformanceVars, now: float | None = None
    ):
        now = clock() if now is None else now
        self.perf = perf
        self.timing = UltraTimingVals.init_for(perf, group=True)
        self.to = TimeoutInfo.from_template(opts.timing, opts.effective_scan_delay_s())
        self.in_flight = 0
        self.probes_sent = 0
        self.hosts_left = 1
        self.last_reply_at = now
        # ile sond poszło od ostatniego nasłuchu i kiedy on był
        self.burst = 0
        self.last_wait = now
        # --max-rate: przed tą chwilą nie wolno wysyłać,
        # --min-rate: od tej chwili trzeba, choćby okno było pełne
        self.max_rate = opts.max_rate
        self.min_rate = opts.min_rate
        self.send_no_earlier_than = now
        self.send_no_later_than = now if opts.min_rate else _FOREVER

    def listening(self, now: float) -> None:
        """Pętla właśnie nasłuchuje — seria wysyłek zaczyna się od nowa."""
        self.burst = 0
        self.last_wait = now

    def register_sent(self, now: float) -> None:
        self.in_flight += 1
        self.probes_sent += 1
        self.burst += 1
        if self.max_rate:
            # Termin może zostać w tyle, żeby nadrobić spóźnioną pobudkę, ale
            # tylko o 0,1 s. nmap nie ma tu granicy, więc po dłuższej ciszy
            # wysyła zaległości jedną serią, mimo --max-rate.
            due = max(self.send_no_earlier_than, now - 0.1)
            self.send_no_earlier_than = due + 1.0 / self.max_rate
        if self.min_rate:
            self.send_no_later_than = min(self.send_no_later_than, now) + 1.0 / self.min_rate

    def send_ok(self, now: float) -> bool:
        """
        Odpowiednik GroupScanStats::sendOK() — czy grupa pozwala wysłać sondę.

        Przy jednym hoście decyduje wyłącznie jego własne okno: grupa składałaby
        się z tych samych sond, a jej okno tylko dublowałoby tamto.
        """
        if self.burst >= MAX_BURST:
            return False
        if self.burst and now - self.last_wait > max(self.to.srtt * 0.75e-6, 0.05):
            return False
        if now < self.send_no_earlier_than and self.max_rate:
            return False
        if self.hosts_left < 2 or now >= self.send_no_later_than:
            return True
        return self.timing.room_for(self.in_flight)


# ---------------------------------------------------------------------------
# Statystyki hosta — odpowiednik HostScanStats
# ---------------------------------------------------------------------------


class HostScanStats:
    """
    Stan skanowania jednego hosta: co zostało, co leci, co czeka na ponowienie.

    Kolejki (schemat w nagłówku modułu):
      * `ports_todo`  — porty, do których nie poszła jeszcze żadna sonda,
      * `active`      — sondy w locie; tylko one zajmują okno zatłoczenia,
      * `waiting`     — po timeoucie, przysługuje im kolejna próba,
      * `parked`      — po timeoucie, próby na razie wyczerpane,
      * `late`        — już ponowione; czekamy tylko na spóźnioną odpowiedź,
      * `bench`       — jak `parked`, ale na odpowiedź już nie czekamy,
      * `retry_stack` — zeszły z ławki, bo limit prób wzrósł.
    """

    def __init__(
        self,
        target: Target,
        opts: ScanOptions,
        perf: ScanPerformanceVars,
        now: float | None = None,
        group: GroupScanStats | None = None,
        late_replies: bool = False,
        default_state: PortState = PortState.FILTERED,
        on_forget: Callable[[Probe], None] | None = None,
    ):
        now = clock() if now is None else now

        self.target = target
        self.opts = opts
        self.perf = perf
        self.group = group or GroupScanStats(opts, perf, now)
        # Sonda connect() po timeoucie nie ma już gniazda, więc nie ma dokąd
        # przyjść spóźnionej odpowiedzi. Surowy socket odbiera wszystko.
        self.late_replies = late_replies
        # Wołane, gdy na odpowiedź na sondę już nie czekamy. Jedyne miejsce,
        # w którym skaner zwalnia jej zasoby.
        self._on_forget = on_forget or (lambda _probe: None)

        self.portlist = PortList(
            default_state=default_state,
            default_reason=Reason.NORESPONSE,
            protocol=opts.scan_type.protocol,
            requested=list(opts.ports),
        )
        self.ports_todo: deque[int] = deque(order_ports(
            opts.ports,
            randomize=opts.randomize_ports,
            rng=random.Random(opts.seed) if opts.seed is not None else None,
            protocol=opts.scan_type.protocol,
        ))

        # OrderedDict, bo wpisy znikają głównie z początku (najstarsze
        # sondy), a zwykły dict po takich usunięciach skanuje puste miejsca.
        self.active: OrderedDict[int, Probe] = OrderedDict()
        self.waiting: OrderedDict[int, Probe] = OrderedDict()
        self.parked: OrderedDict[int, Probe] = OrderedDict()
        self.late: OrderedDict[int, Probe] = OrderedDict()
        self.bench: list[tuple[int, int]] = []         # (port, ostatnie tryno)
        self.retry_stack: list[tuple[int, int]] = []   # (port, tryno do wysłania)
        # port -> sondy, do których może jeszcze przyjść odpowiedź
        self._matchable: dict[int, list[Probe]] = {}

        # Najwyższy numer próby, która doczekała się odpowiedzi. Dopóki
        # odpowiadają pierwsze próby, dalsze retransmisje nic nie wnoszą.
        self.max_successful_tryno = 0
        self.max_tryno_sent = 0
        # Trwa pauza przed pierwszą sondą o nowym numerze próby (do tej chwili).
        # Kończy ją dopiero ta sonda, a nie sam upływ czasu.
        self.hold_until: float | None = None
        # uwagi do raportu, każda najwyżej raz
        self.notes: list[str] = []

        self.timing = UltraTimingVals.init_for(perf, group=False)
        # Wykrywanie hostów zmierzyło już RTT, więc skan portów zaczyna od
        # dobrego timeoutu, a nie od pełnej sekundy.
        self.to = (
            replace(target.rtt) if target.rtt is not None
            else TimeoutInfo.from_template(opts.timing, opts.effective_scan_delay_s())
        )

        # Tylko skan UDP, w którym zamknięty port poznaje się po błędzie ICMP
        self.icmp: IcmpBudget | None = None
        if opts.scan_type is ScanType.UDP and not opts.defeat_icmp_ratelimit:
            self.icmp = IcmpBudget(
                opts.effective_max_scan_delay_s(),
                first_wave=perf.host_initial_cwnd,
                smallest_wave=perf.low_cwnd,
                largest_wave=perf.max_cwnd,
            )

        self.scan_delay_s = opts.effective_scan_delay_s()
        self._delay_changed_at = float("-inf")
        self._lost_since_delay = 0
        self._good_since_delay = 0

        # Ping czasowy: port, który na pewno odpowiada (patrz UltraScan)
        self.ping_port: int | None = None
        self.ping_score = 0
        self.pings_sent = 0
        self.last_ping_at = now
        self.probes_at_last_ping = 0

        self.created_at = now
        # None, a nie 0.0: zero jest poprawnym punktem na skali zegara
        self.started_at: float | None = None
        self.last_probe_sent: float | None = None
        self.last_reply_at = now
        self.probes_sent = 0
        self.replies_received = 0
        self.timed_out = False
        # adres źródłowy wybrany dla tej trasy (skany surowe, a w zwykłych -S i -g)
        self.source_ip: str | None = None
        # powód pominięcia hosta (np. brak IPv6 w jądrze) — gdy jest
        # ustawiony, host nie trafia do raportu jako przeskanowany
        self.skip_reason: str | None = None

    # -- zapytania o stan ---------------------------------------------------

    @property
    def in_flight(self) -> int:
        return len(self.active)

    @property
    def silence_may_mean_open(self) -> bool:
        """-sU, -sF i podobne: otwarty port też zwykle nie odpowiada."""
        return self.portlist.default_state is PortState.OPEN_FILTERED

    @property
    def tryno_limit(self) -> int:
        """
        Najwyższy dozwolony numer próby — odpowiednik allowedTryno().

        Domyślnie 1, czyli jedna retransmisja. Każda odpowiedź na wyższą próbę
        dowodzi, że pakiety tu giną, i podnosi limit o jeden, aż do
        --max-retries. Dlatego `--max-retries 10` nie oznacza 11 sond na każdy
        cichy port, tylko zgodę na 11, gdy sieć naprawdę gubi pakiety.
        """
        return min(max(1, self.max_successful_tryno + 1), self.perf.tryno_cap)

    def _limit_may_grow(self) -> bool:
        """Czy cokolwiek może jeszcze podnieść `tryno_limit`."""
        if self.max_successful_tryno + 1 > self.perf.tryno_cap:
            return False
        return bool(self.active or self.ports_todo or self.retry_stack or self.waiting)

    def sendable(self) -> bool:
        """Czy jest cokolwiek do wysłania (pomijając to, czy już wolno)."""
        return bool(self.waiting or self.retry_stack or self.ports_todo)

    def work_left(self) -> bool:
        return bool(self.active or self.parked or self.bench or self.sendable())

    def completed(self) -> bool:
        """Odpowiednik HostScanStats::completed()."""
        return not self.work_left()

    def completion(self) -> float:
        """Ułamek zrobionej pracy: porty z wynikiem i wysłane próby pozostałych."""
        ports, tries = len(self.portlist.requested), self.tryno_limit + 1
        if self.icmp is not None and self.icmp.slow:
            # O czasie decyduje tu cel, a nie liczba sond (jedna na sekundę)
            now, left = clock(), ports - len(self.portlist.results)
            elapsed = now - self.started_at
            return min(elapsed / (elapsed + self.icmp.time_left(now, left)), 0.9999)
        unfinished = sum(map(len, (self.ports_todo, self.active, self.waiting, self.parked,
                                   self.bench, self.retry_stack)))
        done = (ports - unfinished) * (tries - 1) + self.probes_sent
        return min(done / (tries * ports), 0.9999)

    def find_probes(self, port: int) -> list[Probe]:
        """Sondy do danego portu, na które wciąż można dopasować odpowiedź."""
        return self._matchable.get(port, [])

    def outstanding_probes(self) -> list[Probe]:
        return [p for probes in self._matchable.values() for p in probes]

    def probe_timeout_s(self) -> float:
        """
        Odpowiednik HostScanStats::probeTimeout().

        Kolejno: własna estymata hosta, estymata grupy, wartość początkowa
        z szablonu -T.
        """
        for estimate in (self.to, self.group.to):
            if estimate.srtt > 0:
                return estimate.timeout_s
        return self.to.timeout_s

    def _timing_in_use(self) -> UltraTimingVals:
        """
        Które okno rządzi tym hostem — odpowiednik getTiming().

        Host, który po 80 sondach nie dał żadnej pewnej odpowiedzi, nic nie
        mówi o swojej przepustowości, więc zamiast okna zamrożonego na
        wartości początkowej dostaje okno grupy.
        """
        if (
            self.ping_port is None
            and self.probes_sent >= 80
            and self.group.timing.num_updates > 1
        ):
            return self.group.timing
        return self.timing

    @property
    def deadline(self) -> float:
        """Kiedy mija --host-timeout. Zegar rusza z pierwszą sondą."""
        limit = self.opts.effective_host_timeout_s()
        if limit <= 0 or self.started_at is None:
            return _FOREVER
        return self.started_at + limit - self.target.scan_time_s

    def host_timed_out(self, now: float) -> bool:
        return now >= self.deadline

    def send_ok(self, now: float) -> bool:
        """Odpowiednik HostScanStats::sendOK() — czy wolno wysłać kolejną sondę."""
        return self.sendable() and self.next_send_at(now) <= now

    def next_send_at(self, now: float) -> float:
        """
        Najwcześniejsza chwila, w której ten host będzie mógł coś wysłać.

        `inf` znaczy, że samo czekanie nic nie da: nie ma czego wysyłać albo
        okno jest pełne i zwolni je dopiero odpowiedź lub timeout. Pętla
        główna przesypia czas do najbliższego z takich punktów, więc wynik
        musi się zgadzać z send_ok() — inaczej kręciłaby się w miejscu.
        """
        if not self.sendable():
            return _FOREVER
        repeating = self.icmp is not None and not self.ports_todo
        if self.hold_until is not None:
            # po pauzie jedna sonda idzie niezależnie od okna i przerw
            at = max(now, self.hold_until)
        elif repeating or self._timing_in_use().room_for(self.in_flight):
            at = now
            if self.scan_delay_s > 0 and self.last_probe_sent is not None:
                at = max(at, self.last_probe_sent + self.scan_delay_s)
        else:
            at = _FOREVER
        if repeating:
            at = max(at, self.icmp.next_send_at(now, self.in_flight))
        # --min-rate każe wysłać mimo pełnego okna i trwającej przerwy
        return min(at, max(now, self.group.send_no_later_than))

    def next_timeout_at(self) -> float:
        """Kiedy wygaśnie najstarsza sonda w locie."""
        if not self.active:
            return _FOREVER
        oldest = next(iter(self.active.values()))
        return oldest.sent_at + self.probe_timeout_s()

    def give_up_at(self) -> float:
        """Kiedy cisza portów bez dalszych prób staje się ostateczna; inf = jeszcze nie."""
        if self._limit_may_grow() or not (self.parked or self.bench):
            return _FOREVER
        if self.icmp is None or not self.icmp.answered:
            return self.last_probe_sent                 # od razu
        # Spóźniony błąd ICMP nie tylko zamyka swój port, ale i unieważnia
        # ciszę pytanych tuż po nim, więc warto na niego zaczekać. Urządzenie
        # na Wi-Fi, które oszczędza energię, potrafi zwlekać pół sekundy.
        return self.last_probe_sent + min(MAX_FINAL_WAIT_S, 5 * self.probe_timeout_s())

    # -- rejestracja zdarzeń ------------------------------------------------

    def register_sent(self, probe: Probe, now: float) -> None:
        self.active[probe.key] = probe
        self._matchable.setdefault(probe.port, []).append(probe)
        self.last_probe_sent = now
        self.hold_until = None
        if self.icmp is not None and probe.tryno > 0 and not probe.ping:
            self.icmp.sent(now)
            if self.icmp.slow and self.opts.on_slow:
                left = len(self.portlist.requested) - len(self.portlist.results)
                self.opts.on_slow(self.target.ip, left, self.icmp.time_left(now, left))
        if self.started_at is None:
            self.started_at = now
        self.probes_sent += 1
        self.group.register_sent(now)

    def register_reply(
        self,
        probe: Probe,
        state: PortState,
        reason: Reason,
        now: float,
        reason_ttl: int | None = None,
    ) -> None:
        """
        Odpowiednik ultrascan_port_probe_update() — przyszła odpowiedź.

        Aktualizuje stan portu, estymaty RTT i okna zatłoczenia.
        """
        # Port rozstrzygnięty wcześniejszą próbą: ta odpowiedź nie dowodzi
        # straty, tylko tego, że poprzednia się spóźniła.
        already_known = self.portlist.has_result(probe.port)

        # "Host unreachable" wysyła zwykle ostatni router (albo nasze jądro),
        # gdy nie doczeka się odpowiedzi ARP. To 1-3 s czekania na nikogo,
        # a nie czas drogi: jedna taka próbka podnosiła timeout wszystkim.
        rtt_us = self._register_answer(probe, now, learn=reason is not Reason.HOSTUNREACH)
        changed = self.portlist.update_state(
            probe.port, state,
            reason=reason, reason_ttl=reason_ttl, rtt_us=rtt_us, tryno=probe.tryno,
        )
        if changed and state is PortState.OPEN and self.opts.on_open:
            self.opts.on_open(self.target.ip, probe.port, self.portlist.protocol)

        # "filtered" znaczy, że przyszedł błąd ICMP. Te są limitowane w jądrze
        # celu (Linux: ok. jeden na sekundę), więc odpowiedź dopiero na
        # ponowienie niczego nie mówi o stratach w sieci. Wyjątkiem są skany,
        # w których cisza może znaczyć "otwarty" (-sF i podobne): tam zgubiony
        # błąd ICMP zmienia wynik, więc trzeba zwolnić. Skan UDP ma na to
        # osobny rachunek (IcmpBudget), chyba że użytkownik nie chce czekać.
        late_answer = probe.tryno > 0 and not already_known
        if self.icmp is not None and reason is not Reason.UDPRESPONSE:
            self.icmp.error_received(probe.sent_at, now)
            if probe.key not in self.active:
                self._doubt_silence()
        if self.opts.defeat_icmp_ratelimit:
            rate_limited = reason is not Reason.UDPRESPONSE
        else:
            rate_limited = state is PortState.FILTERED and not self.silence_may_mean_open
        if not (rate_limited and probe.tryno > 0):
            self._adjust_timing(probe, True, now, lost=late_answer and self.icmp is None)
            if late_answer and probe.tryno > self.max_successful_tryno:
                self._raise_tryno_limit(probe.tryno, now)

        self._detach(probe)
        self._forget_other_tries(probe.port)

    def register_ping_reply(self, probe: Probe, now: float) -> None:
        """Odpowiedź na ping czasowy: uczy RTT i okna, stanu portu nie zmienia."""
        self._register_answer(probe, now)
        self._adjust_timing(probe, True, now, lost=False)
        self._detach(probe)

    def register_timeout(self, probe: Probe, now: float) -> None:
        """
        Odpowiednik markProbeTimedout() — sonda nie doczekała się odpowiedzi.

        Okna NIE zmniejszamy: cisza to zwykle firewall, a nie zator. Wyjątkiem
        jest ping czasowy, bo jego port wcześniej odpowiadał.
        """
        if self.active.pop(probe.key, None) is not None:
            self.group.in_flight -= 1
        self._adjust_timing(probe, False, now, lost=probe.ping)

        if probe.ping or self.portlist.has_result(probe.port):
            self._detach(probe)
            return
        if (
            self.icmp is not None and probe.tryno > 0
            and not self.icmp.timed_out(probe.sent_at)
        ):
            self._ask_again(probe)
            return
        if not self.late_replies:
            self._unmatch(probe)

        if probe.tryno < self.tryno_limit:
            self.waiting[probe.key] = probe
        elif self.late_replies:
            self.parked[probe.key] = probe
        else:
            self.bench.append((probe.port, probe.tryno))

    def mark_retransmitted(self, probe: Probe) -> None:
        """Port dostał kolejną próbę; poprzednia czeka już tylko na spóźnialskich."""
        self.waiting.pop(probe.key, None)
        if self.late_replies and not self.portlist.has_result(probe.port):
            self.late[probe.key] = probe
        else:
            self._unmatch(probe)

    def process_timeouts(self, now: float) -> None:
        """Przegląd kolejek po każdym nasłuchu — odpowiednik processData()."""
        if not (self.active or self.parked or self.bench or self.late):
            return
        # To samo wyrażenie, z którego pętla liczy pobudkę. Drugi wzór na tę
        # samą chwilę (now - sent_at >= limit) przez zaokrąglenia potrafi się
        # z nim nie zgodzić, a wtedy pętla budzi się i nic nie znajduje.
        while self.next_timeout_at() <= now:
            self.register_timeout(next(iter(self.active.values())), now)

        self._stop_waiting_for_late_replies(now)
        if self.give_up_at() <= now:
            self._give_up_on_silent_ports()

    def hold_for_rate_limit(self, tryno: int, now: float) -> bool:
        """
        Pauza przed PIERWSZĄ sondą o nowym numerze próby.

        Jeżeli cel limituje odpowiedzi, natychmiastowe ponowienie trafi w ten
        sam pusty limit i port wyjdzie jako filtered. Pauza jest jedna na host
        i na numer próby, więc nie zależy od liczby cichych portów.
        """
        if tryno <= self.max_tryno_sent or len(self.portlist.requested) < 2:
            return False
        self.max_tryno_sent = tryno
        if self.icmp is not None and self.icmp.answered:
            return False      # wiadomo dokładniej, kiedy cel będzie gotowy
        self.hold_until = now + RATE_LIMIT_WAIT_S
        return True

    def abandon(self) -> None:
        """
        Koniec pracy nad hostem przed czasem (--host-timeout, błąd hosta).

        Porty, które dostały już wszystkie przysługujące próby, zachowują
        wynik. Reszta zostaje BEZ stanu: nie dopisujemy `filtered` portom,
        których nie zdążyliśmy zbadać.
        """
        self._give_up_on_silent_ports()
        self.forget_all_probes()
        self.waiting.clear()
        self.ports_todo.clear()
        self.retry_stack.clear()

    def forget_all_probes(self) -> None:
        """Na żadną odpowiedź już nie czekamy, nawet spóźnioną."""
        self.group.in_flight -= len(self.active)
        self.active.clear()
        self.late.clear()
        for probe in self.outstanding_probes():
            self._unmatch(probe)

    def finalize(self) -> None:
        self.portlist.finalize()

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    # -- szczegóły ----------------------------------------------------------

    def _register_answer(self, probe: Probe, now: float, learn: bool = True) -> int:
        """
        Zlicza odpowiedź i dodaje próbkę RTT do estymat hosta i grupy.

        Uczymy się też z retransmisji: TCP musi je pomijać (algorytm Karna),
        bo nie wie, którą kopię segmentu potwierdza ACK. Tu każda próba ma
        własny numer sekwencyjny albo gniazdo, więc nie ma tej wątpliwości.
        """
        rtt_us = int((now - probe.sent_at) * 1_000_000)
        if learn:
            self.to.adjust(rtt_us)
            self.group.to.adjust(rtt_us)
        self.replies_received += 1
        self.last_reply_at = self.group.last_reply_at = now
        return rtt_us

    def _adjust_timing(self, probe: Probe, replied: bool, now: float, *, lost: bool) -> None:
        """Odpowiednik ultrascan_adjust_timing()."""
        for timing in (self.timing, self.group.timing):
            timing.num_replies_expected += 1
            timing.num_updates += 1

        if lost:
            self.timing.drop(self.in_flight, self.perf, now, sent_at=probe.sent_at)
            self.group.timing.drop_group(
                self.group.in_flight, self.perf, now, sent_at=probe.sent_at
            )
        if replied:
            scale = self.perf.ping_magnifier if probe.ping else 1
            self.timing.ack(self.perf, scale)
            self.group.timing.ack(self.perf, scale)

        if lost and probe.sent_at > self._delay_changed_at:
            self._lost_since_delay += 1
        elif replied:
            self._good_since_delay += 1
        total = self._lost_since_delay + self._good_since_delay
        tolerance = 0.40 if self.opts.timing.level >= 4 else 0.30
        if self._lost_since_delay > 10 and self._lost_since_delay / total > tolerance:
            self._boost_scan_delay(now)

    def _boost_scan_delay(self, now: float) -> None:
        """
        Straty utrzymują się mimo małego okna, więc cel limituje TEMPO.

        Wtedy pomaga tylko przerwa między sondami: 5 ms, potem dwa razy tyle
        i tak dalej, do granicy z szablonu -T.
        """
        longer = self.scan_delay_s * 2 or 0.005
        ceiling = min(max(self.scan_delay_s, 1.0), self.opts.effective_max_scan_delay_s())
        self.scan_delay_s = min(longer, ceiling)
        self._delay_changed_at = now
        self._lost_since_delay = self._good_since_delay = 0

    def _raise_tryno_limit(self, tryno: int, now: float) -> None:
        """Odpowiedziała dopiero dalsza próba: ciche porty dostają kolejną szansę."""
        self.max_successful_tryno = tryno
        if self.icmp is None and tryno > (4 if self.opts.timing.level >= 4 else 3):
            self._boost_scan_delay(now)

        limit = self.tryno_limit
        for key in [k for k, p in self.parked.items() if p.tryno < limit]:
            self.waiting[key] = self.parked.pop(key)
        self.retry_stack += [(port, t + 1) for port, t in self.bench if t < limit]
        self.bench = [(port, t) for port, t in self.bench if t >= limit]

    def _give_up_on_silent_ports(self) -> None:
        """Ostateczny brak odpowiedzi — port dostaje stan domyślny skanu."""
        silent = [(p.port, p.tryno) for p in self.parked.values()] + self.bench
        if silent and self.max_successful_tryno + 1 > self.perf.tryno_cap > 0:
            self.note(
                f"sieć gubi pakiety, a limit retransmisji ({self.perf.tryno_cap}) "
                "się skończył; część portów bez odpowiedzi może być otwarta"
            )
        for port, tryno in silent:
            self.portlist.update_state(
                port, self.portlist.default_state,
                reason=self.portlist.default_reason, tryno=tryno,
            )
        for probe in self.parked.values():
            self._unmatch(probe)
        self.parked.clear()
        self.bench.clear()

    def _ask_again(self, probe: Probe) -> None:
        """
        Cel nie miał z czego odpowiedzieć: to samo pytanie jeszcze raz, z tym
        samym numerem próby. Na odpowiedź na poprzednie nadal czekamy.
        """
        self.late[probe.key] = probe
        self.retry_stack.append((probe.port, probe.tryno))

    def _doubt_silence(self) -> None:
        """
        Błąd ICMP przyszedł po timeoucie, więc nie wiedzieliśmy o zużytym
        żetonie, zaliczając ciszę portów zapytanych tuż po tamtym.
        """
        for queue in (self.parked, self.waiting):
            for key, probe in list(queue.items()):
                if probe.tryno > 0 and not self.icmp.silence_counts(probe.sent_at):
                    del queue[key]
                    self._ask_again(probe)

    def _stop_waiting_for_late_replies(self, now: float) -> None:
        """Po dziesięciokrotności timeoutu odpowiedź już raczej nie przyjdzie."""
        limit = min(MAX_LATE_REPLY_S, self.probe_timeout_s() * 10)
        for queue in (self.late, self.parked):
            while queue:
                key, probe = next(iter(queue.items()))
                if now - probe.sent_at < limit:
                    break
                del queue[key]
                self._unmatch(probe)
                if queue is self.parked:
                    self.bench.append((probe.port, probe.tryno))

    def _forget_other_tries(self, port: int) -> None:
        """
        Port ma już wynik, więc nie trzeba go ponawiać.

        Próby będące jeszcze w locie zostają: ich odpowiedzi nadejdą i mają
        zwolnić okno w zwykły sposób.
        """
        for probe in list(self._matchable.get(port, ())):
            if probe.key not in self.active:
                self._detach(probe)

    def _detach(self, probe: Probe) -> None:
        """Zdejmuje sondę ze wszystkich kolejek."""
        if self.active.pop(probe.key, None) is not None:
            self.group.in_flight -= 1
        for queue in (self.waiting, self.parked, self.late):
            queue.pop(probe.key, None)
        self._unmatch(probe)

    def _unmatch(self, probe: Probe) -> None:
        probes = self._matchable.get(probe.port)
        if probes and probe in probes:
            probes.remove(probe)
            if not probes:
                del self._matchable[probe.port]
            self._on_forget(probe)


# ---------------------------------------------------------------------------
# Wynik skanu
# ---------------------------------------------------------------------------


@dataclass
class HostReport:
    target: Target
    portlists: list[PortList] = field(default_factory=list)   # po jednej na skan
    elapsed_s: float = 0.0
    probes_sent: int = 0
    replies_received: int = 0
    timed_out: bool = False
    host_up: bool = True
    skip_reason: str | None = None
    # wygładzony RTT; nmap pokazuje go jako "latency"
    rtt: TimeoutInfo | None = None
    # ostrzeżenia, które osłabiają wiarygodność wyniku
    notes: list[str] = field(default_factory=list)
    scripts: tuple[ScriptResult, ...] = ()     # skrypty z hostrule
    route: Route | None = None                 # --traceroute
    started_at: float | None = None      # czas zegarowy (time.time())
    listed: bool = False                 # -sL: tylko wypisany, o nic nie pytany

    @property
    def portlist(self) -> PortList:
        """Wyniki jedynego skanu. Przy -sS razem z -sU użyj `portlists`."""
        return self.portlists[0] if self.portlists else PortList()

    @property
    def results(self) -> list[PortResult]:
        """Wszystkie zmierzone porty, najpierw TCP, potem UDP."""
        return [result for ports in self.portlists for result in ports.sorted_results()]

    @property
    def ports_requested(self) -> int:
        return sum(len(ports.requested) for ports in self.portlists)

    @property
    def srtt_us(self) -> int | None:
        return self.rtt.srtt if self.rtt is not None and self.rtt.srtt >= 0 else None

    def add_scan(self, other: HostReport) -> None:
        """Dokłada wyniki kolejnego skanu tego samego hosta, np. -sU po -sS."""
        self.portlists = sorted(
            self.portlists + other.portlists, key=lambda ports: ports.protocol.value
        )
        self.elapsed_s += other.elapsed_s
        self.probes_sent += other.probes_sent
        self.replies_received += other.replies_received
        self.timed_out |= other.timed_out
        self.host_up |= other.host_up
        self.skip_reason = self.skip_reason or other.skip_reason
        self.notes += [note for note in other.notes if note not in self.notes]
        if other.srtt_us is not None:
            self.rtt = other.rtt

    @classmethod
    def without_ports(cls, target: Target, listed: bool = False) -> HostReport:
        """Host, na którym nie było skanu portów: -sL, -sn albo martwy."""
        return cls(
            target=target, host_up=bool(target.up), skip_reason=target.problem,
            rtt=target.rtt, listed=listed,
        )


class StageClock:
    """
    Ile z --host-timeout zostało hostowi w etapie po skanie portów (-sV, skrypty).

    Limit obejmuje wszystko, co robimy z hostem, a etap zaczyna się dla niego, gdy
    przyjdzie jego kolej.
    """

    def __init__(self, opts: ScanOptions):
        self._limit = opts.effective_host_timeout_s()
        self._started: dict[int, float] = {}         # id(raportu) -> chwila

    def left(self, report: HostReport) -> float | None:
        """Sekundy, 0 po przekroczeniu; None = bez limitu."""
        if self._limit <= 0:
            return None
        now = time.monotonic()
        used = report.elapsed_s + now - self._started.setdefault(id(report), now)
        return max(0.0, self._limit - used)


@dataclass
class ScanReport:
    """Dane całego przebiegu. `hosts` bywa puste, gdy wyniki idą strumieniem."""

    # wykonane skany: (typ, porty); puste przy -sn i -sL
    scans: list[tuple[ScanType, list[int]]] = field(default_factory=list)
    hosts: list[HostReport] = field(default_factory=list)
    started_at: float = 0.0
    elapsed_s: float = 0.0
    command_line: str = ""
    services_source: str = "builtin"
    pinged: bool = False                 # czy było wykrywanie hostów
    interrupted: bool = False
    hosts_total: int = 0
    hosts_up: int = 0

    def __post_init__(self) -> None:
        for host in self.hosts:
            self.count(host)

    def count(self, host: HostReport) -> None:
        self.hosts_total += 1
        self.hosts_up += host.host_up


# ---------------------------------------------------------------------------
# Pętla skanowania — odpowiednik ultra_scan()
# ---------------------------------------------------------------------------


class ScanInterrupted(KeyboardInterrupt):
    """
    Ctrl+C w trakcie skanu. Niesie raporty z tym, co zdążyliśmy zmierzyć.

    Dziedziczy po KeyboardInterrupt, więc kto o niej nie wie, zachowa się jak
    przy zwykłym przerwaniu.
    """

    def __init__(self, reports: list[HostReport]):
        super().__init__("przerwano skan")
        self.reports = reports


class Launch(Enum):
    """Co stało się z próbą wysłania sondy."""

    SENT = "sent"            # poszła albo port rozstrzygnął się od ręki
    DEFERRED = "deferred"    # chwilowy brak zasobów, spróbuj ponownie później
    HOST_LOST = "host-lost"  # tego hosta nie da się skanować (skip_reason)


class UltraScan:
    """
    Pętla wspólna dla wszystkich typów skanów.

    Jeden obrót: retransmisje -> nowe porty -> nasłuch -> timeouty. Wszystkie
    hosty grupy są skanowane równolegle, po jednej sondzie na zmianę.

    Podklasa dostarcza cztery rzeczy: `_launch` (wyślij sondę), `_poll`
    (czekaj na odpowiedzi i zgłoś je przez `_answer`), `_release` (zwolnij
    zasoby sondy) i `_ping_score` (czy port nadaje się na ping czasowy).
    """

    late_replies = False
    # stan portu, który nie odpowiedział
    default_state = PortState.FILTERED
    # w jakiej kolejności opróżniać kolejki hosta
    send_order = ("waiting", "retry_stack", "ports_todo")

    def __init__(self, opts: ScanOptions, perf: ScanPerformanceVars | None = None):
        self.opts = opts
        self.perf = perf or opts.build_perf()
        self.group = GroupScanStats(opts, self.perf)
        # hosty w trakcie skanowania i te, które czekają na swoją kolej
        self.incomplete: list[HostScanStats] = []
        self._queue: deque[HostScanStats] = deque()
        # Kursor, a nie start od zera: okno grupy zamyka się w połowie obchodu
        # i bez pamięci, na kim przerwano, hosty z końca listy nie dostałyby
        # sondy, dopóki początek listy ma co wysyłać.
        self._cursor = 0
        self._deferred_until = float("-inf")
        # Ukończony host, który odpowiadał: punkt odniesienia dla całej grupy,
        # gdy wszystkie pozostałe milczą (patrz _send_group_ping)
        self._ping_host: HostScanStats | None = None
        self._last_group_ping_at = float("-inf")
        self._probes_at_last_group_ping = 0
        self._hosts_total = 0

    # -- do zaimplementowania w podklasach ----------------------------------

    def _launch(self, host: HostScanStats, port: int, tryno: int, ping: bool = False) -> Launch:
        raise NotImplementedError

    def _poll(self, timeout: float) -> None:
        raise NotImplementedError

    def _release(self, probe: Probe) -> None:
        """Zwalnia zasoby sondy (domyślnie nie ma żadnych)."""

    def _ping_score(self, port: int, state: PortState) -> int:
        """Jak dobrze port nadaje się na ping czasowy; 0 = wcale."""
        return 0

    def _resources_left(self) -> bool:
        """Dodatkowa bramka na wysyłkę, np. limit deskryptorów."""
        return True

    def _host_done(self, host: HostScanStats) -> None:
        """Wołane, gdy host wypada z pętli."""

    # -- API ----------------------------------------------------------------

    def _make_host(self, target: Target) -> HostScanStats:
        return HostScanStats(
            target, self.opts, self.perf, group=self.group,
            late_replies=self.late_replies, default_state=self.default_state,
            on_forget=self._release,
        )

    def _run(self, hosts: list[HostScanStats]) -> list[HostReport]:
        """Skanuje podane hosty i zwraca raporty w tej samej kolejności."""
        reports: dict[int, HostReport] = {}
        self._hosts_total = len(hosts)
        self._queue.extend(hosts)
        self._reap(reports)
        try:
            while self.incomplete:
                self._send_timing_pings()
                for queue in self.send_order:
                    self._round_robin(queue)
                self._wait_for_replies()
                self._process_timeouts()
                self._reap(reports)
                if self.opts.on_progress:
                    self.opts.on_progress(self._completion)
        except KeyboardInterrupt:
            for host in hosts:
                if id(host) not in reports:
                    self._skip_host(host, "przerwano przez użytkownika")
                    self._finish(host, reports)
            raise ScanInterrupted([reports[id(host)] for host in hosts]) from None
        return [reports[id(host)] for host in hosts]

    def _completion(self) -> float:
        """Ułamek zrobionej pracy — odpowiednik getCompletionFraction()."""
        done = self._hosts_total - len(self.incomplete) - len(self._queue)
        return (done + sum(host.completion() for host in self.incomplete)) / self._hosts_total

    # -- wysyłanie ----------------------------------------------------------

    def _can_send(self, now: float) -> bool:
        return (
            now >= self._deferred_until
            and self._resources_left()
            and self.group.send_ok(now)
        )

    def _round_robin(self, queue: str) -> None:
        """
        Obchodzi w kółko hosty, które mają coś w podanej kolejce, po jednej
        sondzie na zmianę, dopóki ktokolwiek wysyła i okno grupy pozwala.
        """
        if not self._can_send(clock()):
            return
        step = {
            "waiting": self._retransmit,
            "retry_stack": self._send_from_retry_stack,
            "ports_todo": self._send_fresh_port,
        }[queue]
        start = self._cursor
        ring = deque(
            host for host in self.incomplete[start:] + self.incomplete[:start]
            if getattr(host, queue)
        )
        idle, last_sender = 0, None
        while idle < len(ring):
            now = clock()
            if not self._can_send(now):
                break
            host = ring.popleft()
            if step(host, now):
                idle, last_sender = 0, host
            else:
                idle += 1
            if getattr(host, queue):
                ring.append(host)
        if last_sender is not None:
            self._cursor = self.incomplete.index(last_sender) + 1

    def _try_launch(self, host: HostScanStats, port: int, tryno: int, ping: bool = False) -> bool:
        outcome = self._launch(host, port, tryno, ping)
        if outcome is Launch.DEFERRED:
            self._deferred_until = clock() + DEFER_S
        return outcome is Launch.SENT

    # Każdy krok zwraca True tylko wtedy, gdy coś wysłał. Nieudana próba
    # zostawia port w kolejce, z której pochodził, z tym samym numerem próby.

    def _retransmit(self, host: HostScanStats, now: float) -> bool:
        if not host.waiting or not host.send_ok(now):
            return False
        # Od najnowszej, jak nmap: gdy cel limituje odpowiedzi, lepiej drążyć
        # kilka portów, niż każdemu po kolei zmarnować próbę. Skan UDP zmarnowanych
        # prób nie liczy, więc idzie zwyczajnie, od najstarszej.
        waiting = host.waiting.values()
        probe = next(reversed(waiting) if host.icmp is None else iter(waiting))
        if host.hold_for_rate_limit(probe.tryno + 1, now):
            return False
        if not self._try_launch(host, probe.port, probe.tryno + 1):
            return False
        host.mark_retransmitted(probe)
        return True

    def _send_from_retry_stack(self, host: HostScanStats, now: float) -> bool:
        if not host.retry_stack or not host.send_ok(now):
            return False
        if host.hold_for_rate_limit(host.retry_stack[-1][1], now):
            return False
        # Zdejmujemy PRZED wysyłką: odpowiedź na -sT potrafi przyjść od razu
        # i podnieść limit prób, a to dokłada na ten stos kolejne wpisy.
        port, tryno = host.retry_stack.pop()
        if self._try_launch(host, port, tryno):
            return True
        if host.skip_reason is None:
            host.retry_stack.append((port, tryno))
        return False

    def _send_fresh_port(self, host: HostScanStats, now: float) -> bool:
        if not host.ports_todo or not host.send_ok(now):
            return False
        if not self._try_launch(host, host.ports_todo[0], 0):
            return False
        host.ports_todo.popleft()
        return True

    def _send_timing_pings(self) -> None:
        """
        Odpowiednik doAnyPings().

        Gdy od ponad sekundy nikt nie odpowiada, nie wiadomo, czy to firewall,
        czy zator. Sonda do portu, który już raz odpowiedział, rozstrzyga:
        odpowiedź otwiera okno szybciej, cisza je zmniejsza.
        """
        now = clock()
        quiet_s = self.perf.pingtime_us / 1_000_000
        for host in self.incomplete:
            if (
                host.ping_port is None
                or host.hold_until is not None    # pauza jest dla ponawianej sondy
                or host.probes_sent < host.probes_at_last_ping + 10
                or now - host.last_reply_at <= quiet_s
                or now - host.last_ping_at <= quiet_s
                or not host.send_ok(now)
                or not self._can_send(now)
            ):
                continue
            if self._try_launch(host, host.ping_port, host.pings_sent, ping=True):
                host.pings_sent += 1
                host.last_ping_at = now
                host.probes_at_last_ping = host.probes_sent
        self._send_group_ping(now, quiet_s)

    def _send_group_ping(self, now: float, quiet_s: float) -> None:
        """
        Ping do hosta, który już skończył.

        Przy wykrywaniu hostów żywe kończą od razu, a zostają adresy, które
        milczą, bo nikogo tam nie ma. Bez tego pingu okno grupy zostałoby
        takie, jakie było po ostatniej odpowiedzi, i /24 trwałoby kilka razy
        dłużej.
        """
        host = self._ping_host
        if (
            host is None
            or host.active
            or self.group.probes_sent < self._probes_at_last_group_ping + 20
            or now - self.group.last_reply_at <= quiet_s
            or now - self._last_group_ping_at <= quiet_s
            or not self._can_send(now)
        ):
            return
        if self._try_launch(host, host.ping_port, host.pings_sent, ping=True):
            host.pings_sent += 1
            self._last_group_ping_at = now
            self._probes_at_last_group_ping = self.group.probes_sent

    # -- nasłuch i timeouty -------------------------------------------------

    def _next_event_at(self, now: float) -> float:
        """Najbliższa chwila, w której pętla będzie miała co robić."""
        can_send = self._can_send(now)
        has_deadline = self.opts.effective_host_timeout_s() > 0
        wake = now + (MAX_WAIT_WITH_PROGRESS_S if self.opts.on_progress else MAX_WAIT_S)
        for blocked_until in (self._deferred_until, self.group.send_no_earlier_than):
            if blocked_until > now:
                wake = min(wake, blocked_until)
        if any(host.sendable() for host in self.incomplete):
            wake = min(wake, self.group.send_no_later_than)
        if self._ping_host is not None:
            wake = min(wake, self._ping_host.next_timeout_at())
        for host in self.incomplete:
            if host.completed():
                return now
            wake = min(wake, host.next_timeout_at(), host.give_up_at())
            if has_deadline:
                wake = min(wake, host.deadline)
            if can_send:
                wake = min(wake, host.next_send_at(now))
            if wake <= now:
                return now
        return wake

    def _wait_for_replies(self) -> None:
        now = clock()
        self.group.listening(now)
        self._poll(self._next_event_at(now) - now)
        self.group.listening(clock())

    def _answer(
        self,
        host: HostScanStats,
        probe: Probe,
        state: PortState,
        reason: Reason,
        now: float,
        reason_ttl: int | None = None,
    ) -> None:
        """Wspólna droga każdej rozpoznanej odpowiedzi."""
        if probe.ping:
            host.register_ping_reply(probe, now)
            return
        host.register_reply(probe, state, reason, now, reason_ttl=reason_ttl)
        score = self._ping_score(probe.port, state)
        if score > host.ping_score:
            host.ping_port, host.ping_score = probe.port, score

    def _process_timeouts(self) -> None:
        now = clock()
        has_deadline = self.opts.effective_host_timeout_s() > 0
        for host in self.incomplete:
            if has_deadline and host.host_timed_out(now) and not host.completed():
                host.timed_out = True
                host.abandon()
                continue
            host.process_timeouts(now)
        if self._ping_host is not None:
            self._ping_host.process_timeouts(now)

    # -- koniec pracy nad hostem --------------------------------------------

    def _skip_host(self, host: HostScanStats, reason: str) -> None:
        """Hosta nie da się skanować dalej — zapisujemy powód i kończymy z nim."""
        host.skip_reason = reason
        host.abandon()

    def _reap(self, reports: dict[int, HostReport]) -> None:
        """Zdejmuje z pętli hosty, z którymi skończyliśmy, i dobiera następne."""
        still_running = []
        candidates = deque(self.incomplete)
        while candidates or (self._queue and len(still_running) < MAX_ACTIVE_HOSTS):
            host = candidates.popleft() if candidates else self._queue.popleft()
            if host.completed():
                self._finish(host, reports)
            else:
                still_running.append(host)
        self.incomplete = still_running
        self.group.hosts_left = len(still_running) + len(self._queue)

    def _finish(self, host: HostScanStats, reports: dict[int, HostReport]) -> None:
        host.forget_all_probes()
        self._host_done(host)
        # Host przerwany (--host-timeout) ani pominięty NIE dostaje stanu
        # domyślnego dla reszty portów: byłyby to wyniki zmyślone, a -oG
        # i -oJ, które się parsuje, nie odróżniłyby ich od zmierzonych.
        if host.skip_reason is None and not host.timed_out:
            host.finalize()
        reports[id(host)] = self._build_report(host)
        self._consider_ping_host(host)

    def _consider_ping_host(self, host: HostScanStats) -> None:
        """Świeżo ukończony host zastępuje poprzedniego, jeśli jest nie gorszy."""
        current = self._ping_host
        if host.ping_port is not None and not host.skip_reason and (
            current is None or (not current.active and host.ping_score >= current.ping_score)
        ):
            self._ping_host = host

    def _build_report(self, host: HostScanStats) -> HostReport:
        now = clock()
        elapsed = now - host.started_at if host.started_at is not None else 0.0
        return HostReport(
            target=host.target,
            portlists=[host.portlist],
            elapsed_s=elapsed,
            started_at=time.time() - elapsed,
            probes_sent=host.probes_sent,
            replies_received=host.replies_received,
            timed_out=host.timed_out,
            # przerwany w połowie też żyje: coś już na nim zmierzyliśmy
            host_up=host.skip_reason is None or bool(host.portlist.results),
            skip_reason=host.skip_reason,
            rtt=replace(host.to),     # kopia: ukończony host może być jeszcze pingowany
            notes=list(host.notes),
        )


# ---------------------------------------------------------------------------
# Pomocnicze
# ---------------------------------------------------------------------------


def max_sockets_allowed() -> int:
    """
    Ile deskryptorów możemy bezpiecznie trzymać otwartych.

    nmap czyta getrlimit(RLIMIT_NOFILE) i zostawia zapas (MAX_SOCKETS);
    robimy to samo, bo connect scan to głównie zarządzanie deskryptorami.
    """
    if sys.platform == "win32":
        # Tam ogranicza nas nie RLIMIT_NOFILE (nie ma go), a FD_SETSIZE
        # w select(); patrz WINDOWS_MAX_SOCKETS w constants.py.
        return WINDOWS_MAX_SOCKETS

    if resource is None:
        return DEFAULT_MAX_SOCKETS

    try:
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (ValueError, OSError):
        return DEFAULT_MAX_SOCKETS

    if soft in (resource.RLIM_INFINITY, -1):
        return DEFAULT_MAX_SOCKETS

    # zapas na stdin/stdout/stderr, pliki wyjściowe i bufor bezpieczeństwa
    return max(8, min(DEFAULT_MAX_SOCKETS, soft - 32))


def pick_source_port(requested: int | None = None) -> int:
    """
    Wybiera port źródłowy dla SYN scan.

    nmap pozwala wymusić go przez --source-port (przydatne przy regułach
    firewalla przepuszczających ruch z portu 53 albo 20).
    """
    if requested:
        return requested
    span = MAX_EPHEMERAL_PORT - MIN_EPHEMERAL_PORT
    return MIN_EPHEMERAL_PORT + int.from_bytes(os.urandom(2), "big") % span


def raw_scan_available() -> bool:
    """
    Czy ten proces może skanować surowymi pakietami.

    Sprawdzamy to wprost, a nie przez uid 0: root w kontenerze często nie ma
    CAP_NET_RAW, a zwykły użytkownik może je mieć z setcap. Poza Linuksem
    odpowiedź brzmi zawsze "nie", patrz raw_socket_hint() w scan_raw.py.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP).close()
    except OSError:
        return False
    return True
