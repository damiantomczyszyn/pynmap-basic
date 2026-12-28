"""
Śledzenie trasy na routerach symulowanych w pamięci, z wirtualnym zegarem.

    net = Routers({"10.9.0.1": ["10.1.0.1", None, "10.3.0.1"]})     # drugi router milczy
    routes = net.trace()
"""

from __future__ import annotations

import heapq
import itertools
import random

import pytest

from pynmap import traceroute as module
from pynmap.constants import Reason
from pynmap.engine import HostReport, ScanOptions
from pynmap.route_probes import ANSWER_TIMEOUT_S, ECHO, Answer, Probe
from pynmap.targets import Target
from pynmap.timing import TimeoutInfo
from pynmap.traceroute import (
    MAX_IN_FLIGHT,
    MAX_TTL,
    Hop,
    Trace,
    TraceOptions,
    Tracer,
    distance,
)

ME = "10.0.0.1"
SEND_COST_S = 0.00001
MAX_IDLE_WAITS = 50                      # tyle obrotów pętli bez skutku znaczy, że się zapętliła


class Routers:
    """
    Transport dla Tracera, zegar i sieć w jednym.

    `paths` mówi, jakie routery są przed celem; None to router, który nie odsyła
    "time exceeded". Zachowania, których tak się nie opisze, testy nadpisują w reply().
    """

    max_waiting = 1000

    def __init__(
        self, paths: dict[str, list[str | None]], rtt_s: float = 0.01, silent=(),
        one_by_one: bool = False,
    ):
        self.paths, self.rtt_s, self.silent = paths, rtt_s, set(silent)
        if one_by_one:                                       # następna sonda po odpowiedzi
            self.max_waiting = 1
        self.now = 1000.0
        self.sent: list[tuple[float, str, int]] = []         # kiedy, do kogo, z jakim TTL
        self._coming: list[tuple[float, int, Answer]] = []
        self._order = itertools.count()
        self._idle = 0

    # -- sieć ----------------------------------------------------------------

    def reply(self, probe) -> tuple[str, Reason | None, int | None] | None:
        """(nadawca, błąd ICMP, TTL odpowiedzi) albo None, gdy cisza."""
        path = self.paths[probe.target.ip]
        if probe.ttl <= len(path):
            router = path[probe.ttl - 1]
            return router and (router, Reason.TIMEEXCEEDED, 256 - probe.ttl)
        if probe.target.ip in self.silent:
            return None
        return probe.target.ip, None, 64 - len(path)

    def delay_s(self, probe) -> float:
        return self.rtt_s

    # -- transport -----------------------------------------------------------

    def send(self, probe) -> None:
        self.now += SEND_COST_S
        self.sent.append((self.now, probe.target.ip, probe.ttl))
        found = self.reply(probe)
        if found:
            sender, error, ttl = found
            delay = self.delay_s(probe)
            answer = Answer(probe, probe.questions[0], sender, delay * 1000, ttl, error)
            heapq.heappush(self._coming, (self.now + delay, next(self._order), answer))

    def wait(self, timeout_s: float) -> list[Answer]:
        end = self.now + max(0.0, timeout_s)
        if self._coming:
            end = min(end, max(self.now, self._coming[0][0]))
        self._idle = self._idle + 1 if end == self.now else 0
        assert self._idle < MAX_IDLE_WAITS, "pętla kręci się w miejscu"
        self.now = end
        ready = []
        while self._coming and self._coming[0][0] <= self.now:
            ready.append(heapq.heappop(self._coming)[2])
        return ready

    def close(self) -> None:
        pass

    # -- wygodne wywołanie ---------------------------------------------------

    def trace(self, targets=None, opts=None, options=None, first_ttl=10) -> dict:
        options = options or TraceOptions()
        traces = [Trace(Target(ip), ME, (ECHO,), first_ttl) for ip in targets or self.paths]
        Tracer(self, opts or ScanOptions(), options).run(traces)
        assert all(trace.finished for trace in traces)
        return {trace.target.ip: trace.route() for trace in traces}

    def asked(self, ip=None) -> list[int]:
        return [ttl for _at, target, ttl in self.sent if ip in (None, target)]


@pytest.fixture(autouse=True)
def _virtual_clock(monkeypatch):
    """Tracer czyta zegar z ostatnio utworzonej sieci."""
    created = []
    original = Routers.__init__

    def remember(self, *args, **kwargs):
        original(self, *args, **kwargs)
        created.append(self)

    monkeypatch.setattr(Routers, "__init__", remember)
    monkeypatch.setattr(module, "clock", lambda: created[-1].now)


def _addresses(route) -> list[str | None]:
    assert [hop.ttl for hop in route.hops] == list(range(1, len(route.hops) + 1))
    return [hop.address for hop in route.hops]


TARGET = "10.9.0.1"
THREE = ["10.1.0.1", "10.2.0.1", "10.3.0.1"]


# ---------------------------------------------------------------------------
# Jeden cel
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ttl, hops", [
    (64, 1), (63, 2), (61, 4), (33, 32), (32, 1), (30, 3), (128, 1), (120, 9), (255, 1), (250, 6),
    (129, 127), (1, 32),
])
def test_distance_from_the_ttl_of_a_reply(ttl, hops):
    assert distance(ttl) == hops


@pytest.mark.parametrize("first_ttl", [1, 2, 3, 4, 5, 10, 30, 99])
def test_route_is_the_same_wherever_we_start(first_ttl):
    net = Routers({TARGET: THREE})
    route = net.trace(first_ttl=first_ttl)[TARGET]
    assert _addresses(route) == [*THREE, TARGET]
    assert route.question is ECHO and route.stopped_by is None
    assert all(hop.rtt_ms == pytest.approx(10) for hop in route.hops)


def test_known_distance_costs_one_packet_per_hop():
    net = Routers({TARGET: THREE}, one_by_one=True)
    net.trace(first_ttl=4)
    assert net.asked() == [4, 3, 2, 1]


def test_target_next_door():
    net = Routers({TARGET: []})
    assert _addresses(net.trace()[TARGET]) == [TARGET]


def test_reply_ttl_tells_where_to_go_down():
    net = Routers({TARGET: THREE}, one_by_one=True)
    net.trace(first_ttl=20)
    assert net.asked() == [20, 4, 3, 2, 1]


@pytest.mark.parametrize("claimed", [1, 2, 9, 40, None])
def test_wrong_reply_ttl_does_not_spoil_the_route(claimed):
    """TTL odpowiedzi to tylko podpowiedź: droga powrotna bywa inna, a tunele ją ukrywają."""
    class Liar(Routers):
        def reply(self, probe):
            sender, error, ttl = super().reply(probe)
            if sender == TARGET:
                ttl = claimed and 65 - claimed
            return sender, error, ttl

    assert _addresses(Liar({TARGET: THREE}).trace()[TARGET]) == [*THREE, TARGET]


def test_silent_router_is_asked_three_times_a_second_apart():
    net = Routers({TARGET: ["10.1.0.1", None, "10.3.0.1"]})
    route = net.trace(first_ttl=4)[TARGET]
    assert _addresses(route) == ["10.1.0.1", None, "10.3.0.1", TARGET]
    assert route.hops[1].rtt_ms is None
    times = [at for at, _ip, ttl in net.sent if ttl == 2]
    assert len(times) == 3
    assert all(later - earlier > 0.99 * ANSWER_TIMEOUT_S
               for earlier, later in itertools.pairwise(times))
    assert net.now - 1000 < 3.1


def test_max_retries_limits_resends():
    net = Routers({TARGET: ["10.1.0.1", None, "10.3.0.1"]})
    net.trace(first_ttl=4, opts=ScanOptions(max_retries=0))
    assert net.asked().count(2) == 1


def test_silent_target_is_followed_to_the_end_but_quickly():
    """nmap stoi, dopóki każda sonda nie doczeka swojej sekundy; tu zajmuje to 9 s."""
    net = Routers({TARGET: THREE}, silent=[TARGET])
    route = net.trace()[TARGET]
    assert _addresses(route) == [*THREE, *[None] * (MAX_TTL - 3)]
    assert len(net.sent) == 3 + 3 * (MAX_TTL - 3)
    assert net.now - 1000 < 3.4


def test_new_questions_go_before_repeats():
    """Cel milczy i jest bliżej, niż zakładaliśmy: szybciej odezwą się routery przed nim."""
    net = Routers({TARGET: THREE}, silent=[TARGET], one_by_one=True)
    net.trace(first_ttl=5)
    assert net.asked() == [5, 4, 3, 2, 1, *range(6, 31), *[5, 4, *range(6, 31)] * 2]


def test_every_host_gets_its_turn():
    """Host, którego sondy giną, nie pyta częściej niż pozostałe."""
    ips = [f"10.9.0.{n}" for n in range(1, 5)]
    net = Routers(dict.fromkeys(ips, []), silent=ips, one_by_one=True)
    net.trace(first_ttl=1)
    asked = [ip for _at, ip, _ttl in net.sent]
    assert asked == ips * (3 * MAX_TTL)


def test_nothing_is_awaited_beyond_the_target():
    class OnlyOnce(Routers):
        def reply(self, probe):
            return None if probe.ttl > 4 else super().reply(probe)

    net = OnlyOnce({TARGET: THREE})
    net.trace(first_ttl=10)
    assert len(net.sent) == 10 and net.now - 1000 < 0.1


def test_lost_packets_are_sent_again():
    class Lossy(Routers):
        def reply(self, probe):
            return super().reply(probe) if probe.tryno == 1 else None

    assert _addresses(Lossy({TARGET: THREE}).trace()[TARGET]) == [*THREE, TARGET]


def test_late_answer_is_better_than_none():
    class Slow(Routers):
        def delay_s(self, probe):
            return 2.5 if probe.ttl == 2 and probe.tryno == 0 else 0.01

        def reply(self, probe):
            return None if probe.ttl == 2 and probe.tryno else super().reply(probe)

    route = Slow({TARGET: THREE}).trace(first_ttl=4)[TARGET]
    assert _addresses(route) == [*THREE, TARGET]
    assert route.hops[1].rtt_ms == pytest.approx(2500)


def test_first_answer_wins():
    """Druga odpowiedź na to samo pytanie niczego nie zmienia."""
    class Twice(Routers):
        def delay_s(self, probe):
            return 1.2 if probe.tryno == 0 else 0.5

    net = Twice({TARGET: THREE, "10.9.0.2": []}, silent=["10.9.0.2"])     # drugi przedłuża pracę
    route = net.trace(first_ttl=4)[TARGET]
    assert [hop.rtt_ms for hop in route.hops] == [pytest.approx(1200)] * 4


@pytest.mark.parametrize("error", [Reason.PORTUNREACH, Reason.HOSTPROHIBITED, Reason.TIMEEXCEEDED])
def test_error_from_the_target_itself_is_also_the_end(error):
    """Zamknięty port UDP odpowiada błędem ICMP. To nie router, który odmówił."""
    class Closed(Routers):
        def reply(self, probe):
            sender, icmp, ttl = super().reply(probe)
            return sender, error if sender == TARGET else icmp, ttl

    route = Closed({TARGET: THREE}).trace()[TARGET]
    assert _addresses(route) == [*THREE, TARGET] and route.stopped_by is None


# ---------------------------------------------------------------------------
# Router, który odmawia
# ---------------------------------------------------------------------------


class Refusing(Routers):
    """Trzeci router zna tylko odpowiedź "tam się nie dostaniesz"."""

    def reply(self, probe):
        if probe.ttl <= 3:
            return THREE[probe.ttl - 1], Reason.TIMEEXCEEDED, 256 - probe.ttl
        return THREE[2], Reason.HOSTUNREACH, 62


@pytest.mark.parametrize("first_ttl", [1, 3, 4, 10, 30])
def test_route_ends_at_the_router_that_refused(first_ttl):
    net = Refusing({TARGET: THREE}, one_by_one=True)
    route = net.trace(first_ttl=first_ttl)[TARGET]
    assert _addresses(route) == THREE
    assert route.stopped_by is Reason.HOSTUNREACH
    assert max(net.asked()) <= max(first_ttl, 4)


def test_refusal_is_shown_where_it_came_from_when_the_router_is_silent():
    class OnlyRefuses(Refusing):
        def reply(self, probe):
            return None if probe.ttl == 3 else super().reply(probe)

    route = OnlyRefuses({TARGET: THREE}).trace()[TARGET]
    assert _addresses(route) == [*THREE[:2], None, THREE[2]]


@pytest.mark.parametrize("refused", [{4}, {10}, {6}, {4, 7, 9}, {2, 10}, set(range(1, 10))])
def test_target_that_answers_outweighs_a_refusal(refused):
    """
    Bywa, że router odrzuca tylko część pakietów: ma limit albo jedno z równoległych
    łączy nie działa. Odmowa przychodzi z bliska, więc wcześniej niż odpowiedź celu.
    """
    class SometimesRefusing(Routers):
        def reply(self, probe):
            if probe.ttl in refused:
                return THREE[0], Reason.HOSTUNREACH, 64
            return super().reply(probe)

        def delay_s(self, probe):
            return 0.001 if probe.ttl in refused else 0.05 * probe.ttl

    path = [*THREE, "10.4.0.1", "10.5.0.1"]
    route = SometimesRefusing({TARGET: path}).trace(first_ttl=10)[TARGET]
    reached = min({6, 7, 10} - refused)                       # cel jest o sześć skoków stąd
    assert route.stopped_by is None
    assert _addresses(route) == [
        None if ttl in refused else address
        for ttl, address in enumerate([*path, *[TARGET] * (reached - 5)], 1)]


def test_refused_probes_are_not_repeated():
    """Odmowa dotarła jedna, bo router ma limit. Po resztę nie warto pytać drugi raz."""
    class RefusingOnce(Routers):
        def reply(self, probe):
            if probe.ttl <= 3:
                return super().reply(probe)
            return (THREE[2], Reason.HOSTUNREACH, 62) if probe.ttl == 7 else None

    net = RefusingOnce({TARGET: THREE})
    route = net.trace(first_ttl=10)[TARGET]
    assert _addresses(route) == THREE and route.stopped_by is Reason.HOSTUNREACH
    assert max(net.asked().count(ttl) for ttl in range(7, 11)) == 1


def test_late_refusal_does_not_slow_down_the_rest():
    """Hosta w swojej sieci router szuka przez ARP i dopiero po 3 s pisze, że go nie ma."""
    gone = "10.9.0.2"

    class NoSuchHost(Routers):
        def reply(self, probe):
            if probe.target.ip == gone and probe.ttl > 3:
                return THREE[2], Reason.HOSTUNREACH, 62
            return super().reply(probe)

        def delay_s(self, probe):
            return 3.0 if probe.target.ip == gone and probe.ttl > 3 else 0.01

    net = NoSuchHost({TARGET: THREE, gone: THREE}, silent=[TARGET])
    routes = net.trace()
    assert routes[gone].stopped_by is Reason.HOSTUNREACH and _addresses(routes[gone]) == THREE
    assert len(routes[TARGET].hops) == MAX_TTL
    assert net.now - 1000 < 6


@pytest.mark.parametrize("nearest_first", [True, False])
def test_order_of_refusals_does_not_matter(nearest_first):
    """Router, który tylko odmawia: jego miejsce zdradza najbliższa z odmów."""
    class Refusing(Routers):
        def reply(self, probe):
            if probe.ttl <= 2:
                return super().reply(probe)
            return (THREE[2], Reason.ADMINPROHIBITED, 62) if probe.ttl > 3 else None

        def delay_s(self, probe):
            return 0.01 * (probe.ttl if nearest_first else 11 - probe.ttl)

    route = Refusing({TARGET: THREE}).trace(first_ttl=10)[TARGET]
    assert _addresses(route) == [*THREE[:2], None, THREE[2]]
    assert route.stopped_by is Reason.ADMINPROHIBITED


def test_refusal_of_everything_starts_at_the_gateway():
    class Closed(Routers):
        def reply(self, probe):
            return THREE[0], Reason.ADMINPROHIBITED, 64

    route = Closed({TARGET: THREE}).trace()[TARGET]
    assert _addresses(route) == THREE[:1] and route.stopped_by is Reason.ADMINPROHIBITED


def test_own_kernel_is_not_a_router():
    """Gdy brama nie odpowiada na ARP, "host unreachable" przysyła nam własny komputer."""
    class DeadGateway(Routers):
        def reply(self, probe):
            return ME, Reason.HOSTUNREACH, 64

    route = DeadGateway({TARGET: []}).trace()[TARGET]
    assert _addresses(route) == [None] * MAX_TTL and route.stopped_by is None


# ---------------------------------------------------------------------------
# Wiele celów
# ---------------------------------------------------------------------------


def test_hosts_behind_the_same_routers_share_the_way():
    paths = {f"10.9.0.{n}": THREE for n in range(1, 65)}
    net = Routers(paths)
    routes = net.trace(first_ttl=4)
    assert all(_addresses(routes[ip]) == [*THREE, ip] for ip in paths)
    # nmap: po dwa pakiety na host i reszta trasy raz. Osobno byłoby 4 * 64 = 256.
    # Pierwsze dziesięć wychodzi, zanim cokolwiek wiadomo, stąd mały zapas.
    assert len(net.sent) <= 2 * 64 + 2 + 2 * MAX_IN_FLIGHT


def test_shared_silent_router_is_not_asked_by_everyone():
    paths = {f"10.9.0.{n}": ["10.1.0.1", None, "10.3.0.1"] for n in range(1, 33)}
    net = Routers(paths)
    routes = net.trace(first_ttl=4)
    assert all(_addresses(routes[ip]) == ["10.1.0.1", None, "10.3.0.1", ip] for ip in paths)
    assert net.asked().count(2) <= 3 * MAX_IN_FLIGHT


def test_late_answer_helps_the_leader():
    """B idzie już za A, gdy przychodzi odpowiedź, której A nie dostał. A nie musi ponawiać."""
    a, b = "10.9.0.1", "10.9.0.2"

    class Unlucky(Routers):
        def reply(self, probe):
            lost = probe.target.ip == a and probe.ttl == 2
            return None if lost else super().reply(probe)

        def delay_s(self, probe):
            return 0.05 if probe.ttl == 2 else 0.01

    net = Unlucky({a: THREE, b: THREE})
    routes = net.trace(first_ttl=4)
    assert _addresses(routes[a]) == [*THREE, a] and _addresses(routes[b]) == [*THREE, b]
    assert net.asked().count(2) == 2 and net.now - 1000 < 0.1


def test_hop_learned_from_others_is_not_asked():
    trace = Trace(Target(TARGET), ME, (ECHO,), first_ttl=4)
    trace.record(Answer(Probe(Target("10.9.0.2"), (ECHO,), 3), ECHO, THREE[2], 1.0))
    assert [trace.next_probe().ttl for _ in range(4)] == [4, 2, 1, 5]


def test_only_the_leader_repeats_questions_about_the_shared_part():
    net = Routers({TARGET: ["10.1.0.1", None, "10.3.0.1"],
                   "10.9.0.2": ["10.1.0.1", None, "10.3.0.1"]})
    net.trace(first_ttl=4)
    assert net.asked(TARGET).count(2) == 3
    assert net.asked("10.9.0.2").count(2) == 1         # wysłane, zanim było wiadomo


def test_next_group_uses_what_the_previous_one_learned():
    options = TraceOptions()
    Routers({TARGET: THREE}).trace(options=options)
    net = Routers({"10.9.0.2": THREE, "10.9.0.3": [*THREE, "10.4.0.1"]}, one_by_one=True)
    routes = net.trace(options=options, first_ttl=5)
    assert _addresses(routes["10.9.0.2"]) == [*THREE, "10.9.0.2"]
    assert _addresses(routes["10.9.0.3"]) == [*THREE, "10.4.0.1", "10.9.0.3"]
    assert min(net.asked()) == 3                       # dalej wiadomo od poprzedniej grupy


def test_route_through_a_router_that_someone_else_knows():
    """Host, który trafił na znany router, dostaje skoki, o które sam nie pytał."""
    paths = {"10.9.0.1": ["10.1.0.1", "10.2.0.1"], "10.9.0.2": ["10.1.0.1", "10.2.0.1", "10.5.0.1"]}
    net = Routers(paths, one_by_one=True)
    routes = net.trace(first_ttl=4)
    assert _addresses(routes["10.9.0.2"]) == [*paths["10.9.0.2"], "10.9.0.2"]
    assert len(net.sent) < sum(len(path) + 1 for path in paths.values()) + 1


def test_two_hosts_do_not_wait_for_each_other():
    """
    A trafia na router znany od B i zostawia mu resztę trasy. Potem przychodzi spóźniona
    odpowiedź do A, więc B trafia na router znany od A. Któryś musi iść dalej.
    """
    a, b = "10.9.0.1", "10.9.0.2"
    delays = {(b, 7): 0.010, (a, 7): 0.020, (a, 6): 0.030, (b, 6): 0.040}

    class Crossed(Routers):
        def delay_s(self, probe):
            return delays.get((probe.target.ip, probe.ttl), 0.050)

    path = [f"10.{ttl}.0.1" for ttl in range(1, 9)]
    net = Crossed({a: path, b: path})
    routes = net.trace(first_ttl=10)
    assert net.sent[6][1:] == (a, 7) and net.sent[9][1:] == (b, 6)        # pierwsza dziesiątka
    assert _addresses(routes[a]) == [*path, a] and _addresses(routes[b]) == [*path, b]


def test_route_is_put_together_from_everyone_we_follow():
    """Idziemy za A od piątego skoku, a on za B od trzeciego. Własne odpowiedzi są pierwsze."""
    def trace(ip, hops):
        found = Trace(Target(ip), ME, (ECHO,))
        found.hops = {ttl: Hop(ttl, address) for ttl, address in hops.items()}
        found.reached = max(hops)
        return found

    b = trace("10.9.0.3", {1: "10.1.0.3", 2: "10.2.0.3", 3: "10.3.0.3", 4: "10.9.0.3"})
    a = trace("10.9.0.2", {3: "10.3.0.3", 4: "10.4.0.2", 5: "10.5.0.2", 6: "10.9.0.2"})
    t = trace(TARGET, {2: "10.2.0.1", 5: "10.5.0.2", 6: TARGET})
    a.follow(b, 3)
    t.follow(a, 5)
    assert _addresses(t.route()) == [
        "10.1.0.3", "10.2.0.1", "10.3.0.3", "10.4.0.2", "10.5.0.2", TARGET]
    b.follow(t, 2)                       # B szedłby za sobą samym
    assert b.leader is None
    assert [t.owner(ttl) for ttl in range(1, 7)] == [b, b, a, a, t, t]


def test_routing_loop_ends_at_ttl_30():
    class Loop(Routers):
        def reply(self, probe):
            return THREE[probe.ttl % 2], Reason.TIMEEXCEEDED, 255

    net = Loop({TARGET: [], "10.9.0.2": []})
    routes = net.trace()
    assert all(len(route.hops) == MAX_TTL for route in routes.values())
    assert len(net.sent) <= 2 * MAX_TTL


# ---------------------------------------------------------------------------
# Tempo
# ---------------------------------------------------------------------------


def test_ten_probes_at_once():
    net = Routers({f"10.9.0.{n}": [f"10.1.{n}.{ttl}" for ttl in range(1, 9)] for n in range(1, 21)},
                  rtt_s=0.05)
    net.trace()
    times = [at for at, _ip, _ttl in net.sent]
    for number, at in enumerate(times):
        assert sum(earlier > at - 0.05 for earlier in times[:number]) < MAX_IN_FLIGHT


def test_slow_answers_make_us_patient():
    """Przy RTT 0,3 s wolne miejsce to brak odpowiedzi przez sekundę, nie przez 0,1 s."""
    net = Routers({f"10.9.0.{n}": THREE for n in range(1, 9)}, rtt_s=0.3,
                  silent=[f"10.9.0.{n}" for n in range(1, 9)])
    net.trace(first_ttl=3)
    answered = [at for at, _ip, ttl in net.sent if ttl <= 3]
    silent = [at for at, _ip, ttl in net.sent if ttl > 3 and at > max(answered) + 1]
    assert all(later - earlier > 0.99 for earlier, later in zip(silent, silent[MAX_IN_FLIGHT:], strict=False))


@pytest.mark.parametrize("opts, gap_s", [
    (ScanOptions(scan_delay_s=0.2), 0.2), (ScanOptions(max_rate=20), 0.05),
    (ScanOptions(scan_delay_s=0.01, max_rate=20), 0.05),
])
def test_requested_pace_is_kept(opts, gap_s):
    net = Routers({TARGET: THREE, "10.9.0.2": THREE})
    net.trace(opts=opts)
    times = [at for at, _ip, _ttl in net.sent]
    assert all(later - earlier >= gap_s * 0.999 for earlier, later in itertools.pairwise(times))


def test_transport_with_few_threads_is_not_overloaded():
    class Threads(Routers):
        max_waiting = 5
        busiest = 0

        def send(self, probe):
            super().send(probe)
            fresh = [at for at, _ip, _ttl in self.sent if at > self.now - ANSWER_TIMEOUT_S]
            Threads.busiest = max(Threads.busiest, len(fresh))

    net = Threads({TARGET: []}, silent=[TARGET])
    net.trace()
    assert Threads.busiest == 5


def test_progress_grows():
    seen = []
    opts = ScanOptions(on_progress=lambda completion: seen.append(completion()))
    Routers({TARGET: THREE, "10.9.0.2": THREE}, silent=[TARGET]).trace(opts=opts)
    assert seen == sorted(seen) and 0 <= seen[0] < 0.5 < 0.95 < seen[-1] <= 1


# ---------------------------------------------------------------------------
# Losowe sieci
# ---------------------------------------------------------------------------


class Wild(Routers):
    """Drzewo routerów z milczącymi, z limitem odpowiedzi, stratami i różnymi opóźnieniami."""

    def __init__(self, seed: int, loss: float = 0.0, limited: bool = False):
        self.random = random.Random(seed)
        hosts = self.random.choice((2, 3, 12))   # im mniej, tym więcej sond każdego jest w drodze
        self.loss, self.limited = loss, limited
        self.last_answer: dict[str, float] = {}
        branches = [[]]
        for number in range(self.random.randint(1, 14)):
            stem = self.random.choice(branches)
            router = f"10.{len(stem) + 1}.{number}.1" if self.random.random() < 0.85 else None
            branches.append([*stem, router])
        paths = {f"10.99.{n}.1": self.random.choice(branches) for n in range(hosts)}
        silent = [ip for ip in paths if self.random.random() < 0.2]
        super().__init__(paths, silent=silent)

    def reply(self, probe):
        found = super().reply(probe)
        if found is None or self.random.random() < self.loss:
            return None
        sender = found[0]
        if self.limited and sender != probe.target.ip:
            if self.now - self.last_answer.get(sender, 0.0) < 1:
                return None
            self.last_answer[sender] = self.now
        return found

    def delay_s(self, probe):
        return self.random.uniform(0.001, 0.4)


@pytest.mark.parametrize("seed", range(150))
def test_random_network(seed):
    net = Wild(seed)
    first_ttl = net.random.randint(1, 30)
    routes = net.trace(first_ttl=first_ttl)
    for ip, path in net.paths.items():
        end = [ip] if ip not in net.silent else [None] * (MAX_TTL - len(path))
        assert _addresses(routes[ip]) == [*path, *end]
    assert len(net.sent) <= 3 * MAX_TTL * len(net.paths)


@pytest.mark.parametrize("seed", range(150))
def test_random_network_with_losses_and_limits(seed):
    """Zgubione odpowiedzi mogą zostawić lukę, ale nigdy zły adres."""
    net = Wild(seed, loss=0.3, limited=seed % 2 == 0)
    routes = net.trace(first_ttl=net.random.randint(1, 30))
    for ip, path in net.paths.items():
        for hop in routes[ip].hops:
            if hop.address:
                expected = path[hop.ttl - 1] if hop.ttl <= len(path) else ip
                assert hop.address == expected


@pytest.mark.parametrize("seed", range(150))
def test_random_network_with_many_equal_ways(seed):
    """
    Równoległe łącza: za każdym razem inny router, a trasy krzyżują się na wszystkie
    sposoby. Każdy skok ma być prawdziwy i żaden nie może zginąć.
    """
    class ManyWays(Routers):
        def reply(self, probe):
            if probe.ttl > length:
                return probe.target.ip, None, 64 - length
            return f"10.{probe.ttl}.{dice.randint(1, 3)}.1", Reason.TIMEEXCEEDED, 255

        def delay_s(self, probe):
            return dice.uniform(0.001, 0.4)

    dice = random.Random(seed)
    length = dice.randint(3, 8)
    net = ManyWays({f"10.99.{n}.1": [] for n in range(dice.choice((2, 4, 10)))})
    for ip, route in net.trace(first_ttl=dice.randint(1, 12)).items():
        assert len(route.hops) == length + 1 and route.hops[-1].address == ip
        assert all((hop.address or "nikt").startswith(f"10.{hop.ttl}.")
                   for hop in route.hops[:-1])


# ---------------------------------------------------------------------------
# traceroute(): od raportów do raportów
# ---------------------------------------------------------------------------


@pytest.fixture
def lab(monkeypatch):
    """Prawdziwe wejście modułu, tylko sieć, tablica routingu i DNS są udawane."""
    class Lab:
        net = Routers({})
        neighbours: set[str] = set()
        no_route: set[str] = set()
        names: dict[str, str] = {}
        looked_up: list[str] = []

        def run(self, *ips, options=None, opts=None, **target_fields):
            rtt = TimeoutInfo(srtt=1500, rttvar=100, timeout=100_000)
            reports = [HostReport.without_ports(Target(ip, rtt=rtt, **target_fields))
                       for ip in ips]
            module.traceroute(reports, opts or ScanOptions(), options or TraceOptions())
            return reports

    lab = Lab()
    lab.neighbours, lab.no_route, lab.names, lab.looked_up = set(), set(), {}, []

    def reverse_lookup(targets):
        for target in targets:
            lab.looked_up.append(target.ip)
            target.reverse_dns = lab.names.get(target.ip)

    monkeypatch.setattr(module, "raw_scan_available", lambda: True)
    monkeypatch.setattr(module.sys, "platform", "linux")
    monkeypatch.setattr(module, "RawTransport", lambda opts, targets: lab.net)
    monkeypatch.setattr(module, "crosses_no_router", lambda target: target.ip in lab.neighbours)
    monkeypatch.setattr(module, "get_source_address",
                        lambda ip: None if ip in lab.no_route else ip if ip == ME else ME)
    monkeypatch.setattr(module, "reverse_lookup", reverse_lookup)
    return lab


def test_report_gets_its_route(lab):
    lab.net = Routers({TARGET: THREE})
    report, = lab.run(TARGET)
    assert _addresses(report.route) == [*THREE, TARGET]
    assert (report.probes_sent, report.replies_received) == (len(lab.net.sent),) * 2


@pytest.mark.parametrize("ip", [ME, "127.0.0.1", "127.8.8.8"])
def test_own_address_has_no_route(lab, ip):
    report, = lab.run(ip)
    assert report.route.hops == [] and not report.notes and not lab.net.sent


def test_neighbour_needs_no_packets(lab):
    lab.neighbours.add(TARGET)
    report, = lab.run(TARGET)
    hop, = report.route.hops
    assert (hop.ttl, hop.address, hop.rtt_ms) == (1, TARGET, 1.5)
    assert report.route.question is None and not lab.net.sent


def test_host_without_a_route(lab):
    lab.no_route.add(TARGET)
    report, = lab.run(TARGET)
    assert report.route.hops == [] and report.notes == ["brak trasy do tego adresu"]
    module.traceroute([report], ScanOptions(), TraceOptions())
    assert len(report.notes) == 1


def test_names_are_asked_once(lab):
    lab.net = Routers({TARGET: THREE, "10.9.0.2": THREE})
    lab.names = {THREE[1]: "r2.example", TARGET: "nie pytamy drugi raz"}
    options = TraceOptions()
    first, second = lab.run(TARGET, "10.9.0.2", options=options)
    assert [hop.name for hop in first.route.hops] == [None, "r2.example", None, None]
    assert second.route.hops[1].name == "r2.example"
    assert sorted(lab.looked_up) == THREE
    lab.run(TARGET, options=options)
    assert sorted(lab.looked_up) == THREE


def test_target_given_by_name_gets_its_reverse_name(lab):
    lab.net, lab.names = Routers({TARGET: []}), {TARGET: "ptr.example"}
    report, = lab.run(TARGET, hostname="www.example")
    assert report.route.hops[0].name == "ptr.example"


def test_no_names_with_n(lab):
    lab.net = Routers({TARGET: THREE})
    report, = lab.run(TARGET, options=TraceOptions(resolve=False))
    assert not lab.looked_up and all(hop.name is None for hop in report.route.hops)


def test_next_group_starts_from_the_longest_route(lab):
    options = TraceOptions()
    lab.net = Routers({TARGET: THREE, "10.9.0.2": [*THREE, "10.4.0.1", "10.5.0.1"]})
    lab.run(TARGET, "10.9.0.2", options=options)
    assert options.first_ttl == 6
    lab.net = Routers({"10.9.0.3": THREE}, silent=["10.9.0.3"])
    lab.run("10.9.0.3", options=options)
    assert lab.net.asked()[0] == 6 and options.first_ttl == 6      # milczący nic nie zmienia


def test_scan_reply_ttl_gives_the_distance(lab):
    lab.net = Routers({TARGET: THREE}, one_by_one=True)
    lab.run(TARGET, up_reason_ttl=61, answered=module.PingProbe(module.PingKind.ECHO))
    assert lab.net.asked() == [4, 3, 2, 1]


def test_memory_of_routers_is_bounded(lab, monkeypatch):
    monkeypatch.setattr(module, "MAX_REMEMBERED_HOPS", 2)
    options = TraceOptions()
    lab.net = Routers({TARGET: THREE})
    report, = lab.run(TARGET, options=options)
    assert not options.routers and len(report.route.hops) == 4


def test_interrupted_trace_shows_what_it_knows(lab):
    class Interrupted(Routers):
        def wait(self, timeout_s):
            if len(self.sent) >= 5:
                raise KeyboardInterrupt
            return super().wait(timeout_s)

    ips = [TARGET, "10.9.0.2"]
    lab.net = Interrupted(dict.fromkeys(ips, THREE), silent=ips, one_by_one=True)
    reports = [HostReport.without_ports(Target(ip)) for ip in ips]
    with pytest.raises(KeyboardInterrupt):
        module.traceroute(reports, ScanOptions(), TraceOptions(first_ttl=3))
    # O dalsze skoki nie zdążyliśmy zapytać, więc nie wolno pisać, że milczą
    assert [_addresses(report.route) for report in reports] == [[None, *THREE[1:]]] * 2
