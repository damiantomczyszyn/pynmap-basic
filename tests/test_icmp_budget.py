"""
Skan UDP celu, który limituje błędy ICMP. Najpierw same reguły (IcmpBudget),
potem całe skany w symulowanej sieci: wynik ma być bezbłędny przy każdym
limicie, a czas zależeć tylko od liczby zamkniętych portów.
"""

import random

import pytest
from simnet import Reply, SimNet, UdpHost

from pynmap.constants import PortState, Reason, ScanType
from pynmap.engine import HostScanStats, Probe, ScanOptions
from pynmap.icmp_budget import IcmpBudget
from pynmap.targets import Target
from pynmap.timing import TIMING_TEMPLATES, ScanPerformanceVars

OPEN, CLOSED = PortState.OPEN, PortState.CLOSED
SILENT, UNSURE = PortState.OPEN_FILTERED, PortState.CLOSED_FILTERED
LINUX, BSD = (6, 1), 200


def _budget(**options):
    budget = IcmpBudget(**options)
    budget.refill_s = 1.0            # bez zapasu na drgania łatwiej liczyć
    return budget


# ---------------------------------------------------------------------------
# Susza: kiedy cisza się liczy
# ---------------------------------------------------------------------------


def test_silence_counts_only_when_the_target_could_have_answered():
    """Pytanie z chwili 5,0 dostało błąd ICMP, który dotarł do nas w chwili 5,2."""
    budget = _budget()
    assert budget.silence_counts(5.0) and not budget.answered
    budget.error_received(sent_at=5.0, now=5.2)
    assert budget.answered
    assert budget.silence_counts(4.999)       # zapytany przed tym, który zużył żeton
    assert not budget.silence_counts(5.0)
    assert not budget.silence_counts(6.19)
    assert budget.silence_counts(6.2)         # sekunda od odbioru błędu


def test_late_error_makes_the_dry_spell_longer():
    budget = _budget()
    budget.error_received(5.0, 5.0)
    budget.error_received(9.0, 9.0)
    assert budget.silence_counts(7.0)
    # Spóźniony błąd na sondę sprzed obu: przez cały ten czas mogło brakować żetonu
    budget.error_received(5.5, 9.5)
    assert not any(budget.silence_counts(t) for t in (5.0, 7.0, 10.4))
    assert budget.silence_counts(10.5) and budget.silence_counts(4.9)


def test_next_wave_waits_for_answers_and_then_for_the_token():
    budget = _budget()
    assert budget.next_send_at(1.0, in_flight=3) == float("inf")    # pierwszy przebieg trwa
    assert budget.next_send_at(1.0, in_flight=0) == 1.0
    budget.error_received(0.9, 1.0)
    assert budget.next_send_at(1.1, in_flight=0) == 2.0
    budget.sent(2.0)
    assert budget.next_send_at(2.0, in_flight=1) == 2.0             # fala ma jeszcze 9 sond
    # Pierwszy timeout ją zamyka: kto pyta teraz, trafi na tę samą suszę
    budget.error_received(2.0, 2.1)
    budget.timed_out(2.0)
    assert budget.next_send_at(2.2, in_flight=1) == float("inf")
    assert budget.next_send_at(2.2, in_flight=0) == 3.1


def _wave_size(budget, now, answers=0, wasted=False):
    """Wysyła całą falę i zwraca jej rozmiar."""
    budget.sent(now)
    size = 1
    while budget.next_send_at(now, in_flight=1) <= now:
        budget.sent(now)
        size += 1
    for _ in range(answers):
        budget.error_received(now, now)
    # cisza sondy wysłanej w czasie suszy albo grubo przed nią
    assert budget.timed_out(now if wasted else now - 100) is not wasted
    return size


def test_wave_doubles_until_something_is_wasted():
    budget = _budget()
    assert [_wave_size(budget, t) for t in (10, 20, 30)] == [10, 20, 40]
    assert _wave_size(budget, 40, answers=7, wasted=True) == 80
    assert _wave_size(budget, 50) == 7        # tyle odpowiedzi cel dał poprzednio
    assert _wave_size(budget, 60) == 14


def test_wave_respects_parallelism_limits():
    narrow = _budget(first_wave=1, largest_wave=3)
    assert [_wave_size(narrow, t) for t in (10, 20, 30)] == [1, 2, 3]
    wide = _budget(first_wave=50, smallest_wave=50)
    assert _wave_size(wide, 10, answers=1, wasted=True) == 50
    assert _wave_size(wide, 20) == 50


def test_first_wave_learns_from_the_first_pass():
    """Cel, który przed chwilą wysłał 80 błędów naraz, poradzi sobie z falą 80."""
    budget = _budget()
    for _ in range(80):
        budget.error_received(1.0, 1.0)
    assert _wave_size(budget, 5.0) == 80
    assert not budget.slow


# ---------------------------------------------------------------------------
# Całe skany
# ---------------------------------------------------------------------------


def _scan(host, ports, level=3, **options):
    net = SimNet(host)
    options.setdefault("randomize_ports", True)
    options.setdefault("seed", 7)
    report, = net.scan(
        ["192.0.2.1"], ports=list(ports), scan_type=ScanType.UDP,
        timing=TIMING_TEMPLATES[level], **options,
    )
    return net, report


def _udp_host(ports):
    return HostScanStats(
        Target(ip="192.0.2.1"), ScanOptions(ports=list(ports), scan_type=ScanType.UDP),
        ScanPerformanceVars(), now=0.0, late_replies=True, default_state=SILENT,
    )


def _truth(host, ports):
    return {
        port: OPEN if port in host.opened else CLOSED if port in host.closed else SILENT
        for port in ports
    }


def _states(report):
    return {port: result.state for port, result in report.portlist.results.items()}


@pytest.mark.parametrize("level", [3, 4, 5])
def test_linux_target_is_scanned_without_a_mistake(level):
    """60 zamkniętych portów. nmap 7.94 z -T4 podaje 33 z nich jako open|filtered."""
    ports = range(1, 61)
    host = UdpHost(closed=ports, limit=LINUX)
    net, report = _scan(host, ports, level)
    assert _states(report) == _truth(host, ports)
    # sześć od razu, a potem po jednym na sekundę: szybciej się nie da
    assert 54 < net.elapsed < 54 * 1.05 + 1.5
    assert len(net.sent) < 3 * len(ports)


def test_silent_ports_do_not_cost_seconds():
    """10 zamkniętych wśród 500 milczących: płacimy tylko za zamknięte."""
    ports = range(1, 511)
    host = UdpHost(closed=range(1, 511, 51), limit=LINUX)
    net, report = _scan(host, ports)
    assert _states(report) == _truth(host, ports)
    assert net.elapsed < 14


@pytest.mark.parametrize("limit, closed, seconds", [
    (BSD, 1000, 8), (BSD, 150, 0.1), ((50, 1000), 1000, 11), (None, 1000, 0.2),
])
def test_faster_limits_are_used_to_the_full(limit, closed, seconds):
    ports = range(1, closed + 1)
    host = UdpHost(closed=ports, limit=limit)
    net, report = _scan(host, ports)
    assert _states(report) == _truth(host, ports)
    assert net.elapsed < seconds


class Drowsy(UdpHost):
    """Urządzenie na Wi-Fi, które oszczędza energię: co piąta sonda czeka na nie do 0,6 s."""

    def __call__(self, probe):
        self.jitter = 0.6 if self.random.random() < 0.2 else 0.004
        return super().__call__(probe)


@pytest.mark.parametrize("kind", [UdpHost, Drowsy])
@pytest.mark.parametrize("seed", range(40))
def test_any_mixture_gives_the_right_answer(seed, kind):
    draw = random.Random(seed)
    ports = draw.sample(range(1, 2000), draw.randint(2, 150))
    kinds = {port: draw.choice(draw.choice(["COS", "CS", "SSSC"])) for port in ports}
    host = kind(
        closed=[p for p in ports if kinds[p] == "C"], opened=[p for p in ports if kinds[p] == "O"],
        limit=draw.choice([LINUX, LINUX, BSD, (10, 10), (1, 1), None]),
        rtt=draw.choice([0.0001, 0.005, 0.08, 0.3]), jitter=draw.choice([0, 0.004]), seed=seed,
    )
    # -T5 nie czeka na żadną odpowiedź dłużej niż 300 ms, więc wolne łącza
    # odpadają. Przestrzega przed tym też dokumentacja nmapa.
    level = draw.choice([3, 4] if kind is Drowsy or host.rtt == 0.3 else [3, 4, 5])
    net, report = _scan(host, ports, level=level, seed=seed)
    assert _states(report) == _truth(host, ports)
    assert net.elapsed < 1.5 * len(host.closed) + 25


def test_late_error_voids_the_silence_of_the_next_ports():
    """
    Błąd od portu 1 przychodzi po timeoucie. Port 2, zapytany tuż po nim, mógł
    zamilknąć przez brak żetonu, więc dostaje to samo pytanie jeszcze raz.
    """
    asked = []

    def host(probe):
        asked.append((probe.port, probe.tryno))
        if probe.port == 3:                      # pokazuje, że droga trwa 1 ms
            return Reply(0.001, CLOSED, Reason.PORTUNREACH)
        if (probe.port, probe.tryno) == (1, 1):
            return Reply(0.3, CLOSED, Reason.PORTUNREACH)
        if probe.port == 2 and asked.count((2, 1)) == 2:
            return Reply(0.001, CLOSED, Reason.PORTUNREACH)
        return None

    _net, report = _scan(host, [3, 1, 2], randomize_ports=False)
    assert _states(report) == {1: CLOSED, 2: CLOSED, 3: CLOSED}
    assert asked.count((2, 1)) == 2 and (2, 2) not in asked


@pytest.mark.parametrize("closed, seconds", [([1], 5 * 0.05), ([], 0.25)])
def test_final_silence_is_waited_out_only_for_targets_that_send_errors(closed, seconds):
    """Pięć timeoutów zamiast jednego. Host, który tylko milczy, nic nie kosztuje."""
    net, _report = _scan(UdpHost(closed=closed), [1, 2, 3], level=5)
    assert net.now - net.sent[-1].at == pytest.approx(seconds, abs=0.001)


def test_service_answering_late_spends_no_token():
    """Pierwsze pytanie do otwartego portu zginęło. Milczenie pozostałych nadal się liczy."""
    def host(probe):
        if probe.port == 1 and probe.tryno == 1:
            return Reply(0.001, OPEN, Reason.UDPRESPONSE)
        return None

    net, report = _scan(host, [1, 2, 3], randomize_ports=False)
    assert _states(report) == {1: OPEN, 2: SILENT, 3: SILENT}
    assert [sum(s.port == 2 and s.tryno == n for s in net.sent) for n in range(4)] == [1, 1, 1, 0]


def test_same_question_twice_is_two_probes():
    """Odpowiedź na wcześniejsze z dwóch jednakowych pytań nie zdejmuje z drogi późniejszego."""
    host = _udp_host(ports=[1, 2])
    host.icmp.error_received(0.0, 0.0)
    earlier, later = Probe(port=1, tryno=1, sent_at=0.5), Probe(port=1, tryno=1, sent_at=2.0)
    host.register_sent(earlier, 0.5)
    host.register_timeout(earlier, 1.5)
    assert host.retry_stack == [(1, 1)]
    host.register_sent(later, 2.0)
    host.register_reply(earlier, CLOSED, Reason.PORTUNREACH, 2.1)
    assert host.in_flight == host.group.in_flight == 1
    assert host.find_probes(1) == [later]


def test_jitter_on_the_way_does_not_fool_the_scan():
    """
    Sonda leci raz 1, raz 90 ms. Licząc sekundę od jej wysłania, trafialibyśmy
    czasem tuż przed nowym żetonem; liczymy od odbioru błędu.
    """
    ports = range(1, 41)
    host = UdpHost(closed=ports, limit=LINUX, jitter=0.09)
    _net, report = _scan(host, ports)
    assert _states(report) == _truth(host, ports)


def test_open_ports_do_not_wait_for_the_limit():
    """Usługi widać po pierwszym przebiegu, choćby reszta miała trwać minutę."""
    ports = range(1, 101)
    found = {}
    host = UdpHost(closed=range(1, 91), opened=range(91, 101), limit=LINUX)
    net = SimNet(host)
    net.scan(["192.0.2.1"], ports=list(ports), scan_type=ScanType.UDP,
             on_open=lambda ip, port, protocol: found.setdefault(port, net.elapsed))
    assert set(found) == host.opened
    assert max(found.values()) < 1 < 60 < net.elapsed


def test_lost_packets_are_not_taken_for_silence():
    ports = range(1, 301)
    host = UdpHost(closed=range(1, 201), loss=0.05)
    net, report = _scan(host, ports)
    assert _states(report) == _truth(host, ports)
    assert net.elapsed < 25


def test_rate_limit_is_not_mistaken_for_congestion():
    """Odpowiedź dopiero na któreś ponowienie nie zwęża okna i nie dokłada przerw."""
    host = _udp_host(ports=range(1, 21))
    for number in range(1, 21):
        probe = Probe(port=number, tryno=min(number, 9), sent_at=float(number))
        host.register_sent(probe, probe.sent_at)
        host.register_reply(probe, CLOSED, Reason.PORTUNREACH, number + 0.01)
    assert host.scan_delay_s == 0
    assert host.timing.cwnd > 10 and host.timing.last_drop == float("-inf")


def test_one_probe_at_a_time_when_asked():
    ports = range(1, 21)
    host = UdpHost(closed=range(1, 11), limit=LINUX)
    net, report = _scan(host, ports, max_parallelism=1)
    assert net.max_in_flight == 1
    assert _states(report) == _truth(host, ports)


def test_no_retries_means_no_retries():
    ports = range(1, 41)
    net, report = _scan(UdpHost(closed=ports, limit=LINUX), ports, max_retries=0)
    assert len(net.sent) == len(ports)
    assert sorted(_states(report).values()).count(CLOSED) == 6


def test_defeat_icmp_ratelimit_is_fast_and_admits_what_it_does_not_know():
    ports = range(1, 101)
    host = UdpHost(closed=range(1, 81), opened=range(81, 91), limit=LINUX)
    net, report = _scan(host, ports, defeat_icmp_ratelimit=True)
    states = _states(report)
    assert net.elapsed < 3
    assert {port for port, state in states.items() if state is OPEN} == host.opened
    assert {state for port, state in states.items() if port > 90} == {UNSURE}
    assert SILENT not in states.values()


def test_pings_go_only_to_open_ports():
    """Ping zamkniętego portu odbierałby odpowiedź temu, który na nią czeka."""
    ports = range(1, 41)
    net, _report = _scan(UdpHost(closed=ports, limit=LINUX), ports)
    assert not any(sonda.ping for sonda in net.sent)
    net, _report = _scan(UdpHost(closed=range(1, 40), opened=[40], limit=LINUX), ports)
    assert {sonda.port for sonda in net.sent if sonda.ping} <= {40}


def test_host_timeout_leaves_unknown_ports_without_a_state():
    ports = range(1, 41)
    net, report = _scan(UdpHost(closed=ports, limit=LINUX), ports, host_timeout_s=10)
    assert report.timed_out and 10 <= net.elapsed < 10.1
    states = _states(report)
    assert set(states.values()) == {CLOSED}
    assert 12 <= len(states) <= 16


@pytest.mark.parametrize("closed, silent", [(100, 0), (60, 240), (30, 400)])
def test_slow_target_is_announced_with_a_fair_estimate(closed, silent):
    ports = random.Random(3).sample(range(1, 5000), closed + silent)
    announced = []
    net = SimNet(UdpHost(closed=ports[:closed], limit=LINUX))
    net.scan(["192.0.2.1"], ports=ports, scan_type=ScanType.UDP, randomize_ports=True, seed=2,
             on_slow=lambda ip, left, seconds: announced.append((net.elapsed, left, seconds)))
    at, left, seconds = announced[0]
    assert at < 20 and 0 < left < len(ports)
    assert 0.5 < seconds / (net.elapsed - at) < 2


@pytest.mark.parametrize("host", [
    UdpHost(closed=range(1, 201)), UdpHost(closed=range(1, 201), limit=BSD),
    UdpHost(closed=range(1, 5), limit=LINUX), UdpHost(), UdpHost(opened=range(1, 201)),
])
def test_other_targets_are_not_called_slow(host):
    announced = []
    _net, _report = _scan(host, range(1, 201), on_slow=lambda *args: announced.append(args))
    assert announced == []
