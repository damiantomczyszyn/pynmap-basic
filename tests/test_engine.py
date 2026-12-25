"""
Testy silnika (engine.UltraScan) na symulowanej sieci z wirtualnym zegarem.

Każdy test opisuje zachowanie widoczne z zewnątrz: ile sond poszło, kiedy,
jak długo trwał skan i jaki stan dostał port. Wartości odniesienia pochodzą
z pomiarów prawdziwego nmapa 7.94 na izolowanej sieci (veth + nftables).
"""

import pytest
from simnet import SimNet, closed, icmp_error, opened

from pynmap.constants import PortState, Reason
from pynmap.engine import (
    MAX_BURST,
    HostScanStats,
    Launch,
    Probe,
    ScanInterrupted,
    ScanOptions,
)
from pynmap.targets import Target
from pynmap.timing import TIMING_TEMPLATES, TimeoutInfo

T3 = TIMING_TEMPLATES[3]
T4 = TIMING_TEMPLATES[4]
CEL = "192.0.2.1"


def silence(_sent):
    return None


def _host(ports=(80,), now=0.0, late_replies=True, **options):
    options.setdefault("timing", T3)
    opts = ScanOptions(ports=list(ports), randomize_ports=False, **options)
    return HostScanStats(
        Target(ip=CEL), opts, opts.build_perf(), now=now, late_replies=late_replies
    )


def _send(host, port, tryno=0, at=0.0, ping=False):
    probe = Probe(port=port, tryno=tryno, sent_at=at, ping=ping)
    host.register_sent(probe, at)
    return probe


# ---------------------------------------------------------------------------
# Ciche porty: cisza to firewall, a nie zator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("template, nmap_s", [(T3, 21.1), (T4, 11.1)])
@pytest.mark.parametrize("late_replies", [True, False])
def test_silent_ports_take_as_long_as_in_nmap(template, nmap_s, late_replies):
    """
    100 portów za DROP. Poprzedni silnik zwijał okno do 1 przy każdym
    timeoucie i ponawiał każdy port do limitu z -T, więc ten sam skan nie
    kończył się w dwie minuty. nmap: 21,1 s przy -T3 i 11,1 s przy -T4.
    """
    net = SimNet(silence, late_replies=late_replies)
    report = net.scan([CEL], ports=list(range(1, 101)), timing=template)[0]

    assert net.elapsed == pytest.approx(nmap_s, abs=0.3)
    assert all(net.tries(port) == 2 for port in range(1, 101))
    assert report.portlist.count_by_state() == {PortState.FILTERED: 100}


def test_timeouts_do_not_shrink_the_window():
    net = SimNet(silence)
    net.scan([CEL], ports=list(range(1, 51)), timing=T3)
    timing = net.scanner.group.timing
    assert timing.cwnd == net.scanner.perf.group_initial_cwnd
    assert timing.last_drop == float("-inf")


def test_known_rtt_shortens_the_wait_for_probes_already_in_flight():
    """
    Timeout zależy od bieżącej estymaty, a nie od tej z chwili wysłania.
    Port 1 odpowiada po 1 ms, więc na pozostałe nie czekamy już pełnej
    sekundy z -T3, tylko 100 ms (minimum).
    """
    net = SimNet(lambda s: closed(0.001) if s.port == 1 else None)
    net.scan([CEL], ports=list(range(1, 11)), timing=T3)
    # 0,1 s (pierwsze próby) + 1 s (pauza) + 0,1 s (drugie próby)
    assert net.elapsed == pytest.approx(1.2, abs=0.05)


def test_steady_link_leaves_some_slack():
    """
    Droga trwa zawsze 150 ms, więc wariancja spada do zera, a timeout z wzoru
    nmapa do samych 150 ms. Odpowiedź o 5 ms późniejsza to jeszcze nie strata.
    """
    net = SimNet(lambda s: opened(0.155 if s.port == 200 else 0.150), late_replies=False)
    report, = net.scan([CEL], ports=list(range(1, 201)), timing=T4)
    assert report.portlist.count_by_state() == {PortState.OPEN: 200}
    assert len(net.sent) == 200


@pytest.mark.parametrize("seed", range(8))
def test_one_popular_open_port_is_enough_to_scan_quickly(seed):
    """
    Host za firewallem, otwarty tylko port 443. Skan dowiaduje się o RTT z
    pierwszej paczki. Przy czysto losowej kolejności trafiał na 443 średnio
    w połowie, a do tego czasu każda dziesiątka portów kosztowała 2 s.
    """
    net = SimNet(lambda s: opened(0.001) if s.port == 443 else None)
    net.scan([CEL], ports=list(range(1, 501)), timing=T3, randomize_ports=True, seed=seed)
    assert net.elapsed < 15


def test_retransmission_waits_a_second_once_per_host():
    """
    Pauza przed pierwszą retransmisją daje odetchnąć celom, które limitują
    odpowiedzi. Jest jedna na host, więc nie rośnie z liczbą portów.
    """
    net = SimNet(silence)
    net.scan([CEL], ports=[1, 2, 3], timing=T4)
    first_retry = min(s.at for s in net.sent if s.tryno == 1) - net.start
    assert first_retry == pytest.approx(0.5 + 1.0, abs=0.01)


def test_single_port_scan_does_not_pause_before_retransmission():
    net = SimNet(silence)
    net.scan([CEL], ports=[80], timing=T4)
    assert net.elapsed == pytest.approx(1.0, abs=0.01)   # dwa timeouty po 0,5 s


# ---------------------------------------------------------------------------
# Ile prób dostaje port
# ---------------------------------------------------------------------------


def test_answering_ports_get_exactly_one_probe():
    net = SimNet(lambda s: closed())
    net.scan([CEL], ports=list(range(1, 201)), timing=T3)
    assert len(net.sent) == 200


def test_lost_packets_earn_silent_ports_another_try():
    """
    Port 1 odpowiada dopiero na drugą próbę, czyli pakiety tu giną. Cisza
    przestaje być pewnym dowodem na firewall, więc port 2 dostaje trzecią.
    """
    net = SimNet(lambda s: closed() if s.port == 1 and s.tryno >= 1 else None)
    report = net.scan([CEL], ports=[1, 2], timing=T3)[0]
    assert report.portlist.get(1).state is PortState.CLOSED
    assert report.portlist.get(1).tryno == 1
    assert net.tries(2) == 3


def test_tries_grow_up_to_max_retries_and_the_report_says_so():
    """
    Każda dalsza próba, która się powiodła, podnosi limit o jeden. Gdy
    skończy się --max-retries, wynik jest niepewny i raport ma to mówić.
    """
    # port n odpowiada dopiero na próbę nr n
    net = SimNet(lambda s: closed() if s.tryno == s.port else None)
    report = net.scan([CEL], ports=[1, 2, 3, 99], timing=T3, max_retries=3)[0]
    assert [report.portlist.get(p).state for p in (1, 2, 3)] == [PortState.CLOSED] * 3
    assert net.tries(99) == 4                 # próby 0..3
    assert report.portlist.get(99).state is PortState.FILTERED
    assert any("limit retransmisji (3)" in note for note in report.notes)


def test_no_warning_when_silence_is_just_a_firewall():
    net = SimNet(silence)
    report = net.scan([CEL], ports=[1, 2], timing=T3)[0]
    assert report.notes == []


@pytest.mark.parametrize("max_retries, expected", [(0, 1), (1, 2), (10, 2)])
def test_max_retries_is_a_ceiling_not_a_target(max_retries, expected):
    net = SimNet(silence)
    report = net.scan([CEL], ports=[1, 2, 3], timing=T3, max_retries=max_retries)[0]
    assert [net.tries(p) for p in (1, 2, 3)] == [expected] * 3
    assert report.notes == []


def test_benched_port_is_retried_when_the_limit_grows_late():
    """
    Port 1 milczy i trafia na ławkę, bo minął czas nawet na spóźnioną
    odpowiedź. Długo potem wychodzi na jaw, że sieć gubi pakiety.
    """
    net = SimNet(lambda s: opened() if s.port == 1 and s.tryno == 2
                 else closed() if s.port == 40 and s.tryno == 1
                 else closed() if 2 <= s.port < 40 else None)
    report = net.scan(
        [CEL], ports=list(range(1, 41)), timing=T3, max_parallelism=1, scan_delay_s=0.2
    )[0]
    assert report.portlist.get(1).state is PortState.OPEN
    assert report.portlist.get(1).tryno == 2


# ---------------------------------------------------------------------------
# Odpowiedzi spóźnione
# ---------------------------------------------------------------------------


def test_late_reply_counts_when_the_engine_can_still_match_it():
    """RTT 0,8 s przy timeoucie 0,5 s (-T4). Surowy socket widzi odpowiedź."""
    net = SimNet(lambda s: closed(0.8), late_replies=True)
    report = net.scan([CEL], ports=[1, 2, 3], timing=T4)[0]
    assert report.portlist.count_by_state() == {PortState.CLOSED: 3}
    assert all(report.portlist.get(p).tryno == 0 for p in (1, 2, 3))


def test_late_reply_teaches_the_real_rtt():
    """
    Bez spóźnionych odpowiedzi estymator nie mógłby się dowiedzieć, że RTT
    jest dłuższe od timeoutu, i cały skan zostałby na za krótkim timeoucie.
    """
    # rozrzut kilku procent, jak na prawdziwym łączu
    net = SimNet(lambda s: closed(0.8 + 0.01 * (s.port % 5)), late_replies=True)
    report = net.scan([CEL], ports=list(range(1, 21)), timing=T4)[0]
    assert report.srtt_us == pytest.approx(820_000, rel=0.03)
    # druga dziesiątka leci już z dobrym timeoutem i nie wymaga ponawiania
    assert len(net.sent) == 20


def test_port_answered_late_is_not_retransmitted():
    """Odpowiedź przychodzi w trakcie pauzy przed retransmisją."""
    net = SimNet(lambda s: closed(0.8), late_replies=True)
    net.scan([CEL], ports=[1, 2, 3], timing=T4)
    assert len(net.sent) == 3


def test_answer_to_an_older_try_is_not_mistaken_for_loss():
    """
    Odpowiedź na próbę 0 dociera już po wysłaniu próby 1. Próba 1 też dostanie
    odpowiedź, ale to nie dowód straty, tylko tego, że próba 0 się spóźniła.
    """
    # próba 1 wychodzi po 2 s (timeout + pauza), odpowiedź na próbę 0 po 2,05 s
    net = SimNet(lambda s: closed(2.05), late_replies=True)
    report = net.scan([CEL], ports=[1, 2, 3], timing=T3)[0]
    assert [s.tryno for s in net.sent] == [0, 0, 0, 1, 1, 1]
    assert report.replies_received == 6, "scenariusz wymaga odpowiedzi na obie próby"
    assert net.scanner.group.timing.last_drop == float("-inf")


def test_port_answered_by_an_older_try_leaves_the_queue():
    """
    Próba 1 też już wygasła i czeka na ponowienie, gdy spływa odpowiedź na
    próbę 0. Port jest rozstrzygnięty, więc trzeciej próby nie potrzebuje.
    """
    host = _host([80, 81])
    host.ports_todo.clear()
    host.max_successful_tryno = 1            # limit: próby 0, 1 i 2
    first = _send(host, 80, tryno=0, at=0.0)
    host.register_timeout(first, now=1.0)
    host.mark_retransmitted(first)
    second = _send(host, 80, tryno=1, at=1.0)
    host.register_timeout(second, now=2.0)
    assert list(host.waiting.values()) == [second]

    host.register_reply(first, PortState.CLOSED, Reason.RESETPEER, now=2.1)
    assert not host.waiting
    assert host.completed()


def test_better_answer_wins_regardless_of_order():
    """Błąd ICMP od routera nie może zakryć SYN/ACK od samego portu."""
    host = _host([80, 81])
    first, second = _send(host, 80, tryno=0), _send(host, 80, tryno=1)
    host.register_reply(first, PortState.OPEN, Reason.SYNACK, now=0.1)
    host.register_reply(second, PortState.FILTERED, Reason.HOSTUNREACH, now=0.2)
    assert host.portlist.get(80).state is PortState.OPEN

    first, second = _send(host, 81, tryno=0), _send(host, 81, tryno=1)
    host.register_reply(first, PortState.FILTERED, Reason.HOSTUNREACH, now=0.1)
    host.register_reply(second, PortState.CLOSED, Reason.RESETPEER, now=0.2)
    assert host.portlist.get(81).state is PortState.CLOSED


# ---------------------------------------------------------------------------
# Okno zatłoczenia: co jest stratą, a co nie
# ---------------------------------------------------------------------------


def test_reply_to_a_retransmission_shrinks_both_windows():
    host = _host([80, 81])
    host.timing.cwnd = host.group.timing.cwnd = 40.0
    host.register_reply(_send(host, 80, tryno=1), PortState.CLOSED, Reason.RESETPEER, 0.1)
    # host spada do minimum, grupa do połowy; ack() dolicza potem trochę
    assert host.timing.cwnd < 3
    assert 20 <= host.group.timing.cwnd < 22


def test_one_wave_of_losses_is_one_reaction():
    """
    Dziesięć sond z jednego okna przepadło razem, a dowody (odpowiedzi na
    ponowienia) przychodzą po kolei. To jeden zator, więc i jedna reakcja.
    """
    host = _host(range(1, 11))
    probes = [_send(host, port, tryno=1, at=1.0) for port in range(1, 11)]
    host.group.timing.cwnd = 64.0
    windows = []
    for i, probe in enumerate(probes):
        host.register_reply(probe, PortState.CLOSED, Reason.RESETPEER, 1.1 + i * 0.001)
        windows.append(host.group.timing.cwnd)
    assert windows[0] == pytest.approx(32.0, abs=1.5)
    assert windows == sorted(windows), f"okno zwijane wielokrotnie: {windows}"


def test_loss_after_the_reaction_counts_again():
    host = _host(range(1, 11))
    host.register_reply(_send(host, 1, 1, at=1.0), PortState.CLOSED, Reason.RESETPEER, 1.1)
    host.timing.cwnd = 50.0
    host.register_reply(_send(host, 2, 1, at=2.0), PortState.CLOSED, Reason.RESETPEER, 2.1)
    assert host.timing.cwnd < 3


def test_icmp_error_on_a_retransmission_is_not_a_loss():
    """
    Jądro celu limituje błędy ICMP, więc odpowiedź dopiero na ponowienie
    świadczy o limicie, a nie o zatorze.
    """
    net = SimNet(lambda s: icmp_error() if s.tryno == 1 else None)
    net.scan([CEL], ports=list(range(1, 11)), timing=T3)
    assert net.scanner.group.timing.last_drop == float("-inf")
    # i nie zasługuje na kolejne próby dla pozostałych portów
    assert max(s.tryno for s in net.sent) == 1


def test_sparse_answers_grow_the_window_faster():
    """
    Odpowiada co dziesiąty port. Każda odpowiedź nadrabia za te, których nie
    będzie, inaczej skan za firewallem wlókłby się z oknem początkowym.
    """
    net = SimNet(lambda s: closed() if s.port % 10 == 0 else None)
    net.scan([CEL], ports=list(range(1, 501)), timing=T3)
    assert net.max_in_flight >= 60


def test_rtt_is_learned_from_retransmissions_too():
    """
    TCP pomija takie próbki (algorytm Karna), bo nie wie, którą kopię
    potwierdza ACK. Tu każda próba ma własny ISN albo gniazdo.
    """
    host = _host([80, 81])
    host.register_reply(_send(host, 80, tryno=1), PortState.CLOSED, Reason.RESETPEER, 0.25)
    assert host.to.srtt == 250_000
    assert host.group.to.srtt == 250_000


def test_host_unreachable_says_nothing_about_the_round_trip():
    """
    Router odsyła ten błąd po 1-3 s czekania na ARP nieistniejącego sąsiada.
    Wzięte za RTT podnosiło timeout całej grupy do kilku sekund i wykrywanie
    /27 trwało raz 1,8 s, a raz 13 s. Próbek powyżej 1,5 s pilnuje już kontrola
    wartości odstających w estymatorze, krótsze przez nią przechodzą.
    """
    host = _host([80, 81, 82])
    host.register_reply(_send(host, 80), PortState.CLOSED, Reason.RESETPEER, now=0.001)
    host.register_reply(_send(host, 81), PortState.FILTERED, Reason.HOSTUNREACH, now=1.2)
    assert host.group.to.srtt == 1000
    # inne błędy ICMP wysyła firewall od razu, więc mierzą drogę jak każda odpowiedź
    host.register_reply(_send(host, 82), PortState.FILTERED, Reason.ADMINPROHIBITED, now=0.009)
    assert host.group.to.srtt == 2000


def test_silent_host_borrows_the_timeout_from_the_group():
    """Host, który milczy, dostaje timeout zmierzony na sąsiadach."""
    net = SimNet(lambda s: closed(0.001) if s.ip.endswith(".1") else None)
    net.scan(["192.0.2.1", "192.0.2.2"], ports=[1, 2], timing=T3)
    assert net.elapsed < 1.5     # bez tego: 1 s + 1 s pauzy + 1 s


# ---------------------------------------------------------------------------
# Cel limituje tempo odpowiedzi
# ---------------------------------------------------------------------------


def test_persistent_loss_slows_the_scan_down():
    """
    Cel odpowiada najwyżej raz na 20 ms. Małe okno na to nie pomaga, bo
    RTT jest krótkie; silnik ma sam wprowadzić przerwy między sondami.
    """
    last = [0.0]

    def rate_limited(sent):
        if sent.at - last[0] < 0.02:
            return None
        last[0] = sent.at
        return closed(0.0005)

    net = SimNet(rate_limited)
    report = net.scan([CEL], ports=list(range(1, 301)), timing=T3)[0]
    times = [s.at for s in net.sent]
    gaps = [b - a for a, b in zip(times[-60:], times[-59:], strict=False)]
    assert min(gaps) >= 0.005, "silnik nie zwolnił mimo ciągłych strat"
    assert report.portlist.count_by_state()[PortState.CLOSED] >= 290


@pytest.mark.parametrize("good, delay", [(0, 0.005), (20, 0.005), (30, 0.0)])
def test_scan_delay_appears_when_losses_pass_the_threshold(good, delay):
    """Próg nmapa dla -T3: ponad 10 strat i ponad 30% odpowiedzi."""
    host = _host(range(1, 100))
    for port in range(1, good + 1):
        host.register_reply(_send(host, port, at=port), PortState.CLOSED,
                            Reason.RESETPEER, port + 0.001)
    for port in range(50, 61):       # 11 portów odpowiada dopiero na ponowienie
        host.register_reply(_send(host, port, tryno=1, at=port), PortState.CLOSED,
                            Reason.RESETPEER, port + 0.001)
    assert host.scan_delay_s == delay


def test_scan_delay_never_exceeds_the_template_limit():
    host = _host(timing=T4)
    for i in range(20):
        host._boost_scan_delay(now=float(i))
    assert host.scan_delay_s == pytest.approx(0.010)   # -T4: max 10 ms


# ---------------------------------------------------------------------------
# Pingi czasowe
# ---------------------------------------------------------------------------


def test_timing_ping_probes_a_port_that_already_answered():
    """
    Jeden port odpowiada, reszta milczy. Co ponad sekundę ciszy silnik pyta
    port, który na pewno żyje, żeby odróżnić firewall od zatoru.
    """
    net = SimNet(lambda s: closed(0.3) if s.port == 1 else None)
    net.scan([CEL], ports=list(range(1, 301)), timing=T3)
    pings = [s for s in net.sent if s.ping]
    assert pings, "brak pingów mimo wielu sekund ciszy"
    assert {p.port for p in pings} == {1}
    gaps = [b.at - a.at for a, b in zip(pings, pings[1:], strict=False)]
    assert all(gap >= 1.25 for gap in gaps)


def test_finished_host_keeps_measuring_for_the_silent_ones():
    """
    Sieć /24 z jednym żywym hostem. Żywy kończy od razu, a okno grupy ma
    dalej rosnąć dzięki pingom do niego. Bez nich zostaje około 10 i na
    martwe adresy trzeba czekać kilka razy dłużej.
    """
    alive = "192.0.2.7"
    net = SimNet(lambda s: closed(0.001) if s.ip == alive else None)
    reports = net.scan([f"192.0.2.{i}" for i in range(256)], ports=[80], timing=T4)
    pings = [s for s in net.sent if s.ping]
    assert pings and {s.ip for s in pings} == {alive}
    assert net.max_in_flight >= 50
    assert net.elapsed < 3          # bez pingów 4,8 s
    assert reports[7].probes_sent == 1, "raport nie liczy pingów wysłanych po skanie"
    assert reports[7].rtt is not net.scanner._ping_host.to, "ani nie zmienia przez nie RTT"


def test_silence_of_the_finished_host_shrinks_the_group_window():
    alive = "192.0.2.7"
    net = SimNet(lambda s: closed(0.001) if s.ip == alive and not s.ping else None)
    net.scan([f"192.0.2.{i}" for i in range(256)], ports=[80], timing=T4)
    assert any(s.ping for s in net.sent)
    assert net.scanner.group.timing.last_drop > net.start


def test_lost_timing_ping_shrinks_the_window():
    """Port, który odpowiadał, zamilkł. To już jest zator albo blokada."""
    host = _host([80])
    host.timing.cwnd = 40.0
    probe = _send(host, 80, ping=True)
    host.register_timeout(probe, now=1.0)
    assert host.timing.cwnd == 1.0
    assert host.in_flight == 0
    assert not host.waiting, "pingu się nie ponawia"


def test_timing_ping_does_not_touch_port_states():
    """
    Port 1 wyszedł zamknięty, a na pingi odpowiada SYN/ACK. Wynik skanu
    pochodzi z sondy, która badała port, nie z późniejszych pomiarów tempa.
    """
    net = SimNet(
        lambda s: opened(0.3) if s.ping else closed(0.3) if s.port == 1 else None
    )
    report = net.scan([CEL], ports=list(range(1, 301)), timing=T3)[0]
    assert any(s.ping for s in net.sent)
    assert report.portlist.get(1).state is PortState.CLOSED


def test_timing_ping_counts_as_three_answers():
    host = _host([80])
    before = host.timing.cwnd
    host.register_ping_reply(_send(host, 80, ping=True), now=0.1)
    assert host.timing.cwnd == before + 3


# ---------------------------------------------------------------------------
# Kto i kiedy może wysłać
# ---------------------------------------------------------------------------


def test_max_parallelism_one_is_really_serial():
    """
    -T0, -T1, -T2 i jawne --max-parallelism 1. Kiedyś bramka przepuszczała
    dwie sondy naraz, czyli dwukrotność tempa, o które prosi cichy szablon.
    """
    net = SimNet(lambda s: closed(0.05))
    net.scan(["192.0.2.1", "192.0.2.2"], ports=[1, 2, 3], timing=T3, max_parallelism=1)
    assert net.max_in_flight == 1


def test_group_window_limits_many_hosts_together():
    """Pięć hostów po oknie 10 dałoby 50 sond naraz; grupa startuje z 10."""
    net = SimNet(silence)
    net.scan([f"192.0.2.{i}" for i in range(1, 6)], ports=list(range(1, 21)), timing=T4)
    assert net.max_in_flight == 10


def test_group_window_grows_with_the_answers():
    """Okno grupy, które nie rośnie, byłoby stałym sufitem na cały skan."""
    net = SimNet(lambda s: closed(0.05))
    net.scan(["192.0.2.1", "192.0.2.2"], ports=list(range(1, 201)), timing=T3)
    assert net.max_in_flight > 40


def test_single_host_is_not_limited_by_the_group_window():
    net = SimNet(silence)
    group = net.scanner_for(ports=list(range(1, 100)), timing=T3).group
    group.timing.cwnd = 1.0
    group.in_flight = 1
    group.hosts_left = 1
    assert group.send_ok(net.now)
    group.hosts_left = 2
    assert not group.send_ok(net.now)


def test_hosts_take_turns():
    """
    Okno grupy zamyka się w połowie obchodu. Bez pamięci, na kim przerwano,
    hosty z końca listy czekałyby, aż początek skończy wszystkie porty.
    """
    ips = [f"192.0.2.{i}" for i in range(1, 13)]
    net = SimNet(silence)
    net.scan(ips, ports=list(range(1, 21)), timing=T4)
    first_120 = [s.ip for s in net.sent[:120]]
    counts = [first_120.count(ip) for ip in ips]
    # 2, a nie 0, bo hosty robią przerwy przed retransmisją w różnych chwilach
    assert max(counts) - min(counts) <= 2, f"nierówny podział okna: {counts}"


def test_burst_is_interrupted_to_listen():
    """
    Bez przerw na nasłuch seria odpowiedzi przepełnia bufor odbiorczy,
    a zmierzone RTT rośnie o czas spędzony na wysyłaniu.
    """
    net = SimNet(lambda s: closed(0.001))
    polls_seen = []
    original = net.behaviour

    def spy(sent):
        polls_seen.append(net.polls)
        return original(sent)

    net.behaviour = spy
    net.scan([CEL], ports=list(range(1, 1001)), timing=T4, min_parallelism=300)
    longest = max(polls_seen.count(n) for n in set(polls_seen))
    assert longest <= MAX_BURST


# ---------------------------------------------------------------------------
# --max-rate i --min-rate
# ---------------------------------------------------------------------------


def _busiest(sent, window_s):
    """Najwięcej sond wysłanych w dowolnym oknie czasu o tej długości."""
    times = [s.at for s in sent]
    return max(sum(1 for t in times if start <= t < start + window_s) for start in times)


def test_max_rate_is_never_exceeded():
    net = SimNet(lambda s: closed(0.001))
    net.scan([CEL], ports=list(range(1, 201)), timing=T4, max_rate=100)
    assert net.elapsed == pytest.approx(2.0, abs=0.15)
    assert _busiest(net.sent, 1.0) <= 111     # 100 + zapas na spóźnioną pobudkę


def test_max_rate_does_not_save_up_for_a_burst():
    """
    Po sekundzie ciszy nie wolno wysłać zaległych stu sond naraz. nmap to
    robi, a --max-rate podaje się właśnie po to, żeby nie zalać urządzenia.
    """
    net = SimNet(lambda s: closed(0.001) if s.port > 10 else None)
    net.scan([CEL], ports=list(range(1, 301)), timing=T4, max_rate=100, max_parallelism=10)
    assert _busiest(net.sent, 0.1) <= 21


def test_min_rate_forces_the_pace_over_a_closed_window():
    """
    100 cichych portów z oknem 10 trwa 21 s. Przy --min-rate 100 sondy idą
    mimo pełnego okna, więc zostają same timeouty i pauza.
    """
    net = SimNet(silence)
    net.scan([CEL], ports=list(range(1, 101)), timing=T3, min_rate=100)
    assert net.elapsed < 5
    first_tries = [s.at for s in net.sent if s.tryno == 0]
    assert max(first_tries) - min(first_tries) <= 1.05
    assert net.max_in_flight > 50


def test_rate_limits_are_shared_by_all_hosts():
    net = SimNet(lambda s: closed(0.001))
    net.scan([f"192.0.2.{i}" for i in range(1, 6)], ports=list(range(1, 41)), timing=T4,
             max_rate=100)
    assert net.elapsed == pytest.approx(2.0, abs=0.15)


# ---------------------------------------------------------------------------
# RTT zmierzone wcześniej
# ---------------------------------------------------------------------------


def test_scan_starts_with_the_rtt_measured_by_discovery():
    """
    Cichy port hosta, który odpowiedział na ping po 1 ms, czeka 100 ms, a nie
    sekundę. Skan nie może przy tym psuć pomiaru zapisanego w celu.
    """
    net = SimNet(silence)
    scanner = net.scanner_for(ports=[80], timing=T3)
    target = Target(ip=CEL, rtt=TimeoutInfo.from_template(T3))
    target.rtt.adjust(1000)
    host = scanner._make_host(target)
    assert host.probe_timeout_s() == pytest.approx(0.1)
    host.to.adjust(500_000)
    assert target.rtt.srtt == 1000


# ---------------------------------------------------------------------------
# Pętla nie może się kręcić w miejscu
# ---------------------------------------------------------------------------


def test_scan_delay_is_slept_through():
    """
    Gdy nic nie leci, a wysyłkę wstrzymuje tylko --scan-delay, pętla ma spać.
    Kiedyś select() dostawał timeout 0 i skan palił cały rdzeń (przy -T0
    przez 300 s na sondę).
    """
    net = SimNet(lambda s: closed(0.001))
    net.scan([CEL], ports=[1, 2, 3], timing=T3, scan_delay_s=2.0)
    times = [s.at for s in net.sent]
    assert [b - a for a, b in zip(times, times[1:], strict=False)] == [
        pytest.approx(2.0, abs=0.01)
    ] * 2
    assert net.polls < 20


@pytest.mark.parametrize("level", range(6))
def test_no_template_spins(level):
    """Liczba obrotów pętli zależy od liczby zdarzeń, nie od upływu czasu."""
    net = SimNet(lambda s: closed(0.001) if s.port % 2 else None)
    net.scan([CEL], ports=list(range(1, 9)), timing=TIMING_TEMPLATES[level])
    waiting = net.elapsed   # sen dłuższy niż sekunda jest dzielony na kawałki
    assert net.polls <= 60 + 2 * waiting


@pytest.mark.parametrize("level", [0, 1, 2])
def test_first_probe_is_never_delayed(level):
    """
    --scan-delay to przerwa MIĘDZY sondami. Zegar bliski zera (świeżo
    wystartowana maszyna) też nie może wstrzymać pierwszej.
    """
    net = SimNet(lambda s: closed(0.001), start=2.0)
    net.scan([CEL], ports=[1], timing=TIMING_TEMPLATES[level])
    assert net.sent[0].at == pytest.approx(2.0, abs=0.001)
    assert net.elapsed < 0.1


def test_scan_delay_is_a_floor_for_the_timeout():
    """
    Przy --scan-delay 1s następna sonda i tak pójdzie dopiero za sekundę,
    więc odrzucanie odpowiedzi po 100 ms tylko by je marnowało.
    """
    host = _host([1, 2], scan_delay_s=1.0)
    host.register_reply(_send(host, 1), PortState.CLOSED, Reason.RESETPEER, 0.001)
    assert host.probe_timeout_s() == pytest.approx(1.0)


def test_negative_parallelism_cannot_close_the_window_forever():
    opts = ScanOptions(ports=[80], timing=T3, min_parallelism=-1, max_parallelism=-1)
    perf = opts.build_perf()
    assert perf.low_cwnd >= 1
    assert perf.max_cwnd >= perf.low_cwnd


# ---------------------------------------------------------------------------
# Koniec przed czasem
# ---------------------------------------------------------------------------


def test_host_timeout_reports_only_what_was_measured():
    """
    Po --host-timeout stan mają tylko porty, które go dostały. Dopisanie
    `filtered` reszcie byłoby zmyślaniem, a -oG i -oJ, które się parsuje,
    nie odróżniłyby takiego wpisu od zmierzonego.
    """
    net = SimNet(lambda s: closed(0.01) if s.port <= 5 else None)
    report = net.scan(
        [CEL], ports=list(range(1, 200)), timing=T3, host_timeout_s=0.5
    )[0]
    assert report.timed_out
    assert net.elapsed == pytest.approx(0.5, abs=0.01)
    assert set(report.portlist.results) == {1, 2, 3, 4, 5}


def test_host_timeout_starts_with_the_first_probe():
    """Host, który czekał na swoją kolej, nie może za to stracić czasu."""
    net = SimNet(silence)
    reports = net.scan(
        ["192.0.2.1", "192.0.2.2"], ports=[1], timing=T3,
        max_parallelism=1, max_retries=0, host_timeout_s=1.9,
    )
    # Jedno miejsce w oknie, więc drugi host zaczyna po sekundzie i kończy
    # w drugiej. Licząc od startu skanu, przekroczyłby swoje 1,9 s.
    assert net.elapsed == pytest.approx(2.0, abs=0.01)
    assert [r.timed_out for r in reports] == [False, False]


def test_ports_given_up_before_the_timeout_keep_their_state():
    """Port, który dostał wszystkie próby i milczał, JEST zmierzony."""
    host = _host([80, 81], max_retries=0)
    host.register_timeout(_send(host, 80), now=1.0)
    _send(host, 81, at=1.0)
    host.abandon()
    assert set(host.portlist.results) == {80}
    assert host.completed()
    assert host.group.in_flight == 0


def test_large_groups_are_worked_through_a_sliding_set(monkeypatch):
    """
    Pętla ogląda każdy pracujący host przy każdym obrocie. Bez granicy skan
    4096 hostów zużywał więcej procesora niż czasu sieci. Następne hosty
    wchodzą po jednym, a nie paczkami, więc wolny host nie wstrzymuje kolejki.
    """
    monkeypatch.setattr("pynmap.engine.MAX_ACTIVE_HOSTS", 10)
    ips = [f"192.0.2.{i}" for i in range(1, 61)]
    # host .1 milczy i trzyma swoje miejsce przez 2 s, reszta odpowiada od razu
    net = SimNet(lambda s: closed(0.01) if s.ip != ips[0] else None)
    busy = []
    behaviour = net.behaviour
    net.behaviour = lambda s: busy.append(len(net.scanner.incomplete)) or behaviour(s)
    reports = net.scan(ips, ports=[80], timing=T4)
    assert max(busy) == 10
    assert [r.target.ip for r in reports] == ips
    assert [r.portlist.count_by_state() for r in reports[1:]] == [{PortState.CLOSED: 1}] * 59
    last = max(s.at for s in net.sent if s.ip != ips[0])
    assert last - net.start < 0.2, "wolny host wstrzymał kolejkę"


def test_ctrl_c_reports_every_host(monkeypatch):
    """Zmierzone zostaje, przerwane i nietknięte są opisane, a nikt nie znika."""
    monkeypatch.setattr("pynmap.engine.MAX_ACTIVE_HOSTS", 2)
    done, half_done, interrupted_at, *untouched = ips = [f"192.0.2.{i}" for i in range(1, 6)]

    def behaviour(sent):
        if sent.ip == interrupted_at:
            raise KeyboardInterrupt
        return closed(0.001) if (sent.ip, sent.port) != (half_done, 81) else None

    with pytest.raises(ScanInterrupted) as interrupted:
        SimNet(behaviour).scan(ips, ports=[80, 81], timing=T4)
    reports = interrupted.value.reports
    assert [r.target.ip for r in reports] == ips
    assert [r.skip_reason for r in reports] == [None] + ["przerwano przez użytkownika"] * 4
    # tylko to, co naprawdę zmierzono, bez dopisywania `filtered` reszcie
    assert [sorted(r.portlist.results) for r in reports] == [[80, 81], [80], [], [], []]
    assert [r.host_up for r in reports] == [True, True, False, False, False]


def test_reports_keep_the_order_of_targets():
    """Hosty kończą w różnej kolejności, raport ma tę z wiersza poleceń."""
    ips = [f"192.0.2.{i}" for i in range(1, 6)]
    net = SimNet(lambda s: closed(0.01 * (10 - int(s.ip[-1]))))
    reports = net.scan(ips, ports=[1, 2], timing=T4)
    assert [r.target.ip for r in reports] == ips


# ---------------------------------------------------------------------------
# Nieudane wysyłki
# ---------------------------------------------------------------------------


def test_deferred_launch_loses_neither_port_nor_try():
    """
    Pełny bufor albo brak deskryptora to chwila, nie odpowiedź. Port musi
    wrócić do kolejki, z której był, z tym samym numerem próby.
    """
    net = SimNet(lambda s: closed() if s.tryno else None)
    scanner = net.scanner_for(ports=[1, 2, 3], timing=T4)
    calls = []
    _refuse_launches(scanner, lambda *key: calls.append(key) or len(calls) % 2)
    report = net.run(scanner, [CEL])[0]
    assert [(s.port, s.tryno) for s in net.sent] == [
        (1, 0), (2, 0), (3, 0), (3, 1), (2, 1), (1, 1)
    ]
    assert report.portlist.count_by_state() == {PortState.CLOSED: 3}


def _refuse_launches(scanner, refuse):
    """Podmienia wysyłkę tak, by odmawiała, dopóki refuse(port, tryno) jest prawdą."""
    launch = scanner._launch

    def picky(host, port, tryno, ping=False):
        if refuse(port, tryno):
            return Launch.DEFERRED
        return launch(host, port, tryno, ping)

    scanner._launch = picky


def test_lack_of_resources_is_waited_out_not_spun():
    """Pół sekundy bez zasobów to najwyżej kilkadziesiąt prób, nie pętla na 100%."""
    net = SimNet(lambda s: closed())
    scanner = net.scanner_for(ports=[1, 2, 3], timing=T4)
    _refuse_launches(scanner, lambda *_: net.elapsed < 0.5)
    report = net.run(scanner, [CEL])[0]
    assert report.portlist.count_by_state() == {PortState.CLOSED: 3}
    assert net.polls <= 60


def test_deferred_retry_from_the_bench_is_not_lost():
    """Jak wyżej, ale port schodzi z ławki, gdy akurat brakuje zasobów."""
    net = SimNet(lambda s: opened() if s.port == 1 and s.tryno == 2
                 else closed() if s.port == 40 and s.tryno == 1
                 else closed() if 2 <= s.port < 40 else None)
    scanner = net.scanner_for(
        ports=list(range(1, 41)), timing=T3, max_parallelism=1, scan_delay_s=0.2
    )
    refusals = []

    def refuse(port, tryno):
        if (port, tryno) != (1, 2) or len(refusals) >= 3:
            return False
        refusals.append(net.now)
        return True

    _refuse_launches(scanner, refuse)
    report = net.run(scanner, [CEL])[0]
    assert len(refusals) == 3
    assert report.portlist.get(1).state is PortState.OPEN


def test_skipped_host_gets_no_more_probes_and_no_invented_states():
    net = SimNet(lambda s: closed())
    scanner = net.scanner_for(ports=[1, 2, 3], timing=T4)
    hosts = [scanner._make_host(Target(ip=ip)) for ip in ("192.0.2.1", "192.0.2.2")]
    scanner._skip_host(hosts[0], "wymuszone")
    reports = scanner._run(hosts)
    assert reports[0].skip_reason == "wymuszone"
    assert reports[0].host_up is False
    assert reports[0].portlist.results == {}
    assert {s.ip for s in net.sent} == {"192.0.2.2"}


def test_lost_host_does_not_hold_the_loop():
    """Pominięcie jedynego hosta kończy skan od razu, bez czekania."""
    net = SimNet(silence)
    scanner = net.scanner_for(ports=[1, 2], timing=T4)
    host = scanner._make_host(Target(ip=CEL))

    def lose(host_, port, tryno, ping=False):
        scanner._skip_host(host_, "brak trasy")
        return Launch.HOST_LOST

    scanner._launch = lose
    scanner._run([host])
    assert net.elapsed < 0.01


# ---------------------------------------------------------------------------
# HostScanStats bez pętli
# ---------------------------------------------------------------------------


def test_completed_needs_every_queue_empty():
    host = _host([80])
    assert not host.completed()
    probe = _send(host, host.ports_todo.popleft())
    assert not host.completed(), "sonda jest w locie"
    host.register_timeout(probe, now=1.0)
    assert not host.completed(), "port czeka na ponowienie"
    host.mark_retransmitted(probe)
    second = _send(host, 80, tryno=1, at=1.0)
    host.register_timeout(second, now=2.0)
    assert not host.completed(), "port jest zaparkowany"
    host.process_timeouts(now=2.0)
    assert host.completed()
    assert host.portlist.get(80).reason is Reason.NORESPONSE


def test_finalize_fills_unanswered_ports():
    host = _host([80, 443])
    host.portlist.set_state(80, PortState.OPEN, Reason.CONACCEPT)
    host.finalize()
    assert host.portlist.get(80).state is PortState.OPEN
    assert host.portlist.get(443).state is PortState.FILTERED


def test_window_rounds_like_nmap():
    """nmap: cwnd >= w_locie + 0,5."""
    host = _host(range(1, 9))
    for cwnd, allowed in [(1.0, 1), (1.4, 1), (1.5, 2), (3.0, 3)]:
        host.timing.cwnd = cwnd
        assert host.timing.room_for(allowed - 1)
        assert not host.timing.room_for(allowed)
