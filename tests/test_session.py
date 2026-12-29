"""Testy przebiegu skanu: kolejność etapów, grupy hostów, przerwanie."""

import time
from dataclasses import replace
from types import SimpleNamespace

import pytest

from pynmap import script_engine, service_scan, session, traceroute
from pynmap.constants import PortState, Protocol, Reason, ScanType
from pynmap.engine import HostReport, ScanInterrupted, ScanOptions
from pynmap.ports import PortList
from pynmap.session import Plan, host_group_size, run
from pynmap.targets import iter_targets
from pynmap.timing import TIMING_TEMPLATES, TimeoutInfo


@pytest.fixture
def world(monkeypatch):
    """
    Podmienione etapy, które zapisują, co i w jakiej kolejności robiono.
    Żyją hosty o parzystym ostatnim oktecie.
    """
    log = []

    def discover(targets, _opts, probes, use_arp, ping):
        if ping or use_arp:
            log.append(("ping" if ping else "arp", len(targets)))
        for target in targets:
            target.up = not ping or int(target.ip.rsplit(".", 1)[1]) % 2 == 0

    def names(targets):
        log.append(("dns", [t.ip for t in targets]))

    def scan(targets, _opts):
        log.append(("scan", [t.ip for t in targets]))
        return [HostReport.without_ports(t) for t in targets]

    def ask_system_arp(targets):
        addresses = [t.ip for t in targets]
        return lambda: log.append(("mac", addresses))

    monkeypatch.setattr(session, "discover", discover)
    monkeypatch.setattr(session, "ask_system_arp", ask_system_arp)
    monkeypatch.setattr(session, "reverse_lookup", names)
    monkeypatch.setattr(session, "connect_scan", scan)
    monkeypatch.setattr(session, "raw_scan", scan)
    monkeypatch.setattr(session, "udp_scan", scan)
    return log


OPTS = ScanOptions(ports=[80], scan_type=ScanType.CONNECT)
SYN = ScanOptions(ports=[80], scan_type=ScanType.SYN)
UDP = ScanOptions(ports=[53], scan_type=ScanType.UDP)


def _plan(*scans, **fields):
    """Plan z jednym skanem -sT, chyba że podano inne."""
    return Plan(scans=scans or (OPTS,), **fields)


def _run(spec, plan, opts=OPTS):
    return [(h.target.ip, h.host_up) for h in run(iter_targets([spec]), opts, plan)]


def test_only_living_hosts_are_scanned_and_named(world):
    """Odwrotny DNS dla martwych adresów to w /24 setki zbędnych pytań."""
    assert _run("10.0.0.1-4", _plan()) == [
        ("10.0.0.1", False), ("10.0.0.3", False), ("10.0.0.2", True), ("10.0.0.4", True)
    ]
    assert world == [
        ("ping", 4), ("dns", ["10.0.0.2", "10.0.0.4"]), ("scan", ["10.0.0.2", "10.0.0.4"])
    ]


def test_resolve_dead_and_no_dns(world):
    _run("10.0.0.1-2", _plan(resolve_dead=True))
    assert ("dns", ["10.0.0.1", "10.0.0.2"]) in world
    world.clear()
    _run("10.0.0.1-2", _plan(resolve=False))
    assert not [entry for entry in world if entry[0] == "dns"]


@pytest.mark.parametrize(
    "scans, use_arp, asks_arp",
    [
        ((OPTS,), True, False), ((SYN,), True, True), ((UDP,), True, True),
        ((UDP, OPTS), True, True), ((SYN,), False, False), ((), True, False),
    ],
)
def test_no_ping_scans_everyone(world, scans, use_arp, asks_arp):
    """-Pn zostawia tylko ARP, i to wyłącznie przed skanem innym niż -sT."""
    plan = Plan(ping=False, scans=scans, use_arp=use_arp)
    reports = list(run(iter_targets(["10.0.0.1-2"]), OPTS, plan))
    assert len(reports) == 2
    assert (("arp", 2) in world) == asks_arp
    assert world.count(("scan", ["10.0.0.1", "10.0.0.2"])) == len(scans)
    # -sn -Pn nie wysyła niczego
    assert world.count(("mac", ["10.0.0.1", "10.0.0.2"])) == bool(scans)
    assert not [entry for entry in world if entry[0] == "ping"]


def test_windows_learns_mac_addresses_before_a_scan_without_ping(world, monkeypatch):
    """Inaczej z pierwszej serii sond dotarłaby jedna. Po pingu system już je zna."""
    _run("10.0.0.1-2", _plan(resolve=False))
    assert [name for name, _ in world] == ["ping", "scan"]

    def discover(targets, *_):
        _unknown, known, silent = targets
        for target in targets:
            target.up = target is not silent
        known.mac = "AA:BB:CC:00:00:01"

    world.clear()
    monkeypatch.setattr(session, "discover", discover)
    _run("10.0.0.1-3", _plan(ping=False, resolve=False))
    assert world == [("mac", ["10.0.0.1"]), ("scan", ["10.0.0.1", "10.0.0.2"])]


def test_ping_scan_stops_after_discovery(world):
    assert _run("10.0.0.1-2", Plan()) == [("10.0.0.1", False), ("10.0.0.2", True)]
    assert not [entry for entry in world if entry[0] == "scan"]


def test_list_scan_sends_nothing(world):
    reports = list(run(iter_targets(["10.0.0.1-2"]), OPTS, _plan(list_only=True)))
    assert [r.listed for r in reports] == [True, True]
    assert [entry[0] for entry in world] == ["dns"]


def test_results_come_group_by_group(world):
    """Pierwsze wyniki mają być widoczne, zanim ruszy skan następnej grupy."""
    reports = run(iter_targets(["10.0.0.0-255"]), OPTS, _plan(max_hostgroup=10))
    for _ in range(10 + 9):      # 10 żywych i 9 martwych przed ostatnim z nich
        next(reports)
    assert [entry[0] for entry in world].count("scan") == 1
    list(reports)
    sizes = [len(entry[1]) for entry in world if entry[0] == "scan"]
    assert sizes == [10] * 12 + [8]


@pytest.mark.parametrize(
    "ports, level, first, size",
    [
        (1, 4, False, 1024), (16, 3, True, 64), (100, 3, True, 64), (1000, 4, True, 64),
        # wiele portów: mała pierwsza grupa, żeby szybko było co oglądać
        (1001, 4, True, 8), (1001, 3, True, 4), (1001, 5, True, 64), (1001, 4, False, 64),
        # -p-: najwyżej milion wyników w pamięci
        (65535, 4, False, 15),
    ],
)
def test_host_group_size(ports, level, first, size):
    opts = ScanOptions(ports=list(range(1, ports + 1)), timing=TIMING_TEMPLATES[level])
    assert host_group_size(_plan(opts), opts, first) == size
    assert host_group_size(_plan(opts, max_hostgroup=3), opts, first) == 3
    assert host_group_size(_plan(opts, min_hostgroup=2000), opts, first) == 2000


@pytest.mark.parametrize("ports, size", [(1, 128), (1000, 128), (65535, 15)])
def test_udp_scan_takes_large_groups_at_once(ports, size):
    """Skan UDP to głównie czekanie, które dla 128 hostów trwa tyle, co dla jednego."""
    udp = ScanOptions(ports=list(range(1, ports + 1)), scan_type=ScanType.UDP)
    assert host_group_size(_plan(udp), udp, first=True) == size


def test_group_size_counts_ports_of_all_scans():
    syn, udp = (
        ScanOptions(ports=list(range(1, 40_001)), scan_type=scan_type)
        for scan_type in (ScanType.SYN, ScanType.UDP)
    )
    assert host_group_size(_plan(syn, udp), syn, first=False) == 12


def test_huge_target_list_is_not_loaded_at_once(world):
    reports = run(iter_targets(["10.0.0.0/8"]), OPTS, Plan(resolve=False))
    next(reports)
    assert world == [("ping", session.PING_BLOCK)]


def test_interruption_hands_over_partial_reports(world, monkeypatch):
    def scan(targets, _opts):
        raise ScanInterrupted([HostReport.without_ports(targets[0])])

    monkeypatch.setattr(session, "connect_scan", scan)
    seen = []
    with pytest.raises(KeyboardInterrupt):
        for report in run(iter_targets(["10.0.0.2,4"]), OPTS, _plan()):
            seen.append(report.target.ip)
    assert seen == ["10.0.0.2"]


# ---------------------------------------------------------------------------
# Dwa skany w jednym przebiegu: -sS -sU
# ---------------------------------------------------------------------------


@pytest.fixture
def two_scans(world, monkeypatch):
    """Skany, które oddają prawdziwe raporty i zapisują, z czym je wywołano."""
    calls = []
    outcome = {}         # (skan, adres) -> pola raportu inne niż zwykle

    def fake(kind):
        def scan(targets, opts):
            reports = []
            for target in targets:
                calls.append((kind, target.ip, target.rtt and target.rtt.srtt, target.scan_time_s))
                ports = PortList(protocol=opts.scan_type.protocol, requested=opts.ports)
                ports.set_state(opts.ports[0], PortState.OPEN, Reason.SYNACK)
                fields = {"portlists": [ports], "elapsed_s": 2.0, "probes_sent": 3,
                          "rtt": TimeoutInfo(srtt=500), **outcome.get((kind, target.ip), {})}
                reports.append(HostReport(target=target, **fields))
            return reports
        return scan

    monkeypatch.setattr(session, "raw_scan", fake("syn"))
    monkeypatch.setattr(session, "udp_scan", fake("udp"))
    return calls, outcome


def _both(spec="10.0.0.2"):
    return list(run(iter_targets([spec]), OPTS, _plan(SYN, UDP, ping=False, use_arp=False)))


def test_two_scans_give_one_report(two_scans):
    calls, _outcome = two_scans
    report, = _both()
    assert [(r.port, r.protocol) for r in report.results] == [
        (80, Protocol.TCP), (53, Protocol.UDP)
    ]
    assert (report.elapsed_s, report.probes_sent, report.ports_requested) == (4.0, 6, 2)
    # drugi skan zna już RTT i wlicza się w ten sam --host-timeout
    assert calls == [("syn", "10.0.0.2", None, 0.0), ("udp", "10.0.0.2", 500, 2.0)]


def test_order_of_scans_does_not_change_the_order_of_results(two_scans):
    report, = run(iter_targets(["10.0.0.2"]), OPTS, _plan(UDP, SYN, ping=False))
    assert [r.protocol for r in report.results] == [Protocol.TCP, Protocol.UDP]


def test_host_that_timed_out_is_not_scanned_again(two_scans):
    calls, outcome = two_scans
    outcome["syn", "10.0.0.2"] = {"timed_out": True}
    reports = _both("10.0.0.2,4")
    assert [call[:2] for call in calls] == [
        ("syn", "10.0.0.2"), ("syn", "10.0.0.4"), ("udp", "10.0.0.4")
    ]
    assert [(r.timed_out, r.ports_requested) for r in reports] == [(True, 1), (False, 2)]


def test_host_skipped_by_one_scan_keeps_the_other(two_scans):
    """-sS nie umie IPv6, ale -sU tak: host ma wynik i powód, czemu jest niepełny."""
    _calls, outcome = two_scans
    outcome["syn", "10.0.0.2"] = {
        "host_up": False, "skip_reason": "-sS nie obsługuje IPv6", "portlists": [], "rtt": None}
    report, = _both()
    assert (report.host_up, report.skip_reason) == (True, "-sS nie obsługuje IPv6")
    assert [r.port for r in report.results] == [53]


def test_default_scan_connects_where_raw_packets_cannot_go(two_scans, monkeypatch):
    """Adresu za VPN-em -sS na Windowsie nie sięgnie, a -sT tak."""
    calls, _outcome = two_scans
    types = []

    def connect_scan(targets, opts):
        types.append((opts.scan_type, [target.ip for target in targets]))
        opts.scan_type = ScanType.CONNECT        # prawdziwy connect_scan() też tak robi
        return [HostReport(target=target) for target in targets]

    monkeypatch.setattr(session, "connect_scan", connect_scan)
    monkeypatch.setattr(session, "path_problem",
                        lambda target: "nie działa przez VPN" if target.ip == "10.0.0.4" else None)
    default = replace(SYN, connect_fallback=True)
    reports = list(run(iter_targets(["10.0.0.2,4,6"]), OPTS, _plan(default, UDP, ping=False)))
    assert [r.target.ip for r in reports] == ["10.0.0.2", "10.0.0.4", "10.0.0.6"]
    assert [r.notes for r in reports] == [[], ["-sS nie działa przez VPN, więc użyto -sT"], []]
    assert [call[1] for call in calls if call[0] == "syn"] == ["10.0.0.2", "10.0.0.6"]
    assert [call[1] for call in calls if call[0] == "udp"] == ["10.0.0.2", "10.0.0.4", "10.0.0.6"]
    assert types == [(ScanType.SYN, ["10.0.0.4"])] and default.scan_type is ScanType.SYN

    # Kto poprosił o -sS wprost, dostaje odmowę od samego -sS, a nie inny skan
    types.clear()
    list(run(iter_targets(["10.0.0.4"]), OPTS, _plan(SYN, ping=False)))
    assert not types and calls[-1][:2] == ("syn", "10.0.0.4")


def test_interruption_in_the_second_scan_keeps_the_first(two_scans, monkeypatch):
    def interrupted(targets, _opts):
        raise ScanInterrupted([HostReport(target=t, skip_reason="przerwano") for t in targets])

    monkeypatch.setattr(session, "udp_scan", interrupted)
    seen = []
    with pytest.raises(KeyboardInterrupt):
        for report in run(iter_targets(["10.0.0.2"]), OPTS, _plan(SYN, UDP, ping=False)):
            seen.append((report.host_up, report.skip_reason, [r.port for r in report.results]))
    assert seen == [(True, "przerwano", [80])]


# ---------------------------------------------------------------------------
# Wykrywanie usług po skanach portów
# ---------------------------------------------------------------------------


def test_services_are_identified_after_all_scans(two_scans, monkeypatch):
    calls, outcome = two_scans
    outcome["syn", "10.0.0.2"] = {"timed_out": True}
    asked = []
    monkeypatch.setattr(service_scan, "service_scan", lambda reports, opts, version: asked.append(
        ([(r.target.ip, len(r.results)) for r in reports], opts.scan_type, version, len(calls))
    ))
    plan = _plan(SYN, UDP, ping=False, use_arp=False, version="opcje")
    reports = list(run(iter_targets(["10.0.0.2,4"]), OPTS, plan))
    # host po --host-timeout jest pominięty, a drugi ma już wyniki obu skanów
    assert asked == [([("10.0.0.4", 2)], ScanType.UDP, "opcje", 3)]
    assert len(reports) == 2


def test_interrupted_version_detection_still_shows_the_ports(two_scans, monkeypatch):
    def interrupted(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(service_scan, "service_scan", interrupted)
    seen = []
    with pytest.raises(KeyboardInterrupt):
        for report in run(iter_targets(["10.0.0.2"]), OPTS, _plan(SYN, ping=False, version="x")):
            seen.append([r.port for r in report.results])
    assert seen == [[80]]


def test_interrupted_port_scan_does_not_start_version_detection(two_scans, monkeypatch):
    def interrupted(targets, _opts):
        raise ScanInterrupted([HostReport(target=t) for t in targets])

    monkeypatch.setattr(session, "raw_scan", interrupted)
    monkeypatch.setattr(service_scan, "service_scan", lambda *_args: pytest.fail("nie teraz"))
    with pytest.raises(KeyboardInterrupt):
        list(run(iter_targets(["10.0.0.2"]), OPTS, _plan(SYN, ping=False, version="x")))


def test_scripts_run_after_version_detection_and_share_its_time_limit(two_scans, monkeypatch):
    seen, now = [], [100.0]
    monkeypatch.setattr(session, "time", SimpleNamespace(monotonic=lambda: now[0], time=time.time))

    def stage(name, takes):
        def run_stage(reports, _opts, options):
            seen.append((name, options, reports[0].elapsed_s))
            now[0] += takes

        return run_stage

    monkeypatch.setattr(service_scan, "service_scan", stage("wersje", 7.0))
    monkeypatch.setattr(script_engine, "script_scan", stage("skrypty", 5.0))
    report, = run(iter_targets(["10.0.0.2"]), OPTS, _plan(SYN, ping=False, version="w", scripts="s"))
    assert seen == [("wersje", "w", 2.0), ("skrypty", "s", 9.0)]          # skan portów trwał 2 s
    assert report.elapsed_s == 14.0


def test_interrupted_scripts_still_show_the_ports(two_scans, monkeypatch):
    def interrupted(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(script_engine, "script_scan", interrupted)
    seen = []
    with pytest.raises(KeyboardInterrupt):
        for report in run(iter_targets(["10.0.0.2"]), OPTS, _plan(SYN, ping=False, scripts="x")):
            seen.append([r.port for r in report.results])
    assert seen == [[80]]


def test_progress_follows_the_stages(two_scans, monkeypatch):
    """Enter ma mówić, co się dzieje teraz i ile hostów jest już gotowych."""
    monkeypatch.setattr(service_scan, "service_scan", lambda *_args: None)
    monkeypatch.setattr(script_engine, "script_scan", lambda *_args: None)
    plan = _plan(SYN, UDP, version="x", scripts="x", max_hostgroup=2)
    stages, begin = [], plan.progress.begin

    def note(stage, hosts):
        begin(stage, hosts)
        stages.append((stage, hosts, plan.progress.up, plan.progress.completed))

    plan.progress.begin = note
    list(run(iter_targets(["10.0.0.1-6"]), OPTS, plan))       # żyją 2, 4 i 6
    assert stages == [
        ("Ping Scan", 6, 0, 0),
        ("SYN Stealth Scan", 2, 3, 2), ("UDP Scan", 2, 3, 2), ("Service Scan", 2, 3, 2),
        ("Script Scan", 2, 3, 2),
        ("SYN Stealth Scan", 1, 3, 5), ("UDP Scan", 1, 3, 5), ("Service Scan", 1, 3, 5),
        ("Script Scan", 1, 3, 5),
    ]
    assert plan.progress.completed == 6


# ---------------------------------------------------------------------------
# --traceroute
# ---------------------------------------------------------------------------


@pytest.fixture
def stages(world, monkeypatch):
    """Etapy po skanie portów, każdy trwa sekundę zegara, który sam przesuwa."""
    now = [100.0]
    monkeypatch.setattr(session, "time", SimpleNamespace(monotonic=lambda: now[0]))

    def stage(name):
        def run_stage(reports, opts, _options):
            world.append((name, [r.target.ip for r in reports], [r.elapsed_s for r in reports]))
            now[0] += 1
        return run_stage

    monkeypatch.setattr(service_scan, "service_scan", stage("usługi"))
    monkeypatch.setattr(traceroute, "traceroute", stage("trasa"))
    monkeypatch.setattr(script_engine, "script_scan", stage("skrypty"))
    return world


def test_route_comes_between_services_and_scripts(stages):
    """I nie zjada limitu z --host-timeout, bo zależy od całej grupy, a nie od hosta."""
    _run("10.0.0.2", _plan(version=True, traceroute=True, scripts=True))
    assert stages[-3:] == [
        ("usługi", ["10.0.0.2"], [0]), ("trasa", ["10.0.0.2"], [1]), ("skrypty", ["10.0.0.2"], [1]),
    ]


def test_route_without_a_port_scan(stages):
    assert _run("10.0.0.1-4", Plan(traceroute=True)) == [
        ("10.0.0.1", False), ("10.0.0.3", False), ("10.0.0.2", True), ("10.0.0.4", True)
    ]
    assert [entry[0] for entry in stages] == ["ping", "dns", "trasa"]
    assert stages[-1][1] == ["10.0.0.2", "10.0.0.4"]


def test_routes_alone_come_in_small_groups(stages):
    _run("10.0.0.0-99", Plan(traceroute=True))
    assert [len(entry[1]) for entry in stages if entry[0] == "trasa"] == [16, 16, 16, 2]


def test_interrupted_trace_does_not_lose_the_ports(world, monkeypatch):
    def interrupted(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(traceroute, "traceroute", interrupted)
    seen = []
    with pytest.raises(KeyboardInterrupt):
        for report in run(iter_targets(["10.0.0.2"]), OPTS, _plan(traceroute=True)):
            seen.append(report.target.ip)
    assert seen == ["10.0.0.2"]
