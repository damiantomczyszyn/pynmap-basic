"""Testy przebiegu skanu: kolejność etapów, grupy hostów, przerwanie."""

import pytest

from pynmap import session
from pynmap.constants import ScanType
from pynmap.engine import HostReport, ScanInterrupted, ScanOptions
from pynmap.session import Plan, host_group_size, run
from pynmap.targets import iter_targets
from pynmap.timing import TIMING_TEMPLATES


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

    monkeypatch.setattr(session, "discover", discover)
    monkeypatch.setattr(session, "reverse_lookup", names)
    monkeypatch.setattr(session, "connect_scan", scan)
    monkeypatch.setattr(session, "raw_scan", scan)
    return log


OPTS = ScanOptions(ports=[80], scan_type=ScanType.CONNECT)


def _run(spec, plan, opts=OPTS):
    return [(h.target.ip, h.host_up) for h in run(iter_targets([spec]), opts, plan)]


def test_only_living_hosts_are_scanned_and_named(world):
    """Odwrotny DNS dla martwych adresów to w /24 setki zbędnych pytań."""
    assert _run("10.0.0.1-4", Plan()) == [
        ("10.0.0.1", False), ("10.0.0.3", False), ("10.0.0.2", True), ("10.0.0.4", True)
    ]
    assert world == [
        ("ping", 4), ("dns", ["10.0.0.2", "10.0.0.4"]), ("scan", ["10.0.0.2", "10.0.0.4"])
    ]


def test_resolve_dead_and_no_dns(world):
    _run("10.0.0.1-2", Plan(resolve_dead=True))
    assert ("dns", ["10.0.0.1", "10.0.0.2"]) in world
    world.clear()
    _run("10.0.0.1-2", Plan(resolve=False))
    assert not [entry for entry in world if entry[0] == "dns"]


@pytest.mark.parametrize(
    "scan_type, plan, asks_arp",
    [
        (ScanType.CONNECT, Plan(ping=False), False),
        (ScanType.SYN, Plan(ping=False), True),
        (ScanType.SYN, Plan(ping=False, use_arp=False), False),
        (ScanType.SYN, Plan(ping=False, port_scan=False), False),
    ],
)
def test_no_ping_scans_everyone(world, scan_type, plan, asks_arp):
    """-Pn zostawia tylko ARP, i to wyłącznie przed skanem surowymi pakietami."""
    opts = ScanOptions(ports=[80], scan_type=scan_type)
    reports = list(run(iter_targets(["10.0.0.1-2"]), opts, plan))
    assert len(reports) == 2
    assert (("arp", 2) in world) == asks_arp
    assert (("scan", ["10.0.0.1", "10.0.0.2"]) in world) == plan.port_scan
    assert not [entry for entry in world if entry[0] == "ping"]


def test_ping_scan_stops_after_discovery(world):
    assert _run("10.0.0.1-2", Plan(port_scan=False)) == [("10.0.0.1", False), ("10.0.0.2", True)]
    assert not [entry for entry in world if entry[0] == "scan"]


def test_list_scan_sends_nothing(world):
    reports = list(run(iter_targets(["10.0.0.1-2"]), OPTS, Plan(list_only=True)))
    assert [r.listed for r in reports] == [True, True]
    assert [entry[0] for entry in world] == ["dns"]


def test_results_come_group_by_group(world):
    """Pierwsze wyniki mają być widoczne, zanim ruszy skan następnej grupy."""
    reports = run(iter_targets(["10.0.0.0-255"]), OPTS, Plan(max_hostgroup=10))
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
    assert host_group_size(Plan(), opts, first) == size
    assert host_group_size(Plan(max_hostgroup=3), opts, first) == 3
    assert host_group_size(Plan(min_hostgroup=2000), opts, first) == 2000


def test_huge_target_list_is_not_loaded_at_once(world):
    reports = run(iter_targets(["10.0.0.0/8"]), OPTS, Plan(port_scan=False, resolve=False))
    next(reports)
    assert world == [("ping", session.PING_BLOCK)]


def test_interruption_hands_over_partial_reports(world, monkeypatch):
    def scan(targets, _opts):
        raise ScanInterrupted([HostReport.without_ports(targets[0])])

    monkeypatch.setattr(session, "connect_scan", scan)
    seen = []
    with pytest.raises(KeyboardInterrupt):
        for report in run(iter_targets(["10.0.0.2,4"]), OPTS, Plan()):
            seen.append(report.target.ip)
    assert seen == ["10.0.0.2"]
