"""
Przebieg -O w sieci udawanej w pamięci, z wirtualnym zegarem: kiedy i co wysłać, co
powtórzyć i ile razy zaczynać od nowa.

    lab = Lab({"10.1.2.3": LINUX})
    report = lab.scan()["10.1.2.3"]
"""

from __future__ import annotations

import heapq
import itertools
from types import SimpleNamespace

import pytest
from impostor import ME, Impostor, probe_name

from pynmap import engine
from pynmap import os_scan as module
from pynmap.constants import PortState, Protocol, Reason, ScanType
from pynmap.engine import HostReport, ScanOptions
from pynmap.os_db import OsDatabase
from pynmap.os_probes import ORDER, SOURCE_PORTS
from pynmap.os_scan import HOSTS_AT_ONCE, OsOptions, choose_ports, os_scan
from pynmap.ports import PortList
from pynmap.progress import CHECK_EVERY_S
from pynmap.targets import Target
from pynmap.timing import TIMING_TEMPLATES
from pynmap.trace import PacketTrace

HOST = "10.1.2.3"
SEND_COST_S = 0.00001
MAX_IDLE_WAITS = 50                      # tyle obrotów pętli bez skutku znaczy, że się zapętliła

SYSTEM = {
    "SEQ": {"SP": "F0-110", "GCD": "1-6", "ISR": "100-118", "TI": "Z", "CI": "I", "II": "I", "TS": "A"},
    "OPS": {f"O{n}": "M5B4ST11NW7" for n in range(1, 7)}, "WIN": {f"W{n}": "7120" for n in range(1, 7)},
    **{line: {"R": "Y", "DF": "Y", "T": "40", "W": "0", "S": "Z", "A": "S+", "F": "AR"}
       for line in ("T4", "T5", "T6", "T7")},
    "ECN": {"R": "Y", "T": "40", "CC": "Y"}, "T1": {"R": "Y", "T": "40", "S": "O", "A": "S+", "F": "AS"},
    "T2": {"R": "Y", "T": "40"}, "T3": {"R": "Y", "T": "40"},
    "U1": {"R": "Y", "T": "40", "IPL": "164", "UN": "0"}, "IE": {"R": "Y", "T": "40", "CD": "S"},
}
MATCHING = """MatchPoints
T5(R=50%W=50)

Fingerprint Znany system
T5(R=Y%W=0)
"""
NOT_MATCHING = MATCHING.replace("%W=0)", "%W=1)")


class Lab:
    """Kabel, zegar i hosty w jednym."""

    def __init__(self, systems, delay_s=0.002, lost=lambda name, number: False):
        self.hosts = {ip: Impostor(tests, ip) if isinstance(tests, dict) else tests
                      for ip, tests in systems.items()}
        self.delay_s, self.lost = delay_s, lost
        self.now = 1000.0
        self.sent: list[tuple[float, str, str]] = []             # kiedy, do kogo, która sonda
        self.packets: list[bytes] = []
        self.closed = False
        self._coming: list[tuple[float, int, bytes]] = []
        self._order = itertools.count()
        self._idle = 0

    # -- kabel ---------------------------------------------------------------

    def send(self, packet, ip):
        self._idle = 0
        self.now += SEND_COST_S
        name = probe_name(packet)
        number = sum(1 for _, to, sent in self.sent if (to, sent) == (ip, name))
        self.sent.append((self.now, ip, name))
        self.packets.append(packet)
        if self.lost(name, number):
            return
        reply = self.hosts[ip].answer(packet, self.now)
        if reply is not None:
            heapq.heappush(self._coming, (self.now + self.delay_s, next(self._order), reply))

    def receive(self, timeout_s):
        end = self.now + max(0.0, timeout_s)
        if self._coming:
            end = min(end, max(self.now, self._coming[0][0]))
        arrived = self._coming and self._coming[0][0] <= end
        self._idle = 0 if arrived or end > self.now else self._idle + 1
        assert self._idle < MAX_IDLE_WAITS, "pętla kręci się w miejscu"
        self.now = end
        while self._coming and self._coming[0][0] <= self.now:
            yield heapq.heappop(self._coming)[2]

    def close(self):
        self.closed = True

    # -- wygodne wywołanie ---------------------------------------------------

    def sleep(self, seconds):
        assert 0 < seconds <= CHECK_EVERY_S          # dłużej nie reagowałby Enter ani Ctrl+C
        self.now += seconds

    def scan(self, ports="22 open, 81 closed", database=NOT_MATCHING, opts=None, **options):
        reports = [_report(ip, ports) for ip in self.hosts]
        os_scan(reports, opts or ScanOptions(),
                OsOptions(OsDatabase(database, "baza"), **options))
        assert self.closed or not self.sent
        return {report.target.ip: report for report in reports}

    def names(self, ip=HOST):
        return [name for _, to, name in self.sent if to == ip]

    def times(self, *names, ip=HOST):
        return [at - self.sent[0][0] for at, to, name in self.sent if to == ip and name in names]


@pytest.fixture(autouse=True)
def lab_instead_of_network(monkeypatch):
    """Laboratorium, które powstało ostatnie, zastępuje kartę sieciową i zegar."""
    labs = []
    create = Lab.__init__

    def remember(self, *args, **options):
        create(self, *args, **options)
        labs.append(self)

    monkeypatch.setattr(Lab, "__init__", remember)
    clock = SimpleNamespace(time=lambda: labs[-1].now + 1e9, sleep=lambda s: labs[-1].sleep(s),
                            monotonic=lambda: labs[-1].now)
    monkeypatch.setattr(module, "open_wire", lambda *_filter: labs[-1])
    monkeypatch.setattr(module, "clock", lambda: labs[-1].now)
    monkeypatch.setattr(module, "time", clock)
    monkeypatch.setattr(engine, "time", clock)
    monkeypatch.setattr(module, "get_source_address", lambda ip: ME)
    monkeypatch.setattr(module, "path_problem", lambda target: None)
    monkeypatch.setattr(module, "crosses_no_router", lambda target: True)


STATES = {"open": PortState.OPEN, "closed": PortState.CLOSED, "filtered": PortState.FILTERED,
          "unfiltered": PortState.UNFILTERED, "tcpwrapped": PortState.OPEN,
          "open|filtered": PortState.OPEN_FILTERED}


def _report(ip, ports, **fields):
    """Raport ze skanu, np. "22 open, 81 closed, U53 closed"."""
    lists = {protocol: PortList(protocol=protocol) for protocol in (Protocol.TCP, Protocol.UDP)}
    for text in filter(None, ports.split(", ")):
        port, state = text.split()
        found = lists[Protocol.UDP if port[0] == "U" else Protocol.TCP]
        number = int(port.lstrip("U"))
        found.requested.append(number)
        found.set_state(number, STATES[state], Reason.SYNACK, reason_ttl=64)
        if state == "tcpwrapped":
            found.results[number].service = SimpleNamespace(name="tcpwrapped")
    return HostReport(target=Target(ip), portlists=list(lists.values()), **fields)


# ---------------------------------------------------------------------------
# Jedna próba
# ---------------------------------------------------------------------------


def test_order_and_gaps():
    """S1–S6 co 100 ms, reszta co 25 ms. Tyle samo wychodzi nmapowi."""
    lab = Lab({HOST: SYSTEM})
    lab.scan(max_tries=1)
    assert lab.names() == list(ORDER)
    times = [at for at, _, _ in lab.sent]
    gaps = [after - before for before, after in itertools.pairwise(times)]
    assert gaps == pytest.approx([0.1] * 5 + [0.025] * 10, abs=0.0005)


def test_second_turn_waits_for_the_first():
    lab = Lab({HOST: SYSTEM}, delay_s=0.07)
    lab.scan(max_tries=1)
    assert lab.times("IE1")[0] - lab.times("S6")[0] == pytest.approx(0.07, abs=0.0005)


def test_replies_land_in_the_report():
    report = Lab({HOST: SYSTEM}).scan(database=MATCHING)[HOST]
    found = report.os
    assert (report.probes_sent, report.replies_received, report.notes) == (16, 16, [])
    assert report.srtt_us == pytest.approx(2000, abs=20)
    assert [match.reference.name for match in found.perfect] == ["Znany system"]
    assert (found.hops, found.distance, found.problems) == (1, 1, ())
    assert found.best.fingerprint["OPS"]["O1"] == "M5B4ST11NW7"
    assert found.best.started_at == pytest.approx(1000 + 1e9, abs=0.01)


def test_lost_probe_goes_again():
    """Zgubiona S3 jest powtórzona po pozostałych, a druga tura czeka na jej koniec."""
    lab = Lab({HOST: SYSTEM}, lost=lambda name, number: name == "S3" and number < 2)
    report = lab.scan(max_tries=1)[HOST]
    assert lab.names()[:9] == ["S1", "S2", "S3", "S4", "S5", "S6", "S3", "S3", "IE1"]
    assert report.os.best.fingerprint["OPS"]["O3"] and report.probes_sent == 18
    assert report.replies_received == 16


@pytest.mark.parametrize("opts, sent", [
    ({}, 4), ({"max_retries": 1}, 2), ({"max_retries": 0}, 1), ({"max_retries": 9}, 4)])
def test_silent_host_gets_each_probe_four_times(opts, sent):
    lab = Lab({HOST: {}})
    report = lab.scan(max_tries=1, opts=ScanOptions(**opts))[HOST]
    assert sorted(lab.names()) == sorted(ORDER * sent)
    assert report.os.best.fingerprint["T1"] == {"R": "N"}


def test_repeated_packets_are_the_same():
    """Odpowiedź na pierwszą sondę i na jej powtórkę musi znaczyć to samo."""
    lab = Lab({HOST: {}})
    lab.scan(max_tries=1)
    for name in ORDER:
        packets = {packet for packet, (_, _, sent) in zip(lab.packets, lab.sent, strict=True)
                   if sent == name}
        assert len(packets) == 1


def test_first_reply_wins():
    lab = Lab({HOST: SYSTEM})
    answer = lab.hosts[HOST].answer
    lab.hosts[HOST].answer = lambda packet, now: answer(packet, now)

    def twice(packet, ip):
        Lab.send(lab, packet, ip)
        if probe_name(packet) == "T7":
            late = bytearray(lab._coming[0][2])
            late[34:36] = b"\x12\x34"                            # inne okno
            heapq.heappush(lab._coming, (lab.now + 0.003, next(lab._order), bytes(late)))

    lab.send = twice
    assert lab.scan(max_tries=1)[HOST].os.best.fingerprint["T7"]["W"] == "0"


def test_host_without_an_open_port():
    lab = Lab({HOST: SYSTEM})
    found = lab.scan("81 closed", max_tries=1)[HOST].os
    assert lab.names() == ["IE1", "IE2", "U1", "T5", "T6", "T7"]
    assert found.problems == ("Missing an open TCP port so results incomplete",)
    assert found.best.fingerprint.keys() == {"SEQ", "T5", "T6", "T7", "U1", "IE"}


def test_silence_of_a_guessed_port():
    lab = Lab({HOST: SYSTEM})
    found = lab.scan("22 open", max_tries=1)[HOST].os
    assert found.problems == ("Missing a closed TCP port so results incomplete",)
    assert not {"T5", "T6", "T7"} & found.best.fingerprint.keys()


# ---------------------------------------------------------------------------
# Kolejne próby
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("database, ports, options, tries", [
    (MATCHING, "22 open, 81 closed", {}, 1), (NOT_MATCHING, "22 open, 81 closed", {}, 5),
    (NOT_MATCHING, "22 open", {}, 2), (NOT_MATCHING, "22 open", {"max_tries": 1}, 1),
    (NOT_MATCHING, "22 open", {"max_tries": 9}, 2), (NOT_MATCHING, "22 open, 81 closed", {"max_tries": 3}, 3),
    (NOT_MATCHING, "22 open, 81 closed", {"max_tries": 7}, 7),
])
def test_number_of_tries(database, ports, options, tries):
    lab = Lab({HOST: SYSTEM})
    found = lab.scan(ports, database, **options)[HOST].os
    assert len(found.attempts) == lab.names().count("S1") == tries


def test_pauses_between_tries():
    """Sekunda przed kolejną próbą, a przed czwartą dwie i pół."""
    lab = Lab({HOST: SYSTEM})
    lab.scan()
    ends, starts = lab.times("T7"), lab.times("S1")
    pauses = [start - end - lab.delay_s for end, start in zip(ends, starts[1:], strict=False)]
    assert pauses == pytest.approx([1, 1, 2.5, 1], abs=0.001)


def test_every_try_has_its_own_ports_and_numbers():
    lab = Lab({HOST: SYSTEM})
    lab.scan(max_tries=2)
    ports = [int.from_bytes(packet[20:22], "big") for packet, (_, _, name)
             in zip(lab.packets, lab.sent, strict=True) if name[:2] != "IE"]
    assert len(set(ports)) == 2 * SOURCE_PORTS


@pytest.mark.parametrize("opts, ports, problems", [
    ({"timing": TIMING_TEMPLATES[5]}, "22 open, 81 closed", ["Timing level 5 (Insane) used"]),
    ({"scan_delay_s": 0.6}, "22 open, 81 closed",
     ["Scan delay (600) is greater than 500", "maxTimingRatio (6.0"]),
    ({}, "", ["Missing an open TCP port", "Missing a closed TCP port"]),
])
def test_what_makes_the_conditions_bad(opts, ports, problems):
    found = Lab({HOST: SYSTEM}).scan(ports, opts=ScanOptions(**opts), max_tries=1)[HOST].os
    assert len(found.problems) == len(problems)
    assert all(text.startswith(start) for text, start in zip(found.problems, problems, strict=True))


def test_silent_udp_port_and_stretched_sequence():
    """Czwarta S6 idzie tak późno, że tempo liczników jest już niepewne."""
    lab = Lab({HOST: SYSTEM | {"U1": {"R": "N"}}}, lost=lambda name, number: name == "S6" and number < 3)
    assert [text.split(" ")[0] for text in lab.scan(max_tries=1)[HOST].os.problems] == \
        ["maxTimingRatio", "Didn't"]


@pytest.mark.parametrize("hops, problems", [(4, 0), (5, 1)])
def test_far_host(monkeypatch, hops, problems):
    monkeypatch.setattr(module, "crosses_no_router", lambda target: False)
    found = Lab({HOST: Impostor(SYSTEM, HOST, hops=hops)}).scan(max_tries=1)[HOST].os
    assert (found.hops, found.distance, len(found.problems)) == (None, hops + 1, problems)


def test_scan_delay_slows_down_the_second_turn_too():
    lab = Lab({HOST: SYSTEM})
    lab.scan(opts=ScanOptions(scan_delay_s=0.2), max_tries=1)
    times = [at for at, _, _ in lab.sent]
    gaps = [after - before for before, after in itertools.pairwise(times)]
    assert gaps == pytest.approx([0.2] * 15, abs=0.0005)


# ---------------------------------------------------------------------------
# Wiele hostów
# ---------------------------------------------------------------------------


def test_many_hosts_keep_even_gaps():
    """Hosty odpowiadają jednocześnie, a odstępy S1–S6 każdego i tak są równe."""
    hosts = [f"10.1.2.{n + 1}" for n in range(HOSTS_AT_ONCE + 20)]
    lab = Lab(dict.fromkeys(hosts, SYSTEM))
    found = lab.scan(database=MATCHING)
    assert all(len(found[ip].os.perfect) == 1 for ip in hosts)
    for ip in hosts:
        times = lab.times("S1", "S2", "S3", "S4", "S5", "S6", ip=ip)
        gaps = [after - before for before, after in itertools.pairwise(times)]
        assert gaps == pytest.approx([0.1] * 5, abs=0.005)
    in_progress = [ip for ip in hosts if lab.times("S1", ip=ip)[0] < 0.1]
    assert len(in_progress) == HOSTS_AT_ONCE


def test_only_hosts_without_an_answer_are_asked_again():
    lab = Lab({"10.1.2.1": SYSTEM, "10.1.2.2": SYSTEM | {"T5": {"R": "N"}}})
    found = lab.scan(database=MATCHING, max_tries=3)
    assert [len(report.os.attempts) for report in found.values()] == [1, 3]


def test_host_timeout():
    """Limit w trakcie pierwszej próby: wyniku nie ma. W trakcie drugiej: zostaje pierwsza."""
    for limit_s, tries in ((0.5, 0), (1.9, 1)):
        lab = Lab({HOST: SYSTEM})
        report = lab.scan(opts=ScanOptions(host_timeout_s=limit_s))[HOST]
        assert report.notes == [module.OUT_OF_TIME]
        assert (len(report.os.attempts) if report.os else 0) == tries
        assert lab.sent[-1][0] - lab.sent[0][0] <= limit_s


def test_send_errors_are_lost_packets():
    lab = Lab({HOST: SYSTEM})

    def failing(packet, ip):
        if probe_name(packet) == "T2":
            lab.now += SEND_COST_S
            raise OSError("brak miejsca w buforze")
        Lab.send(lab, packet, ip)

    lab.send = failing
    found = lab.scan(max_tries=1)[HOST].os
    assert found.best.fingerprint["T2"] == {"R": "N"} and found.best.fingerprint["T3"]["R"] == "Y"


def test_progress_grows_through_all_tries():
    seen = []
    Lab({HOST: SYSTEM}).scan(opts=ScanOptions(on_progress=lambda share: seen.append(share())))
    assert seen == sorted(seen) and seen[0] < 0.02 and seen[-1] > 0.98


def test_packet_trace():
    lines = []
    Lab({HOST: SYSTEM}).scan(opts=ScanOptions(trace=PacketTrace(lines.append)), max_tries=1)
    directions = [line.split()[0] for line in lines]
    assert (directions.count("SENT"), directions.count("RCVD")) == (16, 16)


# ---------------------------------------------------------------------------
# Kogo i o co pytać
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ports, chosen", [
    ("443 open, 22 open, 90 closed, 81 closed, U69 closed, U53 closed", (22, 81, 53, True)),
    ("0 closed, 81 closed", (None, 81, None, True)), ("0 closed", (None, 0, None, True)),
    ("22 tcpwrapped, 80 open, 81 closed", (80, 81, None, True)),
    ("22 tcpwrapped, 23 tcpwrapped, 81 closed", (22, 81, None, True)),
    ("22 open, 100 filtered, 99 unfiltered", (22, 99, None, False)),
    ("22 open, U53 open|filtered", (22, None, None, False)),
    ("U5 open, U6 closed", (None, None, 6, False)), ("", (None, None, None, False)),
])
def test_choosing_ports(ports, chosen):
    found = choose_ports(_report(HOST, ports))
    guessed = range(30_000, 44_781)
    for port, expected in ((found.closed_tcp, chosen[1]), (found.closed_udp, chosen[2])):
        assert port in guessed if expected is None else port == expected
    assert (found.open_tcp, found.closed_tcp_is_known) == (chosen[0], chosen[3])


@pytest.mark.parametrize("ports, asked", [
    ("22 open, 81 closed", True), ("22 open", False), ("81 closed", False)])
def test_osscan_limit(ports, asked):
    lab = Lab({HOST: SYSTEM})
    report = lab.scan(ports, only_promising=True)[HOST]
    assert bool(report.os) is bool(lab.sent) is asked and not report.notes


def test_hosts_we_cannot_ask(monkeypatch):
    monkeypatch.setattr(module, "path_problem", lambda target: "nie działa przez tę kartę")
    lab = Lab({HOST: SYSTEM})
    report = lab.scan()[HOST]
    assert (report.os, report.notes, lab.sent) == (None, ["-O nie działa przez tę kartę"], [])

    monkeypatch.setattr(module, "get_source_address", lambda ip: None)
    assert lab.scan()[HOST].notes == ["brak trasy do tego adresu"]


def test_own_address_has_no_distance(monkeypatch):
    monkeypatch.setattr(module, "get_source_address", lambda ip: ip)
    assert Lab({HOST: SYSTEM}).scan(max_tries=1)[HOST].os.distance == 0


def test_source_address_from_the_options():
    lab = Lab({HOST: SYSTEM})
    lab.scan(opts=ScanOptions(source_ip="10.9.9.9", ttl=33), max_tries=1)
    assert {(packet[12:16], packet[8]) for packet in lab.packets} == {(bytes((10, 9, 9, 9)), 33)}


def test_scan_type_does_not_matter():
    """-O działa po każdym skanie, bo korzysta tylko ze stanów portów."""
    lab = Lab({HOST: SYSTEM})
    opts = ScanOptions(scan_type=ScanType.CONNECT)
    assert lab.scan(database=MATCHING, opts=opts)[HOST].os.perfect
