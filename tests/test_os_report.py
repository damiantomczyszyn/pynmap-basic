"""
Co -O pokazuje: wybór dopasowań i wyniki we wszystkich formatach.

Wiersze są takie, jakie na te same bazy z wymyślonymi systemami wypisał nmap 7.98.
"""

import json
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import replace

import pytest
from impostor import PORTS, Impostor, interrogate

from pynmap.constants import PortState, Reason, ScanType
from pynmap.engine import HostReport, ScanReport
from pynmap.os_db import OsDatabase
from pynmap.os_probes import OsPorts
from pynmap.os_report import FINGERPRINT_WIDTH, Attempt, OsReport
from pynmap.output import (
    VERSION,
    GrepableFormat,
    JsonFormat,
    NormalFormat,
    XmlFormat,
    render,
)
from pynmap.ports import PortList
from pynmap.route_probes import ECHO
from pynmap.services import ServiceDB
from pynmap.targets import Target
from pynmap.traceroute import Hop, Route

HOST = "10.1.2.3"
STARTED = 1_700_000_000.0

SYSTEM = {
    "SEQ": {"SP": "FF-107", "GCD": "1", "ISR": "100-118", "TI": "I", "CI": "I", "II": "I", "SS": "S",
            "TS": "A"},
    "OPS": {f"O{n}": "M5B4ST11NW7" for n in range(1, 7)}, "WIN": {f"W{n}": "7120" for n in range(1, 7)},
    "T1": {"R": "Y", "T": "40", "S": "O", "A": "S+", "F": "AS"},
    "T5": {"R": "Y", "T": "40", "W": "0"}, "U1": {"R": "Y", "T": "40"},
}
# Każdy wpis z tablicy różni się od badanego systemu testami wartymi tyle procent
POINTS = "MatchPoints\nT5(R=50%W=30)\nU1(R=10)\n" + "".join(
    f"X{share}(R={share})\n" for share in (1, 9, 10))
PROBLEM = "Missing a closed TCP port so results incomplete"


def _entry(name, *classes, tests=("T5(R=Y%W=0)",), cpes=()):
    lines = [f"Fingerprint {name}"]
    for kind in classes:
        lines += [f"Class {kind}", *(f"CPE {cpe}" for cpe in cpes)]
    return "\n".join([*lines, *tests])


LINUX = _entry("Linux 5.0", "Linux | Linux | 5.X | general purpose",
               cpes=["cpe:/o:linux:linux_kernel:5 auto"])
ROUTER = _entry("Router X", "Acme | Linux | 4.X | router", "Acme | embedded || router")


def _found(*entries, points="MatchPoints\nT5(R=90%W=10)", system=SYSTEM, ports=PORTS, seed=0, **fields):
    """OsReport po jednej próbie na udawanym systemie."""
    database = OsDatabase("\n\n".join((points, *entries)), "baza")
    exchange = interrogate(Impostor(system, HOST, seed), ports)
    fingerprint = exchange.fingerprint()
    attempt = Attempt(fingerprint, database.match(fingerprint), exchange.counters(),
                      exchange.distance(), STARTED)
    return OsReport(ports, attempts=[attempt], **fields)


def _other(name, *classes, **options):
    """Wpis, któremu nie zgadza się okno, więc pasuje w 90%."""
    return _entry(name, *classes, tests=("T5(R=Y%W=1)",), **options)


# ---------------------------------------------------------------------------
# Które dopasowania
# ---------------------------------------------------------------------------


def test_perfect_matches_leave_no_room_for_guesses():
    found = _found(LINUX, _other("Gorszy", "V | Gorszy | 1 | phone"), ROUTER)
    assert [match.reference.name for match in found.perfect] == ["Linux 5.0", "Router X"]
    assert (found.guesses, found.devices) == ([], ["general purpose", "router"])


@pytest.mark.parametrize("count, ambiguous", [(8, False), (9, True)])
def test_too_many_perfect_matches(count, ambiguous):
    assert _found(*(_entry(f"N{n}") for n in range(count))).is_ambiguous is ambiguous


def test_guesses():
    """Najwyżej dziesięć, o mniej niż 10 punktów procentowych gorszych od najlepszego."""
    points = "MatchPoints\nT5(R=100)\nT1(DF=5%T=2%S=3)"
    entries = [_entry(f"{name}{n}", tests=("T5(R=Y)", tests)) for n in range(6) for name, tests in (
        ("A", "T1(DF=Y%T=40%S=O)"), ("B", "T1(DF=Y%T=1%S=Z)"))]
    found = _found(*entries, points=points)
    assert [match.reference.name for match in found.guesses] == \
        ["A0", "A1", "A2", "A3", "A4", "A5", "B0", "B1", "B2", "B3"]


def test_guesses_close_to_the_best_one():
    points = "MatchPoints\nT5(R=80%W=10%DF=9%S=1)"
    wrong = {"o 1": "R=Y%W=0%DF=N%S=O", "o 10": "R=Y%W=1%DF=N%S=O", "o 9": "R=Y%W=0%DF=Y%S=O",
             "bez okna": "R=Y%W=1%DF=N%S=Z"}
    entries = [_entry(name, tests=(f"T5({tests})",)) for name, tests in wrong.items()]
    found = _found(*entries, points=points, system=SYSTEM | {"T5": {"R": "Y", "W": "0", "S": "Z"}})
    assert [(match.reference.name, round(match.accuracy, 2)) for match in found.best.matches] == [
        ("o 1", 0.99), ("o 9", 0.9), ("bez okna", 0.9), ("o 10", 0.89)]
    assert [match.reference.name for match in found.guesses] == ["o 1", "o 9", "bez okna"]


@pytest.mark.parametrize("fields, shown", [
    ({}, False), ({"guess": True}, True), ({"problems": (PROBLEM,)}, True)])
def test_when_guesses_are_shown(fields, shown):
    assert _found(_other("A"), **fields).shows_guesses is shown


def test_first_of_the_best_tries_counts():
    good, bad = _found(_other("A")), _found()
    second = _found(_other("A"), seed=1).attempts[0]
    found = OsReport(PORTS, attempts=[bad.attempts[0], good.attempts[0], second])
    assert found.best is good.attempts[0]


# ---------------------------------------------------------------------------
# Rodzaj systemu
# ---------------------------------------------------------------------------


def test_kinds_are_listed_once():
    found = _found(LINUX, ROUTER, _entry("Linux 5.4", "Linux | Linux | 5.X | general purpose"),
                   _entry("Linux 6.1", "Linux | Linux | 6.X | general purpose",
                          cpes=["cpe:/o:linux:linux_kernel:6", "cpe:/o:linux:linux_kernel:5"]))
    assert found.devices == ["general purpose", "router"]
    assert [name for name, _ in found.families] == ["Linux 5.X|6.X", "Acme Linux 4.X", "Acme embedded"]
    assert found.cpes == ["cpe:/o:linux:linux_kernel:5", "cpe:/o:linux:linux_kernel:6"]


@pytest.mark.parametrize("kinds, shown", [
    ([f"V | F | {n}.X | typ {n}" for n in range(8)], 8), ([f"V | F | {n}.X | typ {n}" for n in range(9)], 0),
    ([f"V{n} | F | 1.X | phone" for n in range(8)], 8), ([f"V{n} | F | 1.X | phone" for n in range(9)], 0),
    ([f"V | F | {n}.X | phone" for n in range(20)], 20)])
def test_too_many_kinds_say_nothing(kinds, shown):
    assert len(_found(_entry("A", *kinds)).classes) == shown


@pytest.mark.parametrize("count, shown", [(8, 1), (9, 0)])
def test_too_many_cpes_say_nothing(count, shown):
    entry = _entry("A", "V | F | 1.X | phone", cpes=[f"cpe:/o:v:f:{n}" for n in range(count)])
    assert len(_found(entry).classes) == shown


def test_kinds_of_guesses_have_accuracy():
    found = _found(_other("A", "V | Gorszy | 1.X | phone"), problems=(PROBLEM,))
    assert found.families == [("V Gorszy 1.X", 0.9)]


# ---------------------------------------------------------------------------
# Odcisk
# ---------------------------------------------------------------------------


def test_fingerprint_starts_with_the_conditions():
    found = _found(hops=3)
    day = time.localtime(STARTED)
    assert found.fingerprint_lines("1.2")[0] == (
        f"SCAN(V=1.2%E=4%D={day.tm_mon}/{day.tm_mday}%OT=22%CT=81%CU=40000%DS=3%G=Y%TM=6553F100)")


def test_conditions_that_are_not_known():
    found = _found(ports=OsPorts(None, 31_000, 40_000, closed_tcp_is_known=False),
                   system={}, problems=(PROBLEM,))
    assert re.sub("D=[^%]*", "D=x", found.fingerprint_lines("1.2")[0]) == \
        "SCAN(V=1.2%E=4%D=x%OT=%CT=%CU=%DS=%G=N%TM=6553F100)"


def test_lines_that_differed_between_tries():
    found = _found()
    found.attempts += _found(seed=1).attempts + _found(seed=1).attempts
    names = [line.partition("(")[0] for line in found.fingerprint_lines("1.2")]
    assert names == ["SCAN", "SEQ", "SEQ", "OPS", "WIN", "ECN", *(f"T{n}" for n in range(1, 8)), "U1", "IE"]


def test_printed_fingerprint_is_wrapped():
    found = _found()
    text = found.fingerprint_text("1.2")
    assert all(line.startswith("OS:") and len(line) <= FINGERPRINT_WIDTH for line in text)
    assert len(text[0]) == FINGERPRINT_WIDTH
    assert "".join(line[3:] for line in text) == "".join(found.fingerprint_lines("1.2"))
    # Zebranemu w złych warunkach lepiej nie ufać, więc wygląda inaczej
    doubtful = replace(found, problems=(PROBLEM,))
    assert doubtful.fingerprint_text("1.2") == doubtful.fingerprint_lines("1.2")


@pytest.mark.parametrize("problems", [(), (PROBLEM,)])
def test_printed_fingerprint_works_in_an_own_database(problems):
    """Tak dopisuje się własne urządzenie: nazwa, klasa i odcisk wklejony z ekranu."""
    text = "\n".join(_found(problems=problems).fingerprint_text(VERSION))
    points = "MatchPoints\nSEQ(SP=1%GCD=1%ISR=1%TI=1%TS=1)\nT1(R=1%T=1)\nT5(R=1%W=1)\nIE(R=1)"
    mine = "Fingerprint Mój system\nClass Ja | Własny || specialized\n" + text
    for seed in range(40):
        found = _found(mine, points=points, seed=seed)
        assert [match.reference.name for match in found.perfect] == ["Mój system"]


@pytest.mark.parametrize("index, words", [
    (0, "Trivial joke"), (11, "Formidable"), (12, "Worthy challenge"), (15, "Worthy challenge"),
    (16, "Good luck!"), (262, "Good luck!")])
def test_difficulty_of_guessing_a_sequence_number(index, words):
    attempt = Attempt({"SEQ": {"SP": f"{index:X}"}}, [], None, 1, STARTED)
    assert (attempt.sequence_index, attempt.difficulty) == (index, words)


# ---------------------------------------------------------------------------
# Wyniki na ekranie
# ---------------------------------------------------------------------------


def _host(found, **fields):
    ports = PortList(requested=[22, 81])
    ports.set_state(22, PortState.OPEN, Reason.SYNACK)
    ports.set_state(81, PortState.CLOSED, Reason.RESETPEER)
    return HostReport(Target(ip=HOST, up=True), [ports], os=found, **fields)


def _render(fmt, found, host=None, **settings):
    report = ScanReport([(ScanType.SYN, [22, 81])], [host or _host(found)], started_at=STARTED, elapsed_s=1)
    return render(fmt(ServiceDB(prefer_system=False), **settings), report)


def _screen(found, **settings):
    """Sama część o systemie."""
    lines = _render(NormalFormat, found, **settings).split("\n")
    start = next(n for n, line in enumerate(lines) if line.startswith("81/tcp")) + 1
    return "\n".join(lines[start:lines.index("", start)] if not (settings.get("verbose", 0) > 1)
                     else lines[start:])


def test_exact_match():
    assert _screen(_found(LINUX, ROUTER, hops=1)) == """\
Device type: general purpose|router
Running: Linux 5.X, Acme Linux 4.X, Acme embedded
OS CPE: cpe:/o:linux:linux_kernel:5
OS details: Linux 5.0, Router X
Network Distance: 1 hop"""


def test_counters_with_v():
    found = _found(LINUX, hops=2)
    lines = _screen(found, verbose=1).split("\n")
    index = found.best.sequence_index
    assert re.fullmatch(r"Uptime guess: \d\.\d{3} days \(since \w{3} \w{3} [ \d]\d [\d:]{8} \d{4}\)", lines[4])
    assert lines[5:8] == ["Network Distance: 2 hops",
                          f"TCP Sequence Prediction: Difficulty={index} (Good luck!)",
                          "IP ID Sequence Generation: Incremental"]


@pytest.mark.parametrize("settings", [{"verbose": 2}, {"debug": 1}])
def test_fingerprint_on_demand(settings):
    found = _found(LINUX)
    text = _screen(found, **{"verbose": 2, **settings})
    assert "OS details: Linux 5.0\nTCP/IP fingerprint:\nOS:SCAN(" in text


def test_entry_without_a_class():
    assert _screen(_found(_entry("Tylko nazwa"), hops=1)) == \
        "OS details: Tylko nazwa\nNetwork Distance: 1 hop"


def test_too_many_exact_matches():
    entries = [_entry(f"N{n}", "Linux | Linux | 5.X | general purpose") for n in range(9)]
    for problems in ((), (PROBLEM,)):
        assert _screen(_found(*entries, hops=1, problems=problems)) == """\
Device type: general purpose
Running: Linux 5.X
Too many fingerprints match this host to give specific OS details
Network Distance: 1 hop"""


@pytest.mark.parametrize("entries", [0, 1, 9])
def test_silence_does_not_point_to_anyone(entries):
    """Nawet w małej bazie, w której za zaporą stoi tylko jeden system."""
    silent = _found(*(_entry(f"N{n}", "V | F | 1 | phone", tests=("T5(R=Y|N%W=0)",)) for n in range(entries)),
                    system=SYSTEM | {"T1": {"R": "N"}, "T5": {"R": "N"}, "U1": {"R": "N"}}, hops=1)
    assert _screen(silent) == ("Too many fingerprints match this host to give specific OS details\n"
                               "Network Distance: 1 hop")
    assert _xml(silent).find("os/osmatch") is None
    system = json.loads(_render(JsonFormat, silent))["hosts"][0]["os"]
    assert (system["matches"], system["exact"], system["ambiguous"]) == ([], False, True)


def test_programs_get_no_names_when_too_many_match():
    found = _found(*(_entry(f"N{n}") for n in range(9)))
    system = json.loads(_render(JsonFormat, found))["hosts"][0]["os"]
    assert (system["matches"], system["exact"], system["ambiguous"]) == ([], False, True)
    assert _xml(found).find("os/osmatch") is None and "OS:" not in _render(GrepableFormat, found)


GUESSES = [_other("Drugi", "V | F | 2.X | phone"), _entry("Pierwszy", "V | F | 1.X | phone",
                                                         tests=("T5(R=Y%W=0%S=Z)",))]
CLOSE = "MatchPoints\nT5(R=90%W=6%S=4)"


def test_no_exact_match_in_good_conditions():
    """nmap prosi tu o przysłanie odcisku na nmap.org, a my o dopisanie do własnej bazy."""
    lines = _screen(_found(*GUESSES, points=CLOSE, hops=1)).split("\n")
    assert lines[:3] == [
        "No exact OS matches for host. Podobne pokaże --osscan-guess. Jeśli wiesz, co to za "
        "system, dopisz go do własnej bazy (--osdb-add):", "TCP/IP fingerprint:", lines[2]]
    assert all(line.startswith("OS:") for line in lines[2:])


def test_nothing_similar_to_show():
    lines = _screen(_found(_other("Inny", "V | F | 1.X | phone"), points="MatchPoints\nT5(W=9)",
                           hops=1)).split("\n")
    assert lines[0].startswith("No OS matches for host. Jeśli wiesz")


def test_guessing_on_demand():
    lines = _screen(_found(*GUESSES, points=CLOSE, hops=1, guess=True)).split("\n")
    assert lines[:4] == [
        "Device type: phone", "Running (JUST GUESSING): V F 1.X|2.X (96%)",
        "Aggressive OS guesses: Pierwszy (96%), Drugi (93%)", lines[3]]
    assert lines[3].startswith("No exact OS matches for host. Jeśli wiesz")


def test_guessing_in_bad_conditions():
    ports = replace(PORTS, closed_tcp_is_known=False)
    found = _found(*GUESSES, points=CLOSE, hops=1, ports=ports, problems=(PROBLEM,))
    assert _screen(found) == """\
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
Device type: phone
Running (JUST GUESSING): V F 1.X|2.X (96%)
Aggressive OS guesses: Pierwszy (96%), Drugi (93%)
No exact OS matches for host (test conditions non-ideal).
Network Distance: 1 hop"""
    text = _screen(found, verbose=2)
    assert f"closed port\nOS fingerprint not ideal because: {PROBLEM}\nDevice type" in text
    assert "(test conditions non-ideal).\nTCP/IP fingerprint:\nSCAN(" in text


def test_nothing_similar():
    assert _screen(_found(hops=1)).startswith("No OS matches for host. Jeśli wiesz")
    assert _screen(_found(hops=1, problems=(PROBLEM, "drugi"))) == f"""\
OS fingerprint not ideal because: {PROBLEM}; drugi
No OS matches for host
Network Distance: 1 hop"""


def test_accuracy_is_rounded_down():
    """99,6% to nie jest idealne dopasowanie, więc nie może wyglądać jak 100%."""
    entry = _entry("Prawie", tests=("T5(R=Y%W=1)",))
    assert "Prawie (99%)" in _screen(_found(entry, points="MatchPoints\nT5(R=996%W=4)", guess=True))


def test_distance_known_only_from_the_route():
    found = _found(LINUX, system=SYSTEM | {"U1": {"R": "N"}})
    assert found.distance is None and "Distance" not in _screen(found)
    hops = [Hop(ttl, address, 1.0) for ttl, address in ((1, "10.0.0.1"), (2, None), (3, HOST))]
    host = _host(found, route=Route(ECHO, hops))
    assert "Network Distance: 3 hops" in _render(NormalFormat, found, host)
    unfinished = _host(found, route=Route(ECHO, hops[:2]))
    assert "Network Distance" not in _render(NormalFormat, found, unfinished)


# ---------------------------------------------------------------------------
# Pozostałe formaty
# ---------------------------------------------------------------------------


def _fields(found):
    line = next(line for line in _render(GrepableFormat, found).split("\n") if "Ports:" in line)
    return dict(field.split(": ", 1) for field in line.split("\t")[1:])


def test_grepable():
    found = _found(LINUX, ROUTER)
    fields = _fields(found)
    del fields["Ports"]
    assert fields == {"OS": "Linux 5.0|Router X", "Seq Index": str(found.best.sequence_index),
                      "IP ID Seq": "Incremental"}


@pytest.mark.parametrize("found", [
    _found(*GUESSES, points=CLOSE, guess=True), _found(*(_entry(f"N{n}") for n in range(9)))])
def test_grepable_shows_only_certain_results(found):
    assert "OS" not in _fields(found)


def test_grepable_without_sequence_numbers():
    assert set(_fields(_found(LINUX, system={"T5": SYSTEM["T5"]}))) == {"Ports", "OS"}


def _xml(found, **settings):
    return ET.fromstring(_render(XmlFormat, found, **settings)).find("host")


def test_xml():
    found = _found(LINUX, ROUTER, hops=2)
    host = _xml(found)
    counters = found.best.counters
    assert [child.tag for child in host][-6:] == [
        "os", "uptime", "distance", "tcpsequence", "ipidsequence", "tcptssequence"]
    os = host.find("os")
    assert [dict(port.items()) for port in os.findall("portused")] == [
        {"state": "open", "proto": "tcp", "portid": "22"},
        {"state": "closed", "proto": "tcp", "portid": "81"},
        {"state": "closed", "proto": "udp", "portid": "40000"}]
    linux, router = os.findall("osmatch")
    assert dict(linux.items()) == {"name": "Linux 5.0", "accuracy": "100", "line": "4"}
    assert [dict(kind.items()) for kind in linux.findall("osclass")] == [
        {"type": "general purpose", "vendor": "Linux", "osfamily": "Linux", "osgen": "5.X", "accuracy": "100"}]
    assert linux.find("osclass/cpe").text == "cpe:/o:linux:linux_kernel:5"
    assert "osgen" not in router.findall("osclass")[1].attrib
    assert os.find("osfingerprint") is None

    assert host.find("distance").get("value") == "2"
    assert host.find("uptime").get("lastboot") == time.ctime(STARTED - counters.uptime_s())
    assert dict(host.find("tcpsequence").items()) == {
        "index": str(found.best.sequence_index), "difficulty": "Good luck!",
        "values": ",".join(f"{number:X}" for number in counters.numbers)}
    assert host.find("ipidsequence").get("class") == "Incremental"
    assert host.find("tcptssequence").get("class") == "1000HZ"


def test_xml_with_the_fingerprint():
    """Jak na ekranie: na prośbę albo gdy w dobrych warunkach nic nie pasuje."""
    unknown = _found(hops=1)
    text = _xml(unknown).find("os/osfingerprint").get("fingerprint")
    assert text.split("\n")[:-1] == unknown.fingerprint_text(VERSION)
    assert _xml(_found(LINUX), verbose=2).find("os/osfingerprint") is not None
    assert _xml(_found(problems=(PROBLEM,))).find("os/osfingerprint") is None


def test_xml_guesses_are_there_even_if_the_screen_hides_them():
    found = _found(*GUESSES, points=CLOSE)
    assert [(match.get("name"), match.get("accuracy")) for match in _xml(found).findall("os/osmatch")] == [
        ("Pierwszy", "96"), ("Drugi", "93")]


def test_xml_of_a_silent_host():
    ports = OsPorts(None, 31_000, 40_000, closed_tcp_is_known=False)
    host = _xml(_found(system={}, ports=ports, problems=(PROBLEM,)))
    assert [child.tag for child in host][-1] == "os" and len(host.find("os")) == 0


def test_xml_without_timestamps():
    system = SYSTEM | {"OPS": {f"O{n}": "M5B4" for n in range(1, 7)}}
    assert dict(_xml(_found(system=system)).find("tcptssequence").items()) == {
        "class": "none returned (unsupported)"}


def test_xml_escapes_names():
    host = _xml(_found(_entry('A & B <"x">', 'V & | <F> | 1 | "phone"')))
    assert host.find("os/osmatch").get("name") == 'A & B <"x">'
    assert host.find("os/osmatch/osclass").get("osfamily") == "<F>"


def test_json():
    found = _found(LINUX, ROUTER, hops=1)
    counters = found.best.counters
    system = json.loads(_render(JsonFormat, found))["hosts"][0]["os"]
    assert system.pop("fingerprint") == found.fingerprint_lines(VERSION)
    assert system.pop("matches")[0] == {
        "name": "Linux 5.0", "accuracy": 1.0, "classes": [{
            "vendor": "Linux", "family": "Linux", "generation": "5.X", "type": "general purpose",
            "cpe": ["cpe:/o:linux:linux_kernel:5"]}]}
    assert system == {
        "exact": True, "ambiguous": False, "problems": [], "open_tcp_port": 22, "closed_tcp_port": 81, "tries": 1,
        "distance": 1, "uptime_s": round(counters.uptime_s()),
        "last_boot": STARTED - counters.uptime_s(), "tcp_sequence_index": found.best.sequence_index,
        "ip_id_sequence": "Incremental", "tcp_timestamps": "1000HZ"}


def test_json_guesses_and_a_guessed_port():
    ports = replace(PORTS, closed_tcp_is_known=False)
    found = _found(*GUESSES, points=CLOSE, ports=ports, problems=(PROBLEM,))
    system = json.loads(_render(JsonFormat, found))["hosts"][0]["os"]
    assert (system["exact"], system["closed_tcp_port"], system["problems"]) == (False, None, [PROBLEM])
    assert [match["accuracy"] for match in system["matches"]] == [0.96, 0.9375]


def test_host_without_os_detection():
    assert "OS" not in _render(NormalFormat, None) and "<os" not in _render(XmlFormat, None)
    assert "os" not in json.loads(_render(JsonFormat, None))["hosts"][0]
