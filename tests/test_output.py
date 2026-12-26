"""Testy formatów wyjścia (odpowiednik output.cc)."""

import json
import time
import xml.etree.ElementTree as ET

import pytest

from pynmap.constants import PortState, Protocol, Reason, ScanType
from pynmap.engine import HostReport, ScanReport
from pynmap.output import (
    GrepableFormat,
    JsonFormat,
    NormalFormat,
    XmlFormat,
    render,
    split_results,
)
from pynmap.ports import PortList, ScriptResult
from pynmap.route_probes import Question
from pynmap.services import ServiceDB, ServiceInfo
from pynmap.targets import Target
from pynmap.timing import TimeoutInfo
from pynmap.traceroute import Hop, Route

SERVICES = ServiceDB(prefer_system=False)
OPEN, CLOSED, FILTERED = PortState.OPEN, PortState.CLOSED, PortState.FILTERED
OPEN_FILTERED, UNFILTERED = PortState.OPEN_FILTERED, PortState.UNFILTERED


def _host(ports=None, ip="192.0.2.10", srtt_us=1433, **fields):
    """ports: {numer: (stan, powód)} albo {numer: (stan, powód, ttl)}"""
    requested = fields.pop("requested", list(ports or ()))
    portlist = PortList(requested=requested)
    for port, (state, reason, *ttl) in (ports or {}).items():
        portlist.set_state(port, state, reason, reason_ttl=ttl[0] if ttl else None, rtt_us=100)
    target_fields = {k: fields.pop(k) for k in list(fields) if k in Target.__dataclass_fields__}
    target = Target(ip=ip, up=True, **target_fields)
    report = {
        "target": target, "portlists": [portlist] if requested else [],
        "elapsed_s": 1.25, "probes_sent": 4, "replies_received": 3,
        "rtt": TimeoutInfo(srtt=srtt_us) if srtt_us else None, "started_at": 1_700_000_000.0,
    }
    return HostReport(**{**report, **fields})


def _down(ip="192.0.2.99", reason=Reason.NORESPONSE):
    return HostReport.without_ports(Target(ip=ip, up=False, up_reason=reason))


def _report(*hosts, **fields):
    ports = sorted({p for host in hosts for p in host.portlist.requested})
    return ScanReport(**{
        "scans": [(ScanType.SYN, ports)] if ports else [], "hosts": list(hosts),
        "started_at": 1_700_000_000.0, "elapsed_s": 1.3,
        "command_line": "pynmap -sS 192.0.2.10", **fields,
    })


def _text(fmt, *hosts, report=None, **settings):
    return render(fmt(SERVICES, **settings), report or _report(*hosts))


FOUR = {
    22: (OPEN, Reason.SYNACK, 64), 80: (OPEN, Reason.SYNACK),
    443: (CLOSED, Reason.RESETPEER), 8080: (FILTERED, Reason.NORESPONSE),
}


def _many(count, state=CLOSED, reason=Reason.RESETPEER, start=1):
    return dict.fromkeys(range(start, start + count), (state, reason))


# ---------------------------------------------------------------------------
# Które porty zwijamy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "state, count, verbose, only_open, shown",
    [
        (CLOSED, 25, 0, False, True),
        (CLOSED, 26, 0, False, False),
        # próg rośnie o 25 z każdym -v, a nie znika
        (CLOSED, 50, 1, False, True),
        (CLOSED, 51, 1, False, False),
        (CLOSED, 75, 2, False, True),
        # "open" zawsze widać; "open|filtered" zwija się jak każdy inny stan
        (OPEN, 500, 0, False, True),
        (OPEN_FILTERED, 26, 0, False, False),
        # --open zostawia tylko to, co może być otwarte
        (CLOSED, 1, 0, True, False),
        (FILTERED, 1, 0, True, False),
        (OPEN_FILTERED, 25, 0, True, True),
        (UNFILTERED, 25, 0, True, True),
        (UNFILTERED, 26, 0, True, False),
    ],
)
def test_ignored_states_follow_nmap(state, count, verbose, only_open, shown):
    fmt = NormalFormat(SERVICES, only_open=only_open, verbose=verbose)
    host = _host(_many(count, state))
    visible, hidden = fmt._split(host)
    assert (len(visible), sum(len(group.ports) for group in hidden)) == (
        (count, 0) if shown else (0, count)
    )


def test_debug_shows_practically_everything():
    assert NormalFormat(SERVICES, debug=1).threshold == 25 * 21


def test_hidden_ports_are_split_by_reason():
    """
    990 portów milczy, a 10 odpowiada błędem ICMP. Jeden wspólny powód
    twierdziłby, że te 10 też milczało.
    """
    host = _host({**_many(990, FILTERED, Reason.NORESPONSE),
                  **_many(10, FILTERED, Reason.ADMINPROHIBITED, start=2000),
                  **_many(30, CLOSED, start=3000), 22: (OPEN, Reason.SYNACK)})
    assert (
        "Not shown: 989 filtered tcp ports (no-response), "
        "10 filtered tcp ports (admin-prohibited), 30 closed tcp ports (reset)\n"
    ) in _text(NormalFormat, host)


def test_splitting_is_linear():
    """`r not in shown` na liście formatowało wynik `-p -` przez 157 s."""
    results = _host(_many(65535)).portlist.sorted_results()
    started = time.perf_counter()
    split_results(results)
    assert time.perf_counter() - started < 2.0


# ---------------------------------------------------------------------------
# Ekran i -oN
# ---------------------------------------------------------------------------


def test_normal_report_looks_like_nmap():
    host = _host(FOUR, hostname="example.test")
    assert _text(NormalFormat, host).splitlines()[1:] == [
        "pynmap-basic scan report for example.test (192.0.2.10)",
        "Host is up (0.0014s latency).",
        "PORT     STATE    SERVICE",
        "22/tcp   open     ssh",
        "80/tcp   open     http",
        "443/tcp  closed   https",
        "8080/tcp filtered http-proxy",
        "",
        "pynmap-basic done: 1 IP address (1 host up) scanned in 1.30 seconds",
    ]


def test_reason_column_and_host_reason():
    host = _host(FOUR, up_reason=Reason.ECHOREPLY, up_reason_ttl=57)
    text = _text(NormalFormat, host, show_reason=True)
    assert "Host is up, received echo-reply ttl 57 (0.0014s latency)." in text
    assert "PORT     STATE    SERVICE    REASON" in text
    assert "22/tcp   open     ssh        syn-ack ttl 64" in text
    assert "80/tcp   open     http       syn-ack\n" in text


def test_all_ports_in_ignored_states():
    text = _text(NormalFormat, _host(_many(200)))
    assert "All 200 scanned ports on 192.0.2.10 are in ignored states.\n" \
           "Not shown: 200 closed tcp ports (reset)\n" in text
    assert "PORT" not in text


@pytest.mark.parametrize(
    "srtt_us, shown",
    [(18, "0.000018s"), (100, "0.00010s"), (135, "0.00014s"), (52_340, "0.052s"),
     (999, "0.00100s"), (1_234_567, "1.2s"), (12_000_000, "12s")],
)
def test_latency_has_two_significant_digits(srtt_us, shown):
    assert f"Host is up ({shown} latency)." in _text(NormalFormat, _host(FOUR, srtt_us=srtt_us))


def test_unknown_latency_is_not_shown():
    assert "Host is up.\n" in _text(NormalFormat, _host(FOUR, srtt_us=None))


def test_mac_address_and_other_addresses(monkeypatch):
    monkeypatch.setattr("pynmap.output.mac_vendor", lambda mac: {"A4": "Espressif"}.get(mac[:2]))
    known = _host({}, mac="A4:CF:12:00:00:01", hostname="esp", other_addresses=("2001:db8::7",))
    text = _text(NormalFormat, known, _host({}, ip="192.0.2.11", mac="02:00:00:00:00:01"))
    assert "MAC Address: A4:CF:12:00:00:01 (Espressif)" in text
    assert "MAC Address: 02:00:00:00:00:01 (Unknown)" in text
    assert "Other addresses for esp (not scanned): 2001:db8::7" in text


def test_notes_weakening_the_result_are_printed():
    text = _text(NormalFormat, _host(FOUR, notes=["sieć gubi pakiety"]))
    assert "Uwaga: sieć gubi pakiety." in text


@pytest.mark.parametrize("fmt", [NormalFormat, GrepableFormat, XmlFormat])
def test_dead_hosts_are_shown_only_with_v(fmt):
    alive, dead = _host(FOUR), _down()
    assert dead.target.ip not in _text(fmt, alive, dead)
    assert dead.target.ip in _text(fmt, alive, dead, verbose=1)
    # --open szuka otwartych portów, martwy host ich nie ma
    assert dead.target.ip not in _text(fmt, alive, dead, verbose=1, only_open=True)
    assert "1 host up" in _text(fmt, alive, dead)


def test_dead_host_line_and_hint():
    text = _text(NormalFormat, _down(reason=Reason.HOSTUNREACH), verbose=1, show_reason=True)
    assert "scan report for 192.0.2.99 [host down, received host-unreach]" in text

    # podpowiedź tylko przy jednym celu i tylko, gdy go pytaliśmy
    assert "try -Pn" in _text(NormalFormat, report=_report(_down(), pinged=True))
    assert "try -Pn" not in _text(NormalFormat, report=_report(_down(), pinged=False))
    assert "try -Pn" not in _text(NormalFormat, report=_report(_down(), _down(), pinged=True))


@pytest.mark.parametrize("fmt", [NormalFormat, GrepableFormat, XmlFormat, JsonFormat])
def test_open_hides_hosts_without_open_ports(fmt):
    """`--open` na całej sieci ma pokazać kilka hostów, a nie 250 pustych wpisów."""
    boring = _host({80: (CLOSED, Reason.RESETPEER)}, ip="192.0.2.20")
    maybe = _host({80: (OPEN_FILTERED, Reason.NORESPONSE)}, ip="192.0.2.21")
    text = _text(fmt, boring, maybe, only_open=True)
    assert "192.0.2.20" not in text
    assert "192.0.2.21" in text
    assert "192.0.2.20" in _text(fmt, boring, maybe)


def test_listed_targets():
    listed = HostReport.without_ports(Target(ip="192.0.2.5"), listed=True)
    report = _report(listed)
    assert "scan report for 192.0.2.5\npynmap-basic done: 1 IP address (0 hosts up)" in _text(
        NormalFormat, report=report)
    assert "Status: Unknown" in _text(GrepableFormat, report=report)
    assert 'state="unknown"' in _text(XmlFormat, report=report)
    assert json.loads(_text(JsonFormat, report=report))["hosts"][0]["up"] is None


# ---------------------------------------------------------------------------
# Wynik częściowy nie może przepaść ani udawać pełnego
# ---------------------------------------------------------------------------


def _partial(**fields):
    return _host({8899: (OPEN, Reason.SYNACK), 22: (CLOSED, Reason.RESETPEER)},
                 requested=list(range(1, 41)), **fields)


@pytest.mark.parametrize(
    "fields, note, status",
    [
        ({"timed_out": True}, "Host timeout; zmierzono 2 z 40 portów.", "Timeout"),
        ({"skip_reason": "sendto(): zły adres"},
         "Skan przerwany (sendto(): zły adres); zmierzono 2 z 40 portów.", "Aborted"),
    ],
)
def test_partial_results_are_kept_and_marked(fields, note, status):
    host = _partial(**fields)
    normal, grepable = _text(NormalFormat, host), _text(GrepableFormat, host)
    assert "8899/tcp open" in normal
    assert note in normal
    assert "8899/open/tcp" in grepable
    assert f"Status: {status}\n" in grepable
    data = json.loads(_text(JsonFormat, host))["hosts"][0]
    assert (data["ports_scanned"], data["ports_requested"]) == (2, 40)


def test_partial_host_is_shown_even_when_nothing_is_open():
    """--open ukrywa hosty zbadane, a nie takie, o których nie wiadomo wszystkiego."""
    host = _partial(timed_out=True)
    del host.portlist.results[8899]
    assert "Host timeout" in _text(NormalFormat, host, only_open=True)


def test_skipped_host_without_results():
    host = _host({}, host_up=False, skip_reason="brak trasy do tego adresu")
    host.scanned_ports = [80]
    assert "Skipping 192.0.2.10 (brak trasy do tego adresu)" in _text(NormalFormat, host)
    assert "Status: Skipped" in _text(GrepableFormat, host)
    assert "<host" not in _text(XmlFormat, host).replace("<hosts", "")
    assert json.loads(_text(JsonFormat, host))["hosts"][0]["skip_reason"]


# ---------------------------------------------------------------------------
# -oG
# ---------------------------------------------------------------------------


def test_grepable_keeps_status_and_ports_in_separate_lines():
    """Popularne `awk '/Up$/{print $2}'` wymaga, by Status kończył wiersz."""
    text = _text(GrepableFormat, _host({**FOUR, **_many(40, start=1000)}, hostname="example.test"))
    lines = text.splitlines()
    assert lines[1] == "Host: 192.0.2.10 (example.test)\tStatus: Up"
    assert lines[2] == (
        "Host: 192.0.2.10 (example.test)\tPorts: 22/open/tcp//ssh///, 80/open/tcp//http///, "
        "8080/filtered/tcp//http-proxy///\tIgnored State: closed (41)"
    )
    assert lines[-1].endswith("-- 1 IP address (1 host up) scanned in 1.30 seconds")


def test_grepable_names_an_ignored_state_only_when_there_is_one():
    host = _host({**_many(30), **_many(30, FILTERED, start=100)})
    assert "Ignored State" not in _text(GrepableFormat, host)


def test_grepable_lists_scanned_ports_with_v():
    text = _text(GrepableFormat, _host(FOUR), verbose=1)
    assert "# Ports scanned: TCP(4;22,80,443,8080) UDP(0;)" in text


# ---------------------------------------------------------------------------
# -oX
# ---------------------------------------------------------------------------


def _xml(*hosts, report=None, **settings):
    return ET.fromstring(_text(XmlFormat, *hosts, report=report, **settings))


def test_xml_carries_the_whole_report():
    host = _host(
        {**FOUR, **_many(29, start=1000), **_many(1, CLOSED, Reason.HOSTUNREACH, start=2000)},
        hostname="example.test", reverse_dns="ptr.test", mac="A4:CF:12:00:00:01",
        up_reason=Reason.ARPRESPONSE,
    )
    root = _xml(host, _down())
    assert root.tag == "nmaprun"
    assert root.get("scanner") == "pynmap-basic", "nie udajemy nmapa"
    info = root.find("scaninfo")
    assert (info.get("type"), info.get("numservices")) == ("syn", "34")
    assert info.get("services") == "22,80,443,1000-1028,2000,8080"

    (node,) = root.findall("host")
    assert node.get("starttime") == "1700000000"
    assert node.find("status").attrib == {
        "state": "up", "reason": "arp-response", "reason_ttl": "0"
    }
    assert [a.get("addrtype") for a in node.findall("address")] == ["ipv4", "mac"]
    assert [(h.get("name"), h.get("type")) for h in node.iter("hostname")] == [
        ("example.test", "user"), ("ptr.test", "PTR")
    ]
    extra = node.find("ports/extraports")
    assert extra.attrib == {"state": "closed", "count": "31"}
    assert [(r.get("reason"), r.get("count"), r.get("ports")) for r in extra] == [
        ("reset", "30", "443,1000-1028"), ("host-unreach", "1", "2000")
    ]
    ports = {p.get("portid"): p for p in node.findall("ports/port")}
    assert set(ports) == {"22", "80", "8080"}
    assert ports["22"].find("state").attrib == {
        "state": "open", "reason": "syn-ack", "reason_ttl": "64"
    }
    assert ports["22"].find("service").get("name") == "ssh"
    assert node.find("times").get("srtt") == "1433"
    assert root.find("runstats/hosts").attrib == {"up": "1", "down": "1", "total": "2"}
    assert root.find("runstats/finished").get("exit") == "success"


def test_xml_survives_hostile_names():
    """Nazwę z odwrotnego DNS ustala właściciel skanowanego adresu, nie my."""
    evil = 'a"><script>&--\x07'
    host = _host(FOUR, reverse_dns=evil)
    root = _xml(report=_report(host, command_line='pynmap --open -oX "a&b"'))
    assert next(root.iter("hostname")).get("name") == 'a"><script>&--?'
    assert root.get("args") == 'pynmap --open -oX "a&b"'


def test_xml_of_an_interrupted_scan_is_complete_and_says_so():
    root = _xml(report=_report(_host(FOUR), interrupted=True))
    assert root.find("runstats/finished").get("exit") == "error"


def test_xml_without_port_scan_has_no_scaninfo():
    root = _xml(_host({}))
    assert root.find("scaninfo") is None
    assert root.find("host/ports") is None


def test_unknown_service_is_left_out():
    root = _xml(_host({54321: (OPEN, Reason.SYNACK)}))
    assert root.find("host/ports/port/service") is None


# ---------------------------------------------------------------------------
# -oJ
# ---------------------------------------------------------------------------


def test_json_carries_the_whole_report():
    host = _host({**FOUR, **_many(40, start=1000)}, hostname="example.test", notes=["uwaga"])
    data = json.loads(_text(JsonFormat, host, _down()))
    assert (data["tool"], data["scan_types"], data["interrupted"]) == (
        "pynmap-basic", ["syn"], False)
    assert (data["hosts_total"], data["hosts_up"]) == (2, 1)
    (entry,) = data["hosts"]
    assert (entry["ip"], entry["hostname"], entry["up"]) == ("192.0.2.10", "example.test", True)
    assert entry["summary"] == {"open": 2, "closed": 41, "filtered": 1}
    assert (entry["srtt_us"], entry["notes"]) == (1433, ["uwaga"])
    assert len(entry["ports"]) == 44, "JSON nie zwija portów"
    assert entry["ports"][0] == {
        "port": 22, "protocol": "tcp", "state": "open", "reason": "syn-ack", "reason_ttl": 64,
        "service": "ssh", "rtt_us": 100, "tryno": 0,
    }


def test_json_with_open_lists_only_open_ports():
    data = json.loads(_text(JsonFormat, _host(FOUR), only_open=True))
    assert [p["port"] for p in data["hosts"][0]["ports"]] == [22, 80]


# ---------------------------------------------------------------------------
# TCP i UDP w jednym raporcie. Wzorzec: nmap 7.94, `-sS -sU`
# ---------------------------------------------------------------------------


@pytest.fixture
def both():
    """Raport ze skanu -sS -sU: 53 otwarty w obu protokołach, reszta głównie zamknięta."""
    host = _host({22: (OPEN, Reason.SYNACK), 53: (OPEN, Reason.SYNACK),
                  **_many(30, start=1000)})
    udp = PortList(protocol=Protocol.UDP, requested=[53, 69, *range(2000, 2010)])
    udp.set_state(53, OPEN, Reason.UDPRESPONSE, reason_ttl=64)
    udp.set_state(69, OPEN_FILTERED, Reason.NORESPONSE)
    for port in range(2000, 2010):
        udp.set_state(port, CLOSED, Reason.PORTUNREACH)
    host.portlists.append(udp)
    return _report(host, scans=[(ScanType.SYN, host.portlist.requested),
                                (ScanType.UDP, udp.requested)])


def test_normal_output_of_two_protocols(both):
    lines = _text(NormalFormat, report=both, show_reason=True).splitlines()
    assert "Not shown: 30 closed tcp ports (reset), 10 closed udp ports (port-unreach)" in lines
    table = lines[lines.index("PORT   STATE         SERVICE REASON"):][:5]
    assert [line.split() for line in table[1:]] == [
        ["22/tcp", "open", "ssh", "syn-ack"], ["53/tcp", "open", "domain", "syn-ack"],
        ["53/udp", "open", "domain", "udp-response", "ttl", "64"],
        ["69/udp", "open|filtered", "tftp", "no-response"],
    ]


def test_grepable_output_of_two_protocols(both):
    text = _text(GrepableFormat, report=both, verbose=1)
    assert "TCP(32;22,53,1000-1029) UDP(12;53,69,2000-2009) SCTP(0;) PROTOCOLS(0;)" in text
    text = _text(GrepableFormat, report=both)
    assert ("Ports: 22/open/tcp//ssh///, 53/open/tcp//domain///, 53/open/udp//domain///, "
            "69/open|filtered/udp//tftp///\tIgnored State: closed (40)") in text


def test_xml_output_of_two_protocols(both):
    root = ET.fromstring(_text(XmlFormat, report=both))
    assert [(i.get("type"), i.get("protocol"), i.get("numservices"))
            for i in root.iter("scaninfo")] == [("syn", "tcp", "32"), ("udp", "udp", "12")]
    extra, = root.iter("extraports")
    assert (extra.get("state"), extra.get("count")) == ("closed", "40")
    assert [(r.get("proto"), r.get("reason"), r.get("ports")) for r in extra] == [
        ("tcp", "reset", "1000-1029"), ("udp", "port-unreach", "2000-2009")
    ]
    assert [(p.get("protocol"), p.get("portid")) for p in root.iter("port")] == [
        ("tcp", "22"), ("tcp", "53"), ("udp", "53"), ("udp", "69")
    ]


def test_json_output_of_two_protocols(both):
    data = json.loads(_text(JsonFormat, report=both))
    assert data["scan_types"] == ["syn", "udp"]
    host, = data["hosts"]
    assert (host["ports_scanned"], host["ports_requested"]) == (44, 44)
    assert host["summary"] == {"open": 3, "closed": 40, "open|filtered": 1}
    assert [(p["port"], p["protocol"]) for p in host["ports"] if p["state"] == "open"] == [
        (22, "tcp"), (53, "tcp"), (53, "udp")
    ]


def test_open_keeps_ports_that_may_be_open(both):
    """Przy UDP to najczęstszy wynik, więc --open nie może go ukryć."""
    text = _text(NormalFormat, report=both, only_open=True)
    assert "69/udp" in text and "closed" not in text.split("PORT")[1]


def test_grepable_leaves_unknown_service_empty():
    text = _text(GrepableFormat, _host({64999: (OPEN, Reason.SYNACK)}))
    assert "Ports: 64999/open/tcp/////" in text


# ---------------------------------------------------------------------------
# Wersje usług. Wzorzec: nmap 7.94, `-sV --reason`
# ---------------------------------------------------------------------------


@pytest.fixture
def versions():
    host = _host(dict.fromkeys((22, 443, 7001, 8123, 9100, 49999), (OPEN, Reason.SYNACK, 64))
                 | {80: (FILTERED, Reason.NORESPONSE)}, hostname="Kamera.lan")
    for port, info in {
        22: ServiceInfo("ssh", "OpenSSH", "9.6p1 Ubuntu 3", "Ubuntu Linux; protocol 2.0",
                        ostype="Linux", cpe=("cpe:/a:openbsd:openssh:9.6p1", "cpe:/o:linux:kernel")),
        443: ServiceInfo("http", "nginx", "1/28", hostname="brama.lan", devicetype="router",
                         ostype="Linux", tls=True),
        7001: ServiceInfo("tcpwrapped", confidence=8, hostname="kamera.LAN"),
        8123: ServiceInfo(confidence=3, unknown_reply=("GetRequest", b"moje (v1.0)\r\n\x01<a&b>")),
        9100: ServiceInfo(product="Excluded from version scan", confidence=3),
        49999: ServiceInfo(tls=True, confidence=3),
    }.items():
        host.portlist.results[port].service = info
    return _report(host)


def test_normal_output_with_versions(versions):
    lines = _text(NormalFormat, report=versions, show_reason=True, versions=True).splitlines()
    start = next(n for n, line in enumerate(lines) if line.startswith("PORT"))
    assert lines[start:start + 12] == [
        "PORT      STATE    SERVICE         REASON         VERSION",
        "22/tcp    open     ssh             syn-ack ttl 64 "
        "OpenSSH 9.6p1 Ubuntu 3 (Ubuntu Linux; protocol 2.0)",
        "80/tcp    filtered http            no-response",
        "443/tcp   open     ssl/http        syn-ack ttl 64 nginx 1/28",
        "7001/tcp  open     tcpwrapped      syn-ack ttl 64",
        # znak zapytania: nazwa tylko z numeru portu
        "8123/tcp  open     home-assistant? syn-ack ttl 64",
        "9100/tcp  open     jetdirect?      syn-ack ttl 64 Excluded from version scan",
        "49999/tcp open     ssl/unknown     syn-ack ttl 64",
        "Odpowiedzi, których baza wzorców nie zna:",
        r"  8123/tcp na GetRequest: moje \(v1\.0\)\r\n\x01<a&b>",
        # własna nazwa hosta się nie powtarza, a CPE programów należą do portów
        "Service Info: Host: brama.lan; OS: Linux; Device: router; CPE: cpe:/o:linux:kernel",
        "",
    ]


def test_many_unknown_replies_are_shortened(versions):
    reply = ServiceInfo(confidence=3, unknown_reply=("NULL", b"x" * 500))
    host = _host(dict.fromkeys(range(1, 13), (OPEN, Reason.SYNACK)))
    for result in host.results:
        result.service = reply
    text = _text(NormalFormat, host, versions=True)
    assert text.count("na NULL: " + "x" * 100 + "...\n") == 8
    assert "  ... i 4 dalszych" in text
    assert "x" * 400 + "..." in _text(NormalFormat, host, versions=True, verbose=1)


def test_grepable_output_with_versions(versions):
    """Ukośnik rozdziela pola, więc w nazwie i wersji zastępuje go kreska, jak w nmapie."""
    line = _text(GrepableFormat, report=versions, versions=True).splitlines()[2]
    ports = line.split("Ports: ")[1].split(", ")
    assert ports[0] == "22/open/tcp//ssh//OpenSSH 9.6p1 Ubuntu 3 (Ubuntu Linux; protocol 2.0)/"
    assert ports[2:4] == ["443/open/tcp//ssl|http//nginx 1|28/", "7001/open/tcp//tcpwrapped///"]
    assert ports[-1] == "49999/open/tcp//ssl|unknown///"


def test_xml_output_with_versions(versions):
    root = ET.fromstring(_text(XmlFormat, report=versions, versions=True))
    found = {port.get("portid"): port.find("service") for port in root.iter("port")}
    ssh = found["22"]
    assert ssh.attrib == {
        "name": "ssh", "product": "OpenSSH", "version": "9.6p1 Ubuntu 3", "ostype": "Linux",
        "extrainfo": "Ubuntu Linux; protocol 2.0", "method": "probed", "conf": "10",
    }
    assert [cpe.text for cpe in ssh] == ["cpe:/a:openbsd:openssh:9.6p1", "cpe:/o:linux:kernel"]
    assert (found["443"].get("tunnel"), found["443"].get("hostname")) == ("ssl", "brama.lan")
    assert (found["7001"].get("method"), found["7001"].get("conf")) == ("probed", "8")
    assert (found["80"].get("method"), found["80"].get("conf")) == ("table", "3")
    assert found["49999"].attrib == {
        "name": "unknown", "tunnel": "ssl", "method": "table", "conf": "3"}


def test_xml_lists_a_nameless_service_only_if_it_answered():
    host = _host(dict.fromkeys((64001, 64002), (OPEN, Reason.SYNACK)))
    host.portlist.results[64001].service = ServiceInfo(confidence=3)
    host.portlist.results[64002].service = ServiceInfo(
        confidence=3, unknown_reply=("NULL", b"witaj"))
    root = ET.fromstring(_text(XmlFormat, host, versions=True))
    assert [port.find("service") is None for port in root.iter("port")] == [True, False]
    assert root.find(".//service").attrib == {"name": "unknown", "method": "table", "conf": "3"}


def test_json_output_with_versions(versions):
    host, = json.loads(_text(JsonFormat, report=versions, versions=True))["hosts"]
    ports = {port["port"]: port for port in host["ports"]}
    assert ports[22]["service"] == "ssh"
    assert ports[22]["version"] == {
        "recognised": True, "tls": False, "product": "OpenSSH", "version": "9.6p1 Ubuntu 3",
        "extrainfo": "Ubuntu Linux; protocol 2.0", "hostname": None, "ostype": "Linux",
        "devicetype": None, "cpe": ["cpe:/a:openbsd:openssh:9.6p1", "cpe:/o:linux:kernel"],
    }
    assert "unknown_reply" not in ports[22]["version"]
    assert ports[8123]["version"]["recognised"] is False
    assert ports[8123]["version"]["unknown_reply"] == {
        "probe": "GetRequest", "pattern": r"moje \(v1\.0\)\r\n\x01<a&b>"}
    assert "version" not in ports[80]                 # filtrowanego nikt nie pytał


# ---------------------------------------------------------------------------
# Skrypty. Wzorzec: nmap 7.94, --script
# ---------------------------------------------------------------------------


@pytest.fixture
def scripts():
    host = _host({21: (OPEN, Reason.SYNACK), 5901: (OPEN, Reason.SYNACK), 80: (OPEN, Reason.SYNACK),
                  443: (CLOSED, Reason.RESETPEER)}, mac="AA:BB:CC:00:11:22")
    found = host.portlist.results
    found[21].scripts = (ScriptResult.of("ftp-anon", "Anonymous FTP login allowed (FTP code 230)"),)
    found[5901].scripts = (
        ScriptResult.of("banner", "RFB 003.008"),
        ScriptResult.of("vnc-info", (
            {"Protocol version": "3.8", "Security types": [{"type": 1, "name": "None"}],
             "WARNING": "Server does not require authentication"},
            "\n  Protocol version: 3.8\n  Security types: \n    None (1)"
            "\n  WARNING: Server does not require authentication")))
    host.scripts = (ScriptResult.of("smb2-security-mode", {
        "3:1:1": ["Message signing enabled but not required"]}),)
    return _report(host)


def test_normal_output_with_scripts(scripts):
    lines = _text(NormalFormat, report=scripts).splitlines()
    start = next(n for n, line in enumerate(lines) if line.startswith("PORT"))
    assert lines[start:start + 19] == [
        "PORT     STATE  SERVICE",
        "21/tcp   open   ftp",
        "|_ftp-anon: Anonymous FTP login allowed (FTP code 230)",
        "80/tcp   open   http",
        "443/tcp  closed https",
        "5901/tcp open   unknown",
        "|_banner: RFB 003.008",
        "| vnc-info: ",
        "|   Protocol version: 3.8",
        "|   Security types: ",
        "|     None (1)",
        "|_  WARNING: Server does not require authentication",
        "MAC Address: AA:BB:CC:00:11:22 (Unknown)",
        "",
        "Host script results:",
        "| smb2-security-mode: ",
        "|   3:1:1: ",
        "|_    Message signing enabled but not required",
        "",
    ]


@pytest.mark.parametrize("output, lines", [
    ("a\n", ["|_x: a"]),                                 # znak końca wiersza na końcu to nie wiersz
    ("a\n\nb", ["| x: a", "| ", "|_b"]),
    ("\x1b[2Jzłośliwy\r\x00\x9b\u202e tekst", ["|_x: \\x1B[2Jzłośliwy\\x0D\\x00\\x9B\\u202E tekst"]),
    ("Panel\xa0sterowania\u2028\t!", ["|_x: Panel sterowania \t!"]),
])
def test_what_a_script_quotes_cannot_control_the_terminal(output, lines):
    host = _host({80: (OPEN, Reason.SYNACK)})
    host.portlist.results[80].scripts = (ScriptResult("x", output),)
    text = _text(NormalFormat, host).split("\n")
    start = next(n for n, line in enumerate(text) if line.startswith("80/tcp"))
    assert text[start + 1:start + 1 + len(lines)] == lines


def test_xml_output_with_scripts(scripts):
    """Znak w znak tak, jak zapisał to nmap."""
    text = _text(XmlFormat, report=scripts)
    assert ('<script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/>') in text
    assert ('<script id="vnc-info" output="&#xa;  Protocol version: 3.8&#xa;  Security types: &#xa;    None (1)'
            '&#xa;  WARNING: Server does not require authentication"><elem key="Protocol version">3.8</elem>\n'
            '<table key="Security types">\n<table>\n<elem key="type">1</elem>\n<elem key="name">None</elem>\n'
            '</table>\n</table>\n<elem key="WARNING">Server does not require authentication</elem>\n</script>'
            ) in text
    host = ET.fromstring(text).find("host")
    assert [element.tag for element in host if element.tag in ("ports", "hostscript", "times")] == [
        "ports", "hostscript", "times"]
    assert host.find("hostscript/script/table").get("key") == "3:1:1"


def test_xml_survives_what_scripts_quote():
    nasty = "\x00<b>\ufffe & \"\u202e"
    host = _host({80: (OPEN, Reason.SYNACK)})
    host.portlist.results[80].scripts = (ScriptResult.of("x", ({nasty: [nasty]}, nasty)),)
    script = ET.fromstring(_text(XmlFormat, host)).find(".//script")
    clean = "?<b>? & \"\u202e"
    assert (script.get("output"), script[0].get("key"), script[0][0].text) == (clean,) * 3


def test_json_output_with_scripts(scripts):
    host, = json.loads(_text(JsonFormat, report=scripts))["hosts"]
    ports = {port["port"]: port for port in host["ports"]}
    assert ports[21]["scripts"] == [{
        "id": "ftp-anon", "output": "Anonymous FTP login allowed (FTP code 230)", "data": None}]
    assert ports[5901]["scripts"][1]["data"]["Security types"] == [{"type": 1, "name": "None"}]
    assert host["scripts"][0]["data"] == {"3:1:1": ["Message signing enabled but not required"]}
    assert "scripts" not in ports[80]


def test_grepable_output_has_no_scripts(scripts):
    """Tak samo jest w nmapie: ten format opisuje każdy port jednym polem."""
    assert "ftp-anon" not in _text(GrepableFormat, report=scripts)


# ---------------------------------------------------------------------------
# --traceroute
# ---------------------------------------------------------------------------


CLOSED_PORT = Question("tcp", 81)


def _route(*addresses, question=CLOSED_PORT, first_rtt=0.25, **fields):
    """Trasa z adresów; None to router, który milczy. Druga część napisu to nazwa."""
    hops = []
    for ttl, address in enumerate(addresses, 1):
        ip, _space, name = (address or "").partition(" ")
        hops.append(Hop(ttl, ip or None, first_rtt * ttl if ip else None, name or None))
    return Route(question, hops, **fields)


def _table(text):
    """Wiersze od TRACEROUTE do pustego, bez reszty raportu."""
    lines = text.splitlines()
    start = next(number for number, line in enumerate(lines) if line.startswith("TRACEROUTE"))
    return lines[start:lines.index("", start)]


PORT = {80: (OPEN, Reason.SYNACK)}


def test_route_table():
    route = _route("10.1.0.1 brama.lan", None, "10.3.0.1", None, None, None, "192.0.2.10")
    text = _text(NormalFormat, _host(PORT, route=route), verbose=1)
    assert _table(text) == [
        "TRACEROUTE (using port 81/tcp)",
        "HOP RTT     ADDRESS",
        "1   0.25 ms brama.lan (10.1.0.1)",
        "2   ...",
        "3   0.75 ms 10.3.0.1",
        "4   ... 6",
        "7   1.75 ms 192.0.2.10",
        "Sondy wysłane: 4, odpowiedzi: 3, czas: 1.25 s",
    ]
    assert "80/tcp open  http\n\nTRACEROUTE" in text


@pytest.mark.parametrize("question, header", [
    (Question("udp", 53), "TRACEROUTE (using port 53/udp)"),
    (Question("icmp"), "TRACEROUTE (using proto 1/icmp)"), (None, "TRACEROUTE"),
])
def test_route_header_names_the_probe(question, header):
    text = _text(NormalFormat, _host(route=_route("192.0.2.10", question=question)))
    assert _table(text)[0] == header


def test_route_header_for_ipv6():
    host = _host(ip="2001:db8::1", route=_route("2001:db8::1", question=Question("icmp")))
    assert _table(_text(NormalFormat, host))[0] == "TRACEROUTE (using proto 58/ipv6-icmp)"


def test_route_without_measured_time():
    host = _host(route=Route(None, [Hop(1, "192.0.2.10")]))
    assert _table(_text(NormalFormat, host))[-1] == "1   --  192.0.2.10"
    assert ET.fromstring(_text(XmlFormat, host)).find(".//hop").get("rtt") == "--"


def test_shared_beginning_is_shown_once():
    """Wiersz odnośnika nie rozpycha kolumny RTT, jak w nmapie."""
    hosts = [
        _host(PORT, ip="10.9.0.1", route=_route("10.1.0.1", "10.2.0.1", "10.3.0.1", "10.9.0.1")),
        _host(PORT, ip="10.9.0.2", route=_route("10.1.0.1", "10.2.0.1", "10.3.0.1", "10.9.0.2")),
        _host(PORT, ip="10.9.0.3", route=_route("10.1.0.1", "10.7.0.1", "10.3.0.1", "10.9.0.3")),
        _host(PORT, ip="10.9.0.4", route=_route("10.8.0.1", "10.9.0.4")),
    ]
    first, *rest = _text(NormalFormat, *hosts).split("scan report for ")[1:]
    assert "same as" not in first
    second, third, fourth = (_table(text)[2:] for text in rest)
    assert second == ["-   Hops 1-3 are the same as for 10.9.0.1", "4   1.00 ms 10.9.0.2"]
    assert third == ["-   Hop 1 is the same as for 10.9.0.1", "2   0.50 ms 10.7.0.1",
                     "3   0.75 ms 10.3.0.1", "4   1.00 ms 10.9.0.3"]
    assert fourth == ["1   0.25 ms 10.8.0.1", "2   0.50 ms 10.9.0.4"]


def test_reference_points_to_a_host_that_shows_the_hops():
    """Milczenie nie dowodzi, że to ten sam router, ale przed znanym routerem musiał być ten sam."""
    hosts = [
        _host(PORT, ip="10.9.0.1", route=_route("10.1.0.1", None, "10.3.0.1", None, "10.9.0.1")),
        _host(PORT, ip="10.9.0.2", route=_route("10.1.0.1", None, "10.3.0.1", None, "10.9.0.2")),
        _host(PORT, ip="10.9.0.3", route=_route("10.1.0.1", None, "10.4.0.1", "10.9.0.3")),
    ]
    _first, second, third = _text(NormalFormat, *hosts).split("scan report for ")[1:]
    assert _table(second)[2:] == ["-   Hops 1-3 are the same as for 10.9.0.1", "4   ...",
                                  "5   1.25 ms 10.9.0.2"]
    assert _table(third)[2:5] == ["-   Hop 1 is the same as for 10.9.0.1", "2   ...",
                                  "3   0.75 ms 10.4.0.1"]


def test_scanned_router_keeps_its_own_row():
    """Cel, który jest zarazem routerem na trasie innego hosta, nie znika pod odnośnikiem."""
    hosts = [_host(PORT, ip="10.9.0.1", route=_route("10.1.0.1", "10.2.0.1", "10.9.0.1")),
             _host(PORT, ip="10.2.0.1", route=_route("10.1.0.1", "10.2.0.1"))]
    text = _text(NormalFormat, *hosts)
    assert _table(text.split("scan report for ")[2])[2:] == [
        "-   Hop 1 is the same as for 10.9.0.1", "2   0.50 ms 10.2.0.1"]


def test_debugging_shows_every_hop():
    addresses = "10.1.0.1", None, None, "10.3.0.1"
    hosts = [_host(PORT, ip=ip, route=_route(*addresses, ip)) for ip in ("10.9.0.1", "10.9.0.2")]
    second = _table(_text(NormalFormat, *hosts, debug=1).split("scan report for ")[2])
    assert second[2:] == ["1   0.25 ms 10.1.0.1", "2   ...", "3   ...", "4   1.00 ms 10.3.0.1",
                          "5   1.25 ms 10.9.0.2"]


def test_refused_route_says_why():
    host = _host(PORT, route=_route("10.1.0.1", "10.2.0.1", stopped_by=Reason.HOSTUNREACH))
    text = _text(NormalFormat, host)
    assert _table(text)[-1] == "Dalej nie ma drogi: 10.2.0.1 odpowiada host-unreach."
    assert json.loads(_text(JsonFormat, host))["hosts"][0]["trace"]["stopped_by"] == "host-unreach"


def test_host_without_a_route_has_no_table():
    text = _text(NormalFormat, _host(PORT, route=Route(None, [])))
    assert "TRACEROUTE" not in text
    assert "<trace" not in _text(XmlFormat, _host(PORT, route=Route(None, [])))


def test_ping_scan_with_routes_separates_hosts():
    hosts = [_host(ip=ip, route=_route(ip, question=None)) for ip in ("10.9.0.1", "10.9.0.2")]
    assert "\n\npynmap-basic scan report for 10.9.0.2" in _text(NormalFormat, *hosts)


def test_route_in_xml():
    """Kolejność z nmap.dtd: skrypty hosta, trasa, czasy. Milczących routerów w XML-u nie ma."""
    host = _host(PORT, route=_route("10.1.0.1 brama.lan", None, "192.0.2.10"),
                 scripts=(ScriptResult.of("smb-coś", "wynik"),))
    text = _text(XmlFormat, host)
    node = ET.fromstring(text).find("host")
    assert [child.tag for child in node][-3:] == ["hostscript", "trace", "times"]
    trace = node.find("trace")
    assert trace.attrib == {"port": "81", "proto": "tcp"}
    assert [hop.attrib for hop in trace] == [
        {"ttl": "1", "ipaddr": "10.1.0.1", "rtt": "0.25", "host": "brama.lan"},
        {"ttl": "3", "ipaddr": "192.0.2.10", "rtt": "0.75"},
    ]
    assert "<trace port=\"81\" proto=\"tcp\">\n<hop ttl=" in text


@pytest.mark.parametrize("question, attributes", [(None, {}), (Question("icmp"), {"proto": "icmp"})])
def test_xml_route_attributes(question, attributes):
    host = _host(route=_route("192.0.2.10", question=question))
    assert ET.fromstring(_text(XmlFormat, host)).find(".//trace").attrib == attributes


def test_route_in_json():
    host = _host(PORT, route=_route("10.1.0.1 brama.lan", None, "192.0.2.10"))
    assert json.loads(_text(JsonFormat, host))["hosts"][0]["trace"] == {
        "protocol": "tcp", "port": 81, "stopped_by": None,
        "hops": [
            {"ttl": 1, "ip": "10.1.0.1", "name": "brama.lan", "rtt_ms": 0.25},
            {"ttl": 2, "ip": None, "name": None, "rtt_ms": None},
            {"ttl": 3, "ip": "192.0.2.10", "name": None, "rtt_ms": 0.75},
        ],
    }
    assert "trace" not in json.loads(_text(JsonFormat, _host(PORT)))["hosts"][0]


def test_grepable_does_not_show_routes():
    """W nmapie też nie: to format jednego wiersza na host."""
    assert "TRACEROUTE" not in _text(GrepableFormat, _host(PORT, route=_route("192.0.2.10")))
