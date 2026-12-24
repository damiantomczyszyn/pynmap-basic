"""Testy formatowania wyników (odpowiednik output.cc)."""

import json

import pytest

from pynmap.constants import PortState, Reason, ScanType
from pynmap.engine import HostReport, ScanReport
from pynmap.output import format_grepable, format_json, format_normal
from pynmap.ports import PortList
from pynmap.services import ServiceDB
from pynmap.targets import Target


@pytest.fixture
def services():
    return ServiceDB(prefer_system=False)


@pytest.fixture
def report():
    pl = PortList()
    pl.set_state(22, PortState.OPEN, Reason.SYNACK, rtt_us=1500, reason_ttl=64)
    pl.set_state(80, PortState.OPEN, Reason.SYNACK, rtt_us=1600)
    pl.set_state(443, PortState.CLOSED, Reason.CONREFUSED, rtt_us=1200)
    pl.set_state(8080, PortState.FILTERED, Reason.NORESPONSE)

    host = HostReport(
        target=Target(ip="192.0.2.10", hostname="example.test"),
        portlist=pl,
        scanned_ports=[22, 80, 443, 8080],
        elapsed_s=1.25,
        probes_sent=4,
        replies_received=3,
        srtt_us=1433,
    )
    return ScanReport(
        scan_type=ScanType.SYN,
        hosts=[host],
        started_at=1_700_000_000.0,
        elapsed_s=1.30,
        command_line="-sS -p 22,80,443,8080 192.0.2.10",
    )


# ---------------------------------------------------------------------------
# Format normalny
# ---------------------------------------------------------------------------


def test_normal_contains_header_and_ports(report, services):
    text = format_normal(report, services)
    assert "pynmap-basic scan report for example.test (192.0.2.10)" in text
    assert "Host is up" in text
    assert "22/tcp" in text and "ssh" in text
    assert "80/tcp" in text and "http" in text
    assert "443/tcp" in text
    assert "PORT" in text and "STATE" in text and "SERVICE" in text


def test_normal_only_open_hides_others(report, services):
    text = format_normal(report, services, only_open=True)
    assert "22/tcp" in text
    assert "80/tcp" in text
    # zamknięte/filtrowane trafiają do podsumowania "Not shown"
    assert "Not shown:" in text
    lines = [ln for ln in text.splitlines() if ln.startswith(("443/tcp", "8080/tcp"))]
    assert lines == []


def test_normal_shows_reason_when_requested(report, services):
    text = format_normal(report, services, show_reason=True)
    assert "REASON" in text
    assert "syn-ack" in text
    assert "ttl 64" in text


def test_normal_hides_reason_by_default(report, services):
    text = format_normal(report, services)
    assert "REASON" not in text


def test_normal_verbose_adds_counters(report, services):
    text = format_normal(report, services, verbose=1)
    assert "sondy wysłane: 4" in text
    assert "odpowiedzi: 3" in text


def test_normal_latency_is_reported(report, services):
    text = format_normal(report, services)
    assert "Host is up (0.0014s latency)." in text


@pytest.mark.parametrize(
    "srtt_us, shown",
    [(18, "0.000018s"), (100, "0.00010s"), (135, "0.00014s"), (52_340, "0.052s"),
     (999, "0.00100s"), (1_234_567, "1.2s"), (12_000_000, "12s")],
)
def test_latency_has_two_significant_digits(report, services, srtt_us, shown):
    report.hosts[0].srtt_us = srtt_us
    assert f"({shown} latency)" in format_normal(report, services)


def test_unknown_latency_is_not_shown(report, services):
    report.hosts[0].srtt_us = None
    assert "Host is up.\n" in format_normal(report, services)


def test_notes_weakening_the_result_are_printed(report, services):
    report.hosts[0].notes = ["sieć gubi pakiety"]
    assert "Uwaga: sieć gubi pakiety." in format_normal(report, services)
    assert json.loads(format_json(report, services))["hosts"][0]["notes"] == ["sieć gubi pakiety"]


def test_normal_footer_counts_hosts(report, services):
    text = format_normal(report, services)
    assert "1 IP address" in text
    assert "1 host up" in text


# ---------------------------------------------------------------------------
# Format grepable
# ---------------------------------------------------------------------------


def test_grepable_single_line_per_host(report, services):
    text = format_grepable(report, services)
    host_lines = [ln for ln in text.splitlines() if ln.startswith("Host:")]
    assert len(host_lines) == 1
    assert "192.0.2.10" in host_lines[0]
    assert "Status: Up" in host_lines[0]


def test_grepable_port_field_format(report, services):
    text = format_grepable(report, services)
    # format nmapa: port/stan/proto//usługa//wersja/
    assert "22/open/tcp//ssh///" in text
    assert "443/closed/tcp//https///" in text


def test_grepable_has_comment_header_and_footer(report, services):
    text = format_grepable(report, services)
    lines = text.splitlines()
    assert lines[0].startswith("# pynmap-basic")
    assert lines[-1].startswith("# pynmap-basic done")


# ---------------------------------------------------------------------------
# Format JSON
# ---------------------------------------------------------------------------


def test_json_is_valid_and_structured(report, services):
    data = json.loads(format_json(report, services))

    assert data["tool"] == "pynmap-basic"
    assert data["scan_type"] == "syn"
    assert len(data["hosts"]) == 1

    host = data["hosts"][0]
    assert host["ip"] == "192.0.2.10"
    assert host["hostname"] == "example.test"
    assert host["up"] is True
    assert host["ports_scanned"] == 4
    assert len(host["ports"]) == 4


def test_json_port_entries_have_expected_fields(report, services):
    data = json.loads(format_json(report, services))
    entry = next(p for p in data["hosts"][0]["ports"] if p["port"] == 22)

    assert entry["state"] == "open"
    assert entry["reason"] == "syn-ack"
    assert entry["protocol"] == "tcp"
    assert entry["service"] == "ssh"
    assert entry["rtt_us"] == 1500
    assert entry["reason_ttl"] == 64


def test_json_summary_counts_states(report, services):
    data = json.loads(format_json(report, services))
    summary = data["hosts"][0]["summary"]
    assert summary["open"] == 2
    assert summary["closed"] == 1
    assert summary["filtered"] == 1


def test_json_handles_skipped_host(services):
    host = HostReport(
        target=Target(ip="::1"),
        portlist=PortList(),
        scanned_ports=[],
        elapsed_s=0.0,
        probes_sent=0,
        replies_received=0,
        host_up=False,
    )
    rep = ScanReport(scan_type=ScanType.SYN, hosts=[host], started_at=0.0)
    data = json.loads(format_json(rep, services))
    assert data["hosts"][0]["up"] is False
    assert data["hosts"][0]["ports"] == []


# ---------------------------------------------------------------------------
# Zwijanie stanów ("ignored states") — odpowiednik printportoutput()
# ---------------------------------------------------------------------------


def _report_with(n_closed: int, open_ports=(), state=PortState.CLOSED):
    pl = PortList()
    for port in range(1, n_closed + 1):
        pl.set_state(port, state, Reason.CONREFUSED)
    for port in open_ports:
        pl.set_state(port, PortState.OPEN, Reason.SYNACK)
    scanned = list(range(1, n_closed + 1)) + list(open_ports)
    host = HostReport(
        target=Target(ip="192.0.2.10"),
        portlist=pl,
        scanned_ports=scanned,
        elapsed_s=0.1,
        probes_sent=len(scanned),
        replies_received=len(scanned),
    )
    return ScanReport(scan_type=ScanType.CONNECT, hosts=[host], started_at=0.0)


def test_split_results_keeps_everything_below_threshold(services):
    rep = _report_with(10)
    text = format_normal(rep, services)
    assert "Not shown:" not in text
    assert "10/tcp" in text


def test_split_results_collapses_above_threshold(services):
    rep = _report_with(200, open_ports=(8080,))
    text = format_normal(rep, services)
    assert "Not shown: 200 closed tcp ports (conn-refused)" in text
    assert "8080/tcp" in text
    # zwinięte porty nie mają własnych wierszy
    assert "199/tcp" not in text


def test_all_ports_ignored_uses_nmap_wording(services):
    rep = _report_with(200)
    text = format_normal(rep, services)
    assert "All 200 scanned ports on 192.0.2.10 are in ignored states." in text
    assert "Not shown: 200 closed tcp ports (conn-refused)" in text
    assert "PORT" not in text


def test_verbose_disables_collapsing(services):
    rep = _report_with(200)
    text = format_normal(rep, services, verbose=1)
    assert "Not shown:" not in text
    assert "199/tcp" in text


def test_open_ports_are_never_collapsed(services):
    rep = _report_with(0, open_ports=tuple(range(1, 101)))
    text = format_normal(rep, services)
    assert "Not shown:" not in text
    assert "100/tcp" in text


def test_collapsing_is_linear_not_quadratic(services):
    """
    Regresja wydajnościowa: poprzednia wersja liczyła `r not in shown`,
    czyli O(n^2). Przy `-p -` samo formatowanie zajmowało ~157 s.
    """
    import time as _time

    rep = _report_with(20000)
    start = _time.monotonic()
    format_normal(rep, services)
    assert _time.monotonic() - start < 5.0


def test_threshold_zero_shows_everything(services):
    rep = _report_with(50)
    text = format_normal(rep, services, threshold=0)
    assert "Not shown:" not in text
    assert "50/tcp" in text


def test_skip_reason_is_reported(services):
    host = HostReport(
        target=Target(ip="::1"),
        portlist=PortList(),
        scanned_ports=[],
        elapsed_s=0.0,
        probes_sent=0,
        replies_received=0,
        host_up=False,
        skip_reason="socket(AF_INET6): Address family not supported by protocol",
    )
    rep = ScanReport(scan_type=ScanType.CONNECT, hosts=[host], started_at=0.0)
    text = format_normal(rep, services)
    assert "Skipping ::1 (socket(AF_INET6)" in text


def test_skip_reason_lands_in_json(services):
    host = HostReport(
        target=Target(ip="::1"),
        portlist=PortList(),
        scanned_ports=[],
        elapsed_s=0.0,
        probes_sent=0,
        replies_received=0,
        host_up=False,
        skip_reason="IPv6 nie jest wspierane w -sS; użyj -sT",
    )
    rep = ScanReport(scan_type=ScanType.SYN, hosts=[host], started_at=0.0)
    data = json.loads(format_json(rep, services))
    assert data["hosts"][0]["skip_reason"] == "IPv6 nie jest wspierane w -sS; użyj -sT"


# ---------------------------------------------------------------------------
# Wynik czesciowy nie moze przepadac
# ---------------------------------------------------------------------------


def _partial_host(**kwargs):
    pl = PortList()
    pl.set_state(8899, PortState.OPEN, Reason.CONACCEPT, rtt_us=120)
    pl.set_state(22, PortState.CLOSED, Reason.CONREFUSED, rtt_us=90)
    defaults = {
        "target": Target(ip="127.0.0.1"),
        "portlist": pl,
        "scanned_ports": list(range(1, 41)),
        "elapsed_s": 0.1,
        "probes_sent": 2,
        "replies_received": 2,
    }
    defaults.update(kwargs)
    return HostReport(**defaults)


def _report(host):
    return ScanReport(scan_type=ScanType.CONNECT, hosts=[host], started_at=0.0)


def test_aborted_host_keeps_measured_ports_in_normal(services):
    """
    Galaz "Skipping <host>" wychodzila z petli PRZED tabela portow, wiec
    port znaleziony jako open przepadal z -oN. To byly prawdziwe pomiary,
    nie domysly — gorsze niz brak raportu, bo nie da sie ich odzyskac.
    """
    host = _partial_host(host_up=False, skip_reason="socket(AF_INET): ENOBUFS")
    text = format_normal(_report(host), services)

    assert "8899/tcp" in text
    assert "open" in text
    assert "Skan przerwany" in text
    assert "2 z 40" in text, "brak informacji, ze wynik jest niepelny"


def test_timed_out_host_keeps_measured_ports_in_normal(services):
    host = _partial_host(timed_out=True)
    text = format_normal(_report(host), services)

    assert "8899/tcp" in text
    assert "Host timeout" in text
    assert "2 z 40" in text


def test_aborted_host_keeps_measured_ports_in_grepable(services):
    host = _partial_host(host_up=False, skip_reason="socket(AF_INET): ENOBUFS")
    text = format_grepable(_report(host), services)

    assert "8899/open/tcp" in text
    assert "Status: Aborted" in text, "parser -oG musi wiedziec, ze lista jest niepelna"


def test_timed_out_host_marked_in_grepable(services):
    host = _partial_host(timed_out=True)
    text = format_grepable(_report(host), services)

    assert "8899/open/tcp" in text
    assert "Status: Timeout" in text


def test_host_with_no_results_is_still_just_skipped(services):
    """Bez ani jednego pomiaru nie ma czego raportowac — zostaje 'Skipping'."""
    host = HostReport(
        target=Target(ip="::1"),
        portlist=PortList(),
        scanned_ports=[80, 443],
        elapsed_s=0.0,
        probes_sent=0,
        replies_received=0,
        host_up=False,
        skip_reason="socket(AF_INET6): nie wspierane",
    )
    text = format_normal(_report(host), services)

    assert "Skipping ::1" in text
    assert "PORT" not in text


def test_no_results_host_is_skipped_in_grepable(services):
    host = HostReport(
        target=Target(ip="::1"),
        portlist=PortList(),
        scanned_ports=[80],
        elapsed_s=0.0,
        probes_sent=0,
        replies_received=0,
        host_up=False,
        skip_reason="socket(AF_INET6): nie wspierane",
    )
    assert "Status: Skipped" in format_grepable(_report(host), services)


def test_complete_host_has_no_partial_annotation(services):
    """Kontrola: pelny wynik nie moze dostac adnotacji o przerwaniu."""
    host = _partial_host(scanned_ports=[22, 8899])
    text = format_normal(_report(host), services)

    assert "Skan przerwany" not in text
    assert "Host timeout" not in text
    assert "Status: Up" in format_grepable(_report(host), services)
