"""
Testy SYN scanu (-sS): rozpoznawanie pakietów, błędy wysyłki i skany
prawdziwych portów na pętli lokalnej. Tempo i retransmisje: test_engine.py.

Testy wymagające surowych socketów są pomijane bez CAP_NET_RAW, żeby
`pytest` przechodził też na zwykłym koncie użytkownika.
"""

import errno
import socket
import struct

import pytest

from pynmap.constants import PortState, Reason, ScanType, TcpFlags
from pynmap.engine import Launch, ScanOptions, raw_scan_available
from pynmap.scan_syn import SynScanner, syn_scan
from pynmap.targets import Target
from pynmap.tcpip import build_ip_header, icmp_error_reason, parse_ip_header, parse_tcp_header
from pynmap.timing import TIMING_TEMPLATES

requires_raw = pytest.mark.skipif(
    not raw_scan_available(), reason="wymaga Linuksa z CAP_NET_RAW (uruchom jako root)"
)

CEL, MY, ROUTER = "192.0.2.1", "192.0.2.254", "198.51.100.1"
SYN, ACK, RST = TcpFlags.SYN, TcpFlags.ACK, TcpFlags.RST


def _opts(ports, **options):
    options.setdefault("timing", TIMING_TEMPLATES[4])
    return ScanOptions(
        scan_type=ScanType.SYN,
        ports=list(ports),
        randomize_ports=False,
        resolve_dns=False,
        **options,
    )


class _Wire:
    """Gniazdo nadawcze, które zapamiętuje pakiety zamiast je wysyłać."""

    def __init__(self, error=None):
        self.error = error
        self.packets = []

    def sendto(self, packet, _address):
        if self.error:
            raise OSError(self.error, "wymuszony błąd")
        self.packets.append(packet)


def _scanner(ports=(80,), error=None, ip=CEL, **options):
    """Skaner i host gotowe do pracy, ale bez surowych gniazd (i bez roota)."""
    scanner = SynScanner(_opts(ports, **options))
    scanner._send_sock = _Wire(error)
    scanner.opts.source_ip = MY
    host = scanner._make_host(Target(ip=ip))
    return scanner, host


def _tcp(sport, dport, flags, ack=0, seq=0, src=CEL, dst=MY, ttl=57):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, int(flags), 1024, 0, 0)
    return build_ip_header(src, dst, len(segment), socket.IPPROTO_TCP, ttl=ttl) + segment


def _icmp(probe, kind, code, src=ROUTER, dst=CEL, proto=socket.IPPROTO_TCP, **changes):
    """Błąd ICMP z cytatem sondy (nagłówek IP + 8 bajtów TCP)."""
    fields = {"sport": probe.sport, "dport": probe.port, "seq": probe.seq, **changes}
    quoted = build_ip_header(MY, dst, 20, proto) + struct.pack(
        "!HHI", fields["sport"], fields["dport"], fields["seq"]
    )
    body = struct.pack("!BBHI", kind, code, 0, 0) + quoted
    return build_ip_header(src, MY, len(body), socket.IPPROTO_ICMP, ttl=61) + body


def _launch(scanner, host, port=80, tryno=0):
    assert scanner._launch(host, port, tryno) is Launch.SENT
    return host.find_probes(port)[-1]


# ---------------------------------------------------------------------------
# Odpowiedzi TCP
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "flags, state, reason",
    [
        (SYN | ACK, PortState.OPEN, Reason.SYNACK),
        (RST | ACK, PortState.CLOSED, Reason.RESETPEER),
    ],
)
def test_reply_decides_the_port(flags, state, reason):
    scanner, host = _scanner()
    probe = _launch(scanner, host)
    scanner._handle_tcp_packet(_tcp(80, probe.sport, flags, ack=probe.seq + 1), now=probe.sent_at)
    entry = host.portlist.get(80)
    assert (entry.state, entry.reason, entry.reason_ttl) == (state, reason, 57)
    assert host.in_flight == 0


def test_bare_syn_is_a_split_handshake():
    scanner, host = _scanner()
    probe = _launch(scanner, host)
    scanner._handle_tcp_packet(_tcp(80, probe.sport, SYN, seq=5), now=probe.sent_at)
    assert host.portlist.get(80).state is PortState.OPEN
    assert host.portlist.get(80).reason is Reason.SYN


def test_ack_wraps_around_the_sequence_space():
    scanner, host = _scanner()
    probe = _launch(scanner, host)
    probe.seq = 0xFFFFFFFF
    scanner._handle_tcp_packet(_tcp(80, probe.sport, SYN | ACK, ack=0), now=probe.sent_at)
    assert host.portlist.get(80).state is PortState.OPEN


@pytest.mark.parametrize(
    "why, change",
    [
        ("inny port źródłowy", {"dport_offset": 40}),
        ("ACK nie potwierdza naszego ISN", {"ack_offset": 777}),
        ("inny host", {"src": "192.0.2.99"}),
        ("inny port celu", {"sport": 81}),
        ("segment bez SYN i RST", {"flags": ACK}),
    ],
)
def test_foreign_traffic_is_ignored(why, change):
    """
    Surowy socket odbiera cały ruch TCP maszyny. Cudzy pakiet nie może
    zostać policzony jako odpowiedź na naszą sondę.
    """
    scanner, host = _scanner([80, 81])
    probe = _launch(scanner, host)
    packet = _tcp(
        change.get("sport", 80),
        probe.sport + change.get("dport_offset", 0),
        change.get("flags", SYN | ACK),
        ack=(probe.seq + 1 + change.get("ack_offset", 0)) & 0xFFFFFFFF,
        src=change.get("src", CEL),
    )
    scanner._handle_tcp_packet(packet, now=probe.sent_at)
    assert host.portlist.results == {}, why
    assert host.in_flight == 1


@pytest.mark.parametrize("ack", ["isn", "zero"])
def test_rst_from_a_sloppy_stack_still_means_closed(ack):
    """
    Proste stosy TCP (urządzenia wbudowane) potwierdzają w RST sam ISN albo
    nic. Odrzucenie takiej odpowiedzi dawało `filtered` zamiast `closed`.
    """
    scanner, host = _scanner()
    probe = _launch(scanner, host)
    packet = _tcp(80, probe.sport, RST | ACK, ack=probe.seq if ack == "isn" else 0)
    scanner._handle_tcp_packet(packet, now=probe.sent_at)
    assert host.portlist.get(80).state is PortState.CLOSED


def test_own_syn_echoed_back_is_not_a_reply():
    """
    Na pętli lokalnej nasz własny SYN wraca na surowy socket. Gdy badany port
    jest równy źródłowemu (-g 9 -p 9), zgadzają się też porty, a goły SYN nie
    ma ACK do sprawdzenia: zamknięty port wychodził jako open.
    """
    scanner, host = _scanner([9], ip="127.0.0.1", source_port=9)
    probe = _launch(scanner, host, port=9)
    echo = _tcp(9, 9, SYN, seq=probe.seq, src="127.0.0.1", dst="127.0.0.1")
    scanner._handle_tcp_packet(echo, now=probe.sent_at)
    assert host.portlist.results == {}
    assert host.in_flight == 1

    answer = _tcp(9, 9, RST | ACK, ack=probe.seq + 1, src="127.0.0.1", dst="127.0.0.1")
    scanner._handle_tcp_packet(answer, now=probe.sent_at)
    assert host.portlist.get(9).state is PortState.CLOSED


@pytest.mark.parametrize("source_port", [None, 53])
def test_reply_is_credited_to_the_try_it_answers(source_port):
    """
    Dwie próby w obiegu, odpowiedź przychodzi na starszą. Od tego zależy
    zmierzone RTT i to, czy uznamy pakiet za zgubiony. Z -g wszystkie próby
    mają ten sam port źródłowy, więc rozróżnia je tylko ISN.
    """
    scanner, host = _scanner([80, 81], source_port=source_port)
    first = _launch(scanner, host, tryno=0)
    second = _launch(scanner, host, tryno=1)
    assert (first.sport == second.sport) is (source_port is not None)
    packet = _tcp(80, first.sport, SYN | ACK, ack=(first.seq + 1) & 0xFFFFFFFF)
    scanner._handle_tcp_packet(packet, now=first.sent_at + 0.5)
    assert host.portlist.get(80).tryno == 0
    assert host.portlist.get(80).rtt_us == pytest.approx(500_000, rel=0.01)


@pytest.mark.parametrize("garbage", [b"", b"\x45", b"\x60" + b"\0" * 60, b"\x45" + b"\0" * 19])
def test_malformed_packets_are_ignored(garbage):
    scanner, host = _scanner()
    _launch(scanner, host)
    scanner._handle_tcp_packet(garbage, now=1.0)
    scanner._handle_icmp_packet(garbage, now=1.0)
    assert host.portlist.results == {}


# ---------------------------------------------------------------------------
# Błędy ICMP
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kind, code, reason",
    [
        (3, 0, Reason.NETUNREACH),
        (3, 1, Reason.HOSTUNREACH),
        (3, 2, Reason.PROTOUNREACH),
        (3, 3, Reason.PORTUNREACH),
        (3, 9, Reason.NETPROHIBITED),
        (3, 10, Reason.HOSTPROHIBITED),
        (3, 13, Reason.ADMINPROHIBITED),
        (11, 0, Reason.TIMEEXCEEDED),
        (11, 1, Reason.TIMEEXCEEDED),
    ],
)
def test_icmp_error_filters_the_quoted_port(kind, code, reason):
    """Lista kodów z dokumentacji nmapa: typ 3, kody 0, 1, 2, 3, 9, 10 i 13."""
    scanner, host = _scanner([80, 81])
    probe = _launch(scanner, host)
    scanner._handle_icmp_packet(_icmp(probe, kind, code), now=probe.sent_at)
    entry = host.portlist.get(80)
    assert (entry.state, entry.reason, entry.reason_ttl) == (PortState.FILTERED, reason, 61)
    assert not host.portlist.has_result(81)


@pytest.mark.parametrize("kind, code", [(3, 4), (3, 5), (3, 14), (0, 0), (8, 0), (5, 1)])
def test_other_icmp_messages_say_nothing_about_ports(kind, code):
    assert icmp_error_reason(kind, code) is None
    scanner, host = _scanner()
    probe = _launch(scanner, host)
    scanner._handle_icmp_packet(_icmp(probe, kind, code), now=probe.sent_at)
    assert host.portlist.results == {}


@pytest.mark.parametrize(
    "change",
    [
        {"seq": 12345},
        {"sport": 1},
        {"dport": 81},
        {"dst": "192.0.2.99"},
        {"proto": socket.IPPROTO_UDP},
    ],
)
def test_icmp_error_about_someone_elses_packet_is_ignored(change):
    scanner, host = _scanner([80, 81])
    probe = _launch(scanner, host)
    scanner._handle_icmp_packet(_icmp(probe, 3, 1, **change), now=probe.sent_at)
    assert host.portlist.results == {}


# ---------------------------------------------------------------------------
# Wysyłanie
# ---------------------------------------------------------------------------


def test_probe_is_a_syn_with_the_expected_fields():
    scanner, host = _scanner(ttl=37)
    probe = _launch(scanner, host)
    packet = scanner._send_sock.packets[0]
    ip = parse_ip_header(packet)
    tcp = parse_tcp_header(packet[ip.header_len:])
    assert (ip.src, ip.dst, ip.ttl) == (MY, CEL, 37)
    assert (tcp.sport, tcp.dport, tcp.seq, tcp.flags) == (probe.sport, 80, probe.seq, SYN)


def test_every_try_and_ping_has_its_own_source_port():
    """
    Dla celu każda próba jest wtedy nowym połączeniem. Ponowienie z tego
    samego portu trafiałoby w resztki poprzedniej próby po stronie celu.
    """
    scanner, _host = _scanner()
    tries = [scanner._probe_source_port(n, ping=False) for n in range(11)]
    pings = [scanner._probe_source_port(n, ping=True) for n in range(11)]
    assert len({*tries, *pings}) == 22
    assert max(tries + pings) <= 65535


@pytest.mark.parametrize("code", [errno.EPERM, errno.EACCES])
def test_locally_blocked_port_is_filtered_not_the_host(code):
    """
    Netfilter odrzuca nasz własny pakiet (reguła OUTPUT na jeden port). Gołe
    `raise` zabijało tu cały skan, z pozostałymi portami i celami.
    """
    scanner, host = _scanner(error=code)
    assert scanner._launch(host, 80, 0) is Launch.SENT
    assert host.portlist.get(80).state is PortState.FILTERED
    assert host.portlist.get(80).reason is Reason.ADMINPROHIBITED
    assert host.skip_reason is None
    assert host.in_flight == 0, "sonda, która nie wyszła, nie zajmuje okna"


@pytest.mark.parametrize(
    "code, reason",
    [(errno.EHOSTUNREACH, Reason.HOSTUNREACH), (errno.ENETUNREACH, Reason.NETUNREACH)],
)
def test_unreachable_destination_filters_the_port(code, reason):
    scanner, host = _scanner(error=code)
    assert scanner._launch(host, 80, 0) is Launch.SENT
    assert host.portlist.get(80).reason is reason


def test_unknown_send_error_skips_the_host_without_raising():
    scanner, host = _scanner(error=errno.EINVAL)
    assert scanner._launch(host, 80, 0) is Launch.HOST_LOST
    assert "sendto" in host.skip_reason
    assert host.completed(), "kolejki niewyczyszczone, pętla główna się nie skończy"


def test_full_send_buffer_is_not_an_answer():
    scanner, host = _scanner(error=errno.ENOBUFS)
    assert scanner._launch(host, 80, 0) is Launch.DEFERRED
    assert host.skip_reason is None
    assert host.portlist.results == {}


def test_ipv6_and_unroutable_targets_are_skipped(monkeypatch):
    scanner = SynScanner(_opts([80]))
    host = scanner._make_host(Target(ip="::1", family=socket.AF_INET6))
    assert "-sT" in host.skip_reason

    monkeypatch.setattr("pynmap.scan_syn.get_source_address", lambda _ip: None)
    host = scanner._make_host(Target(ip=CEL))
    assert "trasy" in host.skip_reason


# ---------------------------------------------------------------------------
# Prawdziwe pakiety na pętli lokalnej
# ---------------------------------------------------------------------------


@requires_raw
def test_syn_scan_end_to_end(listener, closed_port, silent_port):
    report = syn_scan(
        [Target(ip="127.0.0.1")], _opts([listener, closed_port, silent_port])
    )[0]
    assert report.portlist.get(listener).state is PortState.OPEN
    assert report.portlist.get(closed_port).state is PortState.CLOSED
    assert report.portlist.get(silent_port).state is PortState.FILTERED
    # po jednej na odpowiadające i dwie na milczący
    assert report.probes_sent == 4


@requires_raw
def test_syn_scan_of_a_port_equal_to_the_source_port(closed_port):
    """`pynmap -sS -p X -g X 127.0.0.1` — port jest zamknięty i tak ma wyjść."""
    opts = _opts([closed_port], source_port=closed_port)
    report = syn_scan([Target(ip="127.0.0.1")], opts)[0]
    assert report.portlist.get(closed_port).state is PortState.CLOSED


@requires_raw
def test_syn_scan_reports_skipped_targets_in_order(listener):
    targets = [Target(ip="::1", family=socket.AF_INET6), Target(ip="127.0.0.1")]
    reports = syn_scan(targets, _opts([listener]))
    assert [r.target.ip for r in reports] == ["::1", "127.0.0.1"]
    assert reports[0].host_up is False
    assert reports[1].portlist.get(listener).state is PortState.OPEN
