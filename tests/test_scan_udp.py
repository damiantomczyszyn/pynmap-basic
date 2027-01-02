"""
Skan UDP (-sU) na prawdziwych gniazdach: lokalne serwery, odmowy ICMP i błędy
systemu. Tempo i limit ICMP: test_icmp_budget.py, treść pytań:
test_udp_payloads.py.
"""

import errno
import socket
import struct
import sys
import time
from dataclasses import replace

import pytest

from pynmap import scan_udp
from pynmap.constants import PortState, Reason, ScanType
from pynmap.discovery import PingKind, PingProbe, UdpPing, _ping_options, discover
from pynmap.engine import Launch, Probe, ScanOptions
from pynmap.scan_udp import UdpScanner, udp_scan
from pynmap.targets import Target
from pynmap.tcpip import build_ip_header
from pynmap.timing import TIMING_TEMPLATES
from pynmap.trace import PacketTrace

OPEN = (PortState.OPEN, Reason.UDPRESPONSE)
CLOSED = (PortState.CLOSED, Reason.PORTUNREACH)
SILENT = (PortState.OPEN_FILTERED, Reason.NORESPONSE)

# Lokalnie nikt nie limituje ICMP, więc nie ma na co czekać całej sekundy
QUICK = replace(TIMING_TEMPLATES[5], max_udp_scan_delay_ms=50)

linux_only = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="szczegóły błędów ICMP podaje tylko Linux"
)


def _opts(*ports, **options):
    options.setdefault("timing", QUICK)
    return ScanOptions(
        scan_type=ScanType.UDP, ports=list(ports), randomize_ports=False, **options
    )


def _scan(*ports, ip="127.0.0.1", **options):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    report, = UdpScanner(_opts(*ports, **options)).scan([Target(ip=ip, family=family)])
    return report


def _verdicts(report):
    return {
        port: (result.state, result.reason) for port, result in report.portlist.results.items()
    }


def _has_ipv6():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.bind(("::1", 0))
    except OSError:
        return False
    return True


# ---------------------------------------------------------------------------
# Prawdziwe porty
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ip", ["127.0.0.1", pytest.param("::1", marks=pytest.mark.skipif(
    not _has_ipv6(), reason="brak IPv6"))])
def test_open_closed_and_silent_ports(udp_server, closed_udp_port, ip):
    answering, silent = udp_server(host=ip), udp_server(None, host=ip)
    report = _scan(answering.port, silent.port, closed_udp_port, ip=ip)
    assert _verdicts(report) == {
        answering.port: OPEN, silent.port: SILENT, closed_udp_port: CLOSED,
    }
    if sys.platform.startswith("linux"):
        results = report.portlist.results
        assert results[answering.port].reason_ttl == results[closed_udp_port].reason_ttl == 64
    # cichy port dostał pytanie dwa razy, reszta po razie
    assert (len(answering.received), len(silent.received)) == (1, 2)


def test_empty_answer_is_an_answer(udp_server):
    server = udp_server(lambda _data: b"")
    assert _verdicts(_scan(server.port)) == {server.port: OPEN}


def test_all_questions_go_out_at_once_from_one_port(udp_server, monkeypatch):
    monkeypatch.setattr(scan_udp, "payloads_for", lambda _port: (b"raz", b"dwa"))
    server = udp_server(lambda data: b"tak" if data == b"dwa" else b"nie wiem")
    assert _verdicts(_scan(server.port)) == {server.port: OPEN}
    deadline = time.monotonic() + 2          # serwer zapisuje datagramy w swoim wątku
    while len(server.received) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    (first, port), (second, same_port) = server.received
    assert (first, second) == (b"raz", b"dwa")
    assert port == same_port


def test_refusal_can_come_back_before_the_next_question(closed_udp_port, monkeypatch):
    """Odmowę na pierwszy datagram zgłasza wtedy wysłanie drugiego, a nie odbiór."""
    monkeypatch.setattr(scan_udp, "payloads_for", lambda _port: (b"x",) * 5)
    assert _verdicts(_scan(closed_udp_port)) == {closed_udp_port: CLOSED}


def test_source_port(udp_server, closed_udp_port):
    """-g 53 przydaje się do sprawdzania firewalli, które ufają odpowiedziom DNS."""
    servers = [udp_server() for _ in range(3)]
    ports = [server.port for server in servers]
    with socket.socket(type=socket.SOCK_DGRAM) as tmp:
        tmp.bind(("127.0.0.1", 0))
        source = tmp.getsockname()[1]
    report = _scan(*ports, closed_udp_port, source_port=source)
    assert _verdicts(report) == {**dict.fromkeys(ports, OPEN), closed_udp_port: CLOSED}
    assert {port for server in servers for _data, port in server.received} == {source}


def test_source_port_taken_on_another_address_does_not_matter(udp_server):
    """Lokalny serwer DNS na 127.0.0.53 to nie powód, żeby -g 53 odmawiało."""
    with socket.socket(type=socket.SOCK_DGRAM) as resolver:
        try:
            resolver.bind(("127.0.0.2", 0))
        except OSError:
            pytest.skip("ten system ma tylko 127.0.0.1")
        server = udp_server()
        source = resolver.getsockname()[1]
        report = _scan(server.port, source_port=source)
    assert report.skip_reason is None
    assert _verdicts(report) == {server.port: OPEN}
    assert server.received[0][1] == source


def test_retry_with_a_fixed_source_port_replaces_the_first_try(udp_server, monkeypatch):
    """macOS odmawia dwóch gniazd z tymi samymi końcami, a skaner porzucał wtedy hosta."""
    connected = {}

    class Strict(socket.socket):
        def connect_ex(self, address):
            pair = self.getsockname()[1], address
            if connected.get(pair, self).fileno() not in (-1, self.fileno()):
                return errno.EADDRINUSE
            connected[pair] = self
            return super().connect_ex(address)

    silent = udp_server(None)
    with socket.socket(type=socket.SOCK_DGRAM) as tmp:
        tmp.bind(("127.0.0.1", 0))
        source = tmp.getsockname()[1]
    monkeypatch.setattr(socket, "socket", Strict)
    report = _scan(silent.port, source_port=source)
    assert report.skip_reason is None
    assert _verdicts(report) == {silent.port: SILENT}
    assert [port for _data, port in silent.received] == [source, source]


def test_shared_source_port_goes_one_by_one_where_the_system_mixes_answers(monkeypatch):
    monkeypatch.setattr(scan_udp, "SHARED_UDP_SOURCE_PORT", False)       # jak na Windowsie
    assert UdpScanner(_opts(1, source_port=53)).max_sockets == 1
    assert UdpScanner(_opts(1)).max_sockets > 1


def test_ttl_and_broadcast_options(udp_server):
    scanner = UdpScanner(_opts(1, ttl=7))
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        scanner._configure_socket(sock, scanner._make_host(Target(ip="127.0.0.1")))
        assert sock.getsockopt(socket.IPPROTO_IP, socket.IP_TTL) == 7
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST)


def test_few_descriptors_are_enough(udp_server, closed_udp_port):
    """Gniazda ciche po timeoucie czekają na spóźnialskich, ale nie kosztem innych portów."""
    silent = [udp_server(None).port for _ in range(5)]
    answering = udp_server().port
    scanner = UdpScanner(_opts(*silent, answering, closed_udp_port))
    scanner.max_sockets = 2
    report, = scanner.scan([Target(ip="127.0.0.1")])
    assert _verdicts(report) == {
        **dict.fromkeys(silent, SILENT), answering: OPEN, closed_udp_port: CLOSED,
    }
    assert not scanner._pending


def test_probe_still_waiting_for_an_answer_keeps_its_socket(udp_server):
    """Miejsce zwalniają tylko sondy po timeoucie. Ta usługa namyśla się 60 ms."""
    def slow(_data):
        time.sleep(0.06)
        return b"jestem"

    thinking, silent = udp_server(slow).port, [udp_server(None).port for _ in range(3)]
    scanner = UdpScanner(_opts(thinking, *silent, max_retries=0))
    scanner.max_sockets = 2
    report, = scanner.scan([Target(ip="127.0.0.1")])
    assert _verdicts(report) == {thinking: OPEN, **dict.fromkeys(silent, SILENT)}


def test_every_socket_is_closed(udp_server, closed_udp_port, monkeypatch):
    ports = [udp_server().port, udp_server(None).port, closed_udp_port]
    opened = []

    class Tracked(socket.socket):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            opened.append(self)

    monkeypatch.setattr(socket, "socket", Tracked)
    _scan(*ports)
    assert len(opened) == 4 and all(sock.fileno() == -1 for sock in opened)


def test_defeat_icmp_ratelimit_changes_what_silence_means(udp_server):
    port = udp_server(None).port
    report = _scan(port, defeat_icmp_ratelimit=True)
    assert _verdicts(report) == {port: (PortState.CLOSED_FILTERED, Reason.NORESPONSE)}


def test_wrapper(udp_server):
    port = udp_server().port
    report, = udp_scan([Target(ip="127.0.0.1")], ScanOptions(ports=[port], timing=QUICK))
    assert _verdicts(report) == {port: OPEN}


# ---------------------------------------------------------------------------
# Błędy systemu
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("code, expected", [
    (errno.ECONNREFUSED, CLOSED),
    (errno.ECONNRESET, CLOSED),                  # tak zgłasza to Windows
    (errno.ENETUNREACH, (PortState.FILTERED, Reason.NETUNREACH)),
    (errno.EHOSTUNREACH, (PortState.FILTERED, Reason.HOSTUNREACH)),
    (errno.EPERM, (PortState.FILTERED, Reason.ADMINPROHIBITED)),
    (errno.ENETRESET, (PortState.FILTERED, Reason.TIMEEXCEEDED)),
])
@pytest.mark.parametrize("reported_by", ["_send", "read_datagram"])
def test_socket_errors(udp_server, monkeypatch, reported_by, code, expected):
    port = udp_server().port
    monkeypatch.setattr(scan_udp, "read_icmp_error", lambda _sock: None)
    if reported_by == "_send":
        monkeypatch.setattr(scan_udp, "_send", lambda _sock, _payload: code)
    else:
        monkeypatch.setattr(scan_udp, "read_datagram", lambda _sock: (code, None, b""))
    assert _verdicts(_scan(port)) == {port: expected}


def test_unknown_error_is_not_an_answer(udp_server, monkeypatch):
    """Kiedyś każdy nieznany błąd odbioru dawał "open"."""
    def failing(sock):
        sock.recv(100)
        return 12345, None, b""

    monkeypatch.setattr(scan_udp, "read_datagram", failing)
    port = udp_server().port
    assert _verdicts(_scan(port)) == {port: SILENT}


def test_unknown_error_while_sending_skips_the_host(monkeypatch):
    monkeypatch.setattr(scan_udp, "_send", lambda _sock, _payload: errno.EMSGSIZE)
    report = _scan(1, 2, 3)
    assert report.skip_reason == f"UDP: {errno.errorcode[errno.EMSGSIZE]}"
    assert _verdicts(report) == {}


def test_full_send_buffer_only_delays_the_probe(udp_server, monkeypatch):
    codes = [errno.ENOBUFS, errno.ENOBUFS]
    real = scan_udp._send
    monkeypatch.setattr(
        scan_udp, "_send", lambda sock, data: codes.pop() if codes else real(sock, data))
    server = udp_server()
    assert _verdicts(_scan(server.port)) == {server.port: OPEN}
    assert codes == [] and len(server.received) == 1

    scanner = UdpScanner(_opts(1))
    monkeypatch.setattr(scan_udp, "_send", lambda _sock, _data: errno.ENOBUFS)
    host = scanner._make_host(Target(ip="127.0.0.1"))
    assert scanner._launch(host, 1, 0) is Launch.DEFERRED
    assert host.probes_sent == 0 and not scanner._pending


# ---------------------------------------------------------------------------
# Szczegóły błędu ICMP z kolejki gniazda (Linux)
# ---------------------------------------------------------------------------


class _ErrorQueue:
    """Gniazdo z podanymi błędami w kolejce MSG_ERRQUEUE."""

    def __init__(self, *messages):
        self.messages = list(messages)

    def recvmsg(self, _size, _ancillary, flags):
        assert flags == socket.MSG_ERRQUEUE
        if not self.messages:
            raise BlockingIOError(errno.EAGAIN, "pusto")
        return b"", self.messages.pop(0), 0, None


def _icmp4(kind, code, sender, ttl=61, origin=2):
    """struct sock_extended_err, a po nim sockaddr_in nadawcy (ip(7), recverr)."""
    error = struct.pack("=IBBBBII", errno.EHOSTUNREACH, origin, kind, code, 0, 0, 0)
    address = struct.pack("=HH", socket.AF_INET, 0) + socket.inet_aton(sender) + b"\0" * 8
    return [(socket.IPPROTO_IP, 2, struct.pack("=i", ttl)),
            (socket.IPPROTO_IP, 11, error + address)]


def _icmp6(kind, code, sender, ttl=61):
    error = struct.pack("=IBBBBII", errno.EHOSTUNREACH, 3, kind, code, 0, 0, 0)
    address = (struct.pack("=HHI", socket.AF_INET6, 0, 0)
               + socket.inet_pton(socket.AF_INET6, sender) + b"\0" * 4)
    return [(socket.IPPROTO_IPV6, 25, error + address),
            (socket.IPPROTO_IPV6, 52, struct.pack("=i", ttl))]


@linux_only
@pytest.mark.parametrize("message, reason, sender", [
    (_icmp4(3, 3, "192.0.2.1"), Reason.PORTUNREACH, "192.0.2.1"),
    (_icmp4(3, 1, "198.51.100.1"), Reason.HOSTUNREACH, "198.51.100.1"),
    (_icmp4(3, 13, "198.51.100.1"), Reason.ADMINPROHIBITED, "198.51.100.1"),
    (_icmp4(11, 0, "198.51.100.1"), Reason.TIMEEXCEEDED, "198.51.100.1"),
    (_icmp6(1, 4, "2001:db8::1"), Reason.PORTUNREACH, "2001:db8::1"),
    (_icmp6(1, 1, "2001:db8::ff"), Reason.ADMINPROHIBITED, "2001:db8::ff"),
])
def test_icmp_error_details(message, reason, sender):
    assert scan_udp.read_icmp_error(_ErrorQueue(message)) == (reason, sender, 61)


@linux_only
def test_errors_that_do_not_concern_the_port_are_skipped():
    """"Zwolnij" (typ 4) i błędy lokalne, np. za duży pakiet, nic nie mówią o porcie."""
    quench, local = _icmp4(4, 0, "192.0.2.1"), _icmp4(3, 3, "192.0.2.1", origin=1)
    assert scan_udp.read_icmp_error(_ErrorQueue(quench, local)) is None
    refusal = _icmp4(3, 3, "192.0.2.1")
    found = scan_udp.read_icmp_error(_ErrorQueue(quench, local, refusal))
    assert found == (Reason.PORTUNREACH, "192.0.2.1", 61)


@pytest.mark.parametrize("reason, from_target, port_state, alive", [
    (Reason.PORTUNREACH, True, PortState.CLOSED, True),
    # firewall z "reject with port-unreachable" udaje zamknięty port
    (Reason.PORTUNREACH, False, PortState.FILTERED, False),
    (Reason.ADMINPROHIBITED, True, PortState.FILTERED, True),
    (Reason.HOSTUNREACH, False, PortState.FILTERED, False),
])
def test_who_sent_the_error_matters(reason, from_target, port_state, alive):
    """Odmowa od samego celu dowodzi, że żyje, nawet jeśli o porcie nie mówi nic."""
    assert UdpScanner(_opts(1))._icmp_verdict(reason, from_target) is port_state
    ping = UdpPing(_ping_options(_opts(1), [1], ScanType.UDP))
    assert (ping._icmp_verdict(reason, from_target) is not PortState.FILTERED) is alive


# ---------------------------------------------------------------------------
# Odmowy, o których system milczy (zapora Windows)
# ---------------------------------------------------------------------------


class Ear:
    """Podsłuch, w którym na każdy datagram do milczącego serwera przychodzi błąd ICMP."""

    def __init__(self, server, kind=3, code=3, sender="127.0.0.1", **quote):
        self.server, self.heard, self.closed = server, 0, False
        self.error, self.quote = (kind, code, sender), quote

    def receive(self, timeout_s):
        assert timeout_s == 0, "czekamy na gniazda, a do podsłuchu tylko zaglądamy"
        kind, code, sender = self.error
        for _data, port in self.server.received[self.heard:]:
            self.heard += 1
            fields = {"proto": socket.IPPROTO_UDP, "dst": "127.0.0.1", "source": port,
                      "port": self.server.port, **self.quote}
            quoted = (build_ip_header("127.0.0.1", fields["dst"], 8, fields["proto"])
                      + struct.pack("!HHHH", fields["source"], fields["port"], 8, 0))
            body = struct.pack("!BBHI", kind, code, 0, 0) + quoted
            yield build_ip_header(sender, "127.0.0.1", len(body), socket.IPPROTO_ICMP, ttl=61) + body

    def close(self):
        self.closed = True


def _scan_with_ear(monkeypatch, server, scan, **error):
    ear = Ear(server, **error)
    monkeypatch.setattr(scan_udp, "open_icmp_ear", lambda _targets: ear)
    result = scan()
    assert ear.heard and ear.closed
    return result


@pytest.mark.parametrize("error, verdict", [
    ({}, CLOSED),
    ({"sender": "192.0.2.1"}, (PortState.FILTERED, Reason.PORTUNREACH)),
    ({"sender": "192.0.2.1", "code": 1}, (PortState.FILTERED, Reason.HOSTUNREACH)),
    ({"code": 13}, (PortState.FILTERED, Reason.ADMINPROHIBITED)),
    ({"kind": 11, "code": 0}, (PortState.FILTERED, Reason.TIMEEXCEEDED)),
], ids=str)
def test_overheard_refusal(udp_server, monkeypatch, error, verdict):
    server = udp_server(None)
    report = _scan_with_ear(monkeypatch, server, lambda: _scan(server.port), **error)
    assert _verdicts(report) == {server.port: verdict}
    assert report.portlist.results[server.port].reason_ttl == 61
    assert len(server.received) == 1             # odmowa wystarczy, drugiego pytania nie ma


@pytest.mark.parametrize("error", [
    {"source": 1}, {"port": 1}, {"dst": "192.0.2.1"}, {"proto": socket.IPPROTO_TCP},
    {"code": 4},                                 # "trzeba pofragmentować" nie dotyczy portu
], ids=str)
def test_overheard_error_about_something_else(udp_server, monkeypatch, error):
    server = udp_server(None)
    report = _scan_with_ear(monkeypatch, server, lambda: _scan(server.port), **error)
    assert _verdicts(report) == {server.port: SILENT}


def test_broken_packets_do_not_bother_the_ear(udp_server, monkeypatch):
    server = udp_server(None)
    ear = Ear(server)
    whole = ear.receive
    monkeypatch.setattr(ear, "receive", lambda timeout_s: (
        packet[:size] for packet in whole(timeout_s) for size in range(len(packet))))
    monkeypatch.setattr(scan_udp, "open_icmp_ear", lambda _targets: ear)
    assert _verdicts(_scan(server.port)) == {server.port: SILENT}


def test_overheard_refusal_proves_that_the_host_is_up(udp_server, monkeypatch):
    server, target = udp_server(None), Target(ip="127.0.0.1")
    ping = UdpPing(_ping_options(_opts(), [server.port], ScanType.UDP))
    _scan_with_ear(monkeypatch, server, lambda: ping.scan([target]))
    assert (target.up, target.up_reason) == (True, Reason.PORTUNREACH)


def test_overheard_refusal_is_traced(udp_server, monkeypatch):
    server, lines = udp_server(None), []
    _scan_with_ear(monkeypatch, server,
                   lambda: _scan(server.port, trace=PacketTrace(lines.append)))
    assert [line[:4] for line in lines] == ["SENT", "RCVD"]
    assert f"Port {server.port} unreachable (type=3/code=3)" in lines[1]


@pytest.mark.parametrize("hidden, refused, explained", [
    (True, False, True), (True, True, False), (False, False, False)])
def test_hidden_refusals_are_explained(udp_server, monkeypatch, request, hidden, refused, explained):
    """Jeden zamknięty port dowodzi, że zapora przepuszcza odmowy, więc nie ma czego tłumaczyć."""
    monkeypatch.setattr(scan_udp, "refusals_are_hidden", lambda _target: hidden)
    ports = [udp_server(None).port]
    if refused:
        ports.append(request.getfixturevalue("closed_udp_port"))
    report = _scan(*ports)
    assert any("zapora Windows" in note for note in report.notes) is explained


def test_open_ports_need_no_explanation(udp_server, monkeypatch):
    monkeypatch.setattr(scan_udp, "refusals_are_hidden", lambda _target: True)
    assert _scan(udp_server().port).notes == []


# ---------------------------------------------------------------------------
# Wykrywanie hostów (-PU)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("defeat", [False, True])
def test_udp_ping(udp_server, closed_udp_port, defeat):
    opts = _opts(defeat_icmp_ratelimit=defeat)
    for port, up, reason in (
        (closed_udp_port, True, Reason.PORTUNREACH),
        (udp_server().port, True, Reason.UDPRESPONSE),
        (udp_server(None).port, False, Reason.NORESPONSE),
    ):
        target = Target(ip="127.0.0.1")
        UdpPing(_ping_options(opts, [port], ScanType.UDP)).scan([target])
        assert (target.up, target.up_reason) == (up, reason)


def test_udp_ping_waits_on_after_an_error_from_a_router():
    """Błąd z drogi niczego nie przesądza: odpowiedź hosta może jeszcze przyjść."""
    ping = UdpPing(_ping_options(_opts(), [1], ScanType.UDP))
    host, probe = ping._make_host(Target(ip="127.0.0.1")), Probe(port=1, tryno=0, sent_at=0.0)
    host.register_sent(probe, now=0.0)
    ping._answer(host, probe, PortState.FILTERED, Reason.HOSTUNREACH, now=0.1)
    assert (host.in_flight, host.completed()) == (1, False)


def test_udp_ping_asks_only_hosts_that_ignored_tcp(monkeypatch):
    """Pytanie UDP czeka na ciszę całą sekundę, więc nie ma po co zadawać go żywym."""
    from pynmap import discovery

    asked = []

    class FakeTcp:
        def __init__(self, _opts):
            pass

        def scan(self, targets):
            for target in targets:
                target.up = target.ip.endswith(".1")

    class FakeUdp(FakeTcp):
        def __init__(self, opts):
            assert opts.scan_type is ScanType.UDP and opts.ports == [40125]

        def scan(self, targets):
            asked.extend(target.ip for target in targets)

    monkeypatch.setattr(discovery, "raw_scan_available", lambda: False)
    monkeypatch.setattr(discovery, "get_source_address", lambda _ip: "192.0.2.254")
    monkeypatch.setattr(discovery, "ConnectPing", FakeTcp)
    monkeypatch.setattr(discovery, "UdpPing", FakeUdp)
    targets = [Target(ip="192.0.2.1"), Target(ip="192.0.2.2")]
    udp, tcp = PingProbe(PingKind.UDP, 40125), PingProbe(PingKind.SYN, 80)
    discover(targets, _opts(), [tcp, udp], use_arp=False)
    assert asked == ["192.0.2.2"]
    # samo -PU zastępuje pytania TCP, a nie dokłada się do domyślnych
    asked.clear()
    discover([Target(ip="192.0.2.1")], _opts(), [udp], use_arp=False)
    assert asked == ["192.0.2.1"]


# ---------------------------------------------------------------------------
# Odpowiedź dla -sV
# ---------------------------------------------------------------------------


def test_reply_is_kept_for_version_detection(udp_server, closed_udp_port):
    """OpenVPN na powtórzone pytanie już nie odpisze, więc pierwsza odpowiedź jest cenna."""
    talking, empty = udp_server(lambda _data: b"OpenVPN").port, udp_server(lambda _d: b"").port
    huge = udp_server(lambda _data: bytes(range(256)) * 20).port
    results = _scan(talking, empty, huge, closed_udp_port).portlist.results
    kept = results.pop(huge).reply
    assert 1000 < len(kept) < 5120 and kept == (bytes(range(256)) * 20)[:len(kept)]
    assert {port: result.reply for port, result in results.items()} == {
        talking: b"OpenVPN", empty: None, closed_udp_port: None,
    }
