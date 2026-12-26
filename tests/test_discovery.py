"""Testy wykrywania hostów: rozpoznawanie odpowiedzi, wybór metody, prawdziwe pytania."""

import socket
import struct

import pytest

from pynmap import discovery
from pynmap.constants import Reason, TcpFlags
from pynmap.discovery import (
    DEFAULT_CONNECT_PORTS,
    DEFAULT_PROBES,
    ArpPing,
    ConnectPing,
    PingKind,
    PingProbe,
    RawPing,
    build_arp_request,
    connect_ports,
    discover,
    local_interface,
    parse_arp_reply,
)
from pynmap.engine import Launch, ScanOptions, raw_scan_available
from pynmap.targets import Target
from pynmap.tcpip import build_ip_header, parse_ip_header, parse_tcp_header
from pynmap.timing import TIMING_TEMPLATES

requires_raw = pytest.mark.skipif(
    not raw_scan_available(), reason="wymaga Linuksa z CAP_NET_RAW (uruchom jako root)"
)

CEL, MY, ROUTER = "192.0.2.1", "192.0.2.254", "198.51.100.1"
ECHO, STAMP = PingProbe(PingKind.ECHO), PingProbe(PingKind.TIMESTAMP)
SYN443, ACK80 = PingProbe(PingKind.SYN, 443), PingProbe(PingKind.ACK, 80)
OPTS = ScanOptions(timing=TIMING_TEMPLATES[4])


class _Wire:
    def __init__(self):
        self.packets = []

    def sendto(self, packet, _address):
        self.packets.append(packet)


def _raw_ping(*questions):
    """RawPing bez gniazd; zwraca (skaner, host, cel) po wysłaniu wszystkich pytań."""
    scanner = RawPing(discovery._ping_options(OPTS, questions))
    scanner._send_sock = _Wire()
    scanner.opts.source_ip = MY
    target = Target(ip=CEL)
    host = scanner._make_host(target)
    for question in questions:
        assert scanner._launch(host, question, 0) is Launch.SENT
    host.ports_todo.clear()
    return scanner, host, target


def _icmp(kind, code, rest, body=b"", src=CEL):
    payload = struct.pack("!BBH", kind, code, 0) + rest + body
    return build_ip_header(src, MY, len(payload), socket.IPPROTO_ICMP, ttl=61) + payload


def _tcp(sport, dport, flags, ack=0, seq=0, src=CEL):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, int(flags), 0, 0, 0)
    return build_ip_header(src, MY, len(segment), socket.IPPROTO_TCP, ttl=57) + segment


def _conclude(scanner, host):
    scanner._host_done(host)
    return host.target


# ---------------------------------------------------------------------------
# Pytania przez surowe sockety
# ---------------------------------------------------------------------------


def test_default_probes_ask_four_different_questions():
    scanner, _host, _target = _raw_ping(*DEFAULT_PROBES)
    seen = []
    for packet in scanner._send_sock.packets:
        ip = parse_ip_header(packet)
        rest = packet[ip.header_len:]
        if ip.proto == socket.IPPROTO_ICMP:
            seen.append(("icmp", rest[0]))
        else:
            tcp = parse_tcp_header(rest)
            seen.append((tcp.flags.to_str(), tcp.dport))
    assert seen == [("icmp", 8), ("S", 443), ("A", 80), ("icmp", 13)]


@pytest.mark.parametrize(
    "question, icmp_type, reason",
    [(ECHO, 0, Reason.ECHOREPLY), (STAMP, 14, Reason.TIMESTAMPREPLY)],
)
def test_icmp_reply_means_up_and_ends_the_questions(question, icmp_type, reason):
    scanner, host, target = _raw_ping(question, SYN443, ACK80)
    probe = host.find_probes(question)[0]
    reply = _icmp(icmp_type, 0, struct.pack("!HH", probe.seq, 0))
    scanner._handle_icmp_packet(reply, now=probe.sent_at + 0.02)

    assert host.completed(), "po pierwszej odpowiedzi nie ma o co pytać"
    assert host.group.in_flight == 0
    _conclude(scanner, host)
    assert (target.up, target.up_reason, target.up_reason_ttl) == (True, reason, 61)
    assert target.rtt.srtt == pytest.approx(20_000, rel=0.01)


@pytest.mark.parametrize("wrong", ["ident", "typ", "host"])
def test_someone_elses_icmp_reply_is_ignored(wrong):
    """Inny ping na tej samej maszynie też dostaje odpowiedzi echo."""
    scanner, host, target = _raw_ping(ECHO)
    ident = host.find_probes(ECHO)[0].seq
    packet = _icmp(
        14 if wrong == "typ" else 0, 0,
        struct.pack("!HH", ident ^ 1 if wrong == "ident" else ident, 0),
        src="192.0.2.9" if wrong == "host" else CEL,
    )
    scanner._handle_icmp_packet(packet, now=1.0)
    assert host.in_flight == 1


@pytest.mark.parametrize("flags, matched", [("rst", True), ("synack", True)])
def test_tcp_reply_means_up(flags, matched):
    scanner, host, target = _raw_ping(SYN443)
    probe = host.find_probes(SYN443)[0]
    answer = TcpFlags.RST | TcpFlags.ACK if flags == "rst" else TcpFlags.SYN | TcpFlags.ACK
    scanner._handle_tcp_packet(
        _tcp(443, probe.sport, answer, ack=probe.seq + 1), now=probe.sent_at
    )
    assert _conclude(scanner, host).up is matched


def test_syn_and_ack_to_the_same_port_are_told_apart():
    """-PS80 -PA80: obie sondy mają te same porty, rozróżnia je numer sekwencyjny."""
    syn, ack = PingProbe(PingKind.SYN, 80), PingProbe(PingKind.ACK, 80)
    scanner, host, _target = _raw_ping(syn, ack)
    probe = host.find_probes(ack)[0]
    scanner._handle_tcp_packet(
        _tcp(80, probe.sport, TcpFlags.RST, seq=probe.ack), now=probe.sent_at
    )
    assert host.portlist.has_result(ack)
    assert not host.portlist.has_result(syn)


@pytest.mark.parametrize("question", [ECHO, SYN443])
@pytest.mark.parametrize("source, up", [(CEL, True), (ROUTER, False)])
def test_icmp_error_proves_life_only_when_the_target_sent_it(question, source, up):
    """
    Host, który odrzuca pytanie własnym firewallem (REJECT), właśnie na nie
    odpowiedział. Ten sam błąd od routera mówi tylko, że nie dotarliśmy.
    """
    scanner, host, target = _raw_ping(question)
    packet = scanner._send_sock.packets[0]
    error = _icmp(3, 13, b"\0" * 4, body=packet[:28], src=source)
    scanner._handle_icmp_packet(error, now=1.0)
    _conclude(scanner, host)
    assert (target.up, target.up_reason) == (up, Reason.ADMINPROHIBITED)


def test_silence_means_down():
    scanner, host, target = _raw_ping(ECHO)
    host.register_timeout(host.find_probes(ECHO)[0], now=1.0)
    host.finalize()
    _conclude(scanner, host)
    assert (target.up, target.up_reason, target.rtt) == (False, Reason.NORESPONSE, None)


# ---------------------------------------------------------------------------
# ARP
# ---------------------------------------------------------------------------

MAC = bytes.fromhex("0a1b2c3d4e5f")


def test_arp_without_a_route_skips_the_host(monkeypatch):
    monkeypatch.setattr(discovery, "get_source_address", lambda _ip: None)
    scanner = ArpPing(discovery._ping_options(OPTS, ["arp"]), "eth0")
    host = scanner._make_host(Target(ip=CEL))
    scanner._run([host])
    assert (host.target.up, host.target.problem) == (False, "brak trasy do tego adresu")


def test_arp_request_and_reply():
    request = build_arp_request(MAC, "10.0.0.1", "10.0.0.7")
    assert request[:6] == b"\xff" * 6
    assert len(request) == 42
    assert parse_arp_reply(request) is None, "pytanie to nie odpowiedź"

    # odpowiedź: zamienione strony, operacja 2
    reply = MAC + bytes(6) + b"\x08\x06" + struct.pack(
        "!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2,
        bytes.fromhex("a4cf12aabbcc"), bytes([10, 0, 0, 7]), MAC, bytes([10, 0, 0, 1]),
    )
    assert parse_arp_reply(reply + bytes(18)) == ("10.0.0.7", "A4:CF:12:AA:BB:CC")
    assert parse_arp_reply(reply[:30]) is None


def _routes(*rows):
    """/proc/net/route: adresy jako liczby w kolejności bajtów maszyny."""
    import sys

    def number(ip):
        return f"{int.from_bytes(socket.inet_aton(ip), sys.byteorder):08X}"

    lines = ["Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT"]
    for iface, network, gateway, metric, mask in rows:
        lines.append("\t".join([iface, number(network), number(gateway), "0001", "0", "0",
                                str(metric), number(mask), "0", "0", "0"]))
    return "\n".join(lines) + "\n"


ROUTES = _routes(
    ("eth0", "0.0.0.0", "192.168.1.1", 100, "0.0.0.0"),
    ("eth0", "192.168.1.0", "0.0.0.0", 100, "255.255.255.0"),
    ("wlan0", "192.168.1.0", "0.0.0.0", 600, "255.255.255.0"),
    ("vpn0", "10.0.0.0", "0.0.0.0", 0, "255.0.0.0"),
    ("eth0", "10.5.0.0", "192.168.1.9", 0, "255.255.0.0"),
)


@pytest.mark.parametrize(
    "ip, interface",
    [
        ("192.168.1.77", "eth0"),    # niższa metryka wygrywa z wlan0
        ("10.1.2.3", "vpn0"),
        ("10.5.1.1", None),          # dłuższa maska, ale przez router
        ("8.8.8.8", None),           # trasa domyślna
    ],
)
def test_local_interface_follows_the_routing_table(ip, interface):
    assert local_interface(ip, ROUTES) == interface


def test_no_routing_table_means_no_arp(monkeypatch):
    def missing(*_args, **_kwargs):
        raise FileNotFoundError("/proc/net/route")

    monkeypatch.setattr("builtins.open", missing)
    assert local_interface("192.168.1.77") is None


# ---------------------------------------------------------------------------
# Wybór metody
# ---------------------------------------------------------------------------


@pytest.fixture
def methods(monkeypatch):
    """Zapisuje, którą metodą i o co zapytano każdy cel, zamiast pytać."""
    asked = {}

    def record(name):
        def scan(self, targets):
            for target in targets:
                asked[target.ip] = (name, tuple(self.opts.ports))
                target.up = False
        return scan

    for cls in (ConnectPing, RawPing, ArpPing):
        monkeypatch.setattr(cls, "scan", record(cls.__name__))
    monkeypatch.setattr(discovery, "raw_scan_available", lambda: True)
    monkeypatch.setattr(discovery, "get_source_address", lambda _ip: "192.168.1.5")
    monkeypatch.setattr(discovery, "local_interface",
                        # rindex: jak prawdziwa funkcja, nie przyjmuje adresów IPv6
                        lambda ip: {"192.168.1": "eth0", "10.8.0": "tun0"}.get(ip[:ip.rindex(".")]))
    monkeypatch.setattr(discovery, "_speaks_arp", lambda interface: interface == "eth0")
    return asked


def test_each_target_is_asked_the_best_available_way(methods):
    own = Target(ip="192.168.1.5")
    targets = [
        Target(ip="192.168.1.20"),                          # ta sama sieć
        Target(ip="10.8.0.3"),                              # tunel, bez adresów MAC
        Target(ip="203.0.113.9"),                           # za routerem
        Target(ip="2001:db8::1", family=socket.AF_INET6),
        own,
    ]
    discover(targets, OPTS)
    assert methods == {
        "192.168.1.20": ("ArpPing", ("arp",)),
        "10.8.0.3": ("RawPing", DEFAULT_PROBES),
        "203.0.113.9": ("RawPing", DEFAULT_PROBES),
        "2001:db8::1": ("ConnectPing", DEFAULT_CONNECT_PORTS),
    }
    assert (own.up, own.up_reason) == (True, Reason.LOCALHOST), "siebie nie pytamy"


def test_disabled_arp_and_explicit_probes(methods):
    discover([Target(ip="192.168.1.20")], OPTS, probes=[SYN443], use_arp=False)
    assert methods == {"192.168.1.20": ("RawPing", (SYN443,))}


def test_no_ping_still_asks_the_local_network_through_arp(methods):
    """
    -Pn znaczy "nie sprawdzaj", ale w sieci lokalnej adres bez odpowiedzi ARP
    nie istnieje. nmap też go wtedy pomija, zamiast czekać na jego porty.
    """
    own, behind_router, local = (
        Target(ip=ip) for ip in ("192.168.1.5", "203.0.113.9", "192.168.1.20")
    )
    discover([own, behind_router, local], OPTS, ping=False)
    assert methods == {"192.168.1.20": ("ArpPing", ("arp",))}
    for target in (own, behind_router):
        assert (target.up, target.up_reason) == (True, Reason.USERSET)


def test_no_ping_and_no_arp_asks_nobody(methods):
    target = Target(ip="192.168.1.20")
    discover([target], OPTS, use_arp=False, ping=False)
    assert (methods, target.up, target.up_reason) == ({}, True, Reason.USERSET)


def test_without_privileges_everything_goes_through_connect(methods, monkeypatch):
    monkeypatch.setattr(discovery, "raw_scan_available", lambda: False)
    discover([Target(ip="192.168.1.20")], OPTS, probes=[SYN443, ACK80, ECHO])
    assert methods == {"192.168.1.20": ("ConnectPing", (443, 80))}


@pytest.fixture
def windows(methods, monkeypatch):
    """Windows w sieci 192.168.1.0/24. Zwraca listę adresów, o które pytano przez ARP."""
    asked = []

    def arp_lookup(ip):
        asked.append(ip)
        return "AA:BB:CC:00:00:01" if ip == "192.168.1.20" else None

    monkeypatch.setattr(discovery, "raw_scan_available", lambda: False)
    monkeypatch.setattr(discovery, "best_route",
                        lambda ip: (ip[:ip.rindex(".")] == "192.168.1", "192.168.1.1"))
    monkeypatch.setattr(discovery, "arp_lookup", arp_lookup)
    return asked


def test_windows_finds_devices_that_ignore_tcp(windows):
    """Urządzenie, które blokuje porty 80 i 443, zdradza się tylko przez ARP."""
    silent, nobody, behind_router, ipv6 = targets = [
        Target(ip="192.168.1.20"), Target(ip="192.168.1.21"), Target(ip="203.0.113.9"),
        Target(ip="2001:db8::1", family=socket.AF_INET6),
    ]
    discover(targets, OPTS)
    assert sorted(windows) == ["192.168.1.20", "192.168.1.21"], "tylko sieć lokalna, tylko IPv4"
    assert (silent.up, silent.up_reason, silent.mac) == (
        True, Reason.ARPRESPONSE, "AA:BB:CC:00:00:01")
    assert [t.up for t in (nobody, behind_router, ipv6)] == [False] * 3


def test_windows_arp_only_adds_the_mac_when_tcp_answered(windows, monkeypatch):
    def scan(_self, targets):
        for target in targets:
            target.up, target.up_reason = True, Reason.CONREFUSED

    monkeypatch.setattr(ConnectPing, "scan", scan)
    target = Target(ip="192.168.1.20")
    discover([target], OPTS)
    assert (target.up_reason, target.mac) == (Reason.CONREFUSED, "AA:BB:CC:00:00:01")


def test_windows_respects_disable_arp_ping(windows):
    target = Target(ip="192.168.1.20")
    discover([target], OPTS, use_arp=False)
    assert (windows, target.up) == ([], False)


@pytest.mark.parametrize(
    "probes, ports",
    [
        ([], DEFAULT_CONNECT_PORTS),
        ([ECHO], DEFAULT_CONNECT_PORTS),
        ([PingProbe(PingKind.SYN, 22), PingProbe(PingKind.ACK, 22)], (22,)),
    ],
)
def test_connect_ports(probes, ports):
    assert connect_ports(probes) == ports


def test_host_timeout_does_not_apply_to_discovery():
    """Krótki --host-timeout ma ograniczać skan portów, a nie ukrywać hosty."""
    opts = discovery._ping_options(ScanOptions(host_timeout_s=0.001), [80])
    assert opts.effective_host_timeout_s() == float("inf")


# ---------------------------------------------------------------------------
# Prawdziwe pytania na pętli lokalnej
# ---------------------------------------------------------------------------


def test_connect_ping_accepts_refusal_as_a_sign_of_life(closed_port):
    target = Target(ip="127.0.0.1")
    ConnectPing(discovery._ping_options(OPTS, [closed_port])).scan([target])
    assert (target.up, target.up_reason) == (True, Reason.CONREFUSED)
    assert target.rtt.srtt > 0


def test_connect_ping_reports_silence_as_down(silent_port):
    target = Target(ip="127.0.0.1")
    ConnectPing(discovery._ping_options(OPTS, [silent_port])).scan([target])
    assert (target.up, target.up_reason) == (False, Reason.NORESPONSE)


@requires_raw
@pytest.mark.parametrize("question, reason", [
    (ECHO, Reason.ECHOREPLY), (STAMP, Reason.TIMESTAMPREPLY),
    (PingProbe(PingKind.ACK, 80), Reason.RESETPEER),
])
def test_raw_ping_on_the_real_stack(question, reason):
    """127.0.0.2 to nie jest adres źródłowy, więc pytamy naprawdę."""
    target = Target(ip="127.0.0.2")
    discover([target], OPTS, probes=[question])
    assert (target.up, target.up_reason) == (True, reason)
