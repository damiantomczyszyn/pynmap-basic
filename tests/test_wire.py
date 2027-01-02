"""
Testy „kabla”: czy surowe pakiety wychodzą, wracają i czy cudze zostają za drzwiami.

Na Linuksie wymagają CAP_NET_RAW, a na Windowsie zainstalowanego Npcapa; bez tego są
pomijane. Obsługę Npcapa na sztucznej bibliotece sprawdza test_npcap.py.
"""

import contextlib
import os
import socket
import sys
import time

import pytest
from platforms import linux_raw_packets, raw_packets

from pynmap import wire as module
from pynmap.bpf import accept_only_ports
from pynmap.constants import TcpFlags
from pynmap.targets import Target
from pynmap.tcpip import (
    build_icmp_query,
    build_tcp_probe,
    parse_icmp_header,
    parse_ip_header,
    parse_tcp_header,
)
from pynmap.wire import RawSocketError, ethernet_interface, local_interface, open_wire

LOCAL = "127.0.0.1"


@pytest.fixture
def wire():
    """Kabel, który przepuszcza TCP i UDP na porty 40000-40031 oraz odpowiedzi echo i błędy."""
    opened = open_wire(
        [Target(LOCAL)], (socket.IPPROTO_TCP, socket.IPPROTO_UDP), (40000, 40031), (0, 3))
    yield opened
    opened.close()


def receive(wire, matching, timeout_s=2.0):
    """Pierwszy pakiet, który spełnia warunek; None, gdy żaden nie przyszedł."""
    for _ in range(20):
        for packet in wire.receive(timeout_s / 20):
            ip = parse_ip_header(packet)
            if matching(ip, packet[ip.header_len:]):
                return packet
    return None


def answers_about(number, packets):
    """
    Protokoły odpowiedzi z tego portu TCP i na echo o tym numerze, w kolejności odbioru.

    Resztę pomijamy, bo na pętli lokalnej słychać też echo innych programów.
    """
    for packet in packets:
        ip = parse_ip_header(packet)
        body = packet[ip.header_len:]
        if number == (parse_tcp_header(body).sport if ip.proto == socket.IPPROTO_TCP
                      else int.from_bytes(parse_icmp_header(body).rest[:2], "big")):
            yield ip.proto


@raw_packets
def test_segment_goes_out_and_the_answer_comes_back(wire, listener, closed_port):
    for port, flags in ((listener, TcpFlags.SYN | TcpFlags.ACK),
                        (closed_port, TcpFlags.RST | TcpFlags.ACK)):
        wire.send(build_tcp_probe(LOCAL, LOCAL, 40007, port, 1000, TcpFlags.SYN), LOCAL)
        answer = receive(wire, lambda ip, body, port=port: (
            ip.proto == socket.IPPROTO_TCP and parse_tcp_header(body).sport == port))
        tcp = parse_tcp_header(answer[20:])
        assert (tcp.dport, tcp.flags, tcp.ack) == (40007, flags, 1001)


@linux_raw_packets
def test_icmp_is_read_first(wire, closed_port):
    """Każdy protokół ma tu własny socket, a o kolejności nie może decydować epoll."""
    for _ in range(2):
        wire.send(build_tcp_probe(LOCAL, LOCAL, 40007, closed_port, 1000, TcpFlags.SYN), LOCAL)
    wire.send(build_icmp_query(LOCAL, LOCAL, 8, closed_port), LOCAL)
    time.sleep(0.05)
    assert list(answers_about(closed_port, wire.receive(1))) == [
        socket.IPPROTO_ICMP, socket.IPPROTO_TCP, socket.IPPROTO_TCP]


@linux_raw_packets
def test_answer_to_echo_is_never_overtaken(closed_port, monkeypatch):
    """Host odpowiada na echo i na SYN akurat wtedy, gdy czytamy socket TCP."""
    syn = build_tcp_probe(LOCAL, LOCAL, 40007, closed_port, 1000, TcpFlags.SYN)
    questions = [build_icmp_query(LOCAL, LOCAL, 8, closed_port), syn]

    class Interrupted(socket.socket):
        def recv(self, size):
            packet = super().recv(size)
            while self.proto == socket.IPPROTO_TCP and questions:
                wire.send(questions.pop(0), LOCAL)
            return packet

    monkeypatch.setattr(module.socket, "socket", Interrupted)
    wire = open_wire([], (socket.IPPROTO_TCP,), (40000, 40031), (0,))
    with contextlib.closing(wire):
        wire.send(syn, LOCAL)
        seen = [found for _ in range(3) for found in answers_about(closed_port, wire.receive(0.2))]
    assert sorted(seen) == [socket.IPPROTO_ICMP, socket.IPPROTO_TCP, socket.IPPROTO_TCP]
    assert seen[2] == socket.IPPROTO_TCP, "druga odpowiedź TCP wyprzedziła odpowiedź na echo"


@raw_packets
def test_only_wanted_icmp_types_come_back(wire):
    """Na pętli lokalnej widać i pytanie (typ 8), i odpowiedź (typ 0). Pytania nie chcemy."""
    number = (os.getpid() & 0xFFFF).to_bytes(2, "big")       # po nim poznamy własne pakiety
    wire.send(build_icmp_query(LOCAL, LOCAL, 8, int.from_bytes(number, "big")), LOCAL)
    answer = receive(wire, lambda ip, body: (
        ip.proto == socket.IPPROTO_ICMP and parse_icmp_header(body).rest[:2] == number))
    assert parse_icmp_header(answer[20:]).type == 0


@raw_packets
def test_conversations_of_other_programs_stay_out(wire, listener):
    with socket.create_connection((LOCAL, listener)) as client:
        ours = client.getsockname()[1]
        assert receive(wire, lambda ip, body: ip.proto == socket.IPPROTO_TCP and ours in (
            parse_tcp_header(body).sport, parse_tcp_header(body).dport), timeout_s=0.2) is None


@linux_raw_packets
def test_kernel_filter_lets_through_only_our_ports(listener):
    """
    Filtr działa w jądrze, więc jego błąd wyglądałby jak cisza ze wszystkich
    portów. Sprawdzamy na żywym ruchu, co dociera do gniazda.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as raw:
        assert accept_only_ports(raw, listener, listener)
        # co przyszło przed założeniem filtra, czeka już w kolejce gniazda
        raw.setblocking(False)
        with contextlib.suppress(BlockingIOError):
            while True:
                raw.recv(4096)
        raw.settimeout(1.0)
        with socket.create_connection((LOCAL, listener)):
            seen = [raw.recv(4096) for _ in range(2)]   # SYN i ACK klienta
        ports = {parse_tcp_header(data[20:]).dport for data in seen}
    assert ports == {listener}


@linux_raw_packets
def test_nothing_stays_open_when_the_system_refuses_halfway(monkeypatch):
    """Zabrakło deskryptorów na trzeci socket: dwa pierwsze trzeba oddać."""
    opened = []

    class Limited(socket.socket):
        def __init__(self, *args):
            if len(opened) == 2:
                raise OSError(24, "Too many open files")
            super().__init__(*args)
            opened.append(self)

    monkeypatch.setattr(module, "raw_problem", lambda: None)
    monkeypatch.setattr(module.socket, "socket", Limited)
    with pytest.raises(RawSocketError, match="Too many open files"):
        open_wire([], (socket.IPPROTO_TCP,), (40000, 40031), (3,))
    assert [sock.fileno() for sock in opened] == [-1, -1]


# ---------------------------------------------------------------------------
# Kto jest w tej samej sieci
# ---------------------------------------------------------------------------


def _routes(*rows):
    """/proc/net/route: adresy jako liczby w kolejności bajtów maszyny."""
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


@pytest.mark.parametrize("kind, flags, ethernet", [
    ("1", "0x1003", True),        # zwykła karta
    ("1", "0x1083", False),       # typ ten sam, ale bez ARP (np. dummy)
    ("65534", "0x1091", False),   # tunel
    (None, None, False),          # karta właśnie zniknęła
])
def test_only_ethernet_has_neighbours(tmp_path, monkeypatch, kind, flags, ethernet):
    if kind:
        (tmp_path / "eth7").mkdir()
        (tmp_path / "eth7" / "type").write_text(f"{kind}\n")
        (tmp_path / "eth7" / "flags").write_text(f"{flags}\n")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(module, "_NETWORK_CARDS", tmp_path)
    monkeypatch.setattr(module, "local_interface", lambda _ip: "eth7")
    module._is_ethernet.cache_clear()
    assert ethernet_interface("192.168.1.77") == ("eth7" if ethernet else None)
    module._is_ethernet.cache_clear()
