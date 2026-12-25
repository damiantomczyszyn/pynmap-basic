"""--packet-trace: opisy pakietów. Wzorzec: nmap 7.94, porównywany też w ci/nmap_diff.py."""

import errno
import random
import socket
import struct

import pytest

from pynmap import tcpip
from pynmap.cli import main
from pynmap.constants import Reason, TcpFlags
from pynmap.discovery import build_arp_request
from pynmap.tcpip import build_icmp_query, build_ip_header, build_tcp_probe
from pynmap.trace import (
    RECEIVED,
    SENT,
    PacketTrace,
    describe_arp,
    describe_packet,
    describe_tcp_options,
)

US, TARGET = "10.0.0.1", "10.0.0.2"


@pytest.fixture(autouse=True)
def packets_as_on_the_wire(monkeypatch):
    """Na macOS wysyłany pakiet ma długość zapisaną odwrotnie, bo tak chce tamtejsze jądro."""
    monkeypatch.setattr(tcpip, "_BSD_LENGTH_QUIRK", False)


def _tcp(flags, mss=1460, **fields):
    return build_tcp_probe(US, TARGET, 40000, 80, seq=7, ack=9, flags=flags, window=1024,
                           mss=mss, ttl=64, ip_id=5, **fields)


@pytest.mark.parametrize("flags, letters", [
    (TcpFlags.SYN, "S"), (TcpFlags.SYN | TcpFlags.ACK, "SA"), (TcpFlags.RST | TcpFlags.ACK, "RA"),
    (TcpFlags.FIN | TcpFlags.PSH | TcpFlags.URG, "FPU"), (TcpFlags.RST | TcpFlags.FIN, "FR"),
    (TcpFlags(0), ""),
])
def test_tcp(flags, letters):
    assert describe_packet(_tcp(flags)) == (
        f"TCP 10.0.0.1:40000 > 10.0.0.2:80 {letters} ttl=64 id=5 iplen=44  "
        "seq=7 win=1024 <mss 1460>")
    assert describe_packet(_tcp(flags, mss=None)).endswith("iplen=40  seq=7 win=1024 ")


@pytest.mark.parametrize("raw, text", [
    (b"", ""),
    (b"\x02\x04\x05\xb4\x04\x02\x08\x0a\0\0\0\x01\0\0\0\x02\x01\x03\x03\x07",
     "<mss 1460,sackOK,timestamp 1 2,nop,wscale 7>"),
    (b"\x01\x00", "<nop,eol>"),
    (b"\xfe\x04\xab\xcd", "<option 254>"),
    (b"\x02\x04\x05", ""), (b"\x02", ""), (b"\x05\x01", ""), (b"\x02\x00\x00\x00", ""),   # zepsute
])
def test_tcp_options(raw, text):
    assert describe_tcp_options(raw) == text


def _icmp(kind, code, body=b""):
    rest = struct.pack("!HH", 3, 4)
    payload = struct.pack("!BBH", kind, code, 0) + rest + body
    return build_ip_header(TARGET, US, len(payload), socket.IPPROTO_ICMP, ttl=63, ip_id=8) + payload


@pytest.mark.parametrize("kind, code, name", [
    (3, 0, "Network 10.0.0.2 unreachable"), (3, 1, "Host 10.0.0.2 unreachable"),
    (3, 2, "Protocol 6 unreachable"), (3, 3, "Port 80 unreachable"),
    (3, 13, "Communication administratively prohibited by filtering"),
    (3, 99, "Destination unreachable (unknown code)"),
    (11, 0, "TTL=0 during transit"), (11, 1, "TTL=0 during reassembly"), (77, 0, "Unknown type"),
])
def test_icmp_error(kind, code, name):
    packet = _icmp(kind, code, _tcp(TcpFlags.SYN))
    assert describe_packet(packet) == (
        f"ICMP [10.0.0.2 > 10.0.0.1 {name} (type={kind}/code={code}) ] "
        f"IP [ttl=63 id=8 iplen={len(packet)} ]")


@pytest.mark.parametrize("kind, body, text", [
    (0, b"", "Echo reply (type=0/code=0) id=3 seq=4"),
    (8, b"", "Echo request (type=8/code=0) id=3 seq=4"),
    (14, struct.pack("!3I", 1, 2, 3),
     "Timestamp reply (type=14/code=0) id=3 seq=4 orig=1 recv=2 trans=3"),
    (14, b"", "Timestamp reply (type=14/code=0) id=3 seq=4"),
    (3, b"krotko", "Destination unreachable (type=3/code=0) "),
])
def test_icmp_message(kind, body, text):
    assert f"[10.0.0.2 > 10.0.0.1 {text}] IP [" in describe_packet(_icmp(kind, 0, body))


def test_our_own_pings():
    assert "Echo request (type=8/code=0) id=1 seq=0] IP [ttl=64" in describe_packet(
        build_icmp_query(US, TARGET, 8, 1))
    assert "Timestamp request (type=13/code=0) id=1 seq=0 orig=0 recv=0 trans=0]" in (
        describe_packet(build_icmp_query(US, TARGET, 13, 1)))


def test_other_protocols():
    udp = struct.pack("!HHHH", 53, 40000, 8, 0)
    header = {proto: build_ip_header(TARGET, US, len(udp), proto, ttl=64, ip_id=1)
              for proto in (socket.IPPROTO_UDP, 47)}
    assert describe_packet(header[socket.IPPROTO_UDP] + udp) == (
        "UDP 10.0.0.2:53 > 10.0.0.1:40000 ttl=64 id=1 iplen=28 ")
    assert describe_packet(header[47] + udp).startswith("Unknown protocol (47) 10.0.0.2 > ")
    assert describe_packet(b"\x60" + bytes(60)).startswith("BOGUS!")


def test_arp():
    mac = bytes.fromhex("0a1b2c3d4e5f")
    request = build_arp_request(mac, US, TARGET)
    assert describe_arp(request[14:]) == "who-has 10.0.0.2 tell 10.0.0.1"
    reply = b"\0\1\x08\0\x06\x04\0\2" + mac + socket.inet_aton(TARGET) + bytes(10)
    assert describe_arp(reply) == "reply 10.0.0.2 is-at 0A:1B:2C:3D:4E:5F"
    assert describe_arp(reply[:20]) == "?? (incomplete)"
    lines = []
    PacketTrace(lines.append, clock=lambda: 0.0).arp(SENT, request)
    assert lines == ["SENT (0.0000s) ARP who-has 10.0.0.2 tell 10.0.0.1"]


def test_any_garbage_has_a_description():
    """Pakiety układa druga strona, więc żaden nie może przerwać skanu."""
    draw = random.Random(1)
    good = [_tcp(TcpFlags.SYN), _icmp(3, 3, _tcp(TcpFlags.SYN)), _icmp(14, 0, bytes(12))]
    for _ in range(20_000):
        packet = bytearray(draw.choice(good))
        for _ in range(draw.randint(1, 4)):
            packet[draw.randrange(len(packet))] = draw.randrange(256)
        text = describe_packet(bytes(packet[:draw.randint(0, len(packet))]))
        assert text and text.isprintable()


# ---------------------------------------------------------------------------
# Zwykłe gniazda
# ---------------------------------------------------------------------------


@pytest.fixture
def trace():
    now, lines = [100.0], []
    shown = PacketTrace(lines.append, clock=lambda: now[0])
    now[0] += 1.23456
    return shown, lines


def test_connect(trace):
    shown, lines = trace
    shown.connect("fe80::1", 80, 0)
    shown.connect("10.0.0.2", 80, errno.ECONNREFUSED)
    assert lines[0] == "CONN (1.2346s) TCP localhost > [fe80::1]:80 => Connected"
    # tekst zależy od systemu: "Connection refused", na Windowsie z kropką
    assert lines[1].startswith("CONN (1.2346s) TCP localhost > 10.0.0.2:80 => Connection refused")


def test_datagram_and_its_icmp_error(trace):
    shown, lines = trace
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", 9))
        own = f"127.0.0.1:{sock.getsockname()[1]}"
        shown.datagram(SENT, sock, 12)
        shown.datagram(RECEIVED, sock, 0, ttl=61)
        shown.icmp_error(sock, Reason.PORTUNREACH, "10.0.0.9", 60)
        shown.icmp_error(sock, Reason.PORTUNREACH, None, None)
    assert lines == [
        f"SENT (1.2346s) UDP {own} > 127.0.0.1:9 iplen=40",
        f"RCVD (1.2346s) UDP 127.0.0.1:9 > {own} ttl=61 iplen=28",
        "RCVD (1.2346s) ICMP [10.0.0.9 > 127.0.0.1 port-unreach, port 9/udp] IP [ttl=60 ]",
        "RCVD (1.2346s) ICMP [?? > 127.0.0.1 port-unreach, port 9/udp]",
    ]


def test_trace_of_a_real_scan(closed_port, closed_udp_port, udp_server, capsys):
    service = udp_server(lambda _data: b"tak").port
    assert main(["-sT", "-sU", "-Pn", "-n", "--packet-trace", "-p",
                 f"T:{closed_port},U:{service},{closed_udp_port}", "127.0.0.1"]) == 0
    captured = capsys.readouterr()
    lines = [line.split(") ", 1)[1] for line in captured.err.splitlines() if "s) " in line]
    attempts = [line for line in lines if line.startswith("TCP localhost > ")]
    assert attempts[-1].startswith(f"TCP localhost > 127.0.0.1:{closed_port} => ")
    assert "refused" in attempts[-1].lower()
    assert any(f"> 127.0.0.1:{service} iplen=" in line for line in lines)
    assert any(line.startswith(f"UDP 127.0.0.1:{service} > ") for line in lines)
    assert any(f"port-unreach, port {closed_udp_port}/udp]" in line for line in lines)
    assert "SENT" not in captured.out
