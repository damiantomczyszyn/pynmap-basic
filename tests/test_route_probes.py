"""
Sondy --traceroute: budowanie, rozpoznawanie odpowiedzi i zwykłe gniazda.

O tym, kiedy i o co pytać, są testy w test_traceroute.py. Prawdziwe routery
(przestrzenie sieciowe Linuksa) sprawdza ci/nmap_diff.py.
"""

import errno
import random
import socket
import struct
import sys

import pytest
from platforms import LINUX, linux_raw_packets, raw_packets

from pynmap import route_probes as module
from pynmap.constants import PortState, Protocol, Reason, ScanType, TcpFlags
from pynmap.discovery import PingKind, PingProbe
from pynmap.engine import HostReport, ScanOptions
from pynmap.ports import PortList
from pynmap.route_probes import (
    ECHO,
    Probe,
    Question,
    RawTransport,
    ThreadTransport,
    ask,
    can_ping_without_privileges,
    tracing_problem,
)
from pynmap.targets import Target
from pynmap.tcpip import (
    build_ip_header,
    checksum,
    parse_icmp_header,
    parse_ip_header,
    parse_tcp_header,
)
from pynmap.trace import PacketTrace
from pynmap.traceroute import choose_questions
from pynmap.udp_payloads import payloads_for

TARGET, ROUTER, ME = "192.0.2.1", "198.51.100.1", "192.0.2.254"
SYN, ACK = TcpFlags.SYN, TcpFlags.ACK
TIMESTAMP = Question("icmp", icmp_type=13)
QUESTIONS = [
    Question("tcp", 81), Question("tcp", 80, ACK), Question("udp", 53), Question("udp", 40125),
    ECHO, TIMESTAMP,
]


# ---------------------------------------------------------------------------
# Surowe pakiety
# ---------------------------------------------------------------------------


class Cable:
    """Kabel, który zapamiętuje pakiety zamiast je wysyłać."""

    def __init__(self):
        self.error = None
        self.packets = []

    def send(self, packet, ip):
        if self.error:
            raise self.error
        assert ip == TARGET
        self.packets.append(packet)


class Offline(RawTransport):
    """Transport, który nie potrzebuje roota."""

    def packet(self, question, ttl=5, **fields):
        """Wysyła jedną sondę i zwraca ją razem z pakietem."""
        probe = Probe(Target(TARGET), (question,), ttl, source=ME, **fields)
        self.send(probe)
        return probe, self._wire.packets[-1]


@pytest.fixture
def raw(monkeypatch):
    monkeypatch.setattr(module, "open_wire", lambda *_filter: Cable())
    return Offline(ScanOptions(), [Target(TARGET)])


def _ip(source, protocol, body, ttl=60, target=ME):
    return build_ip_header(source, target, len(body), protocol, ttl=ttl) + body


def _icmp_error(sent, kind=11, code=0, source=ROUTER, quoted=28, ttl=250):
    body = struct.pack("!BBHI", kind, code, 0, 0) + sent[:quoted]
    return _ip(source, socket.IPPROTO_ICMP, body, ttl)


def _reply(sent, source=TARGET):
    """Zwykła odpowiedź celu na daną sondę."""
    ip = parse_ip_header(sent)
    body = sent[ip.header_len:]
    if ip.proto == socket.IPPROTO_ICMP:
        kind = {8: 0, 13: 14}[body[0]]
        return _ip(source, ip.proto, bytes([kind]) + body[1:])
    source_port, port = struct.unpack("!HH", body[:4])
    if ip.proto == socket.IPPROTO_UDP:
        return _ip(source, ip.proto, struct.pack("!HHHH", port, source_port, 8, 0))
    flags = int(TcpFlags.RST | ACK)
    return _ip(source, ip.proto,
               struct.pack("!HHIIBBHHH", port, source_port, 0, 0, 5 << 4, flags, 0, 0, 0))


@pytest.mark.parametrize("question", QUESTIONS, ids=str)
def test_probe_carries_the_question_and_the_ttl(raw, question):
    _probe, packet = raw.packet(question, ttl=7)
    ip = parse_ip_header(packet)
    body = packet[ip.header_len:]
    assert (ip.src, ip.dst, ip.ttl) == (ME, TARGET, 7)
    assert checksum(packet[:ip.header_len]) == 0
    pseudo = socket.inet_aton(ME) + socket.inet_aton(TARGET) + struct.pack(
        "!HH", ip.proto, len(body))
    if question.protocol == "tcp":
        tcp = parse_tcp_header(body)
        assert (tcp.dport, tcp.flags) == (question.port, question.flags)
        assert bool(tcp.ack) == bool(question.flags & ACK)
        assert tcp.header_len == (24 if question.flags & SYN else 20)       # opcja MSS
        assert checksum(pseudo + body) == 0
    elif question.protocol == "udp":
        assert struct.unpack("!HH", body[2:6]) == (question.port, len(body))
        assert body[8:] == payloads_for(question.port)[0]
        assert checksum(pseudo + body) == 0
    else:
        assert parse_icmp_header(body).type == question.icmp_type
        assert checksum(body) == 0


@pytest.mark.parametrize("question", QUESTIONS, ids=str)
def test_router_is_recognised_by_the_quoted_packet(raw, question):
    probe, packet = raw.packet(question)
    answer = raw._recognise(_icmp_error(packet), now=module.clock() + 0.25)
    assert (answer.probe, answer.question, answer.sender) == (probe, question, ROUTER)
    assert (answer.error, answer.ttl) == (Reason.TIMEEXCEEDED, 250)
    assert answer.rtt_ms == pytest.approx(250, abs=60)


@pytest.mark.parametrize("question", QUESTIONS, ids=str)
def test_target_is_recognised_by_its_reply(raw, question):
    probe, packet = raw.packet(question)
    answer = raw._recognise(_reply(packet), now=module.clock())
    assert (answer.probe, answer.sender, answer.error, answer.ttl) == (probe, TARGET, None, 60)


@pytest.mark.parametrize("kind, code, source, reason", [
    (3, 3, TARGET, Reason.PORTUNREACH), (3, 1, ROUTER, Reason.HOSTUNREACH),
    (3, 13, ROUTER, Reason.ADMINPROHIBITED), (3, 10, TARGET, Reason.HOSTPROHIBITED),
])
def test_refusals_keep_their_reason(raw, kind, code, source, reason):
    _probe, packet = raw.packet(Question("udp", 54))
    answer = raw._recognise(_icmp_error(packet, kind, code, source), now=0)
    assert (answer.sender, answer.error) == (source, reason)


def test_every_probe_can_be_told_apart(raw):
    """Router odpowiada na TTL 3, gdy my już dawno czekamy na TTL 1 i na inny cel."""
    for question in QUESTIONS:
        sent = [raw.packet(question, ttl, number=ttl, tryno=ttl % 3) for ttl in range(1, 31)]
        for probe, packet in reversed(sent):
            assert raw._recognise(_icmp_error(packet), now=0).probe is probe
            assert raw._recognise(_reply(packet), now=0).probe is probe


def test_foreign_packets_are_ignored(raw):
    _probe, tcp = raw.packet(Question("tcp", 81))
    _probe, echo = raw.packet(ECHO)
    stranger = _reply(tcp, source=ROUTER)                       # zły nadawca
    other_port = bytearray(_reply(tcp))
    other_port[21] ^= 1                                         # port 80 zamiast 81
    other_ident = bytearray(_reply(echo))
    other_ident[24] ^= 1                                        # ping innego programu
    other_seq = bytearray(_reply(echo))
    other_seq[27] ^= 1
    not_built = _icmp_error(tcp, kind=11, code=1)               # "nie złożył fragmentów"
    quote_of_other_target = bytearray(_icmp_error(tcp))
    quote_of_other_target[28 + 19] ^= 1
    for packet in (stranger, other_port, other_ident, other_seq, not_built,
                   quote_of_other_target, tcp, echo, b"", b"\x45",
                   _ip(TARGET, 47, b"GRE?"), _ip(TARGET, 6, b"\0\0\0"), _icmp_error(b"")):
        assert raw._recognise(bytes(packet), now=0) is None


def test_garbage_never_breaks_the_receiver(raw):
    rng = random.Random(7)
    sent = [raw.packet(question)[1] for question in QUESTIONS]
    for _ in range(4000):
        packet = bytearray(rng.choice((_reply, _icmp_error))(rng.choice(sent)))
        for _ in range(rng.randint(1, 6)):
            packet[rng.randrange(len(packet))] = rng.randrange(256)
        answer = raw._recognise(bytes(packet[:rng.randint(0, len(packet))]), now=0)
        assert answer is None or answer.probe.target.ip == TARGET


@pytest.mark.parametrize("error", [PermissionError(1, "firewall"), BlockingIOError(11, "pełno")])
def test_packet_that_could_not_be_sent_is_like_a_lost_one(raw, error, capsys):
    raw._wire.error = error
    raw._trace = PacketTrace()
    raw.send(Probe(Target(TARGET), (ECHO,), 3, source=ME))
    assert not raw._wire.packets and not capsys.readouterr().err


@raw_packets
@pytest.mark.parametrize("question", [ECHO, TIMESTAMP, Question("tcp", 0), Question("udp", 0)],
                         ids=str)
def test_real_packets_on_loopback(question, request):
    """Pakiet do 127.0.0.2 wraca od jądra, więc widać go od budowy po odbiór."""
    if question.port == 0:
        closed = "closed_udp_port" if question.protocol == "udp" else "closed_port"
        question = Question(question.protocol, request.getfixturevalue(closed))
    lines, target = [], Target("127.0.0.2")
    transport = RawTransport(ScanOptions(trace=PacketTrace(lines.append)), [target])
    try:
        probe = Probe(target, (question,), 9, source="127.0.0.1")
        transport.send(probe)
        answers = transport.wait(1) or transport.wait(1)
    finally:
        transport.close()
    answer, = answers
    assert (answer.probe, answer.sender) == (probe, "127.0.0.2")
    assert answer.ttl == (64 if LINUX else 128)
    assert 0 < answer.rtt_ms < 1000
    assert [line[:4] for line in lines] == ["SENT", "RCVD"]


# ---------------------------------------------------------------------------
# Zwykłe gniazda
# ---------------------------------------------------------------------------


def _ask(question, ip="127.0.0.1", **fields):
    return ask(Probe(Target(ip), (question,), 64, **fields), question)


def test_connect_to_open_and_closed_port(listener, closed_port):
    for port in (listener, closed_port):
        answer = _ask(Question("tcp", port))
        assert (answer.sender, answer.error) == ("127.0.0.1", None)
        assert 0 <= answer.rtt_ms < 1000


@pytest.mark.parametrize("code, answered", [
    (errno.ECONNREFUSED, True), (errno.ECONNRESET, True), (errno.EPIPE, True),
    (10061, True), (10054, True), (10053, True),             # odmowa i zerwanie na Windowsie
    (errno.EAGAIN, False), (errno.EHOSTUNREACH, False), (10035, False), (10060, False),
])
def test_target_that_hangs_up_has_answered(monkeypatch, code, answered):
    """Cel potrafi zerwać połączenie, zanim zobaczymy, że je przyjął."""
    class Socket(socket.socket):
        def connect_ex(self, _address):
            return code

    monkeypatch.setattr(socket, "socket", Socket)
    assert (_ask(Question("tcp", 80)) is not None) == answered


def test_server_learns_at_once_that_nobody_will_talk():
    """Zamykamy przez RST, więc usługa nie czeka na dane, które nigdy nie przyjdą."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        assert _ask(Question("tcp", server.getsockname()[1])).error is None
        server.settimeout(0.5)
        try:
            conn, _address = server.accept()
        except OSError:
            return                               # część systemów w ogóle takiego nie pokazuje
        with conn, pytest.raises(ConnectionError):
            conn.settimeout(2)
            conn.recv(1)


def test_silence_is_none(silent_port):
    started = module.clock()
    assert _ask(Question("tcp", silent_port)) is None
    assert module.clock() - started < 1.8        # jedno czekanie, nie dwa


@pytest.mark.skipif(not LINUX, reason="gdzie indziej UDP nie mówi, kto odpowiedział")
def test_udp_question(udp_server, closed_udp_port):
    answer = _ask(Question("udp", udp_server().port))
    assert (answer.sender, answer.error, answer.ttl) == ("127.0.0.1", None, 64)
    answer = _ask(Question("udp", closed_udp_port))
    assert (answer.sender, answer.error) == ("127.0.0.1", Reason.PORTUNREACH)


@pytest.mark.skipif(sys.platform != "win32" and not can_ping_without_privileges(),
                    reason="ten system nie daje zwykłym programom echa ICMP")
def test_echo_without_privileges():
    answer = _ask(ECHO)
    assert (answer.sender, answer.error) == ("127.0.0.1", None)
    assert answer.ttl in (64, 128) and answer.rtt_ms < 1000


@linux_raw_packets
def test_echo_the_bsd_way(monkeypatch):
    """Na macOS gniazdo ICMP oddaje pakiety z nagłówkiem IP, jak u nas gniazdo surowe."""
    def open_raw(probe, _question):
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, probe.ttl)
        return sock

    monkeypatch.setattr(module, "_open", open_raw)
    answer = module._echo_with_ip_header(Probe(Target("127.0.0.1"), (ECHO,), 33))
    assert (answer.sender, answer.error, answer.ttl) == ("127.0.0.1", None, 64)


class _Incoming:
    """Gniazdo ICMP z macOS: na echo oddaje kolejno przygotowane pakiety."""

    def __init__(self, *makers):
        self.makers = list(makers)
        self.sent = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        pass

    def settimeout(self, _seconds):
        pass

    def sendto(self, message, address):
        self.sent = _ip(ME, socket.IPPROTO_ICMP, message, target=address[0])

    def recv(self, _size):
        if not self.makers:
            raise TimeoutError
        return self.makers.pop(0)(self.sent)


def _with_other_number(make):
    """Ten sam pakiet, ale dotyczący pinga innego programu."""
    def make_other(sent):
        packet = bytearray(make(sent))
        packet[-1] ^= 1
        return bytes(packet)
    return make_other


@pytest.mark.parametrize("maker, sender, error", [
    (_reply, TARGET, None), (_icmp_error, ROUTER, Reason.TIMEEXCEEDED),
    (lambda sent: _icmp_error(sent, 3, 1), ROUTER, Reason.HOSTUNREACH),
])
def test_bsd_socket_gives_everyone_elses_packets_too(monkeypatch, maker, sender, error):
    sock = _Incoming(_with_other_number(maker), lambda sent: sent, lambda sent: b"\x45",
                     lambda sent: _ip(TARGET, 6, b""), maker)
    monkeypatch.setattr(module, "_open", lambda _probe, _question: sock)
    monkeypatch.setattr(module.sys, "platform", "darwin")
    answer = _ask(ECHO, ip=TARGET)
    assert (answer.sender, answer.error) == (sender, error)
    assert not sock.makers


def test_bsd_socket_and_silence(monkeypatch):
    monkeypatch.setattr(module, "_open", lambda _probe, _question: _Incoming())
    assert module._echo_with_ip_header(Probe(Target(TARGET), (ECHO,), 3)) is None


@pytest.mark.parametrize("status, error", [
    (Reason.ECHOREPLY, None), (Reason.TIMEEXCEEDED, Reason.TIMEEXCEEDED),
])
def test_windows_echo(monkeypatch, status, error):
    asked = []
    monkeypatch.setattr(module.sys, "platform", "win32")
    monkeypatch.setattr(module, "icmp_echo",
                        lambda *args: asked.append(args) or (status, ROUTER, 127))
    answer = _ask(ECHO, ip=TARGET)
    assert asked == [(TARGET, 64, 1.0)]
    assert (answer.sender, answer.error, answer.ttl) == (ROUTER, error, 127)
    monkeypatch.setattr(module, "icmp_echo", lambda *args: None)
    assert _ask(ECHO, ip=TARGET) is None


def test_threads_answer_through_a_queue(listener, closed_port, monkeypatch):
    lines = []
    transport = ThreadTransport(ScanOptions(trace=PacketTrace(lines.append)))
    questions = Question("tcp", listener), Question("tcp", closed_port)
    probe = Probe(Target("127.0.0.1"), questions, 64)
    transport.send(probe)
    answers = transport.wait(2)
    while len(answers) < 2:
        more = transport.wait(2)
        assert more
        answers += more
    assert {answer.question for answer in answers} == set(questions)
    assert all(answer.probe is probe for answer in answers)
    assert sorted(line[:4] for line in lines) == ["RCVD", "RCVD", "SENT", "SENT"]
    assert transport.wait(0) == []

    def no_route(*_args):
        raise OSError(101, "Network is unreachable")

    monkeypatch.setattr(module, "ask", no_route)
    transport._ask(probe, questions[0])                # wyjątek w wątku zaśmieciłby ekran
    assert transport.wait(0) == []
    transport.close()


@pytest.mark.parametrize("platform, can_ping, works", [
    ("linux", False, True), ("win32", False, True), ("darwin", True, True),
    ("freebsd14", False, False),
])
def test_systems_that_can_trace(monkeypatch, platform, can_ping, works):
    monkeypatch.setattr(module.sys, "platform", platform)
    monkeypatch.setattr(module, "can_ping_without_privileges", lambda: can_ping)
    assert (tracing_problem() is None) is works


# ---------------------------------------------------------------------------
# Czym pytać
# ---------------------------------------------------------------------------


OPEN, CLOSED, FILTERED = PortState.OPEN, PortState.CLOSED, PortState.FILTERED
TCP_OPEN, TCP_CLOSED = (OPEN, Reason.SYNACK), (CLOSED, Reason.RESETPEER)
UDP_OPEN, UDP_CLOSED = (OPEN, Reason.UDPRESPONSE), (CLOSED, Reason.PORTUNREACH)
PING_ECHO, PING_ACK = PingProbe(PingKind.ECHO), PingProbe(PingKind.ACK, 80)


def _question(monkeypatch, tcp=(), udp=(), answered=None, scan=ScanType.SYN, raw=True,
              platform="linux", can_ping=False, **options):
    """Pytania wybrane dla hosta z takimi portami: {port: (stan, powód[, ttl])}."""
    monkeypatch.setattr(module.sys, "platform", platform)
    monkeypatch.setattr("pynmap.traceroute.can_ping_without_privileges", lambda: can_ping)
    portlists, scans = [], []
    for protocol, ports, scan_type in ((Protocol.TCP, tcp, scan),
                                       (Protocol.UDP, udp, ScanType.UDP)):
        if ports:
            portlist = PortList(protocol=protocol)
            for port, (state, reason, *ttl) in ports.items():
                portlist.set_state(port, state, reason, *ttl)
            portlists.append(portlist)
            scans.append(ScanOptions(scan_type=scan_type, **options))
    target = Target(TARGET, answered=answered, up_reason_ttl=55 if answered else None)
    return choose_questions(HostReport(target, portlists), tuple(scans), raw)


@pytest.mark.parametrize("ports, expected", [
    # nmap: „using port 81/tcp" — RST zamyka sprawę, a otwarty port zostaje z półpołączeniem
    ({"tcp": {80: TCP_OPEN, 81: TCP_CLOSED}}, Question("tcp", 81)),
    ({"tcp": {80: TCP_OPEN, 22: TCP_OPEN}}, Question("tcp", 22)),
    ({"tcp": {139: TCP_CLOSED, 8080: TCP_CLOSED}}, Question("tcp", 8080)),      # filtrowane w sieci
    ({"tcp": {80: TCP_OPEN, 139: TCP_CLOSED}}, Question("tcp", 139)),
    ({"udp": {53: UDP_OPEN, 54: UDP_CLOSED}}, Question("udp", 54)),
    ({"tcp": {80: TCP_OPEN}, "udp": {54: UDP_CLOSED}}, Question("tcp", 80)),
    ({"tcp": {80: (FILTERED, Reason.NORESPONSE)}, "udp": {54: UDP_CLOSED}}, Question("udp", 54)),
    ({"tcp": {80: (FILTERED, Reason.ADMINPROHIBITED)}}, ECHO),
    ({"udp": {53: (PortState.OPEN_FILTERED, Reason.NORESPONSE)}}, ECHO),
    ({}, ECHO),
])
def test_best_port(monkeypatch, ports, expected):
    assert _question(monkeypatch, **ports)[0] == (expected,)


@pytest.mark.parametrize("scan, options, flags", [
    (ScanType.SYN, {}, SYN), (ScanType.ACK, {}, ACK), (ScanType.NULL, {}, TcpFlags(0)),
    (ScanType.XMAS, {}, TcpFlags.FIN | TcpFlags.PSH | TcpFlags.URG),
    (ScanType.SYN, {"tcp_flags": int(TcpFlags.SYN | TcpFlags.FIN)}, TcpFlags.SYN | TcpFlags.FIN),
])
def test_flags_are_those_that_worked_in_the_scan(monkeypatch, scan, options, flags):
    (question,), _ttl = _question(monkeypatch, tcp={81: TCP_CLOSED}, scan=scan, **options)
    assert question == Question("tcp", 81, flags)


@pytest.mark.parametrize("ping, expected", [
    (PING_ECHO, ECHO), (PingProbe(PingKind.TIMESTAMP), TIMESTAMP),
    (PING_ACK, Question("tcp", 80, ACK)), (PingProbe(PingKind.SYN, 443), Question("tcp", 443)),
    (PingProbe(PingKind.UDP, 40125), Question("udp", 40125)), (None, ECHO),
])
def test_without_ports_the_ping_is_repeated(monkeypatch, ping, expected):
    questions, ttl = _question(monkeypatch, answered=ping)
    assert questions == (expected,) and ttl == (55 if ping else None)


def test_scanned_port_comes_before_the_ping(monkeypatch):
    questions, ttl = _question(monkeypatch, tcp={80: (*TCP_OPEN, 50)}, answered=PING_ECHO)
    assert questions == (Question("tcp", 80),) and ttl == 50


def test_connect_scan_as_root_uses_the_ping(monkeypatch):
    """nmap po -sT nie wysyła surowych SYN-ów, tylko echo."""
    ports = {81: (CLOSED, Reason.CONREFUSED)}
    assert _question(monkeypatch, tcp=ports, scan=ScanType.CONNECT, answered=PING_ECHO)[0] == (
        ECHO,)
    assert _question(monkeypatch, tcp=ports, scan=ScanType.CONNECT)[0] == (Question("tcp", 81),)


@pytest.mark.parametrize("can_ping, expected", [(True, ECHO), (False, Question("udp", 33434))])
def test_linux_without_privileges_and_without_any_answer(monkeypatch, can_ping, expected):
    assert _question(monkeypatch, raw=False, can_ping=can_ping)[0] == (expected,)


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_elsewhere_echo_goes_with_connect(monkeypatch, platform):
    ports = {80: (OPEN, Reason.CONACCEPT), 81: (CLOSED, Reason.CONREFUSED)}
    fields = {"raw": False, "platform": platform, "scan": ScanType.CONNECT}
    assert _question(monkeypatch, tcp=ports, **fields) == ((ECHO, Question("tcp", 81)), None)
    ping = PingProbe(PingKind.SYN, 443)
    assert _question(monkeypatch, answered=ping, **fields)[0] == (ECHO, Question("tcp", 443))
    assert _question(monkeypatch, udp={54: UDP_CLOSED}, **fields)[0] == (ECHO,)


def test_this_system_can_trace():
    assert tracing_problem() is None
