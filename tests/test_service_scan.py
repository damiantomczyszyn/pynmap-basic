"""
Wykrywanie usług (-sV) na prawdziwych lokalnych serwerach. Każdy zachowuje się
inaczej: przedstawia się sam, milczy, rozłącza, mówi po kawałku, szyfruje.
"""

import asyncio
import contextlib
import errno
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time

import pytest

from pynmap import service_scan as service_scan_module
from pynmap.constants import PortState, Protocol, Reason
from pynmap.engine import HostReport, ScanOptions
from pynmap.ports import PortList
from pynmap.service_probes import ProbeDB
from pynmap.service_scan import MAX_REPLY, ServiceScanner, VersionOptions, service_scan
from pynmap.services import ServiceInfo
from pynmap.targets import Target
from pynmap.timing import TIMING_TEMPLATES

# Czasy skrócone dziesięć razy względem prawdziwej bazy
PROBES = r"""
Exclude T:9100
Probe TCP NULL q||
totalwaitms 300
tcpwrappedms 200
match ssh m|^SSH-([\d.]+)-(\w+)\r\n| p/$2/ i/protokol $1/
softmatch ftp m|^220 .*FTP|
match shop m|^sklep koniec$|
Probe TCP Get q|GET /\r\n|
totalwaitms 300
rarity 1
ports 80
match http m|^HTTP/1 .*serwer=(\w+)|s p/$1/
softmatch http m|^HTTP/1|
Probe TCP Tls q|\x16\x03czesc|
totalwaitms 300
rarity 2
match ssl m|^\x15\x03|
match ssl/tajne m|^TAJNE|
Probe TCP Help q|HELP\r\n|
totalwaitms 300
rarity 5
fallback Get
match ftp m|^220 .*\n214 (\S+)|s v/$1/
Probe TCP Rare q|RZADKO\r\n|
totalwaitms 300
rarity 9
match rare m|^rzadko|
Probe UDP Ask q|?|
totalwaitms 300
rarity 1
match answer m|^odp (\S+)| v/$1/
Probe UDP Again q|??|
totalwaitms 300
rarity 1
match answer m|^dopiero teraz|
"""

FAST = TIMING_TEMPLATES[4]


class Servers:
    """Serwery asyncio w osobnym wątku. Zapamiętują połączenia i to, co usłyszały."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.heard: dict[int, list[bytes]] = {}      # port -> po jednym wpisie na połączenie
        self.busy = self.most_busy = 0

    def tcp(self, talk):
        """talk(powiedz, posłuchaj) to przebieg jednej rozmowy; po nim serwer się rozłącza."""
        async def handle(reader, writer):
            number = len(self.heard[port])
            self.heard[port].append(b"")
            self.busy += 1
            self.most_busy = max(self.busy, self.most_busy)

            async def listen():
                data = await reader.read(1000)
                self.heard[port][number] += data
                return data

            async def say(data):
                writer.write(data)
                await writer.drain()

            try:
                with contextlib.suppress(OSError):
                    await talk(say, listen)
            finally:
                self.busy -= 1
                writer.close()

        async def start():
            return await asyncio.start_server(handle, "127.0.0.1", 0)

        server = asyncio.run_coroutine_threadsafe(start(), self.loop).result(5)
        port = server.sockets[0].getsockname()[1]
        self.heard[port] = []
        return port

    def close(self):
        async def cancel_all():
            for task in asyncio.all_tasks():
                if task is not asyncio.current_task():
                    task.cancel()

        asyncio.run_coroutine_threadsafe(cancel_all(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)


@pytest.fixture
def servers():
    running = Servers()
    yield running
    running.close()


def _report(*ports, protocol=Protocol.TCP, state=PortState.OPEN, hostname=None):
    found = PortList(protocol=protocol, requested=list(ports))
    for port in ports:
        found.set_state(port, state, Reason.SYNACK, reason_ttl=64)
    return HostReport(target=Target(ip="127.0.0.1", hostname=hostname), portlists=[found])


def _identify(report, probes=PROBES, intensity=7, opts=None, **options):
    db = ProbeDB(probes, "test")
    service_scan([report], opts or ScanOptions(timing=FAST),
                 VersionOptions(db, intensity=intensity, **options))
    return [result.service for result in report.results]


async def _until_closed(listen):
    while await listen():
        pass


# ---------------------------------------------------------------------------
# Sonda NULL: usługa mówi pierwsza
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pieces, pause", [
    ([b"SSH-2.0-Test\r\n"], 0), ([b"SSH-2.", b"0-Te", b"st\r\n"], 0.05), ([b"SSH-2.0-Test\r\n"], 0.2),
])
def test_banner(servers, pieces, pause):
    """Także w kawałkach i z opóźnieniem. Do usługi nie wysyłamy wtedy ani bajtu."""
    async def talk(say, listen):
        for piece in pieces:
            await asyncio.sleep(pause)
            await say(piece)
        await _until_closed(listen)

    port = servers.tcp(talk)
    info, = _identify(_report(port))
    assert info == ServiceInfo("ssh", "Test", extrainfo="protokol 2.0")
    assert servers.heard[port] == [b""]


def test_silent_service_gets_the_next_question_on_the_same_connection(servers):
    async def talk(say, listen):
        if await listen() == b"GET /\r\n":
            await say(b"HTTP/1 200 serwer=moj")
        await _until_closed(listen)

    port = servers.tcp(talk)
    assert _identify(_report(port)) == [ServiceInfo("http", "moj")]
    assert servers.heard[port] == [b"GET /\r\n"]


def test_banner_counts_together_with_the_next_answer(servers):
    """Baner nic nie mówi, a odpowiedź na pytanie dopiero po nim ma sens."""
    async def talk(say, listen):
        await say(b"sklep ")
        await listen()
        await say(b"koniec")
        await _until_closed(listen)

    assert _identify(_report(servers.tcp(talk)))[0].name == "shop"


@pytest.mark.parametrize("delay, connections", [(0, 1), (0.25, 4)])
def test_service_that_hangs_up_without_a_word(servers, delay, connections):
    """
    Od razu: ktoś (np. TCP wrappers) nas nie wpuszcza. Po chwili: może czekał na
    pytanie, więc zadajemy je wszystkie, zanim się poddamy.
    """
    async def talk(say, listen):
        await asyncio.sleep(delay)

    port = servers.tcp(talk)
    info, = _identify(_report(port))
    assert info == ServiceInfo("tcpwrapped", confidence=8)
    assert len(servers.heard[port]) == connections


def test_port_that_stopped_accepting(closed_port):
    """Skan portów widział go otwartego, a teraz odmawia. nmap też pisze wtedy tcpwrapped."""
    assert _identify(_report(closed_port)) == [ServiceInfo("tcpwrapped", confidence=8)]


# ---------------------------------------------------------------------------
# Kolejność i dobór pytań
# ---------------------------------------------------------------------------


def _questions(servers, port):
    return [data.strip() for data in servers.heard[port]]


def _hangs_up_after_a_question(answer=b""):
    async def talk(say, listen):
        await listen()
        if answer:
            await say(answer)
    return talk


@pytest.mark.parametrize("intensity, questions", [
    (0, []), (1, [b"GET /"]), (2, [b"GET /", b"\x16\x03czesc"]),
    (7, [b"GET /", b"\x16\x03czesc", b"HELP"]),
    (9, [b"GET /", b"\x16\x03czesc", b"HELP", b"RZADKO"]),
])
def test_intensity_limits_the_questions(servers, intensity, questions):
    port = servers.tcp(_hangs_up_after_a_question())
    info, = _identify(_report(port), intensity=intensity)
    assert _questions(servers, port) == (questions or [b""])
    assert info == ServiceInfo(confidence=3)


def test_questions_for_this_port_come_first_and_ignore_intensity(servers):
    port = servers.tcp(_hangs_up_after_a_question())
    probes = PROBES.replace("rarity 9", f"rarity 9\nports {port}")
    _identify(_report(port), probes, intensity=1)
    assert _questions(servers, port) == [b"RZADKO", b"GET /"]


def test_general_match_narrows_the_questions(servers):
    """Skoro to FTP, pytamy już tylko sondą, która zna wzorce FTP."""
    async def talk(say, listen):
        await say(b"220 jakis FTP\r\n")
        if await listen() == b"HELP\r\n":
            await say(b"214 5.1\r\n")
        await _until_closed(listen)

    port = servers.tcp(talk)
    assert _identify(_report(port)) == [ServiceInfo("ftp", version="5.1")]
    assert _questions(servers, port) == [b"HELP"]


def test_general_match_is_kept_when_nothing_better_comes(servers):
    port = servers.tcp(_hangs_up_after_a_question(b"HTTP/1 200\r\n"))
    info, = _identify(_report(port))
    assert (info.name, info.recognised) == ("http", True)
    assert info.unknown_reply == ("Get", b"HTTP/1 200\r\n")
    probes = PROBES.replace("softmatch http m|^HTTP/1|", "softmatch http m|^HTTP/1 (\\d+)| i/$1/")
    info, = _identify(_report(port), probes)
    assert info == ServiceInfo("http", extrainfo="200")          # coś już wiadomo
    servers.heard[port] = servers.heard[port][:1]
    # po ogólnym dopasowaniu liczą się tylko sondy, które znają http
    assert _questions(servers, port) == [b"GET /"]


def test_all_intensity_asks_even_after_a_general_match(servers):
    async def talk(say, listen):
        await say(b"220 jakis FTP\r\n")
        await listen()

    port = servers.tcp(talk)
    assert _identify(_report(port), intensity=9)[0].name == "ftp"
    assert _questions(servers, port) == [b"GET /", b"\x16\x03czesc", b"HELP", b"RZADKO"]


GENERAL = r"""
Probe TCP NULL q||
totalwaitms 100
softmatch ftp m|^220 (\S+) FTP\r\n$| h/$1/
Probe TCP One q|JEDEN|
totalwaitms 100
rarity 1
softmatch ftp m|\nwiecej (\S+)| v/$1/ o/Linux/
softmatch ftp m|\ntyle samo (\S+)| h/$1/
softmatch smtp m|\ninne (\S+)| p/$1/ v/1/ i/x/
match ftp m|\ndokladnie (\S+)| p/$1/
"""


@pytest.mark.parametrize("answer, expected", [
    (b"nic", ServiceInfo("ftp", hostname="dom")),
    (b"wiecej 7.5", ServiceInfo("ftp", version="7.5", ostype="Linux")),
    (b"tyle samo biuro", ServiceInfo("ftp", hostname="dom")),
    (b"inne x", ServiceInfo("ftp", hostname="dom")),           # raz FTP, zawsze FTP
    (b"dokladnie proftpd", ServiceInfo("ftp", "proftpd", hostname="dom")),
])
def test_general_matches_add_up(servers, answer, expected):
    async def talk(say, listen):
        await say(b"220 dom FTP\r\n")
        await listen()
        await say(answer)

    assert _identify(_report(servers.tcp(talk)), GENERAL) == [expected]


def test_every_question_gets_a_fresh_connection(servers):
    """Usługa, którą zmyliło jedno pytanie, na następne patrzy od nowa."""
    async def talk(say, listen):
        await _until_closed(listen)

    port = servers.tcp(talk)
    assert _identify(_report(port)) == [ServiceInfo(confidence=3)]
    assert _questions(servers, port) == [b"GET /", b"\x16\x03czesc", b"HELP"]


def test_patterns_of_another_question(servers):
    """Usługa zrozumiała dopiero HELP, a odpowiedziała jak na GET (`fallback`)."""
    async def talk(say, listen):
        if await listen() == b"HELP\r\n":
            await say(b"HTTP/1 400 serwer=dziwny")

    assert _identify(_report(servers.tcp(talk))) == [ServiceInfo("http", "dziwny")]


def test_unknown_answer_is_kept_for_the_report(servers):
    port = servers.tcp(_hangs_up_after_a_question(b"moje urzadzenie 1.0"))
    info, = _identify(_report(port))
    assert info == ServiceInfo(confidence=3, unknown_reply=("Get", b"moje urzadzenie 1.0"))
    assert not info.recognised


def test_endless_answer_is_cut(servers):
    """chargen nadaje bez końca, a my mamy jeszcze inne pytania."""
    async def talk(say, listen):
        while True:
            await say(b"!" * 1000)

    started = time.perf_counter()
    info, = _identify(_report(servers.tcp(talk)))
    assert time.perf_counter() - started < 1
    assert MAX_REPLY <= len(info.unknown_reply[1]) < 3 * MAX_REPLY


def test_host_that_disappeared(servers, monkeypatch):
    """Zerwana trasa to nie odmowa rozmowy, a następne pytania i tak nie dojdą."""
    async def unreachable(_link):
        raise OSError(errno.EHOSTUNREACH, "No route to host")

    async def talk(say, listen):
        await _until_closed(listen)

    monkeypatch.setattr(service_scan_module._TcpLink, "receive", unreachable)
    lines = []
    assert _identify(_report(servers.tcp(talk)), trace=lines.append) == [ServiceInfo(confidence=3)]
    assert [line.split(": ", 1)[1] for line in lines] == [
        "wysyłam NULL", "przerywam: No route to host"]


def test_connection_that_never_opens(monkeypatch):
    async def never(*_args):
        await asyncio.sleep(60)

    monkeypatch.setattr(service_scan_module._TcpLink, "open", never)
    monkeypatch.setattr(service_scan_module, "CONNECT_TIMEOUT_S", 0.05)
    started = time.perf_counter()
    _identify(_report(9))
    assert time.perf_counter() - started < 5


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------


@pytest.fixture
def tls_server():
    """
    Serwer HTTP wewnątrz TLS: (port, nazwy, o które prosili klienci).

    Szyfry anonimowe działają bez certyfikatu, więc test nie potrzebuje klucza.
    """
    names = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("AECDH-AES256-SHA:@SECLEVEL=0")
    context.sni_callback = lambda _sock, name, _context: names.append(name)
    listener = socket.create_server(("127.0.0.1", 0))

    def talk(client):
        with client:
            client.settimeout(2)
            if client.recv(3, socket.MSG_PEEK) != b"\x16\x03\x01":       # to nie ClientHello
                client.recv(1000)
                client.sendall(b"\x15\x03\x01\x00\x02\x02\x46")
                return
            with context.wrap_socket(client, server_side=True) as tunnel:
                if tunnel.recv(1000):
                    tunnel.sendall(b"HTTP/1 200 serwer=ukryty")

    def serve():
        while True:
            try:
                client, _address = listener.accept()
            except OSError:
                return
            with contextlib.suppress(OSError):
                talk(client)

    threading.Thread(target=serve, daemon=True).start()
    yield listener.getsockname()[1], names
    listener.close()


def test_service_inside_tls(tls_server):
    """Serwer TLS na zwykłe pytanie odpowiada alertem, czyli zdradza, że szyfruje."""
    port, names = tls_server
    info, = _identify(_report(port, hostname="kamera.lan"))
    assert info == ServiceInfo("http", "ukryty", tls=True)
    assert set(names) == {"kamera.lan"}
    names.clear()
    _identify(_report(port))                    # adres IP to nie nazwa, o którą można prosić
    assert set(names) == {None}


def test_tls_that_refuses_to_talk(servers):
    """Tego, co usługa powiedziała otwartym tekstem, już nie pokazujemy."""
    async def talk(say, listen):
        encrypted = (await listen()).startswith(b"\x16\x03")
        await say(b"\x15\x03\x01\x00\x02\x02\x28" if encrypted else b"co?")

    info, = _identify(_report(servers.tcp(talk)))
    assert info == ServiceInfo(tls=True, confidence=3)


def test_name_that_tls_does_not_accept(tls_server):
    """Człon nazwy ma najwyżej 63 znaki. Taki host nie może przerwać całego skanu."""
    port, names = tls_server
    info, = _identify(_report(port, hostname="x" * 64 + ".lan"))
    assert info == ServiceInfo(tls=True, confidence=3)
    assert names == []


def test_service_recognised_as_encrypted_without_a_handshake(servers):
    async def talk(say, listen):
        if (await listen()).startswith(b"\x16\x03"):
            await say(b"TAJNE")

    assert _identify(_report(servers.tcp(talk))) == [ServiceInfo("tajne", tls=True)]


# ---------------------------------------------------------------------------
# UDP i open|filtered
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reply, version", [
    (lambda data: b"odp 7", "7"),
    (lambda data: b"dopiero teraz" if data == b"??" else b"", None),
])
def test_udp_service(udp_server, reply, version):
    server = udp_server(reply)
    info, = _identify(_report(server.port, protocol=Protocol.UDP))
    assert info == ServiceInfo("answer", version=version)


def test_answer_turns_open_filtered_into_open(udp_server, servers):
    async def talk(say, listen):
        await say(b"SSH-2.0-Test\r\n")

    found = []
    opts = ScanOptions(timing=FAST, on_open=lambda ip, port, proto: found.append((port, proto)))
    maybe = PortState.OPEN_FILTERED
    answering, silent = udp_server(lambda _data: b"odp 1").port, udp_server(None).port
    udp = _report(answering, silent, protocol=Protocol.UDP, state=maybe)
    tcp = _report(servers.tcp(talk), state=maybe)
    udp.portlists += tcp.portlists
    _identify(udp, opts=opts)
    states = {r.port: (r.state, r.reason, r.reason_ttl) for r in udp.results}
    ssh, = tcp.results
    assert states == {
        answering: (PortState.OPEN, Reason.UDPRESPONSE, None),
        silent: (maybe, Reason.SYNACK, 64),
        ssh.port: (PortState.OPEN, Reason.TCPRESPONSE, None),
    }
    assert sorted(found) == sorted([(answering, Protocol.UDP), (ssh.port, Protocol.TCP)])


def test_accepted_connection_is_enough_to_call_the_port_open(servers):
    """Po -sF port jest open|filtered. Przyjął połączenie, więc jest otwarty, choć milczy."""
    async def talk(say, listen):
        await _until_closed(listen)

    report = _report(servers.tcp(talk), state=PortState.OPEN_FILTERED)
    assert _identify(report) == [ServiceInfo(confidence=3)]
    assert (report.results[0].state, report.results[0].reason) == (
        PortState.OPEN, Reason.TCPRESPONSE)


def test_open_ports_are_asked_before_uncertain_ones(udp_server):
    silent, answering = udp_server(None).port, udp_server(lambda _data: b"odp 1").port
    report = _report(silent, answering, protocol=Protocol.UDP)
    report.portlists[0].results[silent].state = PortState.OPEN_FILTERED
    lines = []
    _identify(report, opts=ScanOptions(timing=FAST, max_parallelism=1), trace=lines.append)
    order = list(dict.fromkeys(line.split()[1] for line in lines))
    assert order == [f"{answering}/udp:", f"{silent}/udp:"]


def test_encryption_over_udp_is_only_a_name(udp_server):
    """DTLS umiemy nazwać, ale nie umiemy przez nie rozmawiać."""
    probes = PROBES.replace("match answer m|^dopiero", "match ssl m|^dtls|\nmatch answer m|^dopiero")
    server = udp_server(lambda data: b"dtls" if data == b"??" else b"")
    info, = _identify(_report(server.port, protocol=Protocol.UDP), probes)
    assert info == ServiceInfo("ssl")


def test_refused_udp_question_is_not_tcpwrapped(closed_udp_port):
    info, = _identify(_report(closed_udp_port, protocol=Protocol.UDP))
    assert info == ServiceInfo(confidence=3)


# ---------------------------------------------------------------------------
# Wiele portów naraz, limity, opcje
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("options, most", [({}, 30), ({"max_parallelism": 3}, 3)])
def test_many_ports_at_once(servers, options, most):
    async def talk(say, listen):
        await asyncio.sleep(0.1)
        await say(b"SSH-2.0-Test\r\n")
        await _until_closed(listen)

    ports = [servers.tcp(talk) for _ in range(40)]
    started = time.perf_counter()
    found = _identify(_report(*ports), opts=ScanOptions(timing=FAST, **options))
    assert {info.name for info in found} == {"ssh"}
    assert servers.most_busy <= most
    if not options:
        assert servers.most_busy > 20 and time.perf_counter() - started < 2


@pytest.mark.parametrize("level, options, expected", [
    (2, {}, 1), (3, {}, 20), (4, {}, 30), (5, {}, 40),
    (3, {"max_parallelism": 5}, 5), (3, {"min_parallelism": 50}, 50),
])
def test_parallelism(level, options, expected):
    opts = ScanOptions(timing=TIMING_TEMPLATES[level], **options)
    assert ServiceScanner(opts, VersionOptions(ProbeDB(PROBES, "test"))).parallelism == expected


def test_host_timeout_covers_version_detection(servers):
    async def talk(say, listen):
        await _until_closed(listen)

    ports = [servers.tcp(talk) for _ in range(3)]
    report = _report(*ports)
    report.elapsed_s = 9.8                    # tyle trwał już skan portów
    started = time.perf_counter()
    found = _identify(report, opts=ScanOptions(timing=FAST, host_timeout_s=10))
    assert time.perf_counter() - started < 1
    assert found == [None] * 3
    assert report.notes == ["--host-timeout przerwał rozpoznawanie usług"]


def test_printers_are_left_alone():
    """Drukarka na porcie 9100 wydrukowałaby każdą sondę na osobnej kartce."""
    info, = _identify(_report(9100))
    assert info == ServiceInfo(product="Excluded from version scan", confidence=3)
    info, = _identify(_report(9100), all_ports=True)
    assert info.product is None


def test_only_open_ports_are_asked(servers):
    port = servers.tcp(_hangs_up_after_a_question())
    for state in (PortState.CLOSED, PortState.FILTERED, PortState.UNFILTERED):
        assert _identify(_report(port, state=state)) == [None]
    assert servers.heard[port] == []


def test_trace_shows_every_question(servers):
    lines = []
    port = servers.tcp(_hangs_up_after_a_question(b"HTTP/1 serwer=x"))
    _identify(_report(port), trace=lines.append)
    assert lines == [
        f"127.0.0.1 {port}/tcp: wysyłam NULL",
        f"127.0.0.1 {port}/tcp: wysyłam Get",
        f"127.0.0.1 {port}/tcp: Get: 15 B, wiersz 13 -> http x",
    ]


def test_source_address(servers):
    """-S dotyczy też rozmowy z usługą, a nie tylko skanu portów."""
    seen = []

    class Recorder(asyncio.Protocol):
        def connection_made(self, transport):
            seen.append(transport.get_extra_info("peername")[0])
            transport.write(b"SSH-2.0-Test\r\n")

    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.2", 0))
        except OSError:
            pytest.skip("ten system ma tylko 127.0.0.1")

    async def start():
        return await servers.loop.create_server(Recorder, "127.0.0.1", 0)

    server = asyncio.run_coroutine_threadsafe(start(), servers.loop).result(5)
    port = server.sockets[0].getsockname()[1]
    opts = ScanOptions(timing=FAST, source_ip="127.0.0.2")
    info, = _identify(_report(port), opts=opts)
    assert info.name == "ssh" and seen == ["127.0.0.2"]

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(5)
        _identify(_report(udp.getsockname()[1], protocol=Protocol.UDP), opts=opts)
        assert udp.recvfrom(100)[1][0] == "127.0.0.2"


# ---------------------------------------------------------------------------
# To, co wiadomo już ze skanu UDP
# ---------------------------------------------------------------------------


def _udp_report(port, reply=None, state=PortState.OPEN):
    report = _report(port, protocol=Protocol.UDP, state=state)
    report.results[0].reply = reply
    return report


def test_reply_from_the_udp_scan_is_enough(udp_server):
    server = udp_server()
    probes = PROBES.replace("Probe UDP Ask q|?|", f"Probe UDP Ask q|?|\nports {server.port}")
    lines = []
    info, = _identify(_udp_report(server.port, b"odp 5"), probes, trace=lines.append)
    assert info == ServiceInfo("answer", version="5")
    assert server.received == []
    assert lines == [f"127.0.0.1 {server.port}/udp: odpowiedź ze skanu: 5 B, wiersz 33 -> answer 5"]


def test_unclear_reply_from_the_udp_scan_leads_to_questions(udp_server):
    server = udp_server(lambda _data: b"odp 6")
    probes = PROBES.replace("Probe UDP Ask q|?|", f"Probe UDP Ask q|?|\nports {server.port}")
    info, = _identify(_udp_report(server.port, b"cos innego"), probes)
    assert info == ServiceInfo("answer", version="6")
    silent = udp_server(None)
    info, = _identify(_udp_report(silent.port, b"cos innego"))
    assert info == ServiceInfo(confidence=3, unknown_reply=("skan UDP", b"cos innego"))


def test_general_reply_from_the_udp_scan(udp_server):
    server = udp_server(None)
    probes = PROBES.replace(
        "Probe UDP Ask q|?|", f"Probe UDP Ask q|?|\nports {server.port}\nsoftmatch answer m|^chyba|")
    assert _identify(_udp_report(server.port, b"chyba"), probes) == [ServiceInfo("answer")]


def test_reply_from_the_udp_scan_is_read_only_with_patterns_of_this_port(udp_server):
    """Pytanie zadane przez -sU zależało od portu. Obce wzorce mogłyby pasować przypadkiem."""
    server = udp_server(None)
    probes = PROBES.replace("Probe UDP Ask q|?|", f"Probe UDP Ask q|?|\nports {server.port}")
    info, = _identify(_udp_report(server.port, b"dopiero teraz"), probes)
    assert info == ServiceInfo(confidence=3, unknown_reply=("skan UDP", b"dopiero teraz"))


def test_patterns_of_the_question_that_was_asked_go_first(udp_server, monkeypatch):
    """
    Baza nmapa pyta SNMP innymi słowami niż nasz skan. Jej ogólny wzorzec też pasuje
    do naszej odpowiedzi, ale dowiedziałby się z niej mniej.
    """
    monkeypatch.setattr(service_scan_module, "payloads_for", lambda _port: (b"??",))
    server = udp_server(None)
    probes = PROBES.replace("rarity 1", f"rarity 1\nports {server.port}").replace(
        "match answer m|^odp (\\S+)| v/$1/", "match answer m|^dopiero|")
    probes = probes.replace("^dopiero teraz|", "^dopiero (\\S+)| v/$1/")
    assert _identify(_udp_report(server.port, b"dopiero teraz"), probes) == [
        ServiceInfo("answer", version="teraz")]


def test_silent_port_is_not_asked_the_same_question_again(udp_server, monkeypatch):
    """-sU zadało je dwa razy. Przy stu milczących portach to różnica minut."""
    monkeypatch.setattr(service_scan_module, "payloads_for", lambda _port: (b"?",))
    server = udp_server(None)
    _identify(_udp_report(server.port, state=PortState.OPEN_FILTERED))
    assert [data for data, _port in server.received] == [b"??"]
    server.received.clear()
    _identify(_udp_report(server.port))                  # otwarty, więc warto spróbować
    assert [data for data, _port in server.received] == [b"?", b"??"]


def test_progress_is_the_share_of_finished_ports(servers):
    async def quick(say, listen):
        await say(b"SSH-2.0-Test\r\n")

    async def slow(say, listen):
        await asyncio.sleep(1)

    seen = []
    ports = [servers.tcp(quick) for _ in range(3)] + [servers.tcp(slow)]
    _identify(_report(*ports), opts=ScanOptions(
        timing=FAST, on_progress=lambda completion: seen.append(completion())))
    assert len(seen) >= 3 and seen[0] == 0.75
    assert set(seen) <= {0.75, 1} and sorted(seen) == seen      # 1: tuż przed samym końcem


@pytest.mark.skipif(sys.platform == "win32", reason="na Windowsie nie da się wysłać Ctrl+C procesowi")
def test_interrupted_conversation_ends_quietly(servers):
    """Ctrl+C w trakcie -sV: porty są w raporcie, a na ekranie nie ma śladu stosu."""
    async def silent(say, listen):
        await _until_closed(listen)

    port = servers.tcp(silent)
    program = subprocess.Popen(
        [sys.executable, "-X", "dev", "-m", "pynmap", "-sT", "-sV", "-Pn", "-n",
         "-p", str(port), "127.0.0.1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 20
    while len(servers.heard[port]) < 2 and time.monotonic() < deadline:     # skan, potem -sV
        time.sleep(0.05)
    program.send_signal(signal.SIGINT)
    out, err = program.communicate(timeout=20)
    assert program.returncode == 130
    assert f"{port}/tcp open" in out
    assert "Traceback" not in err and "never retrieved" not in err
