"""
Testy obsługi Npcapa na sztucznej bibliotece wpcap.dll, więc przechodzą wszędzie.

Czy zgadza się to z prawdziwym sterownikiem, sprawdzają w CI na Windowsie
ci/platform_probe.py (pętla lokalna) i ci/ethernet_lab.py (sieć ethernetowa).
"""

import ctypes
import errno
import socket
import sys
from types import SimpleNamespace

import pytest

from pynmap import npcap, wire
from pynmap.constants import PortState, Reason, ScanType, TcpFlags
from pynmap.discovery import discover
from pynmap.engine import ScanOptions
from pynmap.scan_raw import raw_scan
from pynmap.targets import Target
from pynmap.tcpip import build_tcp_probe, parse_ip_header, parse_tcp_header
from pynmap.winsock import BestRoute, NetworkCard

ME, ROUTER = "192.168.1.5", "192.168.1.1"
PEER, REMOTE, VPN = "192.168.1.20", "203.0.113.9", "10.8.0.1"
MY_MAC, PEER_MAC, ROUTER_MAC = b"\x02\0\0\0\0\x05", b"\x02\0\0\0\0\x20", b"\x02\0\0\0\0\x01"
ETHERNET = NetworkCard("Intel(R) Wi-Fi 6", "{AAAA}", 71, MY_MAC)
TUNNEL = NetworkCard("WireGuard Tunnel", "{BBBB}", 53, b"")
CARDS = {7: ETHERNET, 8: TUNNEL}
MACS = {ROUTER: ROUTER_MAC, PEER: PEER_MAC}


class Library:
    """
    wpcap.dll, która pamięta otwarte karty i wysłane ramki.

    `answer(karta, ramka)` podaje ramki, które przyjdą w odpowiedzi. Na pytania ARP
    odpowiadają sąsiedzi z MACS, a w `asked` zostają adresy, o które padły.
    """

    def __init__(self):
        self.version = "1.90"
        self.cards = ["NPF_{AAAA}", "NPF_{BBBB}", "NPF_Loopback"]
        self.links = {"NPF_Loopback": 0}         # DLT_NULL; reszta to Ethernet
        self.failing = {}                        # funkcja -> co zwraca zamiast 0
        self.opened = []
        self.sent, self.asked, self.waited = [], [], []
        self.answer = lambda _card, _frame: []

    def __getattr__(self, name):                 # pcap_set_snaplen() i podobne
        if not name.startswith("pcap_"):
            raise AttributeError(name)
        return lambda *_args: self.failing.get(name, 0)

    def pcap_lib_version(self):
        return f"Npcap version {self.version}, based on libpcap version 1.85.0".encode()

    def pcap_findalldevs(self, first, error):
        if self.cards:
            first._obj.value = 1
        error.value = self.failing.get("pcap_findalldevs", b"")
        return -1 if error.value else 0

    def pcap_create(self, device, error):
        name = device.decode().removeprefix("\\Device\\")
        if name not in self.cards:
            error.value = b"No such device exists"
            return None
        self.opened.append(SimpleNamespace(name=name, capture=None, closed=False, incoming=[]))
        return len(self.opened)

    def pcap_datalink(self, handle):
        return self.links.get(self.opened[handle - 1].name, 1)

    def pcap_compile(self, handle, _program, capture, _optimize, _netmask):
        self.opened[handle - 1].capture = capture.decode()
        return self.failing.get("pcap_compile", 0)

    def pcap_getevent(self, handle):
        return 1000 + handle

    def pcap_geterr(self, _handle):
        return b"A device attached to the system is not functioning"

    def pcap_sendpacket(self, handle, frame, length):
        assert len(frame) == length
        card, failed = self.opened[handle - 1], self.failing.get("pcap_sendpacket", 0)
        if frame[12:14] == b"\x08\x06":
            assert frame[:14] == b"\xff" * 6 + MY_MAC + b"\x08\x06"
            assert frame[22:32] == MY_MAC + socket.inet_aton(ME)
            wanted = socket.inet_ntoa(frame[38:42])
            self.asked.append((card.name, wanted))
            if wanted in MACS and not failed:
                card.incoming.append(MY_MAC + MACS[wanted] + frame[12:20] + b"\0\x02"
                                     + MACS[wanted] + frame[38:42] + frame[22:32] + bytes(18))
        else:
            self.sent.append((card.name, frame))
            card.incoming += self.answer(card.name, frame)
        return failed

    def pcap_next_ex(self, handle, header, data):
        incoming = self.opened[handle - 1].incoming
        if not incoming:
            return self.failing.get("pcap_next_ex", 0)
        self._frame = ctypes.create_string_buffer(incoming.pop(0))      # pamięć należy do pcap
        self._header = npcap._FrameHeader(0, 0, len(self._frame) - 1, len(self._frame) - 1)
        header._obj.contents = self._header
        data._obj.value = ctypes.addressof(self._frame)
        return 1

    def pcap_close(self, handle):
        assert not self.opened[handle - 1].closed, "zamknięta drugi raz"
        self.opened[handle - 1].closed = True


CACHED = (npcap._library, npcap.npcap_problem, npcap.loopback_card, npcap._opening_problem)


@pytest.fixture
def library(monkeypatch):
    """Windows w sieci 192.168.1.0/24 z VPN-em do 10.8.0.0/24 i zainstalowanym Npcapem."""
    def best_route(ip):
        if ip.startswith("198.51.100."):
            return None
        if ip.startswith("10.8.0."):
            return BestRoute(True, ip, 8)
        direct = ip.startswith("192.168.1.")
        return BestRoute(direct, ip if direct else ROUTER, 7)

    fake = Library()
    for function in CACHED:
        function.cache_clear()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(npcap, "_library", lambda: fake)
    monkeypatch.setattr(npcap, "_wait", lambda cards, timeout_s: fake.waited.append(timeout_s))
    monkeypatch.setitem(sys.modules, "winreg", registry(None))
    monkeypatch.setattr(npcap, "_ARP_PATIENCE_S", (0, 0, 0))
    for module in (npcap, wire):
        monkeypatch.setattr(module, "best_route", best_route)
        monkeypatch.setattr(module, "network_card", CARDS.get)
    for module in ("npcap", "scan_raw", "discovery"):
        monkeypatch.setattr(f"pynmap.{module}.get_source_address",
                            lambda ip: ip if ip in (ME, "127.0.0.1") else ME)
    yield fake
    monkeypatch.undo()
    for function in CACHED:
        function.cache_clear()
    assert all(card.closed for card in fake.opened), "karta została otwarta"


def registry(loopback):
    """winreg, w którym Npcap zapisał nazwę swojej karty loopback (albo nic)."""
    class Key:
        __enter__ = __exit__ = lambda *_args: None

    def query(_key, name):
        assert name == "LoopbackAdapter"
        if loopback is None:
            raise FileNotFoundError(2, "Nie można odnaleźć określonego pliku")
        return loopback, 1

    return SimpleNamespace(HKEY_LOCAL_MACHINE=0, OpenKey=lambda *_args: Key(), QueryValueEx=query)


@pytest.fixture
def make_wire(library):
    """Otwiera kabel do podanych celów, a po teście go zamyka."""
    opened = []

    def make(*targets):
        opened.append(wire.open_wire([t if isinstance(t, Target) else Target(t) for t in targets],
                                     (socket.IPPROTO_TCP,), (40000, 40031), (3, 11)))
        return opened[-1]

    yield make
    for cable in opened:
        cable.close()


# ---------------------------------------------------------------------------
# Czy jest Npcap
# ---------------------------------------------------------------------------


def test_missing_npcap_is_named_with_its_address(library, monkeypatch):
    monkeypatch.setattr(npcap, "_library", lambda: None)
    problem = wire.raw_problem()
    assert "https://npcap.com" in problem and "-sT" in problem and "administratorowi" in problem
    assert not wire.raw_scan_available()


def test_dll_without_the_needed_functions_does_not_count(monkeypatch):
    """Stary WinPcap ma plik o tej samej nazwie, ale nie ma np. pcap_set_immediate_mode()."""
    loaded = []

    def load(path):
        loaded.append(path)
        if "Npcap" in path:
            raise FileNotFoundError(path)
        return SimpleNamespace(pcap_lib_version=lambda: b"WinPcap version 4.1.3")

    npcap._library.cache_clear()
    monkeypatch.setattr(npcap.ctypes, "CDLL", load)
    assert npcap._library() is None and len(loaded) == 2
    npcap._library.cache_clear()


@pytest.mark.parametrize("error", [b"", b"Access denied"])
def test_npcap_that_shows_no_cards_does_not_work(library, error):
    """Tak wygląda zatrzymana usługa i tryb, w którym Npcapa może użyć tylko administrator."""
    library.cards = []
    library.failing["pcap_findalldevs"] = error
    problem = wire.raw_problem()
    assert "sc query npcap" in problem and "-sT" in problem
    assert error.decode() in problem


@pytest.mark.parametrize("version", ["1.81", "1.84", "1.85", "1.86"])
def test_driver_that_can_crash_windows_is_left_alone(library, version):
    library.version = version
    problem = wire.raw_problem()
    assert f"Npcap {version}" in problem and "niebieski ekran" in problem
    assert "https://npcap.com" in problem and "-sT" in problem
    assert not wire.raw_scan_available()
    assert wire.open_icmp_ear([Target(PEER)]) is None and library.opened == []


@pytest.mark.parametrize("version", ["0.85", "0.96", "0.9983", "1.00", "1.80", "1.87", "1.90", "2.00"])
def test_other_drivers_are_used(library, version):
    library.version = version
    assert wire.raw_problem() is None


def test_npcap_with_cards_means_raw_scans(library):
    assert wire.raw_problem() is None and wire.raw_scan_available()


# ---------------------------------------------------------------------------
# Karta
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("function, result", [
    ("pcap_activate", -8), ("pcap_compile", -1), ("pcap_setfilter", -1), ("pcap_setnonblock", -1),
])
def test_card_that_cannot_be_opened_is_closed(library, function, result):
    library.failing[function] = result
    with pytest.raises(OSError, match="not functioning"):
        npcap.Card("NPF_{AAAA}", "ip")
    assert [card.closed for card in library.opened] == [True]


def test_warning_from_activate_is_not_an_error(library):
    """Liczby dodatnie to ostrzeżenia, np. że karta nie umie trybu promiscuous."""
    library.failing["pcap_activate"] = 1
    npcap.Card("NPF_{AAAA}", "ip").close()


def test_unknown_card_is_reported_by_name(library):
    with pytest.raises(OSError, match="No such device"):
        npcap.Card("NPF_{CCCC}", "ip")


def test_reading_does_not_wait_when_something_is_there(library):
    card = npcap.Card("NPF_{AAAA}", "ip")
    library.opened[0].incoming = [b"pierwsza", b"druga"]
    assert [frame for _card, frame in npcap._receive([card], 5.0)] == [b"pierwsza", b"druga"]
    assert library.waited == []
    assert list(npcap._receive([card], 0.25)) == [] and library.waited == [0.25]
    assert list(npcap._receive([card], 0.0)) == [] and library.waited == [0.25]
    card.close()


def test_frames_that_came_while_waiting_are_returned(library, monkeypatch):
    first, second = (npcap.Card(name, "ip") for name in ("NPF_{AAAA}", "NPF_Loopback"))
    monkeypatch.setattr(npcap, "_wait",
                        lambda cards, _timeout: library.opened[1].incoming.append(b"nowa"))
    assert list(npcap._receive([first, second], 1.0)) == [(second, b"nowa")]
    first.close()
    second.close()


def test_card_that_disappeared_is_not_waited_for(library):
    """Wyjęta karta USB: czekanie na jej zdarzenie wracałoby od razu, w kółko."""
    card = npcap.Card("NPF_{AAAA}", "ip")
    assert card.arrived == 1001
    library.failing["pcap_next_ex"] = -1
    assert list(card.read()) == [] and card.arrived is None
    card.close()


# ---------------------------------------------------------------------------
# Kabel: którą kartą i pod jaki adres MAC
# ---------------------------------------------------------------------------


def test_neighbour_gets_the_frame_directly(library, make_wire):
    """Adres MAC znamy z wykrywania hostów, więc nie pytamy o niego drugi raz."""
    make_wire(Target(PEER, mac=PEER_MAC.hex(":").upper())).send(b"pakiet", PEER)
    assert library.sent == [("NPF_{AAAA}", PEER_MAC + MY_MAC + b"\x08\x00pakiet")]
    assert library.asked == []


def test_remote_target_goes_through_the_router(library, make_wire):
    cable = make_wire(REMOTE, "203.0.113.10", PEER)
    cable.send(b"pakiet", REMOTE)
    assert library.sent == [("NPF_{AAAA}", ROUTER_MAC + MY_MAC + b"\x08\x00pakiet")]
    assert sorted(ip for _card, ip in library.asked) == sorted([ROUTER, PEER])  # router raz
    assert len([card for card in library.opened if not card.closed]) == 1


def test_each_card_asks_only_its_own_neighbours(library, make_wire, monkeypatch):
    other = NetworkCard("Realtek USB", "{BBBB}", 6, MY_MAC)
    monkeypatch.setattr(npcap, "network_card", {7: ETHERNET, 8: other}.get)
    monkeypatch.setitem(MACS, VPN, PEER_MAC)
    cable = make_wire(PEER, VPN)
    assert library.asked == [("NPF_{AAAA}", PEER), ("NPF_{BBBB}", VPN)]
    for ip in (PEER, VPN):
        cable.send(b"pakiet", ip)
    assert [card for card, _frame in library.sent] == ["NPF_{AAAA}", "NPF_{BBBB}"]


def test_nobody_waits_once_everybody_answered(library, make_wire, monkeypatch):
    monkeypatch.setattr(npcap, "_ARP_PATIENCE_S", (60, 60, 60))
    monkeypatch.setattr(npcap, "_wait", lambda *_args: pytest.fail("czeka bez powodu"))
    make_wire(PEER, REMOTE)
    assert len(library.asked) == 2


def test_only_the_silent_ones_are_asked_again(library, make_wire):
    make_wire(PEER, "192.168.1.77")
    asked = [ip for _card, ip in library.asked]
    assert (asked.count(PEER), asked.count("192.168.1.77")) == (1, 3)


def test_answer_from_somebody_else_does_not_count(library, make_wire, monkeypatch):
    """Na karcie słychać też odpowiedzi na pytania, które zadaje system."""
    monkeypatch.delitem(MACS, PEER)

    def somebody_else_answers(cards, timeout_s):
        if len(library.asked) == 1:
            reply = b"\x08\x06\0\x01\x08\0\x06\x04\0\x02" + ROUTER_MAC + socket.inet_aton(ROUTER)
            library.opened[-1].incoming.append(MY_MAC + ROUTER_MAC + reply + bytes(28))
            monkeypatch.setitem(MACS, PEER, PEER_MAC)        # odpowie na drugie pytanie

    monkeypatch.setattr(npcap, "_ARP_PATIENCE_S", (0.001, 0.001, 0.001))
    monkeypatch.setattr(npcap, "_wait", somebody_else_answers)
    make_wire(PEER).send(b"pakiet", PEER)
    assert len(library.asked) == 2 and library.sent[0][1].startswith(PEER_MAC)


def test_card_that_disappears_while_we_ask(library, make_wire):
    library.failing["pcap_sendpacket"] = -1
    with pytest.raises(OSError) as failure:
        make_wire(PEER, REMOTE).send(b"pakiet", REMOTE)
    assert failure.value.errno == errno.EHOSTUNREACH


def test_lost_arp_question_is_repeated(library, make_wire, monkeypatch):
    """Na Wi-Fi pytania do wszystkich giną, bo nikt ich nie potwierdza."""
    monkeypatch.delitem(MACS, PEER)

    def second_time_lucky(cards, timeout_s):
        library.waited.append(timeout_s)
        if len(library.asked) == 2:
            monkeypatch.setitem(MACS, PEER, PEER_MAC)

    monkeypatch.setattr(npcap, "_ARP_PATIENCE_S", (0.001, 0.001, 0.001))
    monkeypatch.setattr(npcap, "_wait", second_time_lucky)
    make_wire(PEER).send(b"pakiet", PEER)
    assert library.asked == [("NPF_{AAAA}", PEER)] * 3
    assert library.sent == [("NPF_{AAAA}", PEER_MAC + MY_MAC + b"\x08\x00pakiet")]
    assert library.waited and all(0 <= waited <= 0.001 for waited in library.waited)


@pytest.mark.parametrize("link, start", [(0, b"\x02\0\0\0"), (1, bytes(12) + b"\x08\x00")])
def test_own_address_goes_through_the_loopback_card(library, make_wire, link, start):
    """Nowe wersje Npcapa mają tam 4 bajty z rodziną adresów, stare udawały Ethernet."""
    library.links["NPF_Loopback"] = link
    cable = make_wire("127.0.0.1", ME, "127.0.0.2")
    for ip in ("127.0.0.1", ME, "127.0.0.2"):
        cable.send(b"pakiet", ip)
    if sys.byteorder == "little":
        assert library.sent == [("NPF_Loopback", start + b"pakiet")] * 3


def test_neighbour_that_does_not_exist_is_unreachable(library, make_wire):
    with pytest.raises(OSError) as failure:
        make_wire("192.168.1.77").send(b"pakiet", "192.168.1.77")
    assert failure.value.errno == errno.EHOSTUNREACH
    assert library.asked == [("NPF_{AAAA}", "192.168.1.77")] * 3 and library.sent == []


def test_capture_filter_lets_in_only_answers(library, make_wire):
    make_wire(PEER)
    assert [card.capture for card in library.opened if not card.closed] == [
        "ip and (tcp dst portrange 40000-40031 or icmp[0] = 3 or icmp[0] = 11)"]


def test_padding_of_short_frames_is_cut_off(library, make_wire):
    """Karta dopełnia ramki do 60 bajtów, a pakiet z RST ma ich 54."""
    segment = build_tcp_probe(PEER, ME, 80, 40000, 1, TcpFlags.RST)
    library.answer = lambda _card, _frame: [MY_MAC + PEER_MAC + b"\x08\x00" + segment + bytes(6)]
    cable = make_wire(PEER)
    cable.send(b"", PEER)
    assert list(cable.receive(0)) == [segment]


def test_failed_send_is_an_ordinary_oserror(library, make_wire):
    cable = make_wire(PEER)
    library.failing["pcap_sendpacket"] = -1
    with pytest.raises(OSError, match="not functioning") as failure:
        cable.send(b"pakiet", PEER)
    assert failure.value.errno == errno.ENETDOWN


# ---------------------------------------------------------------------------
# Dokąd surowy pakiet nie dojdzie
# ---------------------------------------------------------------------------


def test_only_reachable_targets_get_raw_packets(library):
    def problem(ip):
        return wire.path_problem(Target(ip, family=socket.AF_INET6 if ":" in ip else socket.AF_INET))

    assert problem(PEER) is problem(REMOTE) is problem(ME) is problem("127.0.0.1") is None
    assert problem("198.51.100.1") is None       # brak trasy zgłasza sam skaner
    assert "„WireGuard Tunnel”" in problem(VPN)
    assert problem("2001:db8::1") == "nie obsługuje IPv6"


def test_old_npcap_without_loopback_cannot_scan_itself(library):
    library.cards.remove("NPF_Loopback")
    assert "loopback" in wire.path_problem(Target("127.0.0.1"))
    assert wire.path_problem(Target(PEER)) is None


def test_card_npcap_was_detached_from(library):
    """W ustawieniach karty można odznaczyć „Npcap Packet Driver”."""
    library.cards.remove("NPF_{AAAA}")
    assert "„Intel(R) Wi-Fi 6” (No such device exists)" in wire.path_problem(Target(REMOTE))


@pytest.mark.parametrize("stored, old, new", [
    (r"\Device\{CCCC}", "NPF_{CCCC}", "NPF_Loopback"),
    (r"\Device\NPF_{CCCC}", "NPF_{CCCC}", "NPF_Loopback"),
    (r"\Device\{GONE}", None, "NPF_Loopback"),
    (None, None, "NPF_Loopback"),
])
def test_loopback_card_of_old_and_new_npcap(library, monkeypatch, stored, old, new):
    """Starsze wersje zapisywały jej nazwę w rejestrze, a po aktualizacji wpis tam zostaje."""
    library.cards.append("NPF_{CCCC}")
    monkeypatch.setitem(sys.modules, "winreg", registry(stored))
    assert npcap.loopback_card() == new
    library.cards.remove("NPF_Loopback")
    npcap.loopback_card.cache_clear()
    npcap._opening_problem.cache_clear()
    assert npcap.loopback_card() == old


def test_icmp_ear_only_listens(library):
    """Nic nie wysyła, więc o adresy MAC nie pyta: na martwego sąsiada czekałoby się sekundy."""
    ear = wire.open_icmp_ear([Target(ip) for ip in (PEER, REMOTE, VPN, "127.0.0.1")])
    assert [(card.name, card.capture) for card in library.opened if not card.closed] == [
        ("NPF_{AAAA}", "ip and (icmp[0] = 3 or icmp[0] = 11)"),
        ("NPF_Loopback", "ip and (icmp[0] = 3 or icmp[0] = 11)")]
    assert library.asked == [] and list(ear.receive(0.0)) == []
    ear.close()


def test_scan_goes_on_without_the_ear(library, monkeypatch):
    monkeypatch.setattr(wire, "path_problem", lambda _target: None)
    library.failing["pcap_compile"] = -1         # np. kartę wyjęto przed chwilą
    assert wire.open_icmp_ear([Target(PEER)]) is None
    monkeypatch.setattr(npcap, "_library", lambda: None)
    npcap.npcap_problem.cache_clear()
    assert wire.open_icmp_ear([Target(PEER)]) is None


def test_other_systems_do_not_need_the_ear(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(wire, "open_wire", None)
    assert wire.open_icmp_ear([Target(PEER)]) is None
    assert not wire.refusals_are_hidden(Target(PEER))


@pytest.mark.parametrize("ip, with_npcap, without", [
    (PEER, False, True), (REMOTE, False, True), (VPN, True, True),
    (ME, False, False), ("127.0.0.1", False, False), ("2001:db8::1", False, False),
])
def test_who_is_hidden_behind_the_firewall(library, monkeypatch, ip, with_npcap, without):
    target = Target(ip, family=socket.AF_INET6 if ":" in ip else socket.AF_INET)
    assert wire.refusals_are_hidden(target) is with_npcap
    monkeypatch.setattr(npcap, "_library", lambda: None)
    npcap.npcap_problem.cache_clear()
    assert wire.refusals_are_hidden(target) is without


def test_ethernet_neighbours_do_not_need_npcap(library, monkeypatch):
    """Tego, że do celu nie ma routera, --traceroute dowiaduje się także bez sterownika."""
    monkeypatch.setattr(npcap, "_library", lambda: None)
    assert wire.ethernet_interface(PEER) == ETHERNET
    assert wire.ethernet_interface(REMOTE) is wire.ethernet_interface(VPN) is None
    assert wire.ethernet_interface("198.51.100.1") is None


# ---------------------------------------------------------------------------
# Całe skany
# ---------------------------------------------------------------------------


def neighbour(card, frame):
    """Sąsiad PEER: ma otwarty port 80, a resztę zamkniętą."""
    start = 4 if card == "NPF_Loopback" else 14
    sent, tcp = parse_ip_header(frame[start:]), parse_tcp_header(frame[start + 20:])
    flags = TcpFlags.SYN if tcp.dport == 80 else TcpFlags.RST
    reply = build_tcp_probe(sent.dst, sent.src, tcp.dport, tcp.sport, 9, flags | TcpFlags.ACK,
                            ack=tcp.seq + 1, ttl=128)
    return [frame[:start] + reply + bytes(6)]


def test_arp_discovery_finds_the_neighbour(library):
    targets = [Target(PEER), Target("192.168.1.21"), Target(ME)]
    discover(targets, ScanOptions(max_retries=0))
    assert [target.up for target in targets] == [True, False, True]
    assert (targets[0].mac, targets[0].up_reason) == ("02:00:00:00:00:20", Reason.ARPRESPONSE)
    assert library.asked == [("NPF_{AAAA}", PEER), ("NPF_{AAAA}", "192.168.1.21")]
    assert library.opened[-1].capture == "arp[6:2] = 2"


@pytest.mark.parametrize("ip", [PEER, REMOTE, "127.0.0.1"])
def test_syn_scan_through_npcap(library, ip):
    library.answer = neighbour
    report, = raw_scan([Target(ip)], ScanOptions(ports=[80, 81], scan_type=ScanType.SYN))
    results = {result.port: (result.state, result.reason) for result in report.results}
    assert results == {80: (PortState.OPEN, Reason.SYNACK), 81: (PortState.CLOSED, Reason.RESETPEER)}


def test_syn_scan_refuses_only_the_vpn_target(library):
    library.answer = neighbour
    good, bad = raw_scan([Target(PEER), Target(VPN)],
                         ScanOptions(ports=[80], scan_type=ScanType.SYN))
    assert good.portlist.get(80).state is PortState.OPEN
    assert bad.skip_reason.startswith("-sS nie działa przez kartę „WireGuard Tunnel”")
    assert bad.skip_reason.endswith("użyj -sT")
