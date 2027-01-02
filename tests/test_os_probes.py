"""Sondy -O: czy są takie same jak u nmapa i czy odpowiedzi trafiają do właściwej z nich."""

import socket
import struct

import pytest
from impostor import ME, PORTS, Impostor

from pynmap.os_probes import ORDER, SOURCE_PORTS, OsPorts, ProbeSet
from pynmap.tcpip import build_ip_header, checksum, parse_ip_header

TARGET, OTHER = "10.1.2.3", "10.1.2.5"

# Podsłuchane u nmapa 7.94: DF i nagłówek TCP od długości nagłówka do końca, bez sumy kontrolnej
SNIFFED = {
    "S1": (False, "a0020001", "0000" "03030a01020405b4080affffffff000000000402"),
    "S2": (False, "a002003f", "0000" "020405780303000402080affffffff0000000000"),
    "S3": (False, "a0020004", "0000" "080affffffff0000000001010303050102040280"),
    "S4": (False, "90020004", "0000" "0402080affffffff0000000003030a00"),
    "S5": (False, "a0020010", "0000" "020402180402080affffffff0000000003030a00"),
    "S6": (False, "90020200", "0000" "020401090402080affffffff00000000"),
    "ECN": (False, "88c20003", "f7f5" "03030a01020405b404020101"),
    "T2": (True, "a0000080", "0000" "03030a0102040109080affffffff000000000402"),
    "T3": (False, "a02b0100", "0000" "03030a0102040109080affffffff000000000402"),
    "T4": (True, "a0100400", "0000" "03030a0102040109080affffffff000000000402"),
    "T5": (False, "a0027a69", "0000" "03030a0102040109080affffffff000000000402"),
    "T6": (True, "a0108000", "0000" "03030a0102040109080affffffff000000000402"),
    "T7": (False, "a029ffff", "0000" "03030f0102040109080affffffff000000000402"),
}


@pytest.fixture
def probes():
    return ProbeSet(ME, TARGET, PORTS, 50_000, ttl=57)


def _body(packet):
    return packet[20:]


# ---------------------------------------------------------------------------
# Wygląd
# ---------------------------------------------------------------------------


def test_order(probes):
    assert tuple(probes.packets) == ORDER and len(ORDER) == 16


@pytest.mark.parametrize("name", ORDER)
def test_headers_are_correct(probes, name):
    packet = probes.packets[name]
    ip, body = parse_ip_header(packet), _body(packet)
    assert (ip.src, ip.dst, ip.ttl, ip.total_length) == (ME, TARGET, 57, len(packet))
    assert checksum(packet[:20]) == 0
    pseudo = b"" if ip.proto == socket.IPPROTO_ICMP else \
        packet[12:20] + struct.pack("!HH", ip.proto, len(body))
    assert checksum(pseudo + body) == 0


@pytest.mark.parametrize("name", SNIFFED)
def test_tcp_probes_are_the_same_as_in_nmap(probes, name):
    df, flags_and_window, urgent_and_options = SNIFFED[name]
    packet = probes.packets[name]
    body = _body(packet)
    assert bool(packet[6] & 0x40) is df
    assert (body[12:16].hex(), body[18:].hex()) == (flags_and_window, urgent_and_options)
    assert bool(any(body[8:12])) is (name != "ECN")                  # numer potwierdzenia
    port = PORTS.closed_tcp if name in ("T5", "T6", "T7") else PORTS.open_tcp
    assert int.from_bytes(body[2:4], "big") == port


def test_sequence_numbers_follow_one_another(probes):
    """Inaczej cel mógłby wziąć S1–S6 za jedno połączenie. Reszta ma ten sam numer co S1."""
    first = int.from_bytes(_body(probes.packets["S1"])[4:8], "big")
    steps = {name: (int.from_bytes(_body(probes.packets[name])[4:8], "big") - first) % 2**32
             for name in SNIFFED}
    assert steps == {name: int(name[1]) - 1 if name[0] == "S" else 0 for name in SNIFFED}


def test_udp_probe(probes):
    packet = probes.packets["U1"]
    assert packet[4:6] == b"\x10\x42" and not packet[6] & 0x40       # IP ID i brak DF
    assert int.from_bytes(_body(packet)[2:4], "big") == PORTS.closed_udp
    assert _body(packet)[8:] == b"C" * 300


def test_echo_probes(probes):
    first, second = (probes.packets[name] for name in ("IE1", "IE2"))
    (ident, seq), (other_ident, other_seq) = (
        struct.unpack("!HH", _body(packet)[4:8]) for packet in (first, second))
    assert (seq, other_seq, other_ident) == (295, 296, ident + 1)
    # rodzaj i kod, TOS, DF, ile zer
    assert [(_body(packet)[:2], packet[1], bool(packet[6] & 0x40), _body(packet)[8:])
            for packet in (first, second)] == [
        (b"\x08\x09", 0, True, bytes(120)), (b"\x08\x00", 4, False, bytes(150))]


def test_every_probe_has_its_own_source_port(probes):
    ports = [int.from_bytes(_body(packet)[:2], "big") for name, packet in probes.packets.items()
             if name[:2] != "IE"]
    assert sorted(ports) == list(range(50_000, 50_000 + SOURCE_PORTS))


def test_without_an_open_port():
    probes = ProbeSet(ME, TARGET, OsPorts(None, 81, 40_000), 50_000)
    assert list(probes.packets) == ["IE1", "IE2", "U1", "T5", "T6", "T7"]


# ---------------------------------------------------------------------------
# Rozpoznawanie odpowiedzi
# ---------------------------------------------------------------------------

TALKATIVE = {line: {"R": "Y"} for line in
             ("T1", "ECN", "T2", "T3", "T4", "T5", "T6", "T7", "U1", "IE")} | {
    "OPS": {f"O{n}": "M5B4" for n in range(1, 7)}}


@pytest.mark.parametrize("name", ORDER)
def test_answer_belongs_to_its_probe(probes, name):
    host, another = Impostor(TALKATIVE, TARGET), ProbeSet(ME, TARGET, PORTS, 51_000)
    reply = host.answer(probes.packets[name], 0.0)
    assert probes.recognise(reply) == name
    # odpowiedź na sondy innego programu albo z poprzedniej próby
    assert another.recognise(reply) is None or name[:2] == "IE" and \
        another.packets[name][24:26] == probes.packets[name][24:26]


@pytest.mark.parametrize("name", ORDER)
def test_answer_from_another_host(probes, name):
    stranger = Impostor(TALKATIVE, OTHER)
    assert probes.recognise(stranger.answer(probes.packets[name], 0.0)) is None


def _reply(probes, name):
    return bytearray(Impostor(TALKATIVE, TARGET).answer(probes.packets[name], 0.0))


def test_answer_from_another_port(probes):
    packet = _reply(probes, "T5")
    packet[20:22] = (82).to_bytes(2, "big")
    assert probes.recognise(bytes(packet)) is None


@pytest.mark.parametrize("name, cuts", [
    ("S1", (0, 19, 20, 39, 43)), ("U1", (19, 27, 47, 55)), ("IE1", (19, 20, 27))])
def test_cut_packets(probes, name, cuts):
    packet = bytes(_reply(probes, name))
    assert probes.recognise(packet) == name
    assert [probes.recognise(packet[:cut]) for cut in cuts] == [None] * len(cuts)


def test_broken_tcp_options(probes):
    """Opcja dłuższa niż nagłówek: takiego pakietu nmap też nie bierze pod uwagę."""
    host = Impostor({"T5": {"R": "Y", "O": "M5B4NNNN"}}, TARGET)
    packet = bytearray(host.answer(probes.packets["T5"], 0.0))
    assert probes.recognise(bytes(packet)) == "T5"
    packet[41] = 60
    assert probes.recognise(bytes(packet)) is None


def _refusal(quoted, kind=3, code=3):
    body = struct.pack("!BBHI", kind, code, 0, 0) + quoted
    return build_ip_header(TARGET, ME, len(body), socket.IPPROTO_ICMP) + body


@pytest.mark.parametrize("kind, code, expected", [
    (3, 3, "U1"), (3, 13, None), (3, 1, None), (11, 0, None)])
def test_only_a_closed_port_answers_the_udp_probe(probes, kind, code, expected):
    """Odmowa z zapory albo routera nic nie mówi o systemie celu."""
    assert probes.recognise(_refusal(probes.packets["U1"], kind, code)) == expected


def test_error_about_another_datagram(probes):
    another = ProbeSet(ME, TARGET, OsPorts(22, 81, 40_001), 50_000).packets["U1"]
    assert probes.recognise(_refusal(another)) is None
