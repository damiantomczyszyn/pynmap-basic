"""
SNMP: rozmowa z urządzeniem i skrypty, które z niej korzystają.

Oczekiwany tekst wypisał nmap 7.98 na urządzeniach o tych samych wartościach.
"""

import pytest
from servers import Network, converse, says
from snmp_server import GET, GET_NEXT, Device, addresses, integer, interfaces, ip_address, octets

from pynmap import asn1, snmp
from pynmap.links import NoAnswer, Silence
from pynmap.services import ServiceInfo

SYSTEM = {"1.3.6.1.2.1.1.1.0": octets("Router"), "1.3.6.1.2.1.1.3.0": integer(131441, 0x43)}
TABLE = {"1.5.1.1": integer(11), "1.5.1.2": integer(12), "1.5.1.10": integer(110),
         "1.5.2.1": integer(21), "1.5.2.10": integer(210), "1.5.3.2": integer(32)}
BEHIND = {"1.5.30.1": integer(301), "1.6.0": octets("dalsza część drzewa")}


@pytest.fixture
def network(monkeypatch):
    return Network(monkeypatch)


@pytest.fixture(autouse=True)
def short_waits(monkeypatch):
    monkeypatch.setattr("pynmap.scripting._UDP_WAITS_S", (0.05, 0.05))


def talk(device, conversation, community="public"):
    async def run(connection):
        return await conversation(snmp.Agent(connection, community))

    return converse(device, run)


def numbers(rows):
    return {index: {column: snmp.number(value) for column, value in row.items()} for index, row in rows.items()}


# ---------------------------------------------------------------------------
# Pytania i odpowiedzi
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("names, expected", [
    (["1.3.6.1.2.1.1.1.0"], [b"Router"]),
    (["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.9.0"], [b"Router", None]),
    (["1.1.0", "1.3.6.1.2.1.1.1.0", "1.2.0"], [None, b"Router", None]),
    (["1.1.0"], [None]),
])
def test_get(names, expected):
    """Jedna nieznana wartość psuje całą odpowiedź, ale o resztę da się zapytać osobno."""
    found = talk(Device(SYSTEM), lambda agent: agent.get(*names))
    assert [value and value.content for value in found] == expected


def test_every_question_has_its_number():
    """Pierwsza odpowiedź się spóźniła, więc po powtórzeniu przychodzi dwa razy."""
    device = Device({"1.1.0": integer(1), "1.2.0": integer(2)})

    async def slow(say, listen):
        first = device.answer(await listen())
        await listen()
        await say(first)
        await say(first)
        await say(device.answer(await listen()))

    async def conversation(agent):
        return [*await agent.get("1.1.0"), *await agent.get("1.2.0")]

    assert [value.integer for value in talk(slow, conversation)] == [1, 2]


@pytest.mark.parametrize("answer", [
    b"", b"\x30\0", b"\x30\x03\x02\x01\0", octets("tekst"),
    asn1.encode(asn1.SEQUENCE, integer(0), octets("public"), asn1.encode(0xA2, integer(1))),
    asn1.encode(asn1.SEQUENCE, integer(0), octets("public"), asn1.encode(GET, *[integer(1)] * 4)),
    *(asn1.encode(asn1.SEQUENCE, integer(0), octets("public"), asn1.encode(
        0xA2, integer(1), integer(0), integer(0), asn1.encode(asn1.SEQUENCE, *found)))
      for found in ([], [asn1.encode(asn1.SEQUENCE)], [asn1.encode(asn1.SEQUENCE, asn1.encode_oid("1.1.0"))])),
])
def test_something_else_than_an_answer(answer):
    with pytest.raises(NoAnswer):
        talk(says(None, answer, None), lambda agent: agent.get("1.1.0"))


def test_wrong_community_means_silence():
    device = Device(SYSTEM, community="tajne")
    with pytest.raises(Silence):
        talk(device, lambda agent: agent.get("1.3.6.1.2.1.1.1.0"))
    assert talk(device, lambda agent: agent.get("1.3.6.1.2.1.1.1.0"), "tajne")[0].content == b"Router"


# ---------------------------------------------------------------------------
# Tabele
# ---------------------------------------------------------------------------

ROWS = {(1,): {"1.5.1": 11, "1.5.2": 21}, (2,): {"1.5.1": 12, "1.5.3": 32}, (10,): {"1.5.1": 110, "1.5.2": 210}}


@pytest.mark.parametrize("tree", [TABLE | BEHIND, TABLE], ids=["w środku drzewa", "na końcu drzewa"])
@pytest.mark.parametrize("capacity", [100, 2, 1])
def test_table(tree, capacity):
    """Kolumny mogą mieć luki."""
    rows = talk(Device(tree, capacity=capacity), lambda agent: agent.table("1.5.2", "1.5.1", "1.5.3", "1.5.4"))
    assert numbers(rows) == ROWS


def test_rows_are_in_order():
    """W pierwszej kolumnie nie ma wiersza 2, więc 10 przychodzi przed nim."""
    assert list(talk(Device(TABLE), lambda agent: agent.table("1.5.2", "1.5.1"))) == [(1,), (2,), (10,)]


def test_one_question_is_about_a_whole_row():
    device = Device(TABLE | BEHIND)
    talk(device, lambda agent: agent.table("1.5.1", "1.5.2"))
    assert device.asked == [
        (GET_NEXT, ["1.5.1", "1.5.2"]), (GET_NEXT, ["1.5.1.1", "1.5.2.1"]),
        (GET_NEXT, ["1.5.1.2", "1.5.2.10"]), (GET_NEXT, ["1.5.1.10"])]


def test_row_may_have_a_long_number():
    tree = addresses({"10.0.0.1": (1, None), "9.0.0.200": (2, None)})
    rows = talk(Device(tree), lambda agent: agent.table("1.3.6.1.2.1.4.20.1.2"))
    assert list(rows) == [(9, 0, 0, 200), (10, 0, 0, 1)]


def test_device_that_goes_round_in_circles():
    """Zepsute urządzenie, które po wierszu 2 podaje znowu wiersz 1."""
    device = Device(TABLE)
    find = device.find
    device.find = lambda kind, name: "1.5.1.1" if name == "1.5.1.2" else find(kind, name)
    rows = talk(device, lambda agent: agent.table("1.5.1"))
    assert list(rows) == [(1,), (2,)]


@pytest.mark.parametrize("limit, rows", [(3, [(1,), (2,), (10,)]), (1, [(1,)])])
def test_what_was_told_before_silence_stays(limit, rows):
    async def conversation(agent):
        found = await agent.table("1.5.1")
        return list(found), agent.fell_silent, await agent.table("1.5.2")

    device = Device(TABLE, limit=limit)
    assert talk(device, conversation) == (rows, True, {})
    assert not [names for _kind, names in device.asked if "1.5.2" in names]


def test_device_that_shuts_its_port():
    """Na datagram odpowiada wtedy ICMP, a system oddaje to jako błąd gniazda."""
    device = Device(TABLE)

    async def until_restart(say, listen):
        for _ in range(2):
            await say(device.answer(await listen()))
        await listen()
        await say(ConnectionRefusedError("port zamknięty"))

    assert list(talk(until_restart, lambda agent: agent.table("1.5.1"))) == [(1,), (2,)]


def test_table_of_a_silent_device():
    with pytest.raises(Silence):
        talk(Device(TABLE, limit=0), lambda agent: agent.table("1.5.1"))


def test_tree_without_end(monkeypatch):
    """Takie drzewo łatwo udawać, a skaner nie może w nim utknąć."""
    monkeypatch.setattr(snmp, "PATIENCE_S", 0.2)
    device = Device({"1.5.1.1": integer(1)})

    def find(_kind, name):
        following = f"1.5.1.{int(name.rpartition('.')[2]) + 1}"
        device.tree[following] = integer(1)
        return following

    device.find = find

    async def conversation(agent):
        return len(await agent.table("1.5.1")), agent.fell_silent

    found, cut = talk(device, conversation)
    assert found > 5 and cut


# ---------------------------------------------------------------------------
# Zapis wartości
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("amount, per_second, expected", [
    (0, 100, "0.00s"), (1029, 100, "10.29s"), (6000, 100, "1m00.00s"), (131441, 100, "21m54.41s"),
    (366000, 100, "1h01m00.00s"), (8640000 * 3 + 5, 100, "3d00h00m00.05s"),
    (0, 1, "0s"), (6, 1, "6s"), (59, 1, "59s"), (125, 1, "2m05s"), (18061, 1, "5h01m01s"), (277261, 1, "3d05h01m01s"),
    (2147483647, 1, "24855d03h14m07s"),
])
def test_duration(amount, per_second, expected):
    assert snmp.duration(amount, per_second) == expected


@pytest.mark.parametrize("raw, expected", [
    (b"eth0", "eth0"), (b"MS TCP Loopback interface\0", "MS TCP Loopback interface"), (b"", ""),
    ("światłowód".encode(), "światłowód"), (b"a\r\nb\nc", "a b c"), (b"RMON Port  1", "RMON Port  1"),
    (b"\xb3", "\ufffd"),
])
def test_text_has_one_line(raw, expected):
    assert snmp.text(asn1.parse(octets(raw))) == expected


def test_counters_have_no_sign():
    assert snmp.number(asn1.parse(b"\x41\x04\xff\xff\xff\xff")) == 0xFFFFFFFF


# ---------------------------------------------------------------------------
# snmp-sysdescr
# ---------------------------------------------------------------------------

# net-snmp 5.9.4 na Ubuntu
REAL = (b"0q\x02\x01\x00\x04\x06public\xa2d\x02\x01\x01\x02\x01\x00\x02\x01\x000Y0F\x06\x08+\x06\x01\x02\x01"
        b"\x01\x01\x00\x04:Linux vm 6.18.44-fc-v5705 #1 SMP PREEMPT_DYNAMIC @0 x86_640\x0f\x06\x08+\x06\x01"
        b"\x02\x01\x01\x03\x00C\x03\x02\x01q")


def test_real_answer(network):
    network.udp[161] = says(None, REAL)
    assert network.run("snmp-sysdescr").output == (
        "Linux vm 6.18.44-fc-v5705 #1 SMP PREEMPT_DYNAMIC @0 x86_64\n"
        "  System uptime: 21m54.41s (131441 timeticks)")



@pytest.mark.parametrize("tree, expected", [
    (SYSTEM, "Router\n  System uptime: 21m54.41s (131441 timeticks)"),
    ({"1.3.6.1.2.1.1.1.0": octets("Drukarka")}, "Drukarka"),
    ({"1.3.6.1.2.1.1.5.0": octets("nazwa")}, None),
])
def test_sysdescr(network, tree, expected):
    network.udp[161] = device = Device(tree)
    result = network.run("snmp-sysdescr")
    assert (result and result.output) == expected
    assert device.asked[0] == (GET, ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"])


@pytest.mark.parametrize("arguments", [
    "snmp-sysdescr.community=tajne", "community=tajne", "creds.snmp=:tajne"])
def test_community(network, arguments):
    network.udp[161] = Device(SYSTEM, community="tajne")
    assert network.run("snmp-sysdescr") is None
    assert network.run("snmp-sysdescr", args=arguments).output.startswith("Router")


# ---------------------------------------------------------------------------
# snmp-info
# ---------------------------------------------------------------------------

NEW = 0x80000000


def engine(number, kind=None, data=b""):
    return number.to_bytes(4, "big") + (b"" if kind is None else bytes([kind])) + data


@pytest.mark.parametrize("identity, expected", [
    (engine(NEW | 9, 3, bytes.fromhex("00d48c001122")), {
        "enterprise": "ciscoSystems", "engineIDFormat": "mac", "engineIDData": "00:d4:8c:00:11:22"}),
    (engine(NEW | 9, 3, bytes.fromhex("00d48c0011223344")), {
        "enterprise": "ciscoSystems", "engineIDFormat": "mac", "engineIDData": "00:d4:8c:00:11:22"}),
    (engine(NEW | 9, 1, bytes([192, 168, 1, 7])), {
        "enterprise": "ciscoSystems", "engineIDFormat": "ipv4", "engineIDData": "192.168.1.7"}),
    (engine(NEW | 8072, 2, bytes.fromhex("fe80000000000000020c29fffe01e274")), {
        "enterprise": "net-snmp", "engineIDFormat": "ipv6", "engineIDData": "fe80::20c:29ff:fe01:e274"}),
    (engine(NEW | 14988, 4, b"router-dom"), {
        "enterprise": "MikroTik", "engineIDFormat": "text", "engineIDData": "router-dom"}),
    (engine(NEW | 14988, 5, b"\x01\x02\xff"), {
        "enterprise": "MikroTik", "engineIDFormat": "octets", "engineIDData": "0102ff"}),
    (engine(NEW | 8072, 128, bytes.fromhex("223aa50f08bd386b00000000")), {
        "enterprise": "net-snmp", "engineIDFormat": "unknown", "engineIDData": "223aa50f08bd386b00000000"}),
    (engine(11, data=bytes.fromhex("0102030405060708")), {
        "enterprise": "Hewlett-Packard", "engineIDFormat": "unknown", "engineIDData": "0102030405060708"}),
    (engine(NEW | 9, 1, b"\1\2"), {
        "enterprise": "ciscoSystems", "engineIDFormat": "ipv4", "engineIDData": "0102"}),
    (engine(NEW, 3, bytes.fromhex("00d48c001122")), {
        "engineIDFormat": "mac", "engineIDData": "00:d4:8c:00:11:22"}),
])
def test_snmp_info(network, identity, expected):
    network.udp[161] = Device({}, engine=(identity, 3, 1234567))
    data = network.run("snmp-info").data
    assert data == expected | {"snmpEngineBoots": 3, "snmpEngineTime": "14d06h56m07s"}


@pytest.mark.parametrize("product, number, expected", [
    (None, 9, "snmp ciscoSystems SNMPv3 server"), (None, 0, "snmp SNMPv3 server"),
    ("SNMPv1 server", 9, "snmp SNMPv1 server; ciscoSystems SNMPv3 server (public)"),
    ("SNMPv3 server", 9, "snmp ciscoSystems SNMPv3 server (public)"),
])
def test_snmp_info_after_version_scan(network, product, number, expected):
    """Starszą wersję SNMP znajduje -sV, a skrypt dopisuje do niej nowszą."""
    network.udp[161] = Device({}, engine=(engine(NEW | number, 4, b"x"), 0, 0))
    network.run("snmp-info", known=product and ServiceInfo("snmp", product, extrainfo="public"))
    assert network.service == expected


def test_snmp_info_output(network):
    network.udp[161] = Device({}, engine=(engine(NEW | 9, 3, bytes.fromhex("00d48c001122")), 1, 125))
    assert network.run("snmp-info").output == """
  enterprise: ciscoSystems
  engineIDFormat: mac
  engineIDData: 00:d4:8c:00:11:22
  snmpEngineBoots: 1
  snmpEngineTime: 2m05s"""


def test_snmp_info_question(network):
    """Według RFC 3412 i 3414: pusty nadawca i adresat, a flaga każe mimo to odpisać."""
    async def device(say, listen):
        version, header, security, data = asn1.parse(await listen()).children()
        message_id, max_size, flags, model = header.children()
        assert (version.integer, message_id.integer, flags.content, model.integer) == (3, 1, b"\4", 3)
        assert 484 <= max_size.integer <= 65507
        assert [one.content for one in asn1.parse(security.content).children()] == [b"", b"\0", b"\0", b"", b"", b""]
        engine_id, context, request = data.children()
        assert (engine_id.content, context.content, request.tag) == (b"", b"", GET)
        assert [one.integer for one in request.children()[:3]] == [1, 0, 0]
        assert request.children()[3].content == b""
        await say(Device({}, engine=(engine(NEW | 9, 4, b"x"), 0, 0)).introduction())

    network.udp[161] = device
    assert network.run("snmp-info").data["engineIDData"] == "x"


@pytest.mark.parametrize("answer", [
    Device({}, engine=(b"", 0, 0)).introduction(), Device({}, engine=(b"\x80\0\0\x09", 0, 0)).introduction(),
    Device({}, engine=(engine(NEW | 9, 4, b"x"), 0, 0)).introduction()[:60], b"to nie SNMP",
    Device({}, engine=(engine(NEW | 9, 4, b"x"), 0, 0)).introduction().replace(b"\2\1\3", b"\2\1\1", 1),
    asn1.encode(asn1.SEQUENCE, integer(3), asn1.encode(asn1.SEQUENCE), octets(asn1.encode(asn1.SEQUENCE, octets("x")))),
])
def test_snmp_info_when_there_is_nothing_to_tell(network, answer):
    network.udp[161] = says(None, answer, None)
    assert network.run("snmp-info") is None


# ---------------------------------------------------------------------------
# snmp-interfaces
# ---------------------------------------------------------------------------

CARD = {"name": "eth1", "type": 6, "speed": 100_000_000, "mac": bytes.fromhex("02155d010203"), "status": 1,
        "received": 0, "sent": 0}


def _lines(network, cards, networks=None, **options):
    network.udp[161] = Device(interfaces(cards) | addresses(networks or {}) | BEHIND_TABLES)
    result = network.run("snmp-interfaces", **options)
    return result and result.output.split("\n")[1:]


BEHIND_TABLES = {"1.3.6.1.4.1.1.0": octets("dalsza część drzewa")}


def test_interfaces(network, monkeypatch):
    monkeypatch.setattr("pynmap.vendors._system_prefixes", lambda: {"000C29": "VMware"})
    cards = {
        1: {"name": "lo", "type": 24, "speed": 10_000_000, "mac": b"", "status": 1, "received": 5, "sent": 1000},
        2: {"name": "eth0", "type": 6, "speed": 1_000_000_000, "mac": bytes.fromhex("000c2901e274"), "status": 1,
            "received": 1_048_576, "sent": 4_294_967_295},
        10: {"name": "br0", "type": 209, "speed": 0, "mac": bytes.fromhex("02ab00000001"), "status": 2,
             "received": 0, "sent": 999_999},
    }
    networks = {"127.0.0.1": (1, "255.0.0.0"), "198.18.77.2": (2, "255.255.255.0"), "192.168.50.1": (10, "255.255.0.0")}
    assert "\n".join(_lines(network, cards, networks)) == """\
  lo
    IP address: 127.0.0.1  Netmask: 255.0.0.0
    Type: softwareLoopback  Speed: 10 Mbps
    Status: up
    Traffic stats: 1.00 Kb sent, 0.01 Kb received
  eth0
    IP address: 198.18.77.2  Netmask: 255.255.255.0
    MAC address: 00:0c:29:01:e2:74 (VMware)
    Type: ethernetCsmacd  Speed: 1 Gbps
    Status: up
    Traffic stats: 4.29 Gb sent, 1.05 Mb received
  br0
    IP address: 192.168.50.1  Netmask: 255.255.0.0
    MAC address: 02:ab:00:00:00:01 (Unknown)
    Type: bridge  Speed: 0 Kbps
    Status: down
    Traffic stats: 1000.00 Kb sent, 0.00 Kb received"""


def test_interfaces_as_data(network, monkeypatch):
    monkeypatch.setattr("pynmap.vendors._system_prefixes", lambda: {})
    network.udp[161] = Device(interfaces({7: CARD}) | addresses({"10.0.0.1": (7, "255.0.0.0"), "10.9.0.1": (7, None)}))
    assert network.run("snmp-interfaces").data == [{
        "name": "eth1", "index": 7, "addresses": [{"address": "10.0.0.1", "netmask": "255.0.0.0"},
                                                  {"address": "10.9.0.1"}],
        "mac": "02:15:5d:01:02:03", "type": "ethernetCsmacd", "speed": 100_000_000, "status": "up",
        "sent": 0, "received": 0}]


@pytest.mark.parametrize("change, expected", [
    ({"name": ""}, "  Interface 3"), ({"name": "MS TCP Loopback interface\0"}, "  MS TCP Loopback interface"),
    ({"mac": b"65536"}, "    MAC address: Unknown"),                  # Brocade wpisuje tu numer portu
    ({"type": 245}, "    Type: 245  Speed: 100 Mbps"), ({"type": 71}, "    Type: ieee80211  Speed: 100 Mbps"),
    ({"status": 7}, "    Status: lowerLayerDown"),
    ({"speed": 999}, "    Type: ethernetCsmacd  Speed: 1 Kbps"),
    ({"speed": 2_500_000_000}, "    Type: ethernetCsmacd  Speed: 2 Gbps"),
    ({"speed": 0xFFFFFFFF}, "    Type: ethernetCsmacd  Speed: 4 Gbps"),
    ({"speed": 0xFFFFFFFF, "megabits": 40_000}, "    Type: ethernetCsmacd  Speed: 40 Gbps"),
    ({"speed": 0xFFFFFFFF, "megabits": 0}, "    Type: ethernetCsmacd  Speed: 4 Gbps"),
    ({"megabits": 40_000}, "    Type: ethernetCsmacd  Speed: 100 Mbps"),
])
def test_unusual_interface(network, change, expected):
    assert expected in _lines(network, {3: CARD | change})


@pytest.mark.parametrize("missing, line", [
    ("mac", "MAC"), ("type", "Type"), ("speed", "Type"), ("status", "Status"), ("sent", "Traffic"),
    ("received", "Traffic"),
])
def test_interface_with_something_missing(network, missing, line):
    whole = _lines(network, {3: CARD})
    left = _lines(network, {3: {field: value for field, value in CARD.items() if field != missing}})
    assert left == [one for one in whole if not one.strip().startswith(line)]


def test_address_of_an_unknown_interface_or_in_a_strange_row(network):
    """Nagrane na prawdziwym urządzeniu: wiersz ma numer 1, a nie 10.0.0.1."""
    tree = interfaces({1: CARD}) | addresses({"10.9.9.9": (77, "255.0.0.0")}) | {
        "1.3.6.1.2.1.4.20.1.1.1": ip_address("10.0.0.1"), "1.3.6.1.2.1.4.20.1.2.1": integer(1),
        "1.3.6.1.2.1.4.20.1.1.2": ip_address("10.0.0.2")}
    network.udp[161] = Device(tree)
    assert [line for line in network.run("snmp-interfaces").output.split("\n") if "IP" in line] == [
        "    IP address: 10.0.0.1"]


def test_device_without_interfaces(network):
    network.udp[161] = device = Device(SYSTEM | addresses({"10.0.0.1": (1, None)}))
    assert network.run("snmp-interfaces") is None
    assert not [names for _kind, names in device.asked if any("4.20" in name for name in names)]


def test_interfaces_of_a_device_that_falls_silent(network):
    cards = {index: CARD | {"name": f"eth{index}"} for index in range(1, 9)}
    network.udp[161] = Device(interfaces(cards) | BEHIND_TABLES, limit=3)
    lines = network.run("snmp-interfaces").output.split("\n")
    assert [line for line in lines if line.startswith("  eth")] == ["  eth1", "  eth2", "  eth3"]
    assert lines[-1] == "  some questions got no answer, this list may be incomplete"
