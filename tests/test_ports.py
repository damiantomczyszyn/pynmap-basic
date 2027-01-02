"""Testy parsowania specyfikacji portów (odpowiednik getpts() z nmapa)."""

import random

import pytest

from pynmap.constants import PortState, Protocol, Reason
from pynmap.ports import MAX_PORT, PortList, PortSpecError, order_ports, parse_port_spec
from pynmap.services import POPULAR_PORTS, ServiceDB

TCP, UDP = Protocol.TCP, Protocol.UDP


@pytest.fixture(scope="module")
def lookup():
    return ServiceDB(prefer_system=False).ports_for_name


def tcp(spec, lookup=None):
    return parse_port_spec(spec, lookup)[TCP]


def test_single_port():
    assert tcp("80") == [80]


def test_range():
    assert tcp("20-25") == [20, 21, 22, 23, 24, 25]


def test_list():
    assert tcp("443,80,22") == [22, 80, 443]


def test_duplicates_collapse():
    assert tcp("80,80,80") == [80]


def test_open_ended_low():
    result = tcp("-1024")
    assert result[0] == 1 and result[-1] == 1024 and len(result) == 1024


def test_open_ended_high():
    result = tcp("65530-")
    assert result == [65530, 65531, 65532, 65533, 65534, 65535]


def test_all_ports():
    result = tcp("-")
    assert len(result) == MAX_PORT and result[0] == 1 and result[-1] == MAX_PORT


def test_tcp_prefix_kept_udp_dropped():
    # pynmap-basic skanuje tylko TCP, więc U: jest pomijane
    assert tcp("T:80,U:53") == [80]


def test_service_names(lookup):
    assert tcp("http,ssh", lookup) == [22, 80, 8008]


@pytest.mark.parametrize("bad", ["", "99999", "0", "10-5", "nieistnieje", "80,,443"])
def test_rejects_bad_specs(bad, lookup):
    with pytest.raises(PortSpecError):
        tcp(bad, lookup)


def test_unknown_protocol_prefix():
    with pytest.raises(PortSpecError):
        tcp("X:80")


def test_order_ports_randomize_is_permutation():
    ports = list(range(1, 101))
    shuffled = order_ports(ports, randomize=True)
    assert sorted(shuffled) == ports
    assert len(shuffled) == len(ports)


def test_order_ports_starts_with_ports_likely_to_answer():
    """Popularne na przedzie, ale nadal w losowej kolejności, tak jak reszta."""
    ports = list(range(1, 1001))
    orders = [order_ports(ports, rng=random.Random(seed)) for seed in range(5)]
    popular = POPULAR_PORTS[TCP] & set(ports)
    assert {80, 443, 22} <= popular
    for order in orders:
        assert set(order[:len(popular)]) == popular
        assert order[len(popular):] != sorted(order[len(popular):])
    assert len({tuple(order[:len(popular)]) for order in orders}) == 5


def test_order_ports_no_randomize_preserves_order():
    ports = [1, 2, 3, 4, 5]
    assert order_ports(ports, randomize=False) == ports


# ---------------------------------------------------------------------------
# PortList
# ---------------------------------------------------------------------------


def test_portlist_set_and_get():
    pl = PortList()
    pl.set_state(80, PortState.OPEN, Reason.SYNACK, rtt_us=1234)
    entry = pl.get(80)
    assert entry.state is PortState.OPEN
    assert entry.reason is Reason.SYNACK
    assert entry.rtt_us == 1234


def test_portlist_finalize_fills_default():
    pl = PortList(default_state=PortState.FILTERED, requested=[80, 443, 8080])
    pl.set_state(80, PortState.OPEN, Reason.SYNACK)
    pl.finalize()

    assert pl.get(443).state is PortState.FILTERED
    assert pl.get(8080).reason is Reason.NORESPONSE
    assert pl.get(80).state is PortState.OPEN


def test_portlist_counts():
    pl = PortList()
    pl.set_state(80, PortState.OPEN, Reason.SYNACK)
    pl.set_state(81, PortState.OPEN, Reason.SYNACK)
    pl.set_state(82, PortState.CLOSED, Reason.CONREFUSED)
    counts = pl.count_by_state()
    assert counts[PortState.OPEN] == 2
    assert counts[PortState.CLOSED] == 1


def test_portlist_sorted():
    pl = PortList()
    for port in (443, 22, 80):
        pl.set_state(port, PortState.OPEN, Reason.SYNACK)
    assert [e.port for e in pl.sorted_results()] == [22, 80, 443]


# ---------------------------------------------------------------------------
# Prefiks protokolu jest "lepki", jak w nmapie
# ---------------------------------------------------------------------------


def test_protocol_prefix_is_sticky_across_chunks(lookup):
    """
    W nmapie -p U:53,161 oznacza, ze OBA porty sa UDP. Trzymanie prefiksu
    per-element sprawialo, ze 'U:53,80' cicho skanowalo TCP/80 — uzytkownik
    prosil o UDP, a dostawal skan TCP jednego z podanych portow.
    """
    with pytest.raises(PortSpecError):
        tcp("U:53,80", lookup)
    with pytest.raises(PortSpecError):
        tcp("U:53,161", lookup)


def test_protocol_prefix_can_switch_back_to_tcp(lookup):
    assert tcp("T:80,U:53,T:443", lookup) == [80, 443]
    assert tcp("T:80,U:53", lookup) == [80]


def test_unknown_protocol_prefix_is_rejected(lookup):
    with pytest.raises(PortSpecError):
        tcp("x:80", lookup)


def test_plain_ranges_are_not_mistaken_for_services(lookup):
    assert tcp("1-5", lookup) == [1, 2, 3, 4, 5]
    assert tcp("80-82", lookup) == [80, 81, 82]


# ---------------------------------------------------------------------------
# Nazwy uslug z myslnikiem
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,port",
    [("http-proxy", 8080), ("https-alt", 8443), ("ms-wbt-server", 3389)],
)
def test_hyphenated_service_names_resolve(name, port, lookup):
    """
    Myslnik w nazwie uslugi trafial w galez zakresu i rozbijal nazwe na pol
    ('http-proxy' -> blad "'proxy' nie jest numerem portu"), wiec nazwy,
    ktore SA w bazie, byly nieosiagalne przez -p.
    """
    assert tcp(name, lookup) == [port]


def test_service_port_outside_range_is_rejected():
    """Baza uslug moze pochodzic z pliku uzytkownika, wiec to tez wejscie."""
    for port in (99999, 0):
        with pytest.raises(PortSpecError, match="poza zakresem"):
            tcp("zle", lambda _name, _protocol, port=port: [port])


# ---------------------------------------------------------------------------
# TCP i UDP w jednym poleceniu
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "spec, tcp_ports, udp_ports",
    [
        ("53", [53], [53]),                             # bez prefiksu: oba protokoły
        ("T:80,443,U:53,161", [80, 443], [53, 161]),    # prefiks jest lepki
        ("22,U:53", [22], [22, 53]),
        ("U:-3", [], [1, 2, 3]),
        ("domain,snmp", [53, 161], [53, 161]),
        ("U:mdns", [], [5353]),
        ("ntp,T:https", [123, 443], [123]),
        ("S:80,P:6,T:22", [22], []),                    # SCTP i protokoły IP pomijamy
    ],
)
def test_ports_for_two_protocols(spec, tcp_ports, udp_ports, lookup):
    assert parse_port_spec(spec, lookup, (TCP, UDP)) == {
        TCP: sorted(tcp_ports), UDP: sorted(udp_ports)
    }


def test_missing_protocol_is_named_in_the_error(lookup):
    with pytest.raises(PortSpecError, match="żadnego portu UDP"):
        parse_port_spec("T:80", lookup, [UDP])


def test_service_name_may_mean_several_ports(tmp_path):
    """`nmap -p http` skanuje 80 i 8008, a `http*` jeszcze kilka innych."""
    path = tmp_path / "nmap-services"
    path.write_text("http\t80/tcp\t0.4\nhttp\t8008/tcp\t0.1\nhttps\t443/tcp\t0.2\n"
                    "http\t80/udp\t0.1\nhttpx\t81/udp\t0.1\n", encoding="utf-8")
    names = ServiceDB(services_path=str(path)).ports_for_name
    assert tcp("http", names) == [80, 8008]
    assert parse_port_spec("HTTP?", names, (TCP, UDP)) == {TCP: [443], UDP: [81]}
    assert parse_port_spec("http*", names, (TCP, UDP)) == {TCP: [80, 443, 8008], UDP: [80, 81]}


def test_popular_udp_ports_go_first():
    """Linux odpowiada od razu tylko na kilka pierwszych pytań o zamknięte porty UDP."""
    order = order_ports(list(range(1, 1001)), protocol=UDP)
    assert {53, 123, 161} <= set(order[:len(POPULAR_PORTS[UDP] & set(order))])


def test_results_remember_the_protocol():
    pl = PortList(protocol=UDP, requested=[53, 69], default_state=PortState.OPEN_FILTERED)
    pl.set_state(53, PortState.OPEN, Reason.UDPRESPONSE)
    pl.finalize()
    assert [(r.port, r.protocol, r.state) for r in pl.sorted_results()] == [
        (53, UDP, PortState.OPEN), (69, UDP, PortState.OPEN_FILTERED)
    ]
