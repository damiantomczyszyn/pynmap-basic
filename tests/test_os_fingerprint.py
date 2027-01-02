"""
Odcisk systemu: co wynika z odpowiedzi na sondy.

Wartości w tabelach wypisał nmap 7.94 na takie same odpowiedzi, z tymi samymi czasami
wysłania sond. Całość z nmapem porównuje ci/nmap_diff.py.
"""

import random
import zlib

import pytest
from impostor import PORTS, Impostor, interrogate, random_system

from pynmap.os_db import satisfies
from pynmap.os_fingerprint import (
    Counters,
    Exchange,
    IpIds,
    clock_rate,
    initial_sequence_tests,
    initial_ttl,
    ip_id_class,
    parse_options,
    shared_ip_ids,
    timestamp_class,
)
from pynmap.os_probes import OsPorts


def _times(*microseconds):
    return [1000 + value / 1e6 for value in microseconds]


EVERY_100_MS = _times(0, 100_000, 200_000, 300_000, 400_000, 500_000)


# ---------------------------------------------------------------------------
# Całe odciski
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("hops", [0, 1, 4])
def test_fingerprint_says_what_the_host_does(hops):
    """200 zmyślonych systemów. Host buduje pakiety sam, więc to nie jest liczenie w kółko."""
    rand = random.Random(hops)
    for number in range(200):
        system = random_system(rand)
        host = Impostor(system, "10.1.2.3", number, hops=hops)
        exchange = interrogate(host)
        found = exchange.fingerprint()
        assert exchange.distance() == (hops + 1 if system["U1"]["R"] == "Y" else None)
        for line, tests in _visible(system, hops).items():
            for test, expression in tests.items():
                assert satisfies(found[line][test], expression), (number, line, test, found[line])


def _visible(system, hops):
    """Te testy, które przy odpowiedziach tego systemu da się policzyć."""
    system = {line: dict(tests) for line, tests in system.items()}
    if system["U1"]["R"] == "N":                 # nie znamy odległości, więc zgadujemy TTL
        for tests in system.values():
            if "T" in tests:
                tests["TG"] = f"{initial_ttl(int(tests.pop('T'), 16) - hops):X}"
    if system["T1"]["R"] == "N":
        for test in ("SP", "GCD", "ISR", "TI", "SS", "TS"):
            system["SEQ"].pop(test, None)
        del system["OPS"], system["WIN"]
    elif system["T1"]["S"] == "Z":               # numery są zerami, więc tempa z nich nie widać
        for test in ("SP", "GCD", "ISR", *(("TS",) if system["SEQ"]["TS"] not in "0U" else ())):
            system["SEQ"].pop(test)
    if system["IE"]["R"] == "N":
        system["SEQ"].pop("II")
        system["SEQ"].pop("SS", None)
    closed = [system[line]["R"] for line in ("T5", "T6", "T7")]
    if closed.count("Y") < 2:
        del system["SEQ"]["CI"]
    return system


def test_silent_host():
    exchange = interrogate(Impostor({}, "10.1.2.3"))
    assert exchange.fingerprint() == {
        "SEQ": {}, **{line: {"R": "N"} for line in
                      ("ECN", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "U1", "IE")}}


def test_guessed_port_says_nothing_by_its_silence():
    """T5–T7 na zgadniętym porcie: cisza nic nie znaczy, a odpowiedź tak."""
    system = {"T5": {"R": "Y", "T": "40"}, "T6": {"R": "N"}}
    exchange = interrogate(Impostor(system, "10.1.2.3"))
    exchange.uncertain = frozenset(("T5", "T6", "T7"))
    found = exchange.fingerprint()
    assert found["T5"]["R"] == "Y" and not {"T6", "T7"} & found.keys()


def test_without_an_open_port_only_other_answers_count():
    exchange = interrogate(Impostor({"T5": {"R": "Y"}, "IE": {"R": "Y"}}, "10.1.2.3"),
                           OsPorts(None, 81, 40_000))
    assert list(exchange.fingerprint()) == ["SEQ", "T5", "T6", "T7", "U1", "IE"]


def test_ttl_raised_on_the_way():
    """Nadawca nie może dostać z powrotem większego TTL, niż wysłał: odległości nie ma."""
    exchange = interrogate(Impostor({"U1": {"R": "Y", "T": "40"}}, "10.1.2.3", hops=-3))
    assert exchange.distance() is None
    assert exchange.fingerprint()["U1"]["TG"] == "80"


def test_options_need_all_six_answers():
    """Bez jednej z odpowiedzi na S1–S6 nmap nie pokazuje linii OPS i WIN."""
    host = Impostor(random_system(random.Random(5)) | {"T1": {"R": "Y", "F": "AS"}}, "10.1.2.3")
    exchange = interrogate(host)
    assert {"OPS", "WIN"} <= exchange.fingerprint().keys()
    del exchange.replies["S4"]
    assert not {"OPS", "WIN"} & exchange.fingerprint().keys()


def test_data_in_a_reset():
    """Niektóre systemy dopisują do RST powód. Liczy się jego CRC32, a w innych pakietach dane nie."""
    for flags, expected in (("AR", f"{0xDEADBEEF:X}"), ("AS", "0")):
        host = Impostor({"T5": {"R": "Y", "F": flags, "RD": "DEADBEEF"}}, "10.1.2.3")
        reply = interrogate(host).replies["T5"]
        assert zlib.crc32(reply[-4:]) == 0xDEADBEEF
        assert interrogate(host).fingerprint()["T5"]["RD"] == expected


# ---------------------------------------------------------------------------
# Numery sekwencyjne
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("numbers, times, sp, gcd, isr", [
    # zawsze ten sam i zawsze o tyle samo
    ([3824694333] * 6, (0, 100161, 200296, 300535, 400694, 500865), "0", "0", "0"),
    ([1814149180, 1814149181, 1814149182, 1814149183, 1814149184, 1814149185],
     (0, 100145, 200310, 300480, 400670, 500813), "0", "1", "1B"),
    ([2941206603, 2941207403, 2941208203, 2941209003, 2941209803, 2941210603],
     (0, 100161, 200294, 300634, 400693, 500875), "0", "320", "68"),
    # przyrosty różne: przy dzielniku od 10 w górę liczy się rozrzut podzielony przez niego
    ([4189653017, 4189653027, 4189653039, 4189653047, 4189653055, 4189653069],
     (0, 100165, 200276, 300425, 400517, 500574), "26", "2", "36"),
    ([3788127799, 3788127809, 3788127899, 3788127969, 3788128059, 3788128079],
     (0, 100159, 200294, 300627, 400693, 500872), "2A", "A", "49"),
    ([833776579, 834377269, 834617545, 835458511, 836299477, 837260581],
     (0, 100162, 200294, 300638, 400693, 500984), "25", "1D54A", "B6"),
    # losowe, z licznikiem, który się przewija
    ([288833566, 3340928559, 3720546656, 2663216769, 1555896089, 3187158191],
     (0, 100160, 200296, 300623, 400694, 500873), "101", "1", "10B"),
    ([508158481, 1470667528, 2433176575, 3395685622, 63227373, 1025736420],
     (0, 100132, 200260, 300397, 400551, 500684), "0", "395EB8F7", "109"),
    # odpowiedzi mniej niż sześć, z przerwą po zgubionej
    ([1666947530, 1666949930, 1666951530, 1666958730, 1666965130],
     (0, 100131, 200258, 300394, 500684), "28", "320", "79"),
    ([2717954935, 2717954938, 2717954938, 2717954939], (0, 100150, 300475, 400572), "1F", "1", "1E"),
])
def test_sequence_numbers(numbers, times, sp, gcd, isr):
    assert initial_sequence_tests(numbers, _times(*times)) == {"SP": sp, "GCD": gcd, "ISR": isr}


# ---------------------------------------------------------------------------
# IP ID
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ids, expected", [
    ([0] * 6, IpIds.ZERO),
    ([3683, 3684, 3685, 3686, 3687, 3688], IpIds.BY_ONE),
    ([44376, 44378, 44380, 44382], IpIds.BY_TWO),
    ([16736, 16992, 17504, 17760, 23136, 23648], IpIds.BY_TWO),
    ([26261, 26270, 26279], IpIds.BY_ONE),
    ([47019, 47030, 47041, 47052, 47063, 47067], IpIds.UNKNOWN),
    ([325, 336, 347, 358, 369, 380], IpIds.UNKNOWN),
    ([1904, 6768, 7024, 7280, 12144, 17264], IpIds.SWAPPED_BYTES),
    ([55000, 55256, 60376, 60888, 61400], IpIds.SWAPPED_BYTES),
    ([42794, 42994, 43992, 44994, 45194, 45200], IpIds.RANDOM_STEPS),
    ([38823, 39680, 40019, 40024, 60024, 61940], IpIds.RANDOM_STEPS),
    ([49886, 38016, 13222, 5983, 12802, 21672], IpIds.RANDOM),
    ([10138, 30138, 49300, 3765, 23765], IpIds.RANDOM),
    # tu nmap 7.94 widzi losowe numery, a licznik tylko przeszedł przez zero
    ([65534, 65535, 0, 1], IpIds.BY_ONE),
    # przy dwóch odpowiedziach duży skok niczego jeszcze nie dowodzi
    ([100, 30100], IpIds.RANDOM_STEPS),
    ([7, 7, 7], IpIds.CONSTANT),
])
def test_ip_id_classes(ids, expected):
    assert ip_id_class(ids) is expected


@pytest.mark.parametrize("tcp, icmp, shared", [
    ([10, 11, 12, 13, 14, 15], [16, 17], True),
    ([10, 11, 12, 13, 14, 15], [18, 19], False),          # dokładnie trzy przyrosty dalej
    ([1000, 2000, 3000], [5999, 7000], True),
    ([1000, 2000, 3000], [6000, 7000], False),
])
def test_one_counter_for_tcp_and_icmp(tcp, icmp, shared):
    assert shared_ip_ids(tcp, icmp) is shared


def test_constant_ip_id_is_shown_as_it_is():
    host = Impostor({"SEQ": {"CI": "1234"}, "T5": {"R": "Y"}, "T6": {"R": "Y"}}, "10.1.2.3")
    assert interrogate(host).fingerprint()["SEQ"] == {"CI": "1234"}


# ---------------------------------------------------------------------------
# Zegar
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("stamps, times, expected", [
    ([2000001, 2000001, 2000001, 2000001, 2000002, 2000002],
     (0, 100145, 200310, 300480, 400670, 500813), "1"),
    ([561, 562, 562, 563, 564, 564], (0, 100161, 200273, 300462, 400635, 500770), "3"),
    ([7111, 7118, 7125, 7132, 7139, 7146], (0, 100123, 200262, 300424, 400563, 500690), "6"),
    ([71000009, 71000016, 71000024, 71000031, 71000038, 71000045],
     (0, 100162, 200293, 300637, 400694, 500983), "7"),
    ([250000036, 250000061, 250000086, 250000111, 250000136, 250000161],
     (0, 100106, 200259, 300426, 400554, 500679), "8"),
    ([51318, 51420, 51523], (0, 200324, 400823), "9"),
    ([138, 238, 338, 439, 539, 639], (0, 100161, 200296, 300535, 400694, 500865), "A"),
    ([1215764564, 1215774583, 1215784596, 1215794609, 1215804621, 1215814629],
     (0, 100181, 200308, 300408, 400535, 500622), "11"),
    # losowy w każdym połączeniu
    ([1547462212, 1099746300, 440777725, 2175703495, 3998284155, 1512188598],
     (0, 100146, 200310, 300468, 400670, 500813), "22"),
    ([13857, 23872, 0, 43918, 0, 1579938235], (0, 100162, 200294, 300635, 400695, 500875), "0"),
    ([5, None, 0, 5, 5, 5], (0, 1, 2, 3, 4, 5), "0"),       # liczy się ostatnia taka odpowiedź
    ([5, 0, None, 5, 5, 5], (0, 1, 2, 3, 4, 5), "U"),
    ([77] * 6, (0, 1, 2, 3, 4, 5), None),                    # stoi
    ([77], (0,), None),
])
def test_clock_classes(stamps, times, expected):
    assert timestamp_class(stamps, _times(*times)) == expected


def test_clock_counts_ticks_per_second():
    assert clock_rate([2**32 - 50, 50], [10.0, 11.0]) == 100
    assert clock_rate([5], [10.0]) == 0


def _counters(stamps, times=EVERY_100_MS, ids=(1, 2, 3)):
    return Counters([1] * len(stamps), list(ids), stamps, list(times[:len(stamps)]))


@pytest.mark.parametrize("ticks, hertz, name", [
    ([0, 0, 0, 0, 1, 1], 2, "2HZ"), ([0, 10, 20, 30, 40, 50], 100, "100HZ"),
    ([0, 25, 50, 75, 100, 125], 250, "other"), ([0, 100, 200, 300, 400, 500], 1000, "1000HZ"),
])
def test_uptime(ticks, hertz, name):
    """Zegar, który chodzi z grubsza jak któryś ze zwykłych, liczymy jak dokładny."""
    counters = _counters([hertz * 3600 + tick for tick in ticks])
    assert counters.clock_name == name
    assert counters.uptime_s() == pytest.approx(3600, abs=1)


@pytest.mark.parametrize("stamps, name", [
    ([1000 * 3600 * 24 * 731 + tick * 100 for tick in range(6)], "1000HZ"),    # ponad dwa lata
    ([1547462212, 1099746300, 440777725, 2175703495, 3998284155, 1512188598], "other"),
    ([5] * 6, "unknown class"), ([5], "unknown class"),
    ([0, 5, 10], "zero timestamp"), ([None] * 6, "none returned (unsupported)"),
])
def test_clocks_that_say_nothing_about_uptime(stamps, name):
    counters = _counters(stamps)
    assert (counters.uptime_s(), counters.clock_name) == (None, name)


def test_ip_id_name_needs_three_answers():
    assert _counters([5] * 6, ids=(1, 2)).ip_id_name is None
    assert _counters([5] * 6).ip_id_name == "Incremental"


def test_counters_follow_the_order_of_sending():
    """Powtórzona sonda idzie później, więc jej odpowiedź jest dalej w liczniku."""
    exchange = interrogate(Impostor({"T1": {"R": "Y", "F": "AS"}, "SEQ": {"TI": "I"}}, "10.1.2.3"))
    exchange.sent_at["S2"] = exchange.sent_at["S6"] + 0.1
    ids = exchange.counters().ip_ids
    assert ids.index(min(ids) + 1) == 5


@pytest.mark.parametrize("clock, options, letters", [
    ("A", "M5B4ST11", None), ("U", "M5B4", "U"), ("0", "M5B4ST01", "0")])
def test_sequence_number_zero_does_not_count(clock, options, letters):
    """Z samych zer nmap nie liczy tempa, ale widzi numery IP i to, że zegara nie ma."""
    system = {"SEQ": {"TI": "I", "II": "I", "SS": "S", "TS": clock},
              "OPS": {f"O{n}": options for n in range(1, 7)},
              "T1": {"R": "Y", "S": "Z", "A": "S+", "F": "AS"}, "IE": {"R": "Y"}}
    exchange = interrogate(Impostor(system, "10.1.2.3"))
    expected = {"TI": "I", "II": "I", "SS": "S"} | ({"TS": letters} if letters else {})
    assert exchange.fingerprint()["SEQ"] == expected
    assert exchange.counters().numbers == [] and exchange.counters().ip_id_name is None


# ---------------------------------------------------------------------------
# Opcje TCP
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("data, expected", [
    (b"", []),
    (b"\x02\x04\x05\xb4\x01\x03\x03\x07", [(2, b"\x05\xb4"), (1, b""), (3, b"\x07")]),
    (b"\x04\x02\x00\x01", [(4, b""), (0, b""), (1, b"")]),
    (b"\x04\x02\x00\x63\x63\x63", []),                         # śmieci za EOL
    (b"\x1e\x04ab\x01", [(30, b"ab"), (1, b"")]),               # nieznaną też da się przeskoczyć
    (b"\x02\x03\x05\x01", None), (b"\x02\x04\x05", None), (b"\x02\x00", None), (b"\x02", None),
])
def test_parsing_options(data, expected):
    assert parse_options(data) == expected


def test_initial_ttl():
    assert [initial_ttl(ttl) for ttl in (1, 32, 33, 64, 65, 128, 129, 255)] == \
        [32, 32, 64, 64, 128, 128, 255, 255]


def test_empty_exchange_has_no_distance():
    assert Exchange().distance() is None and PORTS.closed_tcp_is_known
