"""
Skrypt modbus-discover.

Oczekiwany tekst wypisał nmap 7.98 na urządzeniach, które odpowiadały tak samo.
"""

import asyncio
import time

import pytest
from modbus_server import DESCRIBE, HANG_UP, METER, WHO, Line, description, introduction, refusal
from servers import Network, says

from pynmap import script_engine

WHO_ARE_YOU, DESCRIBE_YOURSELF = b"\x11", b"\x2b\x0e\x01\0"
NO_PATH, NO_ANSWER = 10, 11                       # odmowy bramy: nie ma tu takiego urządzenia
METER_IN_TABLE = {"Slave ID data": "\\x0C\\xFFPM710",
                  "Device identification": "Schneider Electric PM710 v03.110"}


@pytest.fixture
def network(monkeypatch):
    return Network(monkeypatch)


def ask(network, line, units=(1, 255, 247, 2, 3, 4, 5, 0), everyone=False, patience_s=60, long_wait_s=0.1,
        **options):
    """Wynik skryptu albo None. Lista numerów jest krótsza, żeby nie czekać na tyle ciszy."""
    network.tcp[502] = line
    (script,) = script_engine.choose("modbus-discover")
    settings = {"LONG_WAIT_S": long_wait_s, "SHORT_WAIT_S": 0.01, "PAUSE_S": 0, "PATIENCE_S": patience_s}
    script.action.__globals__.update(settings | ({"UNITS": units} if units else {}))
    args = "modbus-discover.aggressive=true" if everyone else ""
    (result,) = network.scan(script, args=args, **options).results
    assert len(result.scripts) <= 1
    return result.scripts[0] if result.scripts else None


def test_usual_device(network):
    line = Line({1: METER})
    found = ask(network, line)
    assert found.output == """
  sid 0x1:\x20
    Slave ID data: \\x0C\\xFFPM710
    Device identification: Schneider Electric PM710 v03.110"""
    assert found.data == {"sid 0x1": METER_IN_TABLE}
    assert line.asked == [(1, WHO_ARE_YOU), (1, DESCRIBE_YOURSELF)]
    assert line.calls == 1
    assert network.service == "modbus"


@pytest.mark.parametrize("identity, expected", [
    (introduction(b"\x05\0"), {"Slave ID data": "\\x05\\x00"}),
    (introduction(b"\x01\xffEnergia \xc5\xbc\n"), {"Slave ID data": "\\x01\\xFFEnergia \\xC5\\xBC\\x0A"}),
    (introduction(b""), {"Slave ID data": "<unknown>"}), (b"\x11", {"Slave ID data": "<unknown>"}),
    (introduction(b"PM") + b"710", {"Slave ID data": "PM"}), (b"\x11\x20PM710", {"Slave ID data": "PM710"}),
    (refusal(WHO, 1), {"error": "ILLEGAL FUNCTION"}), (refusal(WHO, 2), {"error": "ILLEGAL DATA ADDRESS"}),
    (refusal(WHO, 3), {"error": "ILLEGAL DATA VALUE"}), (refusal(WHO, 4), {"error": "SLAVE DEVICE FAILURE"}),
    (refusal(WHO, 5), {"error": "ACKNOWLEDGE"}), (refusal(WHO, 6), {"error": "SLAVE DEVICE BUSY"}),
    (refusal(WHO, 7), {"error": "Unknown exception (0x7)"}), (refusal(WHO, 8), {"error": "MEMORY PARITY ERROR"}),
    (refusal(WHO, 255), {"error": "Unknown exception (0xff)"}),
])
def test_introduction(network, identity, expected):
    line = Line({1: {WHO: identity, DESCRIBE: refusal(DESCRIBE, 1)}})
    assert ask(network, line).data == {"sid 0x1": expected}


@pytest.mark.parametrize("answer, expected", [
    (description({2: b"1.2", 0: b"Producent", 1: b"Model"}), "Producent Model 1.2"),
    (description({0: b"Producent", 4: b"Nazwa"}), "Producent Nazwa"),
    (description({0: b"Producent \0\0", 1: b"", 2: b" 1.2 "}), "Producent 1.2"),
    (description({0: "Żółw".encode()}), "\\xC5\\xBB\\xC3\\xB3\\xC5\\x82w"),
    (description({0: b"Producent", 1: b"Model"})[:-2], "Producent Mod"),
    (description({0: b"Producent"})[:-10], None), (description({}), None), (description({0: b""}), None),
    (b"\x2b\x0d\x01\0", None), (refusal(DESCRIBE, 2), None), (None, None),
])
def test_description(network, answer, expected):
    line = Line({1: {WHO: introduction(b"\x01"), DESCRIBE: answer}})
    assert ask(network, line).data["sid 0x1"].get("Device identification") == expected


def test_description_in_parts(network):
    line = Line({1: {WHO: introduction(b"\x01"), DESCRIBE: {
        DESCRIBE_YOURSELF: description({0: b"Producent"}, more=0xFF, following=1),
        b"\x2b\x0e\x01\x01": description({1: b"Model"}, more=0xFF, following=2),
        b"\x2b\x0e\x01\x02": description({2: b"1.2"}),
    }}})
    assert ask(network, line).data["sid 0x1"]["Device identification"] == "Producent Model 1.2"


@pytest.mark.parametrize("more, following", [(0xFF, 0), (0, 3)])
def test_description_without_an_end(network, more, following):
    """Zepsute urządzenie odsyła w kółko do tego samego miejsca albo podaje dalszy ciąg, którego nie ma."""
    line = Line({1: METER | {DESCRIBE: description({0: b"Producent"}, more, following)}})
    assert ask(network, line).data["sid 0x1"]["Device identification"] == "Producent"
    assert len(line.asked) == 2


# ---------------------------------------------------------------------------
# Szukanie
# ---------------------------------------------------------------------------


def test_order_of_questions(network):
    """Najpierw numery, które mają jedyne urządzenia, a 0 na końcu."""
    line = Line({0: METER}, others=NO_ANSWER)
    assert list(ask(network, line, units=None).data) == ["sid 0x0"]
    assert [unit for unit, _question in line.asked] == [1, 255, 247, *range(2, 247), 0, 0]


@pytest.mark.parametrize("others", [NO_ANSWER, NO_PATH, HANG_UP, None])
@pytest.mark.parametrize("unit", [255, 3])
def test_device_is_not_number_one(network, others, unit):
    """nmap poprzestaje na pierwszej odpowiedzi bramy, a urządzenia już nie szuka."""
    line = Line({unit: METER, 5: METER}, others)
    assert ask(network, line).data == {f"sid 0x{unit:x}": METER_IN_TABLE}


@pytest.mark.parametrize("others", [NO_ANSWER, HANG_UP, None])
def test_all_devices(network, others):
    line = Line({3: METER, 2: METER | {WHO: refusal(WHO, 1)}, 255: METER}, others)
    found = ask(network, line, everyone=True).data
    assert list(found.items()) == [
        ("sid 0x2", {"error": "ILLEGAL FUNCTION", "Device identification": "Schneider Electric PM710 v03.110"}),
        ("sid 0x3", METER_IN_TABLE), ("sid 0xff", METER_IN_TABLE)]


@pytest.mark.parametrize("everyone", [False, True])
def test_gateway_without_devices(network, everyone):
    assert ask(network, Line({}, others=NO_PATH), everyone=everyone).output == """
  sid 0x1:\x20
    error: GATEWAY PATH UNAVAILABLE"""
    assert network.service == "modbus"


def test_silence(network):
    """Po pierwszej ciszy czekamy krócej, a drugie pytanie dostają tylko najczęstsze numery."""
    line, started = Line({}), time.perf_counter()
    assert ask(network, line, long_wait_s=0.3) is None and network.service is None
    assert time.perf_counter() - started < 2
    assert line.calls == 1
    assert [unit for unit, question in line.asked if question == WHO_ARE_YOU] == [1, 255, 247, 2, 3, 4, 5, 0]
    assert [unit for unit, question in line.asked if question == DESCRIBE_YOURSELF] == [1, 255, 247]


@pytest.mark.parametrize("others", [HANG_UP, None])
def test_device_that_knows_only_the_other_question(network, others):
    """Tak robi serwer z biblioteki pyModbusTCP: na pierwsze pytanie zrywa połączenie."""
    line = Line(dict.fromkeys([1, 255], METER | {WHO: others}), others)
    texts = {"Device identification": "Schneider Electric PM710 v03.110"}
    sent = []
    assert ask(network, line, everyone=True, trace=sent.append).data == {"sid 0x1": texts, "sid 0xff": texts}
    # Zna już odpowiedź, więc drugi raz nie pyta. Serwer mógłby tego nie zauważyć przed rozłączeniem
    assert sum(": > " in text and r"\x01+\x0e" in text for text in sent) == 1
    assert ask(network, Line({1: {WHO: others, DESCRIBE: refusal(DESCRIBE, 1)}}, others)).data == {
        "sid 0x1": {"error": "ILLEGAL FUNCTION"}}


# ---------------------------------------------------------------------------
# Trudne urządzenia
# ---------------------------------------------------------------------------


def test_late_answers_reach_their_numbers(network):
    """Urządzenie 1 milczy, a pozostałe odpowiadają, gdy pytamy już następne. Na ostatnie jeszcze czekamy."""
    line = Line({2: {WHO: introduction(b"dwa")}, 3: {WHO: introduction(b"trzy")}, 0: {WHO: introduction(b"zero")}},
                delay_s=0.03)
    assert ask(network, line, everyone=True, long_wait_s=0.5).data == {
        "sid 0x0": {"Slave ID data": "zero"}, "sid 0x2": {"Slave ID data": "dwa"},
        "sid 0x3": {"Slave ID data": "trzy"}}


def test_slow_gateway_is_not_flooded(network):
    """Numer 1 przemilczała, ale skoro na następne odpowiada, to czekamy na każdą odpowiedź."""
    line = Line({1: {}, 39: METER}, NO_ANSWER, delay_s=0.05)
    assert ask(network, line, units=range(1, 40), long_wait_s=0.5).data == {"sid 0x27": METER_IN_TABLE}
    assert max(line.waiting) > 1
    assert set(line.waiting[20:]) == {0}


def test_device_that_does_not_number_answers(network):
    assert ask(network, Line({2: METER}, others=NO_ANSWER, numbered=False)).data == {"sid 0x2": METER_IN_TABLE}


def test_one_answer_per_connection(network):
    line = Line({1: METER, 3: METER}, others=NO_ANSWER, answers_per_call=1)
    assert ask(network, line, everyone=True).data == {"sid 0x1": METER_IN_TABLE, "sid 0x3": METER_IN_TABLE}
    assert line.calls == len(line.asked) > 8


def test_device_that_was_busy(network):
    """Poprzednie połączenie, choćby to ze skanu portów, mogło jeszcze zajmować jedyne miejsce."""
    line, calls = Line({1: METER, 255: METER}), []

    async def busy_at_first(say, listen):
        calls.append(1)
        if len(calls) > 1:
            await line(say, listen)

    assert ask(network, busy_at_first).data == {"sid 0x1": METER_IN_TABLE}


@pytest.mark.parametrize("answer", [b"HTTP/1.1 400 Bad Request\r\n\r\n", b"\0\1\0\0\0\1\x01\x11\0\0"])
def test_other_service(network, answer):
    assert ask(network, says(None, answer, None)) is None
    assert network.opened == [(502, False)]


def test_answer_to_something_else(network):
    """Ta sama rozmowa, ale odpowiedź na odczyt rejestrów: to nie przedstawienie się."""
    assert ask(network, Line({1: {WHO: b"\x03\x02\0\x0a", DESCRIBE: b"\x03\x02\0\x0a"}})) is None


def test_not_enough_time(network):
    line = Line({1: METER, 3: METER}, NO_ANSWER)

    async def thinks_long(say, listen):
        await asyncio.sleep(0.04)
        await line(say, listen)

    assert ask(network, thinks_long, everyone=True, patience_s=0.02).data == {
        "sid 0x1": METER_IN_TABLE, "note": "not every sid was checked, this list may be incomplete"}


def test_device_that_stops_accepting_connections(network):
    line = Line({1: METER, 3: METER}, NO_ANSWER, answers_per_call=2)

    async def once(say, listen):
        await line(say, listen)
        del network.tcp[502]

    assert ask(network, once, everyone=True).data == {
        "sid 0x1": {"Slave ID data": "\\x0C\\xFFPM710"},
        "note": "not every sid was checked, this list may be incomplete"}
