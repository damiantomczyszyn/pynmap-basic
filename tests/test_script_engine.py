"""Silnik skryptów: wczytywanie, wybór, argumenty i uruchamianie."""

import asyncio
import contextlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from modbus_server import METER, Line
from servers import MemoryTls, Web, page, report_of

from pynmap.constants import PortState, Protocol
from pynmap.engine import ScanOptions
from pynmap.links import NoAnswer
from pynmap.script_engine import (
    BUILTIN_SCRIPTS,
    Script,
    ScriptError,
    ScriptOptions,
    choose,
    load,
    load_directory,
    parse_arguments,
    script_scan,
)
from pynmap.scripting import Port, http, pick, port_or_service, tls
from pynmap.services import ServiceInfo
from pynmap.timing import TIMING_TEMPLATES

ROOT = Path(__file__).parent.parent

# ---------------------------------------------------------------------------
# Wczytywanie
# ---------------------------------------------------------------------------

GOOD = '''"""
Co robi.

  Wcięte.
"""
CATEGORIES = "safe"
def portrule(host, port):
    return True
async def action(host, port, net):
    return "wynik"
'''


def _file(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_load(tmp_path):
    script = load(_file(tmp_path, "moj-skrypt.v2.py", GOOD))
    assert (script.id, script.description) == ("moj-skrypt.v2", "Co robi.\n\n  Wcięte.")
    assert script.categories == {"safe"} and script.hostrule is None
    assert script.portrule(None, None) is True


@pytest.mark.parametrize("text, message", [
    ("def action(host, port, net): pass", r"nie ma funkcji portrule\(\) ani hostrule\(\)"),
    ("def portrule(host, port): pass", r"nie ma funkcji action\(\)"),
    ("def action(:\n", "wiersz 1: SyntaxError"),
    ("x = 1\n\nif x\n", "wiersz 3: SyntaxError"),
    ("import nie_ma_takiego", "ModuleNotFoundError: No module named"),
    ("1/0", "ZeroDivisionError"),
])
def test_file_that_is_not_a_script(tmp_path, text, message):
    with pytest.raises(ScriptError, match=message) as info:
        load(_file(tmp_path, "zly.py", text))
    assert "zly.py" in str(info.value)


def test_built_in_scripts():
    """Każdy ma opis, kategorie i nazwę zgodną z plikiem. Domyślne muszą być bezpieczne."""
    scripts = load_directory(BUILTIN_SCRIPTS)
    assert len(scripts) >= 27
    known = {"auth", "default", "discovery", "intrusive", "safe", "vuln"}
    for script in scripts:
        assert script.description.partition("\n")[0].endswith("."), script.id
        assert script.categories and script.categories <= known, script.id
        assert "default" not in script.categories or "safe" in script.categories, script.id
        assert not {"safe", "intrusive"} <= script.categories, script.id
        assert asyncio.iscoroutinefunction(script.action), script.id


def test_documentation_lists_every_script():
    """W tabeli w docs/skrypty.md domyślne są pogrubione."""
    text = (Path(__file__).parent.parent / "docs/skrypty.md").read_text(encoding="utf-8")
    table = text.partition("## Co jest w zestawie")[2].partition("\n---")[0]
    rows = [line.split("|")[1].strip() for line in table.splitlines() if line.startswith("| ")][1:]
    assert sorted(rows) == sorted(
        f"**`{script.id}`**" if "default" in script.categories else f"`{script.id}`"
        for script in load_directory(BUILTIN_SCRIPTS))


# ---------------------------------------------------------------------------
# Wybór
# ---------------------------------------------------------------------------


def _script(name, action=None, categories=(), portrule=lambda host, port: True, hostrule=None):
    async def nothing(host, port, net):
        return None

    return Script(name, Path(f"{name}.py"), "", frozenset(categories), portrule, hostrule,
                  action or nothing)


AVAILABLE = [
    _script("banner", categories=["discovery", "safe"]),
    _script("ftp-anon", categories=["auth", "default", "safe"]),
    _script("http-robots.txt", categories=["default", "safe"]),
    _script("http-title", categories=["default", "discovery", "safe"]),
    _script("wylacz-swiatlo", categories=["intrusive"]),
]


@pytest.mark.parametrize("rules, names", [
    ("http-title", "http-title"),
    ("HTTP-Title.py", "http-title"), ("http-title.nse", "http-title"),
    ("http-*", "http-robots.txt http-title"), ("*-t?tle", "http-title"),
    ("default", "ftp-anon http-robots.txt http-title"), ("AUTH", "ftp-anon"),
    ("banner, http-title ,", "banner http-title"), ("http-title,default,http-title", "ftp-anon http-robots.txt http-title"),
    ("all", "banner ftp-anon http-robots.txt http-title wylacz-swiatlo"),
    ("not default", "banner wylacz-swiatlo"),
    ("default and not http-*", "ftp-anon"), ("default AND NOT (http-* or auth)", ""),
    ("discovery and default", "http-title"), ("auth or intrusive", "ftp-anon wylacz-swiatlo"),
    # `and` wiąże mocniej, jak wszędzie
    ("auth or intrusive and discovery", "ftp-anon"), ("(auth or intrusive) and discovery", ""),
    ("not not auth", "ftp-anon"), ("(((auth)))", "ftp-anon"),
])
def test_choosing(rules, names):
    if names:
        assert [script.id for script in choose(rules, AVAILABLE)] == names.split()
    else:
        with pytest.raises(ScriptError, match="nie pasuje do żadnego"):
            choose(rules, AVAILABLE)


@pytest.mark.parametrize("rules, by_name", [
    ("http-title", True), ("http-*", True), ("default", False), ("default,http-title", True),
    ("http-title,default", True), ("safe and http-*", True), ("all", False),
])
def test_script_chosen_by_name_says_more(rules, by_name):
    chosen = {script.id: script for script in choose(rules, AVAILABLE)}
    assert chosen["http-title"].by_name is by_name


def test_forced():
    chosen = {script.id: script.forced for script in choose("+http-*,default,banner", AVAILABLE)}
    assert chosen == {"banner": False, "ftp-anon": False, "http-robots.txt": True, "http-title": True}


@pytest.mark.parametrize("rules, message", [
    ("nieznany", r"'nieznany' nie pasuje do żadnego skryptu, kategorii \(auth, default, discovery, "
                 r"intrusive, safe\), pliku"),
    ("htpp-title", r"katalogu\. Może chodziło o http-title\? Listę"), ("defualt", r"chodziło o default\?"),
    ("nieznany", r"katalogu\. Listę skryptów"),
    ("default and", "niedokończone wyrażenie"), ("and default", "niedokończone wyrażenie"),
    ("not", "niedokończone"), ("(default", r"brakuje '\)'"), ("()", "niedokończone"),
    ("default auth", "nie rozumiem 'auth'"), ("default)", r"nie rozumiem '\)'"),
])
def test_bad_rules(rules, message):
    with pytest.raises(ScriptError, match=message):
        choose(rules, AVAILABLE)


@pytest.mark.parametrize("folder", ["skrypty", "moje skrypty (nowe)"])
def test_scripts_from_disk(tmp_path, folder, monkeypatch):
    """Plik, plik bez .py i katalog. Na Windowsie w ścieżce prawie zawsze jest spacja."""
    (tmp_path / folder).mkdir()
    path = _file(tmp_path / folder, "moj.py", GOOD)
    _file(tmp_path / folder, "http-title.py", GOOD)
    for rule in (path, path.with_suffix("")):
        script, = choose(str(rule), AVAILABLE)
        assert (script.id, script.path, script.by_name) == ("moj", path, True)
    assert [script.id for script in choose(f"auth,+{tmp_path / folder}", AVAILABLE)] == [
        "ftp-anon", "http-title", "moj"]
    monkeypatch.chdir(tmp_path)
    assert [script.id for script in choose(folder, AVAILABLE)] == ["http-title", "moj"]


def test_empty_directory(tmp_path):
    with pytest.raises(ScriptError, match="nie ma skryptów"):
        choose(str(tmp_path), AVAILABLE)


def test_name_beats_a_file(tmp_path, monkeypatch):
    """Katalog `default` w bieżącym miejscu nie może przesłonić kategorii."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "default").mkdir()
    assert len(choose("default", AVAILABLE)) == 3


# ---------------------------------------------------------------------------
# --script-args
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("text, values", [
    ("", {}), ("user=ala", {"user": "ala"}), (" a = 1 , b=2,", {"a": "1", "b": "2"}),
    ("glosno", {"glosno": True}), ("a=1,glosno", {"a": "1", "glosno": True}),
    ('a="x, y={}",b=\'z"\'', {"a": "x, y={}", "b": 'z"'}), (r'a="\"\\"', {"a": '"\\'}),
    ("a={1,2}", {"a": ["1", "2"]}), ("a={k=v,l={x}},b=", {"a": {"k": "v", "l": ["x"]}, "b": ""}),
    ("a={}", {"a": []}), ("mqtt-subscribe.topic=dom/#", {"mqtt-subscribe.topic": "dom/#"}),
    ("a=1\nb=2", None), ("http.useragent=Mozilla/5.0 (X11)", {"http.useragent": "Mozilla/5.0 (X11)"}),
])
def test_arguments(text, values):
    if values is None:
        with pytest.raises(ScriptError):
            parse_arguments(text)
    else:
        assert parse_arguments(text) == values


@pytest.mark.parametrize("text", ["a={1", "a=1}", 'a="b" c', "{a}}", "a={b}c"])
def test_bad_arguments(text):
    with pytest.raises(ScriptError, match="--script-args"):
        parse_arguments(text)


# ---------------------------------------------------------------------------
# Reguły
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("port, fits", [
    (Port(5000), True), (Port(5001, service="pogoda"), True), (Port(5001), False),
    (Port(5000, "udp"), False),
    # -sV wie lepiej niż numer portu
    (Port(5000, service="http", identified=True), False),
    (Port(9999, service="pogoda", identified=True), True),
])
def test_port_or_service(port, fits):
    assert port_or_service(5000, "pogoda")(None, port) is fits


def test_port_or_service_accepts_collections():
    assert port_or_service(range(1, 5))(None, Port(4))
    assert port_or_service(4, protocol="udp")(None, Port(4, "udp"))
    assert port_or_service(4)(None, Port(4, service="cos", identified=True))   # sam numer wystarczy


@pytest.mark.parametrize("port, is_http, is_tls", [
    (Port(80, service="http"), True, False), (Port(443, service="https"), True, True),
    (Port(8123), True, False), (Port(8443), True, True), (Port(993, service="imaps"), False, True),
    (Port(4444, service="http", tls=True, identified=True), True, True),
    (Port(443, service="ssh", identified=True), False, False), (Port(443, "udp"), False, False),
])
def test_common_rules(port, is_http, is_tls):
    assert (http(None, port), tls(None, port)) == (is_http, is_tls)


# ---------------------------------------------------------------------------
# Uruchamianie
# ---------------------------------------------------------------------------


def _returns(value):
    async def action(host, port, net):
        return value

    return action


def _raises(exc):
    async def action(host, port, net):
        raise exc

    return action


def _outputs(report):
    """{port albo None: {skrypt: tekst}}"""
    found = {result.port: {one.id: one.output for one in result.scripts}
             for result in report.results if result.scripts}
    return found | ({None: {one.id: one.output for one in report.scripts}} if report.scripts else {})


@pytest.mark.parametrize("value, output, data", [
    ("tekst", "tekst", None), (5, "5", 5), (True, "true", True), (0, "0", 0),
    ({"a": 1, "b": None, "c": ["x", "y"]}, "\n  a: 1\n  c: \n    x\n    y", {"a": 1, "c": ["x", "y"]}),
    (["x", {"k": True}], "\n  x\n  \n    k: true", ["x", {"k": True}]),
    (({"a": 1}, "ładniej"), "ładniej", {"a": 1}), ((None, "sam tekst"), "sam tekst", None),
    ({b"a": b"\xff"}, "\n  a: \\xff", {"a": "\\xff"}), ({1: {2}}, "\n  1: \n    2", {"1": [2]}),
    ("pół \ud800 znaku", "pół \\ud800 znaku", None),
])
def test_what_a_script_can_return(network, value, output, data):
    network.tcp[80] = None
    result = network.run(_script("moj", _returns(value)))
    assert (result.id, result.output, result.data) == ("moj", output, data)


FROM_VERSION_SCAN = ServiceInfo("http", "nginx", "1.0", "Debian", ostype="Linux", cpe=("cpe:/a:f5:nginx:1.0",))
UNKNOWN = ServiceInfo(confidence=3, unknown_reply=("NULL", b"?"))


@pytest.mark.parametrize("known, told, expected", [
    (None, {"name": "http", "product": "Kamera", "version": "1.0", "extrainfo": "HD", "cpe": "cpe:/a:x:y"},
     ServiceInfo("http", "Kamera", "1.0", "HD", cpe=("cpe:/a:x:y:1.0",))),
    (UNKNOWN, {"name": "kamera", "cpe": "cpe:/a:x:y"}, ServiceInfo("kamera", cpe=("cpe:/a:x:y",))),
    # To, czego skrypt nie wie, zostaje z -sV
    (FROM_VERSION_SCAN, {"version": "2.0", "cpe": "cpe:/a:f5:nginx"}, replace(
        FROM_VERSION_SCAN, version="2.0", cpe=("cpe:/a:f5:nginx:1.0", "cpe:/a:f5:nginx:2.0"))),
    (FROM_VERSION_SCAN, {"version": "1.0", "cpe": "cpe:/a:f5:nginx"}, FROM_VERSION_SCAN),
    (ServiceInfo("http", tls=True), {"product": "Kamera"}, ServiceInfo("http", "Kamera", tls=True)),
    (FROM_VERSION_SCAN, {"name": None, "product": "", "version": " ", "extrainfo": 0}, FROM_VERSION_SCAN),
    (UNKNOWN, {"cpe": "cpe:/a:x:y"}, UNKNOWN), (None, {}, None),
    # Wersję podaje obcy serwer, więc może być czymkolwiek
    (None, {"version": "1.0 \x1b[31m\n", "cpe": "cpe:/a:x:y"},
     ServiceInfo(version="1.0 .[31m.", cpe=("cpe:/a:x:y:1.0_.%5B31m.",))),
    (None, {"version": ["1", 2]}, ServiceInfo(version="['1', 2]")),
    (None, {"product": "x" * 1000}, ServiceInfo(product="x" * 75 + "...")),
])
def test_what_a_script_can_tell_about_the_service(network, known, told, expected):
    async def tell(net):
        net.identify(**told)

    network.tcp[80] = None
    network.scan(_asks(tell), known=known)
    assert network.report.results[0].service == expected


@pytest.mark.parametrize("known, app, expected", [
    (None, ("Zigbee2MQTT", "2.15"), "http Zigbee2MQTT 2.15"), (None, ("Tasmota", "1", "ESP32"), "http Tasmota 1 (ESP32)"),
    (UNKNOWN, ("Home Assistant",), "http Home Assistant"),
    # Za serwerem, który tylko pośredniczy
    (ServiceInfo("http-proxy", "nginx", "1.24"), ("Zigbee2MQTT", "2.15", "x"), "http nginx 1.24 (Zigbee2MQTT 2.15)"),
    (ServiceInfo("http", "nginx", "1.24", "Ubuntu"), ("WLED", "0.15"), "http nginx 1.24 (Ubuntu; WLED 0.15)"),
    (ServiceInfo("http", "nginx", "1.24", "Ubuntu; Zigbee2MQTT"), ("Zigbee2MQTT", "2.15"),
     "http nginx 1.24 (Ubuntu; Zigbee2MQTT 2.15)"),
    (ServiceInfo("http", "nginx", None, "Zigbee2MQTT 2.15"), ("Zigbee2MQTT", "2.15"), "http nginx (Zigbee2MQTT 2.15)"),
    (ServiceInfo("http", "aiohttp", "3.11", "Python 3.13; Home Assistant"), ("Home Assistant",),
     "http aiohttp 3.11 (Python 3.13; Home Assistant)"),
    # Ten sam program, więc liczy się to, co dokładniejsze
    (ServiceInfo("http", "WLED"), ("WLED", "0.15"), "http WLED 0.15"),
    (ServiceInfo("http", "Shelly httpd", "1.0"), ("Shelly SNSW-001", "1.4"), "http Shelly SNSW-001 1.4"),
    (ServiceInfo("http", "Shelly httpd", "1.0"), ("Shelly",), "http Shelly httpd 1.0"),
    (ServiceInfo("http", "Home Assistant", None, "not set up yet"), ("Home Assistant",),
     "http Home Assistant (not set up yet)"),
])
def test_program_behind_a_website(network, known, app, expected):
    async def tell(net):
        net.identify_app(*app, cpe="cpe:/a:x:y")

    network.tcp[80] = None
    network.scan(_asks(tell), known=known)
    assert network.service == expected
    info = network.report.results[0].service
    assert info.cpe == (f"cpe:/a:x:y:{app[1]}" if len(app) > 1 else "cpe:/a:x:y",) and info.recognised


@pytest.mark.parametrize("known, expected", [(None, None), (ServiceInfo("http", "nginx", "1.24"), "http nginx 1.24")])
def test_program_without_a_name(network, known, expected):
    async def tell(net):
        net.identify_app(None, "2.15", "x", "cpe:/a:x:y")

    network.tcp[80] = None
    network.scan(_asks(tell), known=known)
    assert network.service == expected


@pytest.mark.parametrize("encrypted, expected", [(True, "ssl/http Kamera"), (False, "http Kamera")])
def test_encrypted_website(network, encrypted, expected):
    async def tell(net):
        await net.http_get()
        net.identify_app("Kamera")

    network.tcp[443] = Web({"/": "x"})
    if encrypted:
        network.encrypted[443] = MemoryTls()
    network.scan(_asks(tell))
    assert network.service == expected


@pytest.mark.parametrize("value", [None, "", " \n", {}, [], {"a": None}, (None, ""), ([], None)])
def test_nothing_to_say(network, value):
    network.tcp[80] = None
    assert network.run(_script("moj", _returns(value))) is None


def test_where_scripts_run(network):
    """portrule dla każdego otwartego portu, hostrule raz na hosta."""
    seen = []

    async def action(host, port, net):
        seen.append(port and (port.number, port.protocol))
        assert host.ip == "10.0.0.5" and [p.number for p in host.ports] == [22, 80, 53]
        assert host.port(53, "udp").number == 53 and host.port(53) is None
        return "ok"

    network.tcp.update({22: None, 80: None})
    network.udp[53] = None
    report = network.scan(
        _script("portowy", action, portrule=lambda host, port: port.number != 22),
        _script("hosta", action, portrule=None, hostrule=lambda host: host.port(80) is not None),
        _script("nigdy", action, portrule=None, hostrule=lambda host: False))
    assert sorted(seen, key=str) == [(53, "udp"), (80, "tcp"), None]
    assert _outputs(report) == {80: {"portowy": "ok"}, 53: {"portowy": "ok"}, None: {"hosta": "ok"}}


@pytest.mark.parametrize("state, runs", [
    (PortState.OPEN, True), (PortState.OPEN_FILTERED, True), (PortState.FILTERED, False),
    (PortState.CLOSED, False), (PortState.UNFILTERED, False),
])
def test_only_ports_that_may_be_open(network, state, runs):
    network.udp[53] = None
    report = network.scan(_script("moj", _returns("ok")), state=state)
    assert bool(_outputs(report)) is runs


@pytest.mark.parametrize("path, value", [
    ((), {"wifi": {"ssid": "Dom"}, "leds": 0}), (("leds",), 0), (("wifi", "ssid"), "Dom"),
    (("wifi", "nie ma"), None), (("leds", "count"), None), (("wifi", "ssid", "x"), None), (("nie ma", "x"), None)])
def test_pick(path, value):
    """Odpowiedź układa obcy serwer, więc po drodze może być cokolwiek."""
    assert pick({"wifi": {"ssid": "Dom"}, "leds": 0}, *path) == value


def test_forced_script_ignores_its_rule(network):
    network.tcp[80] = None
    never = _script("moj", _returns("ok"), portrule=lambda host, port: False)
    assert network.run(never) is None
    assert network.run(replace(never, forced=True)).output == "ok"


def test_results_are_sorted_by_name(network):
    def slow(name, delay):
        async def action(host, port, net):
            await asyncio.sleep(delay)
            return "ok"

        return _script(name, action)

    network.tcp[80] = None
    report = network.scan(slow("c", 0), slow("a", 0.05), slow("b", 0.02))
    assert list(_outputs(report)[80]) == ["a", "b", "c"]


def test_error_in_a_script_does_not_stop_the_others(network, capfd):
    network.tcp[80] = None
    scripts = (_script("dobry", _returns("ok")), _script("zly", _raises(KeyError("mac"))),
               _script("zla-regula", portrule=lambda host, port: port.nie_ma))
    found = _outputs(network.scan(*scripts))[80]
    assert found["dobry"] == "ok"
    assert found["zly"] == "BŁĄD w skrypcie: KeyError: 'mac' (więcej: -d)"
    assert found["zla-regula"].startswith("BŁĄD w skrypcie: AttributeError")
    assert capfd.readouterr() == ("", "")
    assert "(więcej" not in _outputs(network.scan(scripts[1], debug=True))[80]["zly"]
    assert "Traceback" in capfd.readouterr().err


@pytest.mark.parametrize("exc", [
    NoAnswer("to nie HTTP"), ConnectionResetError("reset"), OSError("cokolwiek"), asyncio.TimeoutError()])
def test_service_that_does_not_want_to_talk_is_not_an_error(network, exc):
    network.tcp[80] = None
    lines = []
    assert network.run(_script("moj", _raises(exc)), trace=lines.append) is None
    assert lines == [f"moj 10.0.0.5 80/tcp: koniec: {exc or 'TimeoutError'}"]


def test_ordinary_function_runs_in_its_own_thread(network):
    """Skrypt bez async może czekać na sieć po swojemu i nie zatrzymuje reszty."""
    both = threading.Barrier(2, timeout=5)

    def action(host, port, net):
        both.wait()                                  # przejdzie, tylko gdy działają naraz
        return threading.current_thread() is not threading.main_thread()

    network.tcp.update({1: None, 2: None})
    assert _outputs(network.scan(_script("moj", action))) == {1: {"moj": "true"}, 2: {"moj": "true"}}


def test_exception_in_an_ordinary_function(network):
    def action(host, port, net):
        raise LookupError("nie ma")

    network.tcp[80] = None
    assert "LookupError: nie ma" in network.run(_script("moj", action)).output


async def _sleeps(host, port, net):
    try:
        await asyncio.sleep(5)
    finally:
        await asyncio.sleep(0.05)                    # sprzątanie też może chwilę trwać


def _blocks(host, port, net):
    time.sleep(5)


@pytest.mark.parametrize("action", [_sleeps, _blocks])
def test_time_limit(network, action):
    """O przerwanym skrypcie mówimy, żeby nie wyglądało, że nie miał nic do powiedzenia."""
    network.tcp[80] = None
    started = time.monotonic()
    result = network.run(_script("moj", action), timeout_s=0.1)
    assert result.output == "przerwany po 0.1 s (--script-timeout)"
    assert time.monotonic() - started < 3


def test_no_time_limit(network):
    async def action(host, port, net):
        await asyncio.sleep(0.1)
        return "ok"

    network.tcp[80] = None
    assert network.run(_script("moj", action), timeout_s=0).output == "ok"


def test_host_timeout_covers_scripts(network):
    """Gdy kończy się czas hosta, a nie skryptu, wyniku po prostu nie ma."""
    network.tcp[80] = None
    opts = ScanOptions(host_timeout_s=0.2)
    started = time.monotonic()
    assert network.run(_script("moj", _sleeps), opts=opts) is None
    assert network.run(_script("moj", _returns("ok")), opts=opts).output == "ok"
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("opts, most", [
    (ScanOptions(), 20), (ScanOptions(timing=TIMING_TEMPLATES[4]), 30),
    (ScanOptions(timing=TIMING_TEMPLATES[2]), 1), (ScanOptions(max_parallelism=3), 3),
])
def test_how_many_at_once(network, opts, most):
    now = highest = 0

    async def action(host, port, net):
        nonlocal now, highest
        now += 1
        highest = max(highest, now)
        await asyncio.sleep(0.01)
        now -= 1

    network.tcp.update(dict.fromkeys(range(1, 41)))
    network.scan(_script("moj", action), opts=opts)
    assert highest == most


def test_progress(network, monkeypatch):
    monkeypatch.setattr("pynmap.script_engine.CHECK_EVERY_S", 0.05)

    async def action(host, port, net):
        await asyncio.sleep(0.05 * port.number)

    seen = []
    network.tcp.update(dict.fromkeys(range(1, 9)))
    network.scan(_script("moj", action),
                 opts=ScanOptions(on_progress=lambda share: seen.append(share())))
    assert len(seen) >= 2 and seen == sorted(seen) and 0 <= seen[0] < 1


# ---------------------------------------------------------------------------
# Co widzi skrypt
# ---------------------------------------------------------------------------


def _asks(ask, **details):
    """Skrypt, który zwraca wynik ask(net)."""
    async def action(host, port, net):
        return await ask(net)

    return _script("moj", action, **details)


def test_port_details():
    report = report_of("10.0.0.5", {Protocol.TCP: [80, 81, 82, 83]}, name="kamera.lan")
    for result, service in zip(report.results, [
        ServiceInfo("http", "nginx", "1.2", tls=True), ServiceInfo(confidence=3), None, None], strict=True):
        result.service = service
    report.target.mac = "AA:BB:CC:00:11:22"
    seen = []

    async def action(host, port, net):
        seen.append(port)
        assert (host.name, host.mac) == ("kamera.lan", "AA:BB:CC:00:11:22")

    script_scan([report], ScanOptions(), ScriptOptions(
        [_script("moj", action)], lambda port, _protocol: {81: "hosts2-ns", 82: "xfer"}.get(port)))
    assert seen == [
        Port(80, service="http", product="nginx", version="1.2", tls=True, identified=True),
        Port(81, service="hosts2-ns"), Port(82, service="xfer"), Port(83, service="unknown")]


@pytest.mark.parametrize("args, value", [
    ("moj.path=/a,path=/b", "/a"), ("path=/b", "/b"), ("inny.path=/c", "/"), ("", "/")])
def test_script_arguments(network, args, value):
    async def ask(net):
        return net.arg("path", "/")

    network.tcp[80] = None
    assert network.run(_asks(ask), args=args).output == value


def test_verbosity(network):
    async def ask(net):
        return net.verbose

    network.tcp[80] = None
    assert network.run(_asks(ask), verbose=1).data == 1
    assert network.run(replace(_asks(ask), by_name=True), verbose=1).data == 2


async def _upper(say, listen):
    while data := await listen():
        await say(data.upper())


def test_one_question(network):
    network.tcp[80] = network.udp[53] = _upper
    report = network.scan(_asks(lambda net: net.ask("halo")))
    assert _outputs(report) == {80: {"moj": "HALO"}, 53: {"moj": "HALO"}}


def test_question_for_another_port(network):
    """Skrypt hosta nie ma „swojego” portu, więc podaje numer."""
    network.tcp[80], network.udp[137] = None, _upper
    ask = _asks(lambda net: net.ask("x", 137, "udp"), portrule=None, hostrule=lambda host: True)
    assert network.run(ask).output == "X"


def test_listening_without_a_question(network):
    async def greets(say, listen):
        await say(b"witaj")

    network.tcp[21] = greets
    assert network.run(_asks(lambda net: net.ask())).output == "witaj"


async def _hangs_up(say, listen):
    await listen()


def test_hanging_up_is_not_an_answer(network):
    network.tcp[80] = _hangs_up
    lines = []
    assert network.run(_asks(lambda net: net.ask("x")), trace=lines.append) is None
    assert lines == ["moj 10.0.0.5 80/tcp: > x (1 B)",
                     "moj 10.0.0.5 80/tcp: koniec: rozłączenie bez odpowiedzi"]


def test_lost_datagram_is_sent_again(network, monkeypatch):
    monkeypatch.setattr("pynmap.scripting._UDP_WAITS_S", (0.05, 0.1, 0.2))
    heard = []

    async def answers_the_third(say, listen):
        while True:
            heard.append(await listen())
            if len(heard) == 3:
                await say(b"jestem")

    network.udp[161] = answers_the_third
    assert network.run(_asks(lambda net: net.ask("halo"))).output == "jestem"
    assert heard == [b"halo"] * 3


def test_udp_silence_ends_the_script(network, monkeypatch):
    monkeypatch.setattr("pynmap.scripting._UDP_WAITS_S", (0.02, 0.02))
    heard = []

    async def silent(say, listen):
        while True:
            heard.append(await listen())

    network.udp[161] = silent
    assert network.run(_asks(lambda net: net.ask("halo"))) is None
    assert heard == [b"halo"] * 2


def test_encryption_follows_the_port(network):
    """TLS włącza się samo na znanych portach i po -sV, a skrypt może zdecydować inaczej."""
    async def ask(net):
        async with net.connect() as connection:
            await connection.send("x")
            return connection.certificate is not None

    network.tcp.update({993: _upper, 4444: _upper})
    network.encrypted[993] = MemoryTls()
    assert _outputs(network.scan(_asks(ask))) == {993: {"moj": "true"}, 4444: {"moj": "false"}}
    network.opened.clear()
    network.scan(_asks(lambda net: net.ask("x", 4444, encrypted=True)),
                 _asks(lambda net: net.ask("x", 993, encrypted=False)))
    assert set(network.opened) == {(4444, True), (993, False)}


def test_connection_is_closed_at_once(network):
    """Od razu, a nie dopiero na końcu skanu: małe urządzenie ma tylko kilka miejsc."""
    ended = []

    async def waits(say, listen):
        try:
            await say(b"witaj")
            await listen()
        finally:
            ended.append(True)

    async def ask(net):
        with contextlib.suppress(KeyError):
            async with net.connect() as connection:
                await connection.receive()
                raise KeyError("blad w srodku rozmowy")
        await asyncio.sleep(0.05)
        return len(ended)

    network.tcp[80] = waits
    assert network.run(_asks(ask)).output == "1"


def test_scripts_share_web_pages(network):
    network.tcp[8080] = web = Web({"/": page(status="302 Found", Location="/a"), "/a": "tekst"})

    async def ask(net):
        text = (await net.http_get()).text
        return f"{text} {net.https()}"

    async def fresh(net):
        return (await net.http_request("HEAD", "/b", {"X": "y"})).status

    async def other_port(net):
        return (await net.http_get("/a", port=8080)).text

    async def action(host, port, net):
        return await other_port(net)

    network.tcp[22] = None
    scripts = [_script(name, _asks(ask).action, portrule=http) for name in "abc"]
    scripts += [_script("d", _asks(fresh).action, portrule=http),
                _script("e", action, portrule=port_or_service(22))]
    found = _outputs(network.scan(*scripts, args='http.useragent="Kontrola 1.0"'))
    assert found[8080] == dict.fromkeys("abc", "tekst False") | {"d": "404"}
    assert found[22] == {"e": "tekst"}
    assert sorted(web.asked) == ["GET /", "GET /a", "HEAD /b"]
    assert all(b"User-Agent: Kontrola 1.0\r\n" in request for request in web.requests)


@pytest.mark.parametrize("host, name, header", [
    ("10.0.0.5", None, b"Host: 10.0.0.5:81\r\n"), ("10.0.0.5", "kamera.lan", b"Host: kamera.lan:81\r\n"),
    ("fe80::1%eth0", None, b"Host: [fe80::1]:81\r\n"),       # nazwa interfejsu to nasza sprawa
])
def test_name_of_the_website(network, host, name, header):
    network.tcp[81] = web = Web({"/": "x"})

    async def ask(net):
        await net.http_get()

    network.scan(_asks(ask), host=host, name=name)
    assert header in web.requests[0]


def test_trace_hides_nothing_but_stays_on_one_line(network):
    async def talk(say, listen):
        await listen()
        await say(b"\x00\x1b[31m\r\n\xff" + b"x" * 400)

    network.tcp[80] = talk
    lines = []
    network.scan(_asks(lambda net: net.ask("a\tb\\")), trace=lines.append)
    assert lines == ["moj 10.0.0.5 80/tcp: > a\\tb\\ (4 B)",
                     "moj 10.0.0.5 80/tcp: < \\x00\\x1b[31m\\r\\n\\xff" + "x" * 291 + "... (409 B)"]


# ---------------------------------------------------------------------------
# Prawdziwa sieć i cały program
# ---------------------------------------------------------------------------


def test_real_sockets(servers, udp_server, closed_port):
    async def talk(say, listen):
        await say((await listen()).upper())

    port, udp = servers.tcp(talk), udp_server(lambda data: data[::-1]).port
    report = report_of("127.0.0.1", {Protocol.TCP: [port, closed_port], Protocol.UDP: [udp]})
    script_scan([report], ScanOptions(), ScriptOptions(
        [_asks(lambda net: net.ask("halo"))], lambda port, _protocol: None))
    assert _outputs(report) == {port: {"moj": "HALO"}, udp: {"moj": "olah"}}


@pytest.mark.parametrize("options, table, service", [
    ((), ["PORT STATE SERVICE", "{}/tcp open modbus"], 'name="modbus" method="probed" conf="10"'),
    (("-sV", "--version-intensity", "0"), ["PORT STATE SERVICE VERSION", "{}/tcp open modbus"], 'name="modbus"'),
])
def test_service_told_by_a_script_is_in_every_format(servers, tmp_path, options, table, service):
    """Kolumna VERSION należy do -sV, ale w plikach jest wszystko, jak w nmapie."""
    port = servers.tcp(Line({1: METER}))
    done = subprocess.run(
        [sys.executable, "-m", "pynmap", "-sT", "-Pn", "-n", "-p", str(port), *options, "--script",
         "+modbus-discover", "-oX", "x", "-oG", "g", "-oJ", "j", "127.0.0.1"], capture_output=True, text=True,
        timeout=60, cwd=tmp_path, env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(ROOT)},
        encoding="utf-8")
    shown = [" ".join(line.split()) for line in done.stdout.splitlines()]
    at = shown.index(table[0])
    assert shown[at + 1].startswith(table[1].format(port)), done.stdout
    assert service in (tmp_path / "x").read_text(encoding="utf-8")
    assert f"{port}/open/tcp//modbus//" in (tmp_path / "g").read_text(encoding="utf-8")
    (host,) = json.loads((tmp_path / "j").read_text(encoding="utf-8"))["hosts"]
    assert host["ports"][0]["service"] == "modbus" and host["ports"][0]["version"]["recognised"]


def test_blocked_script_does_not_hold_the_program(tmp_path, listener):
    """Zwykłej funkcji nie da się przerwać, ale program kończy się bez niej."""
    script = _file(tmp_path, "zawieszony.py", GOOD.replace("async def", "def").replace(
        'return "wynik"', "import time; time.sleep(30)"))
    started = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-m", "pynmap", "-sT", "-Pn", "-n", "-p", str(listener), "--script", str(script),
         "--script-timeout", "300ms", "127.0.0.1"], capture_output=True, text=True, timeout=25,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"}, encoding="utf-8")
    assert time.monotonic() - started < 20
    assert "|_zawieszony: przerwany po 0.3 s (--script-timeout)" in done.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="na Windowsie nie da się wysłać Ctrl+C procesowi")
def test_interrupted_scripts_end_quietly(servers):
    """Ctrl+C w trakcie skryptów: porty są w raporcie, a na ekranie nie ma śladu stosu."""
    async def silent(say, listen):
        while await listen():
            pass

    port = servers.tcp(silent)
    program = subprocess.Popen(
        [sys.executable, "-X", "dev", "-m", "pynmap", "-sT", "--script", "+http-*", "-Pn", "-n",
         "-p", str(port), "127.0.0.1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 20
    while len(servers.heard[port]) < 2 and time.monotonic() < deadline:     # skan, potem skrypty
        time.sleep(0.05)
    program.send_signal(signal.SIGINT)
    out, err = program.communicate(timeout=20)
    assert program.returncode == 130
    assert f"{port}/tcp open" in out
    assert "Traceback" not in err and "never retrieved" not in err and "never awaited" not in err
