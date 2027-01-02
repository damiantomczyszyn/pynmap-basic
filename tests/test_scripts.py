"""
Wbudowane skrypty. Odpowiedzi serwerów są prawdziwe (nagrane w sieci testowej)
albo ułożone według dokumentacji protokołu.
"""

import asyncio
import base64
import hashlib
import json
import struct
import time
from dataclasses import replace

import pytest
from ntlm_server import challenge, in_credssp
from servers import MemoryTls, Web, certificate, page

from pynmap import ntlm
from pynmap.dnsmessage import PTR, SRV, TXT, A
from pynmap.script_engine import BUILTIN_SCRIPTS, load
from pynmap.scripting import Host, Port

HTTP = {80: "http"}


def _dialog(*steps, then=None):
    """
    Serwer, który trzyma się scenariusza: bajty wysyła, a czego się spodziewa,
    to sprawdza. Krotka (treść,) to oczekiwane pytanie, a None to „cokolwiek”.
    """
    async def talk(say, listen):
        for step in steps:
            if step is None:
                await listen()
            elif isinstance(step, tuple):
                heard = b""
                while len(heard) < len(step[0]):
                    heard += await listen()
                assert heard == step[0]
            else:
                await say(step)
        if then != "koniec":
            await listen()

    return talk


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


def _web(network, script, pages, **options):
    network.tcp[80] = web = Web({name: page(body) if isinstance(body, bytes) and
                                 not body.startswith(b"HTTP") else body for name, body in pages.items()})
    result = network.run(script, services=HTTP, **options)
    network.asked = web.asked
    return result


@pytest.mark.parametrize("root, output, data", [
    ("<html><head><title>Kamera</title>", "Kamera", {"title": "Kamera"}),
    ("<TITLE lang=pl>\n Panel &amp;\t menu \n</TITLE>", "Panel & menu", {"title": "\n Panel &\t menu \n"}),
    ("<title>" + "d" * 70 + "</title>", "d" * 62 + "...", {"title": "d" * 70}),
    (page("x", Content_Type="text/plain"), "Site doesn't have a title (text/plain).", {}),
    (page("<title> </title>"), "Site doesn't have a title.", {"title": " "}),
    (page("<title>404 Not Found</title>", "404 Not Found"), "404 Not Found", {"title": "404 Not Found"}),
    (page(status="302 Found", Location="/a"), "Panel\nRequested resource was /a",
     {"title": "Panel", "redirect_url": "/a"}),
    (page(status="301 Moved", Location="https://obcy.lan/"),
     "Did not follow redirect to https://obcy.lan/", {"redirect_url": "https://obcy.lan/"}),
])
def test_http_title(network, root, output, data):
    result = _web(network, "http-title", {"/": root, "/a": "<title>Panel</title>"})
    assert (result.output, result.data) == (output, data)


def test_http_title_of_another_page(network):
    assert _web(network, "http-title", {"/a": "<title>A</title>"},
                args="http-title.path=/a").output == "A"


@pytest.mark.parametrize("allow, by_name, output", [
    ("GET, HEAD, POST,OPTIONS", True, "\n  Supported Methods: GET HEAD POST OPTIONS"),
    ("GET, HEAD, POST,OPTIONS", False, None),
    ("GET,TRACE,PUT", False, "\n  Potentially risky methods: TRACE PUT"),
    ("GET,TRACE", True, "\n  Supported Methods: GET TRACE HEAD OPTIONS\n  Potentially risky methods: TRACE"),
])
def test_http_methods(network, allow, by_name, output):
    script = replace(load(BUILTIN_SCRIPTS / "http-methods.py"), by_name=by_name)
    result = _web(network, script, {"/": "x", "HEAD /": page(), "OPTIONS /": page(Allow=allow)})
    assert (result and result.output) == output


def test_http_methods_asks_only_harmless_questions(network):
    """POST albo PUT wysłany „na próbę” mógłby coś zmienić w urządzeniu."""
    result = _web(network, "http-methods", {"/": "x", "HEAD /": page(status="405 Method Not Allowed")})
    assert result.data == {"Supported Methods": ["GET"]}
    assert sorted(network.asked) == ["GET /", "HEAD /", "OPTIONS /"]


def test_http_methods_on_another_path(network):
    result = _web(network, "http-methods", {"/": "x", "/a": "x", "HEAD /a": page(), "OPTIONS /a": page()},
                  args="http-methods.path=/a")
    assert result.output == "\n  Supported Methods: GET HEAD OPTIONS\n  Path tested: /a"


ROBOTS = "User-agent: *\nDisallow: /admin # ukryte\n disallow:/a b\nDisallow:\nDisallow: /admin\nAllow: /x\n"


@pytest.mark.parametrize("text, output", [
    (ROBOTS, "2 disallowed entries \n/admin /a b"), ("Disallow: /", "1 disallowed entry \n/"),
    ("Allow: /", None), ("<html>", None),
])
def test_http_robots(network, text, output):
    result = _web(network, "http-robots.txt", {"/robots.txt": text})
    assert (result and result.output) == output


@pytest.mark.parametrize("verbose, shown", [(0, 15), (1, 40), (2, 50)])
def test_http_robots_shows_more_when_asked(network, verbose, shown):
    text = "".join(f"Disallow: /katalog/{n}\n" for n in range(50))
    result = _web(network, "http-robots.txt", {"/robots.txt": text}, verbose=verbose)
    summary, *rows = result.output.split("\n")
    assert summary == "50 disallowed entries " + (f"({shown} shown)" if shown < 50 else "")
    assert " ".join(rows).split() == [f"/katalog/{n}" for n in range(shown)]
    # nmap łamie wiersz po 50 znakach, nie licząc spacji
    assert rows[:2] == ["/katalog/0 /katalog/1 /katalog/2 /katalog/3 /katalog/4 ",
                        "/katalog/5 /katalog/6 /katalog/7 /katalog/8 /katalog/9 "]


def test_http_auth(network):
    answer = page("", "401 Unauthorized", WWW_Authenticate='Basic realm="Kamera, ganek"').replace(
        b"WWW-Auth", b'WWW-Authenticate: Digest realm="a\\"b", qop=auth, nonce="x=1,y"\r\nWWW-Auth')
    result = _web(network, "http-auth", {"/": answer})
    assert result.output == ('\nHTTP/1.1 401 Unauthorized\n  Digest realm=a\\"b qop=auth nonce=x=1,y'
                             "\n  Basic realm=Kamera, ganek")
    assert result.data[1] == {"scheme": "Basic", "params": {"realm": "Kamera, ganek"}}


@pytest.mark.parametrize("answer, output", [
    (page("x"), None), (page("", "403 Forbidden"), None),
    (page("", "401 Unauthorized"), "\nHTTP/1.1 401 Unauthorized\n"
     "  Server returned status 401 but no WWW-Authenticate header."),
])
def test_http_auth_without_a_challenge(network, answer, output):
    result = _web(network, "http-auth", {"/": answer})
    assert (result and result.output) == output


def test_http_cookie_flags(network):
    answer = (b"HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=1; path=/\r\nSet-Cookie: sessionid=2; HTTPONLY\r\n"
              b"Set-Cookie: motyw=ciemny\r\nSet-Cookie: connect.sid=3;Secure;HttpOnly\r\n\r\n")
    result = _web(network, "http-cookie-flags", {"/": answer})
    assert result.data == {"/": {"PHPSESSID": ["httponly flag not set"]}}
    assert result.output == "\n  /: \n    PHPSESSID: \n      httponly flag not set"
    assert _web(network, "http-cookie-flags", {"/": answer}, args="cookie=motyw").data == {
        "/": {"motyw": ["httponly flag not set"]}}


def test_http_cookie_flags_over_tls(network):
    network.encrypted[443] = MemoryTls()
    network.tcp[443] = Web({"/": page(Set_Cookie="PHPSESSID=1; HttpOnly")})
    assert network.run("http-cookie-flags", services={443: "https"}).data == {
        "/": {"PHPSESSID": ["secure flag not set and HTTPS in use"]}}


@pytest.mark.parametrize("html, output", [
    ('<meta name="generator" content="WordPress 6.5" />', "WordPress 6.5"),
    ("<META content='Tom &amp; Jerry' NAME=Generator>", "Tom & Jerry"),
    ('<meta name="viewport" content="x"><meta name="generator" content="Hugo">', "Hugo"),
    ('<meta name="viewport" content="generator">', None), ('<meta name="generator">', None),
])
def test_http_generator(network, html, output):
    result = _web(network, "http-generator", {"/": html})
    assert (result and result.output) == output


def test_http_headers(network):
    result = _web(network, "http-headers", {"/": "x", "HEAD /": page(Server="kamera/1.0")})
    assert result.output == ("\n  Content-Length: 0\n  Server: kamera/1.0\n  \n  (Request type: HEAD)\n")
    assert result.data == {"Content-Length": "0", "Server": "kamera/1.0"}
    result = _web(network, "http-headers", {"/": page("x", Server="stary")})        # HEAD: 404
    assert "Server: stary" in result.output and "(Request type: GET)" in result.output
    assert network.asked == ["GET /", "HEAD /"]


def test_http_headers_after_a_redirect(network):
    result = _web(network, "http-headers", {
        "/": page(status="302 Found", Location="/a"), "/a": "x", "HEAD /a": page(Server="b")})
    assert "Server: b" in result.output and network.asked == ["GET /", "GET /a", "HEAD /a"]


HOME_SCRIPTS = ["home-assistant-info", "shelly-info", "tasmota-info", "wled-info", "zigbee2mqtt-info"]


@pytest.mark.parametrize("script", [
    script.stem for script in sorted(BUILTIN_SCRIPTS.glob("http-*.py"))] + HOME_SCRIPTS)
@pytest.mark.parametrize("filler", [
    "<title", "<title>", "<meta ", '<meta name="generator" ', "\n", " ", "disallow:", "\ndisallow:/a", 'a="',
    "generator content=", "shelly tasmota WLED <title>Zigbee2MQTT", "a=", '"\\',
])
def test_huge_page_does_not_block_the_scan(network, script, filler):
    """Wyrażenie regularne na spreparowanej stronie potrafi liczyć godzinami, a z nim stoi cały skan."""
    big = filler * (1024 * 1024 // len(filler))
    answers = {"/": page(big, "401 Unauthorized", WWW_Authenticate=(filler.strip() or "x") * 5000,
                         Set_Cookie=(filler.strip() or "x") * 5000, Allow=(filler.strip() or "x") * 5000),
               **dict.fromkeys(["/robots.txt", "/shelly", "/api/onboarding", "/auth/providers", "/api",
                                "/cm?cmnd=Status%200", "/json/info"], big)}
    started = time.process_time()
    result = _web(network, script, answers)
    assert time.process_time() - started < 5
    assert result is None or "BŁĄD" not in result.output


# ---------------------------------------------------------------------------
# Inteligentny dom
# ---------------------------------------------------------------------------

HOME_ASSISTANT = "<!DOCTYPE html><html><head><title>Home Assistant</title>"
LOCAL = '{"name":"Home Assistant Local","id":null,"type":"homeassistant"}'
TRUSTED = '{"name":"Trusted Networks","id":null,"type":"trusted_networks"}'


@pytest.mark.parametrize("pages, data", [
    ({"/auth/providers": f'{{"providers":[{LOCAL}],"preselect_remember_me":true}}'},
     {"Login methods": ["Home Assistant Local"]}),
    ({"/auth/providers": f"[{LOCAL},{TRUSTED}]"},                        # tak odpowiadały starsze wersje
     {"Login methods": ["Home Assistant Local", "Trusted Networks"],
      "WARNING": "No password needed from this address (trusted_networks)"}),
    ({"/api/onboarding": '[{"step":"user","done":false},{"step":"analytics","done":false}]'},
     {"WARNING": "Not set up yet: whoever opens it first becomes the owner"}),
    ({"/api/onboarding": '[{"step":"user","done":true},{"step":"analytics","done":false}]',
      "/auth/providers": f'{{"providers":[{LOCAL}]}}'}, {"Login methods": ["Home Assistant Local"]}),
    ({"/auth/providers": '{"message":"Onboarding not finished"}'}, None),
])
def test_home_assistant(network, pages, data):
    network.tcp[8123] = Web({"/": HOME_ASSISTANT} | pages)
    result = network.run("home-assistant-info")
    assert result.data == data and (data or result.output == "Home Assistant")
    assert network.service == "http Home Assistant"


def test_home_assistant_before_the_first_start(network):
    """Wtedy strona główna przekierowuje do kreatora."""
    network.tcp[8123] = Web({"/": page(status="302 Found", location="/onboarding.html"),
                             "/onboarding.html": HOME_ASSISTANT,
                             "/api/onboarding": '[{"step":"user","done":false}]'})
    assert "becomes the owner" in network.run("home-assistant-info").output


@pytest.mark.parametrize("script", HOME_SCRIPTS)
def test_other_web_servers_are_not_bothered(network, script):
    assert _web(network, script, {"/": "<title>Router</title>"}) is None
    assert network.asked == ["GET /"]


SHELLY_2 = ('{"name":"Salon","id":"shellyplus1-a8032abe54dc","mac":"A8032ABE54DC","slot":0,'
            '"model":"SNSW-001X16EU","gen":2,"fw_id":"20241011-114449/1.4.4-g6d2a586","ver":"1.4.4",'
            '"app":"Plus1","auth_en":false,"auth_domain":null}')
SHELLY_1 = '{"type":"SHSW-25","mac":"5ecf7f1632e8","auth":true,"fw":"20230913-112003/v1.14.0-gcb84623"}'


@pytest.mark.parametrize("root, info, output, service", [
    ("<title>Shelly</title>", SHELLY_2,
     "\n  Name: Salon\n  Model: SNSW-001X16EU\n  Generation: 2\n  Firmware: 1.4.4\n  MAC address: "
     "A8:03:2A:BE:54:DC\n  WARNING: No password: anyone on the network can control this device",
     "http Shelly SNSW-001X16EU 1.4.4"),
    # pierwsza generacja z hasłem: strona główna to 401, ale /shelly odpowiada
    (page("", "401 Unauthorized", WWW_Authenticate='Basic realm="shelly1-B929CC"'), SHELLY_1,
     "\n  Model: SHSW-25\n  Generation: 1\n  Firmware: 20230913-112003/v1.14.0-gcb84623"
     "\n  MAC address: 5E:CF:7F:16:32:E8", "http Shelly SHSW-25 1.14.0"),
    ("shelly", '{"mac":"A8032ABE54DC","gen":3,"auth_en":true}',
     "\n  Generation: 3\n  MAC address: A8:03:2A:BE:54:DC", "http Shelly"),
    ("Shelly to fajne urządzenia", "<html>nie ma</html>", None, None), ("shelly", '["mac"]', None, None),
], ids=["bez hasła", "pierwsza generacja", "z hasłem", "strona o Shelly", "nie ten JSON"])
def test_shelly(network, root, info, output, service):
    result = _web(network, "shelly-info", {"/": root, "/shelly": info})
    assert (result and result.output) == output and network.service == service


# Pola według bibliotek, które rozmawiają z Tasmotą na co dzień (hatasmota, ioBroker)
TASMOTA = {
    "Status": {"Module": 0, "DeviceName": "Pralka", "FriendlyName": ["Gniazdko"], "Topic": "tasmota_B94927"},
    "StatusPRM": {"Baudrate": 115200, "Uptime": "0T01:02:03"},
    "StatusFWR": {"Version": "14.4.1(release-tasmota)", "Hardware": "ESP8266EX"},
    "StatusNET": {"Hostname": "tasmota-B94927-2343", "Mac": "5C:CF:7F:B9:49:27"},
    "StatusMQT": {"MqttHost": "10.0.0.2", "MqttPort": 1883, "MqttUser": "dom"}}
NO_PASSWORD = "No password: anyone on the network can control this device"


def _tasmota(network, root, status):
    return _web(network, "tasmota-info", {"/": root, "/cm?cmnd=Status%200": status})


def test_tasmota(network):
    assert _tasmota(network, "<title>Pralka - Main Menu</title> Tasmota 14.4.1", json.dumps(TASMOTA)).data == {
        "Name": "Pralka", "Firmware": "14.4.1(release-tasmota)", "Hardware": "ESP8266EX",
        "MAC address": "5C:CF:7F:B9:49:27", "MQTT server": "10.0.0.2:1883", "MQTT topic": "tasmota_B94927",
        "WARNING": NO_PASSWORD}
    assert network.asked == ["GET /", "GET /cm?cmnd=Status%200"]
    assert network.service == "http Tasmota 14.4.1 (ESP8266EX)"


@pytest.mark.parametrize("names, name", [
    ({"FriendlyName": ["Lampa", "Wentylator"]}, "Lampa"), ({"FriendlyName": "Sonoff"}, "Sonoff"),
    ({"FriendlyName": []}, None), ({}, None)])
def test_tasmota_older_or_without_mqtt(network, names, name):
    """Nazwa urządzenia i układ doszły z czasem, a z wyłączonym MQTT nie ma o nim ani słowa."""
    status = {"Status": names, "StatusFWR": {"Version": "6.7.1(sonoff)"}}
    data = _tasmota(network, page("x", Server="Tasmota/6.7.1 (ESP8266EX)"), json.dumps(status)).data
    assert data == {"Firmware": "6.7.1(sonoff)", "WARNING": NO_PASSWORD} | ({"Name": name} if name else {})


@pytest.mark.parametrize("answer, data", [
    (page('{"WARNING":"Need user=<username>&password=<password>"}', "401 Unauthorized",
          Server="Tasmota/14.4.1 (ESP8266EX)"), {"Firmware": "Tasmota/14.4.1 (ESP8266EX)", "Password": "required"}),
    ('{"WARNING":"Need user=<username>&password=<password>"}', {"Password": "required"}),
    (page("nie", "401 Unauthorized", Server="router"), None),
], ids=["nowa", "stara", "inne urządzenie z hasłem"])
def test_tasmota_with_a_password(network, answer, data):
    """Strona główna to wtedy samo 401. Inne urządzenia z hasłem słyszą jedno pytanie więcej."""
    result = _tasmota(network, page("", "401 Unauthorized", WWW_Authenticate='Basic realm="Login Required"'), answer)
    assert (result and result.data) == data and network.service == (data and "http Tasmota")


@pytest.mark.parametrize("answer", ["<html>nie ma</html>", "[]", "5", '{"Command":"Unknown"}', '{"StatusFWR":[]}'])
def test_page_about_tasmota_is_not_tasmota(network, answer):
    assert _tasmota(network, "Jak wgrać Tasmotę: tasmota.bin", answer) is None


# Pola według opisu /json/info i biblioteki wled, której używa Home Assistant
WLED = {"ver": "0.15.0", "vid": 2412100, "leds": {"count": 90, "fps": 42, "lc": 1}, "name": "Półka",
        "udpport": 21324, "arch": "esp32", "brand": "WLED", "product": "FOSS", "mac": "00005e005301"}


@pytest.mark.parametrize("info, data, service", [
    (WLED, {"Name": "Półka", "Version": "0.15.0", "Hardware": "esp32", "LEDs": 90,
            "MAC address": "00:00:5E:00:53:01"}, "http WLED 0.15.0"),
    ({"leds": {"count": 0}}, {"LEDs": 0}, "http WLED"), ({"name": "Coś innego", "leds": 5}, None, None),
    ([], None, None)])
def test_wled(network, info, data, service):
    result = _web(network, "wled-info", {"/": "<title>WLED</title>", "/json/info": json.dumps(info)})
    assert (result and result.data) == data and network.service == service
    assert network.asked == ["GET /", "GET /json/info"]


# Prawdziwe Zigbee2MQTT 2.15.0 i 1.25.0 z udawanym radiem, skrócone do tego, co ważne
Z2M_2 = {"commit": "1a55ed73", "version": "2.15.0", "permit_join": False,
         "config": {"advanced": {"channel": 15, "enable_external_js": True},
                    "mqtt": {"base_topic": "zigbee2mqtt", "server": "mqtt://10.0.0.2:1883", "user": "dom"}},
         "coordinator": {"ieee_address": "0x287681fffe123456", "type": "EmberZNet",
                         "meta": {"build": 397, "ezsp": 13, "major": 7, "minor": 4, "revision": "7.4.4 [GA]"}},
         "network": {"channel": 15, "extended_pan_id": "0xdddddddddddddddd", "pan_id": 6754}}
Z2M_1 = {"commit": "6f1460e4", "version": "1.25.0", "permit_join": True,
         "config": {"advanced": {"channel": 15}, "mqtt": {"server": "mqtts://dom:tajne@broker.lan", "user": "dom"}},
         "coordinator": {"type": "zStack3x0", "meta": {"maintrel": 1, "majorrel": 2, "revision": 20210708}},
         "network": {"channel": 15, "nwk_update_id": 0, "pan_id": 6754}}
Z2M_DEVICES = [{"type": kind, "definition": {"description": "x" * 30000}}
               for kind in ("Coordinator", "Router", "EndDevice", "EndDevice")]
OPEN_PANEL = "No password (auth_token): anyone on the network can control these devices"


def _messages(**topics):
    """Wiadomości websocketu w takiej postaci, w jakiej wysyła je panel."""
    sent = b""
    for topic, payload in topics.items():
        body = json.dumps({"payload": payload, "topic": f"bridge/{topic}"}).encode()
        size, form = (len(body), ">B") if len(body) < 126 else (126, ">BH") if len(body) < 65536 else (127, ">BQ")
        sent += b"\x81" + struct.pack(form, *dict.fromkeys((size, len(body)))) + body
    return sent


DEEP = b"\x81\x7f" + (100_000).to_bytes(8, "big") + b"[" * 100_000


class Panel(Web):
    """Panel Zigbee2MQTT. Gdy powie swoje, nie rozłącza się, tylko czeka na polecenia."""

    def __init__(self, sent, status="101 Switching Protocols"):
        super().__init__({"/": "<title>Zigbee2MQTT</title>",
                          "/api": f"HTTP/1.1 {status}\r\nUpgrade: websocket\r\n\r\n".encode() + sent})

    async def __call__(self, say, listen):
        await super().__call__(say, listen)
        if self.asked[-1] == "GET /api":
            await listen()


@pytest.mark.parametrize("info, data", [
    (Z2M_2, {"Version": "2.15.0", "Coordinator": "EmberZNet 7.4.4 [GA]", "Channel": 15, "Devices": 3,
             "MQTT server": "10.0.0.2:1883", "WARNING": OPEN_PANEL + " and run code on this server"}),
    (Z2M_1, {"Version": "1.25.0", "Coordinator": "zStack3x0 20210708", "Channel": 15, "Devices": 3,
             "MQTT server": "broker.lan", "Permit join": "yes",
             "WARNING": OPEN_PANEL + " and run code on this server"}),
    ({"version": "2.15.0", "config": {"advanced": {"enable_external_js": False}}},
     {"Version": "2.15.0", "Devices": 3, "WARNING": OPEN_PANEL}),
], ids=["2.15", "1.25", "bez rozszerzeń"])
def test_zigbee2mqtt(network, info, data):
    network.tcp[8080] = panel = Panel(_messages(state={"state": "online"}, info=info, devices=Z2M_DEVICES))
    assert network.run("zigbee2mqtt-info").data == data
    assert network.service == f"http Zigbee2MQTT {data['Version']}"
    headers = dict(line.split(": ") for line in panel.requests[-1].decode().split("\r\n")[1:-2])
    assert len(base64.b64decode(headers.pop("Sec-WebSocket-Key"))) == 16
    assert headers == {"Host": "10.0.0.5:8080", "Connection": "Upgrade", "Upgrade": "websocket",
                       "Sec-WebSocket-Version": "13"}


@pytest.mark.parametrize("port, encrypted", [(8080, True), (8443, False)])
def test_zigbee2mqtt_follows_the_page_into_tls(network, port, encrypted):
    """O szyfrowaniu decyduje to, jak odpowiedziała strona, a nie numer portu."""
    network.tcp[port] = Panel(_messages(info=Z2M_2, devices=[]))
    if encrypted:
        network.encrypted[port] = MemoryTls()
    assert network.run("zigbee2mqtt-info").data["Version"] == "2.15.0"
    assert network.opened[-1] == (port, encrypted)


def test_zigbee2mqtt_with_a_password(network):
    network.tcp[8080] = Panel(b"\x88\x0e\x11\x31Unauthorized")
    assert network.run("zigbee2mqtt-info").data == {"Password": "required"}
    assert network.service == "http Zigbee2MQTT"


@pytest.mark.parametrize("sent, known", [
    (_messages(info=Z2M_2), True), (_messages(info=Z2M_2) + b"\x88\x02\x03\xe9", True),
    (_messages(info=Z2M_2) + b"\x81\x05zonk!", True), (_messages(info=Z2M_2) + DEEP, True),
    (b"\x89\0" + _messages(info=Z2M_2, devices="nie lista"), True),
    (b"", False), (b"\x88\x02\x03\xe9", False), (_messages(state="online", devices=Z2M_DEVICES, info=None), False),
    (b"\x81\x02[]" + _messages(info="tekst")[:-9], False),
], ids=["cisza", "rozłączenie", "nie JSON", "zagnieżdżenie", "ping", "nic", "od razu koniec", "bez opisu", "urwane"])
def test_zigbee2mqtt_tells_only_what_it_heard(network, sent, known):
    """Ostrzeżenie o braku hasła może paść dopiero, gdy panel naprawdę coś o sobie powiedział."""
    network.tcp[8080] = Panel(sent)
    result = network.run("zigbee2mqtt-info")
    assert (result and result.data) == ({
        "Version": "2.15.0", "Coordinator": "EmberZNet 7.4.4 [GA]", "Channel": 15, "MQTT server": "10.0.0.2:1883",
        "WARNING": OPEN_PANEL + " and run code on this server"} if known else None)


def test_zigbee2mqtt_message_without_an_end(network):
    """Długość wiadomości podaje druga strona, więc nie czytamy jej w nieskończoność."""
    async def endless(say, listen):
        if b"GET /api" not in await listen():
            return await say(page("<title>Zigbee2MQTT</title>"))
        await say(b"HTTP/1.1 101 OK\r\nA: b\r\n\r\n" + _messages(info=Z2M_2) + b"\x81\x7f\0\0\1" + bytes(5))
        while True:
            await say(bytes(65536))
            await asyncio.sleep(0)

    network.tcp[8080] = endless
    assert network.run("zigbee2mqtt-info").data["Version"] == "2.15.0"


def test_zigbee2mqtt_page_without_a_panel(network):
    """Na przykład kopia strony na innym serwerze."""
    network.tcp[8080] = Panel(_messages(info=Z2M_2, devices=[]), status="200 OK")
    assert network.run("zigbee2mqtt-info") is None


@pytest.mark.parametrize("setup, data", [
    ({"page": "form", "settings": {}, "devices": []},
     {"WARNING": "Not set up yet: whoever opens it first chooses the settings"}),
    ({"page": "failure", "errors": ["advanced/channel must be <= 26"]},
     {"Configuration errors": ["advanced/channel must be <= 26"]}),
])
def test_zigbee2mqtt_before_the_first_start(network, setup, data):
    result = _web(network, "zigbee2mqtt-info", {
        "/": "<title>Zigbee2MQTT Onboarding</title>", "/data": json.dumps(setup)})
    assert result.data == data and network.asked == ["GET /", "GET /data"]


# Prawdziwe ESPHome 2026.12.2 skompilowane na platformę `host`
ESPHOME = (b'\x00\x18\x02\x08\x01\x10\x14\x1a\t2026.12.2"\x07kuchnia\x00`\n\x12\x07kuchnia\x1a\x1198:35:69:'
           b'AB:F6:79"\t2026.12.2*\x192026-12-25 06:47:58 +00002\x04hostb\x04Hostj\x10Czujnik w kuchni')
QUESTION = b"\x00\x0c\x01\n\x06pynmap\x10\x01\x18\n\x00\x00\t"


def test_esphome(network):
    network.tcp[6053] = _dialog((QUESTION,), ESPHOME)
    assert network.run("esphome-info").data == {
        "Name": "kuchnia", "Friendly name": "Czujnik w kuchni", "ESPHome version": "2026.12.2",
        "Board": "host", "Manufacturer": "Host", "Compiled": "2026-12-25 06:47:58 +0000",
        "MAC address": "98:35:69:AB:F6:79", "Encryption": "no",
        "WARNING": "Anyone on the network can control this device without a password"}
    assert network.service == "esphome ESPHome native API 2026.12.2"
    assert network.report.results[0].service.cpe == ("cpe:/a:esphome:esphome:2026.12.2",)


def test_esphome_with_a_password(network):
    network.tcp[6053] = _dialog(None, b"\x00\x06\x0a\x08\x01\x12\x02ab")
    assert network.run("esphome-info").data["WARNING"].endswith("with a password sent in plain text")


def test_esphome_encrypted(network):
    """Na otwarte pytanie odmawia, a na szyfrowane podaje nazwę i MAC, zanim sprawdzi klucz."""
    async def talk(say, listen):
        if await listen() == b"\x01\x00\x00":
            await say(b"\x01\x00\x14\x01brama\x00a4cf12fe8b90\x00")
        else:
            await say(b"\x01\x00\x13\x01Bad indicator byte")

    network.tcp[6053] = talk
    assert network.run("esphome-info").data == {
        "Name": "brama", "MAC address": "A4:CF:12:FE:8B:90", "Encryption": "yes"}
    assert network.service == "esphome ESPHome native API"


# ---------------------------------------------------------------------------
# Certyfikaty i TLS
# ---------------------------------------------------------------------------

SHORT = """Subject: commonName=kamera.lan/organizationName=Dom i ogród/stateOrProvinceName=Mazowieckie/countryName=PL
Subject Alternative Name: DNS:kamera.lan, DNS:*.kamera.lan, IP Address:10.0.0.5, IP Address:fe80::1, \
email:ja@example.com, URI:http://kamera.lan/
Not valid before: 2026-12-25T07:03:26
Not valid after:  2051-08-16T07:03:26"""


def test_ssl_cert(network):
    network.tcp[443], network.encrypted[443] = _dialog(), MemoryTls()
    result, = (one for one in network.scan("default", services={443: "https"}).results[0].scripts
               if one.id == "ssl-cert")
    assert result.output == SHORT
    data = result.data
    assert data["subject"] == data["issuer"] == {
        "countryName": "PL", "stateOrProvinceName": "Mazowieckie", "organizationName": "Dom i ogród",
        "commonName": "kamera.lan"}
    assert data["pubkey"] == {"type": "ec", "bits": 256, "curve": "prime256v1"}
    assert data["extensions"][0]["name"] == "X509v3 Subject Alternative Name"
    assert data["validity"] == {"notBefore": "2026-12-25T07:03:26", "notAfter": "2051-08-16T07:03:26"}
    assert data["pem"].startswith("-----BEGIN CERTIFICATE-----\n")


def test_ssl_cert_says_more_when_asked(network):
    network.tcp[443], network.encrypted[443] = _dialog(), MemoryTls(certificate("rsa.pem"))
    lines = network.run("ssl-cert").output.split("\n")
    assert lines == [
        "Subject: commonName=router/organizationName=Producent",
        "Issuer: commonName=router/organizationName=Producent",
        "Public Key type: rsa", "Public Key bits: 2048", "Signature Algorithm: sha256WithRSAEncryption",
        lines[5], lines[6],
        "MD5:     838b 46bc 75ce 45eb a8fd f2c0 9204 41ca", lines[8], lines[9]]
    assert lines[8].startswith("SHA-1:   ") and lines[9].startswith("SHA-256: ")
    lines = network.run("ssl-cert", verbose=1).output.split("\n")
    assert lines[0].endswith("/organizationalUnitName=Dzial/emailAddress=a@example.com")
    assert lines[10] == "-----BEGIN CERTIFICATE-----"


@pytest.mark.parametrize("port, dialog", [
    (25, [b"220-witaj\r\n220 smtp\r\n", (b"EHLO pynmap\r\n",), b"250-poczta\r\n250 STARTTLS\r\n",
          (b"STARTTLS\r\n",), b"220 2.0.0 Ready\r\n"]),
    (143, [b"* OK gotowe\r\n", (b"a1 STARTTLS\r\n",), b"* CAPABILITY IMAP4rev1\r\na1 OK zaczynaj\r\n"]),
    (110, [b"+OK gotowe\r\n", (b"STLS\r\n",), b"+OK zaczynaj\r\n"]),
    (21, [b"220 ftp\r\n", (b"AUTH TLS\r\n",), b"234 zaczynaj\r\n"]),
    (5432, [(bytes.fromhex("0000000804d2162f"),), b"S"]),
    (3389, [(bytes.fromhex("030000130ee000000000000100080003000000"),),
            bytes.fromhex("030000130ed000001234000201080001000000")]),
])
def test_ssl_cert_after_a_plain_beginning(network, port, dialog):
    network.tcp[port] = _dialog(*dialog)
    assert "commonName=kamera.lan" in network.run("ssl-cert").output


def test_ssl_cert_of_a_known_service_on_an_unusual_port(network):
    network.tcp[9143] = _dialog(b"* OK gotowe\r\n", (b"a1 STARTTLS\r\n",), b"a1 OK zaczynaj\r\n")
    assert "commonName=kamera.lan" in network.run("ssl-cert", services={9143: "imap"}).output


@pytest.mark.parametrize("port, dialog", [
    (25, [b"220 smtp\r\n", None, b"250 poczta\r\n", None, b"502 nie umiem\r\n"]),
    (143, [b"* OK gotowe\r\n", None, b"a1 BAD co?\r\n"]), (110, [b"+OK\r\n", None, b"-ERR\r\n"]),
    (21, [b"220 ftp\r\n", None, b"500 nie\r\n"]), (5432, [None, b"N"]),
    (3389, [None, bytes.fromhex("030000130ed000001234000300080002000000")]),
])
def test_ssl_cert_when_the_server_refuses(network, port, dialog):
    network.tcp[port] = _dialog(*dialog)
    assert network.run("ssl-cert") is None


def test_ssl_cert_trusts_version_detection():
    """Po -sV liczy się usługa, a nie numer portu."""
    rule = load(BUILTIN_SCRIPTS / "ssl-cert.py").portrule
    assert rule(None, Port(9999, service="smtp", identified=True))
    assert rule(None, Port(9999, service="http", tls=True, identified=True))
    assert not rule(None, Port(443, service="ssh", identified=True))


@pytest.mark.parametrize("known, output", [
    (["h2", "http/1.1"], "\n  h2\n  http/1.1"), (["mqtt"], "\n  mqtt"), ([], None),
])
def test_tls_alpn(network, known, output):
    network.tcp[443], network.encrypted[443] = _dialog(), MemoryTls(alpn=known)
    result = network.run("tls-alpn")
    assert (result and result.output) == output


def test_tls_alpn_after_a_plain_beginning(network):
    network.tcp[21] = _dialog(b"220 ftp\r\n", (b"AUTH TLS\r\n",), b"234 zaczynaj\r\n")
    network.starttls[21] = MemoryTls(alpn=["ftp"])
    assert network.run("tls-alpn").output == "\n  ftp"


# ---------------------------------------------------------------------------
# Pulpit zdalny
# ---------------------------------------------------------------------------

ASKS_FOR_TLS = (bytes.fromhex("030000130ee000000000000100080003000000"),)
AGREES = bytes.fromhex("030000130ed00000123400020f080002000000")


@pytest.mark.parametrize("port, services", [(3389, None), (3390, {3390: "ms-wbt-server"})])
def test_rdp_ntlm_info(network, port, services):
    answer = in_credssp(challenge())
    network.tcp[port] = _dialog(ASKS_FOR_TLS, AGREES, (in_credssp(ntlm.HELLO),), answer[:50], answer[50:])
    assert network.run("rdp-ntlm-info", services=services).output == """
  Target_Name: DOM
  NetBIOS_Domain_Name: DOM
  NetBIOS_Computer_Name: BIURO
  DNS_Domain_Name: dom.lan
  DNS_Computer_Name: biuro.dom.lan
  DNS_Tree_Name: dom.lan
  Product_Version: 10.0.20348
  System_Time: 2023-12-30T08:53:20+00:00"""


@pytest.mark.parametrize("dialog", [
    [None, bytes.fromhex("030000130ed000001234000300080002000000")],       # bez szyfrowania
    [None, AGREES],                                                        # bez NLA: xrdp się rozłącza
    [None, AGREES, None, bytes.fromhex("300da003020106a4060204c000006d")],       # sam kod błędu
    [None, AGREES, None, in_credssp(b"Kerberos")],
])
def test_rdp_that_does_not_introduce_itself(network, dialog):
    network.tcp[3389] = _dialog(*dialog, then="koniec")
    assert network.run("rdp-ntlm-info") is None


def test_rdp_on_an_unusual_port(network):
    """+skrypt: numer portu nic nie mówi, a rozmowa i tak musi się zacząć od prośby o TLS."""
    network.tcp[4000] = _dialog(ASKS_FOR_TLS, AGREES, None, in_credssp(challenge()))
    assert network.run("+rdp-ntlm-info").data["NetBIOS_Computer_Name"] == "BIURO"


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------

ED25519 = base64.b64decode("AAAAC3NzaC1lZDI1NTE5AAAAIHi+vP4oupLNItHo2SVnXBke6Fm1TGsMqFCaqBAOW6lF")


def _string(data):
    return struct.pack(">I", len(data)) + data


RSA = _string(b"ssh-rsa") + _string(b"\1\0\1") + _string(b"\0" + b"\x94" + bytes(383))
ECDSA = _string(b"ecdsa-sha2-nistp256") + _string(b"nistp256") + _string(b"\4" + bytes(64))


def _packet(payload):
    padding = 16 - (len(payload) + 5) % 8
    return struct.pack(">IB", len(payload) + padding + 1, padding) + payload + bytes(padding)


def _payload(data):
    size, padding = struct.unpack(">IB", data[:5])
    assert size + 4 == len(data) and len(data) % 8 == 0 and padding >= 4          # wymagania RFC 4253
    return data[5:len(data) - padding]


def _names(payload):
    """Dwie pierwsze listy z KEXINIT: wymiany kluczy i rodzaje kluczy serwera."""
    lists, position = [], 17
    for _ in range(2):
        size, = struct.unpack_from(">I", payload, position)
        lists.append(payload[position + 4:position + 4 + size].decode().split(","))
        position += 4 + size
    return lists


def _ssh_server(keys, exchange="curve25519-sha256", banner=b"SSH-2.0-Test\r\n"):
    """Serwer SSH, który dochodzi do pokazania klucza tak jak prawdziwy."""
    async def talk(say, listen):
        await say(banner)
        assert await listen() == b"SSH-2.0-pynmap\r\n"
        lists = [exchange, ",".join(keys), "aes128-ctr", "aes128-ctr", "hmac-sha1", "hmac-sha1",
                 "none", "none", "", ""]
        await say(_packet(b"\x14" + bytes(16) + b"".join(_string(one.encode()) for one in lists) + bytes(5)))
        offer = _payload(await listen())
        exchanges, wanted = _names(offer)
        assert offer[0] == 20 and exchange in exchanges
        if exchange.startswith("diffie-hellman-group-exchange"):
            assert _payload(await listen())[0] == 34
            await say(_packet(b"\x1f" + _string(b"\0\xff") + _string(b"\2")))
            begin, answer = 32, b"\x21"
        else:
            begin, answer = 30, b"\x1f"
        ours = _payload(await listen())
        assert ours[0] == begin and struct.unpack(">I", ours[1:5])[0] == len(ours) - 5
        key = next(keys[name] for name in wanted if name in keys)
        await say(_packet(b"\x02" + _string(b"pomin mnie")))
        await say(_packet(answer + _string(key) + _string(bytes(32)) + _string(b"podpis")))
        await listen()

    return talk


ALL_KEYS = {"rsa-sha2-512": RSA, "ssh-rsa": RSA, "ecdsa-sha2-nistp256": ECDSA, "ssh-ed25519": ED25519}


def test_ssh_hostkey(network):
    network.tcp[22] = _ssh_server(ALL_KEYS)
    result = network.run("ssh-hostkey")
    md5 = [":".join(hashlib.md5(key).hexdigest()[n:n + 2] for n in range(0, 32, 2))
           for key in (RSA, ECDSA, ED25519)]
    assert md5[2] == "00:47:bd:e6:01:34:10:3d:a7:18:63:d0:5a:fa:d2:bf"           # to samo podał ssh-keygen
    assert result.output == f"\n  3072 {md5[0]} (RSA)\n  256 {md5[1]} (ECDSA)\n  256 {md5[2]} (ED25519)"
    assert result.data[2] == {
        "type": "ssh-ed25519", "bits": 256, "fingerprint": md5[2].replace(":", ""),
        "sha256": "SHA256:xwthHLx8mWUpy5ZHPVpJonBCBoUyD8mbXQehb8gMwuE",
        "key": "AAAAC3NzaC1lZDI1NTE5AAAAIHi+vP4oupLNItHo2SVnXBke6Fm1TGsMqFCaqBAOW6lF"}


@pytest.mark.parametrize("style, text", [
    ("sha256", "SHA256:xwthHLx8mWUpy5ZHPVpJonBCBoUyD8mbXQehb8gMwuE"),
    ("full", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHi+vP4oupLNItHo2SVnXBke6Fm1TGsMqFCaqBAOW6lF"),
])
def test_ssh_hostkey_format(network, style, text):
    network.tcp[22] = _ssh_server({"ssh-ed25519": ED25519})
    assert network.run("ssh-hostkey", args=f"ssh-hostkey.format={style}").output == f"\n  256 {text} (ED25519)"


@pytest.mark.parametrize("exchange", [
    "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512",
    "mlkem768x25519-sha256", "sntrup761x25519-sha512", "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group1-sha1",
])
def test_ssh_hostkey_with_every_key_exchange(network, exchange):
    network.tcp[22] = _ssh_server({"ssh-ed25519": ED25519}, exchange)
    assert "(ED25519)" in network.run("ssh-hostkey").output


def test_ssh_hostkey_after_a_long_introduction(network):
    network.tcp[22] = _ssh_server({"ssh-ed25519": ED25519}, banner=b"Uwaga!\r\nTylko dla swoich\r\nSSH-2.0-x\r\n")
    assert "(ED25519)" in network.run("ssh-hostkey").output


@pytest.mark.parametrize("dialog", [
    [b"HTTP/1.1 400 Bad Request\r\n\r\n"], [b"SSH-2.0-x\r\n", None, b"\xff" * 100],
    [b"SSH-2.0-x\r\n", None, _packet(b"\x01\0\0\0\2")], [b"SSH-2.0-x\r\n", None, _packet(b"\x14" + bytes(20))],
])
def test_ssh_hostkey_with_a_strange_server(network, dialog):
    network.tcp[22] = _dialog(*dialog, then="koniec")
    assert network.run("ssh-hostkey") is None


def test_ssh_hostkey_without_a_common_key_exchange(network):
    lists = b"".join(map(_string, (b"tajna-wymiana", b"ssh-ed25519")))
    network.tcp[22] = _dialog(b"SSH-2.0-x\r\n", None, _packet(b"\x14" + bytes(16) + lists))
    assert network.run("ssh-hostkey") is None


# ---------------------------------------------------------------------------
# FTP, poczta, banner
# ---------------------------------------------------------------------------

LISTING = b"drwxr-xr-x    2 ftp ftp 4096 Jan 01 12:00 pub\r\ndrwxrwxrwx    2 ftp ftp 4096 Jan 01 12:00 upload\r\n"


def _ftp(network, listing=LISTING, passive=b"227 Entering Passive Mode (1,2,3,4,200,10).\r\n"):
    network.tcp[21] = _dialog(
        b"220-Witaj\r\n220 vsFTPd\r\n", (b"USER anonymous\r\n",), b"331 Haslo?\r\n",
        (b"PASS guest@example.com\r\n",), b"230-Czesc\r\n230 Login successful.\r\n",
        (b"PASV\r\n",), passive, (b"LIST\r\n",), b"150 Here\r\n")
    network.tcp[200 * 256 + 10] = _dialog(listing, then="koniec")


def test_ftp_anon(network):
    """Adres z odpowiedzi PASV pomijamy: obcy serwer nie będzie decydował, z kim się łączymy."""
    _ftp(network)
    assert network.run("ftp-anon").output == (
        "Anonymous FTP login allowed (FTP code 230)\ndrwxr-xr-x    2 ftp ftp 4096 Jan 01 12:00 pub\n"
        "drwxrwxrwx    2 ftp ftp 4096 Jan 01 12:00 upload [NSE: writeable]")


@pytest.mark.parametrize("args, verbose, lines, more", [
    ("", 0, 31, False), ("ftp-anon.maxlist=3", 0, 5, True), ("ftp-anon.maxlist=0", 0, 1, False),
    ("maxlist=-1", 0, 31, False)])
def test_ftp_anon_listing_limit(network, args, verbose, lines, more):
    _ftp(network, b"".join(b"-rw-r--r-- 1 0 0 1 plik%d\r\n" % n for n in range(30)))
    output = network.run("ftp-anon", args=args, verbose=verbose).output.split("\n")
    assert len(output) == lines
    assert output[-1].startswith("Only 3 shown") is more


def test_ftp_anon_default_limit(network):
    _ftp(network, b"".join(b"-rw-r--r-- 1 0 0 1 plik%d\r\n" % n for n in range(30)))
    result, = (one for port in network.scan("auth").results for one in port.scripts)
    assert result.output.endswith("plik19\nOnly 20 shown. Use --script-args ftp-anon.maxlist=-1 to see all.")


def test_ftp_anon_without_passive_mode(network):
    _ftp(network, passive=b"502 nie umiem\r\n")
    assert network.run("ftp-anon").output.endswith("Can't get directory listing: PASV failed")


@pytest.mark.parametrize("dialog", [
    [b"220 x\r\n", None, b"331 x\r\n", None, b"530 Login incorrect.\r\n"], [b"220 x\r\n", None, b"530 x\r\n"],
    [b"421 za duzo polaczen\r\n"]])
def test_ftp_that_does_not_let_everybody_in(network, dialog):
    network.tcp[21] = _dialog(*dialog)
    assert network.run("ftp-anon", args="ftp-anon.maxlist=0") is None


def test_smtp_commands(network):
    network.tcp[25] = _dialog(b"220 poczta.lan ESMTP\r\n", (b"EHLO pynmap\r\n",),
                              b"250-poczta.lan\r\n250-SIZE 10240000\r\n250 STARTTLS\r\n", (b"HELP\r\n",),
                              b"214-Commands:\r\n214 HELO EHLO\r\n")
    assert network.run("smtp-commands").output == (
        "poczta.lan, SIZE 10240000, STARTTLS\n Commands: HELO EHLO")


@pytest.mark.parametrize("after_help", [[b"502 nie\r\n"], []])
def test_smtp_without_help(network, after_help):
    network.tcp[25] = _dialog(b"220 x\r\n", (b"EHLO ja.lan\r\n",), b"250 poczta.lan\r\n", None, *after_help,
                              then="koniec")
    assert network.run("smtp-commands", args="smtp-commands.domain=ja.lan").output == "poczta.lan"


def test_smtp_that_never_stops(network):
    async def endless(say, listen):
        while True:
            await say(b"220-witaj\r\n" * 100)
            await asyncio.sleep(0)

    network.tcp[25] = endless
    assert network.run("smtp-commands") is None


@pytest.mark.parametrize("words, output", [
    (b"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"), ("Żółta łódź\n".encode(), "Żółta łódź"),
    (b"220-Witaj\r\n220 koniec\r\n", r"220-Witaj\x0D\x0A220 koniec"),
    (b"\xff\xfd\x18\x00login: ", r"\xFF\xFD\x18\x00login:"),            # telnet
    # nmap łamie wiersze w tych samych miejscach
    (b"x" * 200, "x" * 63 + "\n" + "x" * 68 + "..."), (b"x" * 134, "x" * 63 + "\n" + "x" * 71),
    (b"\r\n", None),
])
def test_banner(network, words, output):
    network.tcp[2222] = _dialog(words)
    result = network.run("banner")
    assert (result and result.output) == output


@pytest.mark.parametrize("args, message, waited_s", [
    ("", None, 5), ("banner.timeout=100ms", None, 0.1), ("banner.timeout=x", "czas", 0)])
def test_banner_does_not_wait_long(network, args, message, waited_s):
    network.tcp[2222] = _dialog()
    result = network.run("banner", args=args)
    assert result is None if message is None else message in result.output
    assert network.waited_s == pytest.approx(waited_s)


# ---------------------------------------------------------------------------
# Redis, MQTT, VNC
# ---------------------------------------------------------------------------


def _bulk(text):
    return b"$%d\r\n%b\r\n" % (len(text), text)


REDIS = {
    b"INFO": _bulk(b"# Server\r\nredis_version:8.0.5\r\nos:Linux 6 x86_64\r\narch_bits:64\r\nprocess_id:7\r\n"
                   b"used_memory_human:1.5M\r\nrole:master\r\n"),
    b"CONFIG": b"*2\r\n" + _bulk(b"bind") + _bulk(b"* -::*"),
    b"PUBSUB": b"*1\r\n" + _bulk(b"wiadomosci"),
    b"CLIENT": _bulk(b"id=3 addr=10.0.0.1:5000 laddr=10.0.0.5:6379 fd=8\nid=4 addr=[fe80::1]:5001 fd=9\n"
                     b"id=5 addr=10.0.0.1:5002 fd=9\n"),
    b"CLUSTER": b"-ERR This instance has cluster support disabled\r\n",
}


def _redis(answers):
    async def talk(say, listen):
        while request := await listen():
            await say(answers[request.split(b"\r\n")[2]])

    return talk


def test_redis(network):
    network.tcp[6379] = _redis(REDIS)
    assert network.run("redis-info").data == {
        "Version": "8.0.5", "Operating System": "Linux 6 x86_64", "Architecture": "64 bits",
        "Process ID": "7", "Used memory": "1.5M", "Role": "master", "Bind addresses": ["*", "-::*"],
        "Active channels": ["wiadomosci"], "Client connections": ["10.0.0.1", "fe80::1"]}


@pytest.mark.parametrize("old, new, service, cpe", [
    (b"", b"", "redis 8.0.5 (64 bits)", "cpe:/a:redis:redis:8.0.5"),
    (b"arch_bits:64", b"arch_bit:64", "redis 8.0.5", "cpe:/a:redis:redis:8.0.5"),
    # Valkey podaje też wersję Redisa, z którą jest zgodny
    (b"redis_version:8.0.5", b"redis_version:7.2.4\r\nvalkey_version:8.1.0",
     "redis Valkey key-value store 8.1.0 (64 bits)", "cpe:/a:lfprojects:valkey:8.1.0"),
])
def test_what_redis_says_about_itself(network, old, new, service, cpe):
    text = REDIS[b"INFO"].split(b"\r\n", 1)[1][:-2].replace(old, new, 1)
    network.tcp[6379] = _redis(REDIS | {b"INFO": _bulk(text)})
    network.run("redis-info")
    assert network.service == service and network.report.results[0].service.cpe == (cpe,)


def test_redis_cluster(network):
    nodes = _bulk(b"07c 10.0.0.5:7000@17000 myself,master - 0 0 1 connected\n1a 10.0.0.6:7000@17000 slave 07c")
    network.tcp[6379] = _redis(REDIS | {b"CLUSTER": nodes})
    assert network.run("redis-info").data["Cluster nodes"] == [
        "10.0.0.5:7000 (myself,master)", "10.0.0.6:7000 (slave)"]


@pytest.mark.parametrize("args, answers, output", [
    ("", {b"INFO": b"-NOAUTH Authentication required.\r\n"}, "Authentication required"),
    ("", {b"INFO": b"-DENIED Redis is running in protected mode\r\n"},
     "DENIED Redis is running in protected mode"),
    ("redis-info.password=zle", {b"AUTH": b"-WRONGPASS invalid username-password pair\r\n"},
     "WRONGPASS invalid username-password pair"),
])
def test_redis_that_refuses(network, args, answers, output):
    network.tcp[6379] = _redis(answers)
    assert network.run("redis-info", args=args).output == output and network.service is None


def test_redis_with_a_password(network):
    network.tcp[6379] = _redis(REDIS | {b"AUTH": b"+OK\r\n"})
    assert network.run("redis-info", args="redis-info.password=dobre").data["Version"] == "8.0.5"


@pytest.mark.parametrize("answer", [
    b"HTTP/1.1 400\r\n", b"*1\r\n" * 5000, b"$-5\r\n", b"$99999999\r\n", b"*2\r\n$1\r\na\r\n$1\r\nb\r\n",
    b":5\r\n"], ids=["http", "listy w listach", "ujemna", "ogromna", "lista", "liczba"])
def test_something_else_than_redis(network, answer):
    network.tcp[6379] = _dialog(None, answer, then="koniec")
    result = network.run("redis-info")
    assert result is None or "BŁĄD" not in result.output


def _publish(topic, payload, flags=0, size=None):
    body = _string(topic)[2:] + (b"\0\1" if flags & 6 else b"") + payload
    return bytes([0x30 | flags]) + (size or bytes([len(body)])) + body


def test_mqtt(network):
    async def broker(say, listen):
        hello = await listen()
        assert hello[:2] == bytes([0x10, len(hello) - 2]) and hello[2:12] == b"\0\4MQTT\4\2\0<"
        assert hello[14:21] == b"pynmap-"
        await say(b"\x20\x02\0\0")
        assert await listen() == b"\x82\x0f\0\1\0\6$SYS/#\0\0\1#\0"
        await say(b"\x90\4\0\1\0\0" + _publish(b"dom/temp", b"21.5") + _publish(b"dom/swiatlo", b"ON", flags=1))
        await say(_publish(b"dom/temp", b"21.7", flags=2) + _publish(b"dom/zdjecie", b"\xff\xd8"))
        await say(_publish(b"dlugi", b"x" * 300, size=b"\xb3\x02"))
        await listen()

    network.tcp[1883] = broker
    result = network.run("mqtt-subscribe", args="mqtt-subscribe.listen-msgs=5")
    assert result.data == {"Topics and their most recent payloads": {
        "dom/temp": "21.7", "dom/swiatlo": "ON", "dom/zdjecie": "\\xff\\xd8", "dlugi": "x" * 200}}


def test_mqtt_stops_listening_after_a_while(network):
    network.tcp[1883] = _dialog(None, b"\x20\x02\0\0", None, _publish(b"a", b"1"))
    result = network.run("mqtt-subscribe", args="mqtt-subscribe.listen-time=200ms,mqtt-subscribe.topic=a")
    assert result.output == "\n  Topics and their most recent payloads: \n    a: 1"
    assert network.waited_s == pytest.approx(0.2)


def test_mqtt_broker_that_never_stops(network):
    async def broker(say, listen):
        await listen()
        await say(b"\x20\x02\0\0")
        await listen()
        for number in range(1000):
            await say(_publish(b"licznik", str(number).encode()))
            await asyncio.sleep(0.9)

    network.tcp[1883] = broker
    assert network.run("mqtt-subscribe").output == "\n  Topics and their most recent payloads: \n    licznik: 5"
    assert network.waited_s == pytest.approx(5)


def test_mqtt_long_message(network):
    """Od 128 bajtów długość zajmuje dwa bajty."""
    async def broker(say, listen):
        await listen()
        await say(b"\x20\x02\0\0")
        assert await listen() == b"\x82\xcd\x01" + b"\0\1\0\xc8" + b"x" * 200 + b"\0"
        await say(_publish(b"a", b"1"))
        await listen()

    network.tcp[1883] = broker
    assert network.run("mqtt-subscribe", args=f"topic={'x' * 200},listen-msgs=1")


def test_mqtt_login(network):
    async def broker(say, listen):
        hello = await listen()
        assert hello[9] == 0xC2 and hello.endswith(b"\0\3ala\0\3kot")
        await say(b"\x20\x02\0\5")

    network.tcp[1883] = broker
    result = network.run("mqtt-subscribe", args="mqtt-subscribe.username=ala,mqtt-subscribe.password=kot")
    assert result.output == "Connection rejected: Not authorized"


@pytest.mark.parametrize("version, answer, types, warning", [
    (b"RFB 003.008\n", b"\2\x13\2", [(19, "VeNCrypt"), (2, "VNC Authentication")], False),
    (b"RFB 003.008\n", b"\1\1", [(1, "None")], True),
    (b"RFB 003.007\n", b"\1\x63", [(99, "Unknown security type")], False),
    (b"RFB 003.003\n", b"\0\0\0\1", [(1, "None")], True),
    (b"RFB 005.000\n", b"\1\2", [(2, "VNC Authentication")], False),
])
def test_vnc(network, version, answer, types, warning):
    network.tcp[5900] = _dialog(version, None, answer)
    data = network.run("vnc-info").data
    assert data["Security types"] == [{"type": number, "name": name} for number, name in types]
    assert ("WARNING" in data) is warning


def test_vnc_output(network):
    network.tcp[5901] = _dialog(b"RFB 003.889\n", (b"RFB 003.008\n",), b"\1\1")
    assert network.run("vnc-info").output == (
        "\n  Protocol version: 3.889\n  Security types: \n    None (1)"
        "\n  WARNING: Server does not require authentication")


@pytest.mark.parametrize("version, refusal", [(b"RFB 003.008\n", b"\0"), (b"RFB 003.003\n", b"\0\0\0\0")])
def test_vnc_that_refuses(network, version, refusal):
    network.tcp[5900] = _dialog(version, None, refusal + b"\0\0\0\7za duzo", then="koniec")
    assert network.run("vnc-info").output == "ERROR: za duzo"


# ---------------------------------------------------------------------------
# UDP i skrypty hosta
# ---------------------------------------------------------------------------

def _dns_answer(flags):
    return struct.pack(">6H", 0x7079, flags, 0, 0, 0, 0)


@pytest.mark.parametrize("flags, output", [
    (0x8180, "Recursion appears to be enabled"), (0x8182, "Recursion appears to be enabled"),
    (0x8100, None), (0x8105, None), (0x8185, None),
])
def test_dns_recursion(network, flags, output):
    network.udp[53] = _dialog(None, _dns_answer(flags))
    result = network.run("dns-recursion")
    assert (result and result.output) == output


NBSTAT = (b"py\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00 CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00!\x00\x01\x00\x00"
          b"\x00\x00\x00S\x04TESTPC         \x00\x04\x00TESTPC         \x20\x04\x00DOM            \x00\x84\x00"
          b"ALA            \x03\x04\x00")


@pytest.mark.parametrize("mac, output", [
    (bytes(6), "NetBIOS name: TESTPC, NetBIOS user: ALA, NetBIOS MAC: <unknown> (unknown)"),
    (bytes.fromhex("0050f2000001"), "NetBIOS name: TESTPC, NetBIOS user: ALA, NetBIOS MAC: 00:50:f2:00:00:01 ("),
])
def test_nbstat(network, mac, output):
    network.tcp[445], network.udp[137] = None, _dialog(None, NBSTAT + mac + bytes(40))
    result = network.run("nbstat")
    assert result.output.startswith(output)
    assert result.output.split("\n")[1:] == [
        "Names:", "  TESTPC<00>           Flags: <unique><active>",
        "  TESTPC<20>           Flags: <unique><active>", "  DOM<00>              Flags: <group><active>",
        "  ALA<03>              Flags: <unique><active>"]


def test_nbstat_without_a_file_server(network):
    """Nazwę bierze z wpisu <00>, ale nie z grupy, która ma ten sam numer."""
    answer = NBSTAT.replace(b"\x04TESTPC         \x00\x04\x00TESTPC         \x20\x04\x00",
                            b"\x03TESTPC         \x00\x04\x00")
    network.udp[137] = _dialog(None, answer + bytes(46))
    assert network.run("nbstat").data["server_name"] == "TESTPC"


@pytest.mark.parametrize("ports, runs", [
    ([Port(445)], True), ([Port(137, "udp")], True), ([Port(137)], False), ([Port(80)], False), ([], False)])
def test_nbstat_only_where_it_makes_sense(ports, runs):
    assert load(BUILTIN_SCRIPTS / "nbstat.py").hostrule(Host("10.0.0.5", ports=tuple(ports))) is runs


# Samba 4.23 na Ubuntu
SMB = (b"\xfeSMB@\0\0\0\0\0\0\0\0\0\1\0\1" + bytes(47) + b"A\0%b\x11\x03\1\0testpc" + bytes(10)
       + b"\x07\0\0\0\0\0\x80\0\0\0\x80\0\0\0\x80\0<\x82\xad\x88=\x94\xdd\x01%b\x80\0J\0\xd0\0\0\0" + bytes(74))


def _smb(network, mode=1, boot=0, port=445, before=()):
    answer = SMB % (struct.pack("<H", mode), struct.pack("<Q", boot))
    assert answer[64:66] == b"A\0"
    network.tcp[port] = _dialog(*before, None, struct.pack(">I", len(answer)) + answer)


@pytest.mark.parametrize("mode, text", [
    (1, "Message signing enabled but not required"), (3, "Message signing enabled and required"),
    (0, "Message signing is disabled and not required!"), (2, "Message signing is disabled!")])
def test_smb_signing(network, mode, text):
    _smb(network, mode)
    assert network.run("smb2-security-mode").data == {"3.1.1": [text]}


def test_smb_time(network):
    _smb(network)
    assert network.run("smb2-time").output == "\n  date: 2026-12-25T06:59:49\n  start_date: N/A"
    _smb(network, boot=0x01DD943D88AD823C - 36_000_000_000)
    assert network.run("smb2-time").data["start_date"] == "2026-12-25T05:59:49"


def test_smb_over_netbios(network):
    """Port 139: najpierw sesja NetBIOS, dopiero w niej SMB."""
    _smb(network, port=139, before=(None, b"\x82\0\0\0"))
    assert network.run("smb2-security-mode")
    network.tcp[139] = _dialog(None, b"\x83\0\0\1\x82")
    assert network.run("smb2-security-mode") is None


UPNP = (b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1810\r\nLOCATION: http://%b/opis.xml?a=1\r\n"
        b"SERVER: Linux/6.1 UPnP/1.0\r\nUSN: uuid:aa-11::upnp:rootdevice\r\nST: upnp:rootdevice\r\n\r\n")
# Router: urządzenie główne, a w nim drugie
DEVICES = """<root><device><deviceType>router</deviceType><friendlyName>Dom &amp; ogród</friendlyName>
<manufacturer>Fabryka</manufacturer><modelNumber/><UDN>uuid:aa-11</UDN>
<serviceList><service><serviceType>urn:Layer3</serviceType></service></serviceList>
<deviceList><device><deviceType>wan</deviceType><friendlyName> WAN </friendlyName><UDN>uuid:bb-22</UDN></device>
</deviceList></device></root>"""


@pytest.mark.parametrize("address", [b"10.0.0.5:8200", b"192.168.99.99:8200"])
def test_upnp(network, address):
    """Pod obcy adres nie idziemy, nawet gdy urządzenie tak każe."""
    network.udp[1900] = _dialog(None, UPNP % address)
    network.tcp[8200] = Web({"/opis.xml?a=1": page(DEVICES, Server="gniazdko/1.0")})
    assert network.run("upnp-info").data == {
        "usn": "uuid:aa-11", "location": f"http://{address.decode()}/opis.xml?a=1",
        "server": "Linux/6.1 UPnP/1.0", "webserver": "gniazdko/1.0", "deviceType": "router",
        "friendlyName": "Dom & ogród", "manufacturer": "Fabryka", "services": ["urn:Layer3"],
        "devices": {"uuid:bb-22": {"deviceType": "wan", "friendlyName": "WAN"}}}


def test_upnp_without_details(network):
    network.udp[1900] = _dialog(None, UPNP % b"10.0.0.5:8200")
    assert list(network.run("upnp-info").data) == ["usn", "location", "server"]


def test_upnp_in_the_default_set_does_not_download_the_description(network):
    network.udp[1900], network.tcp[8200] = _dialog(None, UPNP % b"10.0.0.5:8200"), Web({})
    result, = (one for port in network.scan("default").results for one in port.scripts if one.id == "upnp-info")
    assert list(result.data) == ["usn", "location", "server"]
    assert 8200 not in dict(network.opened)


# Dwie odpowiedzi biblioteki python-zeroconf, której używa Home Assistant
SERVICES = (b"py\x84\x00\x00\x01\x00\x02\x00\x00\x00\x00\t_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00"
            b"\x01\xc0\x0c\x00\x0c\x00\x01\x00\x00\x11\x94\x00\x13\x0b_esphomelib\x04_tcp\xc0#\xc0\x0c\x00\x0c"
            b"\x00\x01\x00\x00\x11\x94\x00\x12\x0f_home-assistant\xc0F")
HOME = (b"py\x84\x00\x00\x01\x00\x01\x00\x00\x00\x03\x0f_home-assistant\x04_tcp\x05local\x00\x00\x0c\x00\x01\xc0\x0c"
        b"\x00\x0c\x00\x01\x00\x00\x11\x94\x00\x06\x03Dom\xc0\x0c\xc08\x00!\x00\x01\x00\x00\x00x\x00\x16\x00\x00"
        b"\x00\x00\x1f\xbb\rhomeassistant\xc0!\xc0P\x00\x01\x00\x01\x00\x00\x00x\x00\x04\nb\x00\x02\xc08\x00\x10"
        b"\x00\x01\x00\x00\x11\x94\x00$\x11location_name=Dom\x11version=2026.12.3")
ESP = (b"py\x84\x00\x00\x01\x00\x01\x00\x00\x00\x03\x0b_esphomelib\x04_tcp\x05local\x00\x00\x0c\x00\x01\xc0\x0c\x00"
       b"\x0c\x00\x01\x00\x00\x11\x94\x00\n\x07kuchnia\xc0\x0c\xc04\x00!\x00\x01\x00\x00\x00x\x00\x10\x00\x00\x00"
       b"\x00\x17\xa5\x07kuchnia\xc0\x1d\xc04\x00\x10\x00\x01\x00\x00\x11\x94\x00\x12\x11version=2026.12.2\xc0P\x00"
       b"\x01\x00\x01\x00\x00\x00x\x00\x04\nb\x00\x02")


def test_dns_service_discovery(network):
    async def responder(say, listen):
        question = await listen()
        await say(SERVICES if b"_services" in question else HOME if b"_home" in question else ESP)

    network.udp[5353] = responder
    assert network.run("dns-service-discovery").data == {
        "6053/tcp esphomelib": {"ipv4": "10.98.0.2", "name": "kuchnia", "TXT": ["version=2026.12.2"]},
        "8123/tcp home-assistant": {"ipv4": "10.98.0.2", "name": "Dom", "hostname": "homeassistant",
                                    "TXT": ["location_name=Dom", "version=2026.12.3"]}}


def _records(*records):
    """Odpowiedź mDNS: (nazwa, rodzaj, dane)."""
    def name(text):
        return b"".join(bytes([len(part)]) + part.encode() for part in text.split(".")) + b"\0"

    body = b""
    for owner, kind, value in records:
        value = {PTR: name, A: lambda ip: bytes(map(int, ip.split("."))),
                 SRV: lambda place: struct.pack(">HHH", 0, 0, place[0]) + name(place[1]),
                 TXT: lambda text: bytes([len(text)]) + text.encode()}[kind](value)
        body += name(owner) + struct.pack(">HHIH", kind, 1, 60, len(value)) + value
    return struct.pack(">6H", 0x7079, 0x8400, 0, len(records), 0, 0) + body


def test_dns_service_discovery_of_several_devices(network):
    """Serwer pośredniczący ogłasza cudze usługi. nmap pokazuje z nich tylko pierwszą."""
    web, info = "_http._tcp.local", "_device-info._tcp.local"

    async def responder(say, listen):
        question = await listen()
        if b"_services" in question:
            await say(_records(*(("_services._dns-sd._udp.local", PTR, one) for one in (info, web, "zle"))))
        elif b"_http" in question:
            await say(_records(
                (web, PTR, f"Drukarka.{web}"), (web, PTR, f"Kamera.{web}"),
                (f"Drukarka.{web}", SRV, (80, "druk.local")), (f"Kamera.{web}", SRV, (80, "kam.local")),
                ("druk.local", A, "10.0.0.8"), ("kam.local", A, "10.0.0.9")))
        else:
            await say(_records((info, PTR, f"nas.{info}"), (f"nas.{info}", TXT, "model=RackMac")))

    network.udp[5353] = responder
    assert network.run("dns-service-discovery").data == {
        "80/tcp http": {"ipv4": "10.0.0.8", "name": "Drukarka", "hostname": "druk"},
        "80/tcp http (Kamera)": {"ipv4": "10.0.0.9", "name": "Kamera", "hostname": "kam"},
        "Device Information": {"name": "nas", "TXT": ["model=RackMac"]}}


@pytest.mark.parametrize("answer", [_dns_answer(0x8400), b"smieci", SERVICES[:40]])
def test_dns_service_discovery_without_services(network, answer):
    network.udp[5353] = _dialog(None, answer)
    assert network.run("dns-service-discovery") is None


# ---------------------------------------------------------------------------
# Wszystkie naraz
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("answer", [
    b"", b"\0" * 300, b"\xff" * 300, b"HTTP/1.1 200 OK\r\n\r\n", b"220 \r\n" * 50, "żółw\n".encode() * 50,
    b"\x16\x03\x01\0\x05abcde"], ids=["nic", "zera", "jedynki", "http", "220", "tekst", "tls"])
def test_nonsense_never_breaks_a_script(network, answer):
    async def babbles(say, listen):
        await say(answer)
        await listen()
        await say(answer)

    ports = [21, 22, 25, 80, 110, 139, 143, 443, 445, 502, 1883, 3389, 5432, 5900, 6053, 6379, 8123]
    network.tcp.update(dict.fromkeys(ports, babbles))
    network.udp.update(dict.fromkeys([53, 137, 161, 1900, 5353], babbles))
    network.encrypted[443] = MemoryTls()
    report = network.scan("+all")
    found = [one for owner in (report, *report.results) for one in owner.scripts]
    assert not [one for one in found if "BŁĄD" in one.output or "przerwany" in one.output]


@pytest.mark.parametrize("name", sorted(path.stem for path in BUILTIN_SCRIPTS.glob("*.py")))
def test_silent_port_does_not_hold_a_script(network, name):
    """Przyjmuje połączenie i nic nie mówi. Najdłużej trwa szukanie urządzeń Modbus pod każdym numerem."""
    async def silent(say, listen):
        while True:
            await listen()

    network.tcp[80] = network.udp[80] = silent
    network.scan(f"+{name}")
    assert network.waited_s < (90 if name == "modbus-discover" else 30)
