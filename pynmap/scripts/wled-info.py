"""
WLED: nazwa, wersja, układ, liczba diod i adres MAC sterownika taśm LED.

WLED nie ma logowania, więc światłem steruje każdy, kto jest w tej samej sieci.
Kod PIN zamyka tylko ustawienia.
"""

from pynmap.scripting import http, pick
from pynmap.vendors import pretty_mac

CATEGORIES = ("default", "discovery", "safe")

portrule = http


async def action(host, port, net):
    if "WLED" not in (await net.http_get("/")).text:
        return None                              # innych serwerów WWW o nic nie pytamy
    info = (await net.http_get("/json/info")).json()
    if pick(info, "leds", "count") is None:
        return None
    net.identify_app("WLED", pick(info, "ver"))
    return {
        "Name": pick(info, "name"),
        "Version": pick(info, "ver"),
        "Hardware": pick(info, "arch"),
        "LEDs": pick(info, "leds", "count"),
        "MAC address": pretty_mac(pick(info, "mac")),
    }
