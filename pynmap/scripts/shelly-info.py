"""
Shelly: model, wersja oprogramowania i czy ustawiono hasło.

Urządzenia wszystkich generacji podają to pod adresem /shelly bez logowania.
"""

from pynmap.scripting import http
from pynmap.vendors import pretty_mac

CATEGORIES = ("default", "discovery", "safe")

portrule = http


async def action(host, port, net):
    page = await net.http_get("/")
    if "shelly" not in f"{page.headers} {page.text}".lower():
        return None                              # innych serwerów WWW o nic nie pytamy
    info = (await net.http_get("/shelly")).json()
    if not isinstance(info, dict) or "mac" not in info:
        return None
    protected = info.get("auth_en", info.get("auth"))
    return {
        "Name": info.get("name"),
        "Model": info.get("model") or info.get("type"),
        "Generation": info.get("gen", 1),
        "Firmware": info.get("ver") or info.get("fw"),
        "MAC address": pretty_mac(str(info["mac"])),
        "WARNING": None if protected else "No password: anyone on the network can control this device",
    }
