"""
Shelly: model, wersja oprogramowania i czy ustawiono hasło.

Urządzenia wszystkich generacji podają to pod adresem /shelly bez logowania.
"""

import re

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
    model, firmware = info.get("model") or info.get("type"), info.get("ver") or info.get("fw")
    version = re.search(r"\d+\.\d+\.\d+", str(firmware))     # 20230913-112003/v1.14.0-gcb84623
    net.identify_app(f"Shelly {model or ''}", version and version[0])
    return {
        "Name": info.get("name"),
        "Model": model,
        "Generation": info.get("gen", 1),
        "Firmware": firmware,
        "MAC address": pretty_mac(info["mac"]),
        "WARNING": None if protected else "No password: anyone on the network can control this device",
    }
