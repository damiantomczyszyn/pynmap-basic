"""
Urządzenie UPnP: nazwa, producent i model (routery, telewizory, głośniki, serwery plików).

Pyta przez UDP, a po szczegóły idzie pod adres, który urządzenie podało, ale zawsze
na ten sam host.
"""

import re
from html import unescape
from urllib.parse import urlsplit

from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(1900, "upnp", "udp")

SEARCH = ("M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: \"ssdp:discover\"\r\n"
          "MX: 1\r\nST: upnp:rootdevice\r\n\r\n")
FIELDS = {"friendlyName": "Name", "manufacturer": "Manufacturer", "modelDescription": "Model Descr",
          "modelName": "Model Name", "modelNumber": "Model Version"}


async def action(host, port, net):
    answer = (await net.ask(SEARCH)).decode("latin-1")
    server, location = header(answer, "server"), header(answer, "location")
    if not (server or location):
        return None
    return {"Server": server, "Location": location, **await details(net, location)}


def header(answer, name):
    found = re.search(rf"^{name}:[ \t]*(.*?)\r?$", answer, re.I | re.M)
    return found[1] if found else None


async def details(net, location):
    try:
        url = urlsplit(location or "")
        port = url.port or 80
        page = await net.http_get(url.path or "/", port=port) if url.scheme == "http" else None
    except (NoAnswer, OSError, ValueError):
        page = None
    if page is None or page.status != 200:
        return {}
    found = {"Webserver": page.header("Server")}
    for tag, name in FIELDS.items():
        value = re.search(rf"<{tag}>([^<]*)</{tag}>", page.text)
        found[name] = unescape(value[1]).strip() or None if value else None
    return found
