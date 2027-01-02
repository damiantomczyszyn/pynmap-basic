"""
Urządzenie UPnP: nazwa, producent i model (routery, telewizory, głośniki, serwery plików).

Pyta przez UDP, a po szczegóły idzie pod adres, który urządzenie podało, ale zawsze
na ten sam host. Szczegóły pokazuje z -v albo wybrany z nazwy.
"""

import re
from html import unescape
from urllib.parse import urlsplit

from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(1900, "upnp", "udp")

SEARCH = ("M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: \"ssdp:discover\"\r\n"
          "MX: 1\r\nST: upnp:rootdevice\r\n\r\n")
# Bez czytnika XML: opis układa obcy serwer, a nam wystarczy kilka pól
ELEMENT = re.compile(r"<(/?)(device|deviceType|friendlyName|manufacturer|modelDescription|modelName"
                     r"|modelNumber|UDN|serviceType)>([^<]*)")


async def action(host, port, net):
    answer = (await net.ask(SEARCH)).decode("latin-1")
    name, location = re.match(r"uuid:[\w-]+", header(answer, "usn") or ""), header(answer, "location")
    result = {"usn": name and name[0], "location": location, "server": header(answer, "server")}
    if location and net.verbose:
        webserver, devices = await details(net, location)
        result["webserver"] = webserver if webserver != result["server"] else None
        result |= devices.pop(result["usn"], {})          # to samo urządzenie, które odpowiedziało
        result["devices"] = devices or None
    return result


def header(answer, name):
    found = re.search(rf"^{name}:[ \t]*(.*?)\r?$", answer, re.I | re.M)
    return found[1] if found else None


async def details(net, location):
    """(nagłówek Server, urządzenia) ze strony z opisem."""
    try:
        url = urlsplit(location)
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        page = await net.http_get(path, port=url.port or (443 if url.scheme == "https" else 80))
    except (NoAnswer, OSError, ValueError):
        return None, {}
    return page.header("Server"), read(page.text) if page.status == 200 else {}


def read(xml):
    """{identyfikator: pola}. Router bywa kilkoma urządzeniami, jedno wewnątrz drugiego."""
    found, inside = {}, []
    for closing, tag, text in ELEMENT.findall(xml):
        text = unescape(text).strip()
        if tag == "device" and not closing:
            inside.append({})
        elif tag == "device" and inside:
            fields = inside.pop()
            found[fields.pop("UDN", f"device {len(found) + 1}")] = fields
        elif inside and text and not closing:
            if tag == "serviceType":
                inside[-1].setdefault("services", []).append(text)
            else:
                inside[-1][tag] = text
    return found
