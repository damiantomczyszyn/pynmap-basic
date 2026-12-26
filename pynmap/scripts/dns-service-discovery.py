"""
Usługi, które urządzenie ogłasza w sieci lokalnej przez mDNS (Bonjour, Avahi).

Drukarki, głośniki, Home Assistant, ESPHome i Shelly podają tam swoją nazwę, model
i wersję, choć nikt się nie loguje.
"""

import asyncio
import re

from pynmap.dnsmessage import AAAA, PTR, SRV, TXT, A, parse, question
from pynmap.scripting import port_or_service

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(5353, "zeroconf", "udp")

ALL_SERVICES = "_services._dns-sd._udp.local"
DEVICE_INFO = "_device-info._tcp.local"
SERVICE = re.compile(r"_([^.]+)\._(tcp|udp)\.")         # np. _http._tcp.local
MAX_SERVICES = 50


async def action(host, port, net):
    names = [record.data for record in (await ask(net, ALL_SERVICES)).of(PTR)]
    names = list(dict.fromkeys(filter(SERVICE.match, names)))[:MAX_SERVICES]
    answers = await asyncio.gather(*(ask(net, name) for name in names), return_exceptions=True)
    found = [entry for name, answer in zip(names, answers, strict=True)
             if not isinstance(answer, Exception) for entry in describe(name, answer)]
    result = {}
    for _number, title, details in sorted(found, key=lambda entry: entry[:2]):
        if title in result:                              # to samo na tym samym porcie: dwie nazwy
            title += f" ({details['name']})"
        result[title] = details
    return result


async def ask(net, name):
    return parse(await net.ask(question(name, PTR)))


def describe(service, answer):
    """(port, tytuł, szczegóły) każdego urządzenia, które ogłasza tę usługę."""
    kind, protocol = SERVICE.match(service).groups()
    places = {record.name: record.data for record in answer.of(SRV)}
    texts = {record.name: [text for text in record.data if text] for record in answer.of(TXT)}
    for name in dict.fromkeys(record.data for record in answer.of(PTR)):
        number, target = places.get(name, (65536, ""))       # bez portu: na końcu listy
        title = f"{number}/{protocol} {kind}" if name in places else service
        own_name, hostname = name.removesuffix(f".{service}"), target.removesuffix(".local")
        yield number, "Device Information" if service == DEVICE_INFO else title, {
            "ipv4": address(answer.of(A), target), "ipv6": address(answer.of(AAAA), target),
            "name": own_name, "hostname": hostname if hostname != own_name and hostname else None,
            "TXT": texts.get(name) or None,
        }


def address(records, target):
    """Adres hosta z usługą. Gdy go nie ma, pierwszy, jaki podał serwer."""
    known = {record.name: record.data for record in reversed(records)}
    return known.get(target, records[0].data if records else None)
