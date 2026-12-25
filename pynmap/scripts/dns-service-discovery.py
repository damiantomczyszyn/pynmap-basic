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
    lines = []
    for _port, title, details in sorted(found, key=lambda entry: entry[:2]):
        lines += [f"  {title}", *(f"    {detail}" for detail in details)]
    return "\n" + "\n".join(lines) if lines else None


async def ask(net, name):
    return parse(await net.ask(question(name, PTR)))


def describe(service, answer):
    """(port, tytuł, szczegóły) każdego urządzenia, które ogłasza tę usługę."""
    texts = {record.name: record.data for record in answer.of(TXT)}
    addresses = [record.data for record in (*answer.of(A), *answer.of(AAAA))]
    address = [f"Address={' '.join(addresses)}"] if addresses else []
    if service == DEVICE_INFO:                           # to nie usługa, więc na końcu listy
        details = [text for part in texts.values() for text in part if text]
        yield 65536, "Device Information", details + address
        return
    kind, protocol = SERVICE.match(service).groups()
    for record in answer.of(SRV):
        number, _target = record.data
        details = [text for text in texts.get(record.name, ()) if text]
        yield number, f"{number}/{protocol} {kind}", details + address
