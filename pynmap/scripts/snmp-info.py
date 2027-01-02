"""
Producent, numer seryjny silnika i czas pracy z SNMP v3, bez hasła.

Zanim klient się zaloguje, musi poznać numer silnika SNMP, więc urządzenie podaje go każdemu.
W numerze jest producent i zwykle adres MAC, a obok licznik restartów i czas od ostatniego.
Urządzenie, które dawno nie było restartowane, nie ma też nowszych aktualizacji.
"""

import ipaddress

from pynmap import asn1, snmp
from pynmap.scripting import NoAnswer, port_or_service
from pynmap.vendors import enterprise

CATEGORIES = ("default", "safe")

portrule = port_or_service(161, "snmp", "udp")

VERSION_3, USER_SECURITY = 3, 3
ANSWER_ME = b"\4"                            # odpisz, choć nie wiem jeszcze, kim jesteś

IPV4, IPV6, MAC, TEXT, OCTETS = range(1, 6)
FORMATS = {IPV4: "ipv4", IPV6: "ipv6", MAC: "mac", TEXT: "text", OCTETS: "octets"}


async def action(host, port, net):
    version, _header, security = asn1.parse(await net.ask(question())).children(3)[:3]
    if version.integer != VERSION_3:
        raise NoAnswer("to nie SNMP v3")
    engine, boots, time = asn1.parse(security.content).children(3)[:3]
    found = describe(engine.content)
    # O starszym SNMP dowiedziało się -sV, a teraz wiadomo, że jest i nowsze
    older = [port.product] if "SNMPv1" in (port.product or "") else []
    net.identify("snmp", "; ".join([*older, f"{found['enterprise'] or ''} SNMPv3 server".strip()]))
    return {
        **found,
        "snmpEngineBoots": boots.integer,
        "snmpEngineTime": snmp.duration(time.integer),
    }


def question():
    """Zapytanie od nikogo do nikogo. Tak każe poznawać numer silnika RFC 3414, rozdział 4."""
    empty, zero = asn1.encode(asn1.OCTET_STRING), asn1.encode_integer(0)
    message_id, max_size = asn1.encode_integer(1), asn1.encode_integer(65507)
    header = asn1.encode(asn1.SEQUENCE, message_id, max_size, asn1.encode(asn1.OCTET_STRING, ANSWER_ME),
                         asn1.encode_integer(USER_SECURITY))
    security = asn1.encode(asn1.SEQUENCE, empty, zero, zero, empty, empty, empty)
    request = asn1.encode(snmp.GET, message_id, zero, zero, asn1.encode(asn1.SEQUENCE))
    return asn1.encode(asn1.SEQUENCE, asn1.encode_integer(VERSION_3), header,
                       asn1.encode(asn1.OCTET_STRING, security),
                       asn1.encode(asn1.SEQUENCE, empty, empty, request))


def describe(engine):
    """Numer silnika według RFC 3411: producent, rodzaj i dane. Starsze urządzenia pomijają rodzaj."""
    if len(engine) < 5:
        raise NoAnswer("za krótki numer silnika")
    number = int.from_bytes(engine[:4], "big")
    kind, data = (engine[4], engine[5:]) if number & 0x80000000 else (None, engine[4:])
    return {
        "enterprise": enterprise(number & 0x7FFFFFFF),
        "engineIDFormat": FORMATS.get(kind, "unknown"),
        "engineIDData": readable(kind, data),
    }


def readable(kind, data):
    if (kind, len(data)) in ((IPV4, 4), (IPV6, 16)):
        return str(ipaddress.ip_address(data))
    if kind == MAC:
        return data[:6].hex(":")
    return data.decode("utf-8", "replace") if kind == TEXT else data.hex()
