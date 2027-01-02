"""
Nazwa, domena, wersja i zegar Windowsa z pulpitu zdalnego (RDP).

Serwer, który wymaga zalogowania jeszcze przed pokazaniem pulpitu (NLA), przedstawia się
każdemu, zanim zapyta o hasło. Numer wersji mówi, od jak dawna brakuje aktualizacji:
10.0.17763 to Windows Server 2019.
"""

from pynmap import asn1, ntlm
from pynmap.scripting import port_or_service
from pynmap.starttls import encrypted_connection

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(3389, "ms-wbt-server")

VERSION, TOKENS = 0xA0, 0xA1                # pola wiadomości CredSSP, w której jedzie NTLM


async def action(host, port, net):
    token = asn1.encode(asn1.SEQUENCE, asn1.encode(0xA0, asn1.encode(asn1.OCTET_STRING, ntlm.HELLO)))
    request = asn1.encode(
        asn1.SEQUENCE,
        asn1.encode(VERSION, asn1.encode_integer(6)),
        asn1.encode(TOKENS, asn1.encode(asn1.SEQUENCE, token)))
    async with encrypted_connection(net, service="ms-wbt-server") as connection:
        await connection.send(request)
        return ntlm.introduction((await asn1.read(connection)).raw)
