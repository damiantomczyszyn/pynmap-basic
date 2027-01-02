"""Czym przedstawia się Windows, zanim zapyta o hasło: CHALLENGE z NTLM, sam albo w CredSSP."""

import struct

from pynmap import asn1

DOMAIN, COMPUTER, DNS_DOMAIN, DNS_COMPUTER, DNS_TREE, FLAGS, TIME = 2, 1, 4, 3, 5, 6, 7
UNICODE, WITH_VERSION = 0x1, 0x2000000

NAMES = {DOMAIN: "DOM", COMPUTER: "BIURO", DNS_DOMAIN: "dom.lan", DNS_COMPUTER: "biuro.dom.lan",
         DNS_TREE: "dom.lan"}
NOON = 133_484_000_000_000_000                       # 2023-12-30 08:53:20 w zegarze Windowsa


def challenge(target="DOM", pairs=None, version=(10, 0, 20348), flags=UNICODE | WITH_VERSION):
    """`pairs` to numery pól i wartości: tekst albo bajty. Bez `version` jak Windows 2000."""
    pairs = {**NAMES, TIME: NOON.to_bytes(8, "little")} if pairs is None else pairs
    info = b""
    for number, value in pairs.items():
        value = value.encode("utf-16-le") if isinstance(value, str) else value
        info += struct.pack("<HH", number, len(value)) + value
    info += bytes(4)
    name = target.encode("utf-16-le" if flags & UNICODE else "latin-1")
    numbers = struct.pack("<BBH3xB", *version, 15) if version else b""
    start = 48 + len(numbers)
    return struct.pack("<8sIHHII8s8xHHI", b"NTLMSSP\0", 2, len(name), len(name), start, flags, b"losowe!!",
                       len(info), len(info), start + len(name)) + numbers + name + info


def in_credssp(token):
    """Wiadomość pulpitu zdalnego, w której jedzie NTLM."""
    def field(number, *parts):
        return asn1.encode(0xA0 + number, *parts)

    tokens = asn1.encode(asn1.SEQUENCE, asn1.encode(
        asn1.SEQUENCE, field(0, asn1.encode(asn1.OCTET_STRING, token))))
    return asn1.encode(asn1.SEQUENCE, field(0, asn1.encode_integer(6)), field(1, tokens))
