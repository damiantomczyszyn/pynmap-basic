"""
Certyfikat X.509: kto, dla kogo, do kiedy i jakim kluczem.

Moduł `ssl` rozbiera tylko certyfikaty, którym ufa, a nas najbardziej interesują te
pozostałe: podpisane przez samo urządzenie i dawno wygasłe.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import textwrap
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .asn1 import Element, parse
from .links import NoAnswer

_NAMES = {
    "2.5.4.3": "commonName", "2.5.4.5": "serialNumber", "2.5.4.6": "countryName",
    "2.5.4.7": "localityName", "2.5.4.8": "stateOrProvinceName", "2.5.4.9": "streetAddress",
    "2.5.4.10": "organizationName", "2.5.4.11": "organizationalUnitName", "2.5.4.12": "title",
    "2.5.4.15": "businessCategory", "2.5.4.17": "postalCode",
    "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "domainComponent",
}
_SIGNATURES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption", "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss", "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10040.4.3": "dsaWithSHA1", "2.16.840.1.101.3.4.3.2": "dsa_with_SHA256",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "ED25519", "1.3.101.113": "ED448",
}
_CURVES = {
    "1.2.840.10045.3.1.7": ("prime256v1", 256), "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521), "1.3.132.0.10": ("secp256k1", 256),
    "1.2.840.10045.3.1.1": ("prime192v1", 192), "1.3.132.0.33": ("secp224r1", 224),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}
_RSA, _DSA, _EC = "1.2.840.113549.1.1.1", "1.2.840.10040.4.1", "1.2.840.10045.2.1"
_EDWARDS = {"1.3.101.112": ("ed25519", 256), "1.3.101.113": ("ed448", 456)}
_ALT_NAME = "2.5.29.17"
_ENCODINGS = {12: "utf-8", 28: "utf-32-be", 30: "utf-16-be"}


@dataclass
class PublicKey:
    type: str                              # "rsa", "ec", "ed25519"; nieznany: identyfikator
    bits: int = 0                          # 0 = nie wiadomo
    modulus: int | None = None             # tylko RSA
    exponent: int | None = None
    curve: str | None = None               # tylko EC


@dataclass
class Certificate:
    der: bytes
    subject: list[tuple[str, str]]         # np. ("commonName", "kamera.lan"), w kolejności
    issuer: list[tuple[str, str]]
    not_before: datetime | None            # None = zapisana tak, że nie da się odczytać
    not_after: datetime | None
    public_key: PublicKey
    signature: str                         # np. "sha256WithRSAEncryption"
    alt_names: list[str] = field(default_factory=list)      # "DNS:a.pl", "IP Address:10.0.0.1"

    @property
    def self_signed(self) -> bool:
        return self.subject == self.issuer

    @property
    def pem(self) -> str:
        body = "\n".join(textwrap.wrap(base64.b64encode(self.der).decode(), 64))
        return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"

    def digest(self, algorithm: str) -> str:
        return hashlib.new(algorithm, self.der, usedforsecurity=False).hexdigest()


def parse_certificate(der: bytes) -> Certificate:
    """Rozbiera certyfikat; NoAnswer, gdy to nie certyfikat."""
    try:
        body, algorithm, _signature = parse(der).children()
        fields = body.children()
        if fields[0].tag == 0xA0:                       # numer wersji; w v1 go nie ma
            del fields[0]
        _serial, _algorithm, issuer, validity, subject, key, *rest = fields
        begin, end = map(_time, validity.children())
        return Certificate(
            der=der, subject=_name(subject), issuer=_name(issuer),
            not_before=begin, not_after=end, public_key=_public_key(key),
            signature=_known(_SIGNATURES, algorithm.children()[0].oid),
            alt_names=_alt_names(rest),
        )
    except (IndexError, ValueError) as exc:             # inny układ elementów
        raise NoAnswer("to nie certyfikat X.509") from exc


def _known(names: dict[str, str], oid: str) -> str:
    return names.get(oid, oid)


def _text(element: Element) -> str:
    return element.content.decode(_ENCODINGS.get(element.tag, "latin-1"), "replace")


def _name(element: Element) -> list[tuple[str, str]]:
    pairs = [pair.children() for group in element.children() for pair in group.children()]
    return [(_known(_NAMES, name.oid), _text(value)) for name, value in pairs]


def _time(element: Element) -> datetime | None:
    """UTCTime (rok z dwóch cyfr, 50-99 to XX wiek) albo GeneralizedTime. Sekund może nie być."""
    text = element.content.decode("latin-1")
    if element.tag == 23:
        text = ("19" if text[:2] >= "50" else "20") + text
    digits = text.rstrip("Z").ljust(14, "0")
    try:
        return datetime.strptime(digits, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _public_key(element: Element) -> PublicKey:
    algorithm, bits = element.children()
    kind, *parameters = algorithm.children()
    if kind.oid == _RSA:
        modulus, exponent = parse(bits.content[1:]).children()     # pierwszy bajt: wolne bity
        return PublicKey("rsa", modulus.integer.bit_length(), modulus.integer, exponent.integer)
    if kind.oid == _DSA and parameters:
        return PublicKey("dsa", parameters[0].children()[0].integer.bit_length())
    if kind.oid == _EC:                    # krzywa ma identyfikator albo, rzadko, wypisane liczby
        known = parameters and parameters[0].tag == 6
        curve, size = _CURVES.get(parameters[0].oid, (parameters[0].oid, 0)) if known else (None, 0)
        return PublicKey("ec", size, curve=curve)
    return PublicKey(*_EDWARDS.get(kind.oid, (kind.oid, 0)))


def _alt_names(fields: list[Element]) -> list[str]:
    """Nazwy z rozszerzenia subjectAltName. Przeglądarki patrzą dziś tylko na nie."""
    found = []
    extensions = [entry for group in fields if group.tag == 0xA3
                  for entry in group.children()[0].children()]
    for extension in extensions:
        name, *_critical, value = extension.children()
        if name.oid != _ALT_NAME:
            continue
        for entry in parse(value.content).children():
            if entry.tag == 0x82:
                found.append(f"DNS:{entry.content.decode('latin-1')}")
            elif entry.tag == 0x87 and len(entry.content) in (4, 16):
                found.append(f"IP Address:{ipaddress.ip_address(entry.content)}")
            elif entry.tag in (0x81, 0x86):
                kind = "email" if entry.tag == 0x81 else "URI"
                found.append(f"{kind}:{entry.content.decode('latin-1')}")
    return found
