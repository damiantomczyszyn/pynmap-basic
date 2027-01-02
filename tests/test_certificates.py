"""Certyfikaty X.509 i ASN.1. Oczekiwane wartości podał `openssl x509 -text`."""

from datetime import datetime, timezone

import pytest
from servers import CERTS, certificate, converse, says

from pynmap import asn1
from pynmap.certificates import parse_certificate
from pynmap.links import NoAnswer, Silence


def test_server_certificate():
    found = parse_certificate(certificate("serwer.pem"))
    assert found.subject == found.issuer == [
        ("countryName", "PL"), ("stateOrProvinceName", "Mazowieckie"),
        ("organizationName", "Dom i ogród"), ("commonName", "kamera.lan")]
    assert found.self_signed
    assert found.not_before == datetime(2026, 12, 25, 7, 3, 26, tzinfo=timezone.utc)
    # od 2050 roku daty mają inny zapis, z czterema cyframi roku
    assert found.not_after == datetime(2051, 8, 16, 7, 3, 26, tzinfo=timezone.utc)
    assert found.alt_names == [
        "DNS:kamera.lan", "DNS:*.kamera.lan", "IP Address:10.0.0.5", "IP Address:fe80::1",
        "email:ja@example.com", "URI:http://kamera.lan/"]
    assert found.digest("md5") == "b8d946f20b8374ab438db9eebaff57ac"
    assert found.digest("sha1") == "249a4412e1b530e4cb8c71a85e4b25520d8197cd"
    assert found.pem == (CERTS / "serwer.pem").read_text().partition("END PRIVATE KEY-----\n")[2]


@pytest.mark.parametrize("file, subject, key, signature", [
    ("serwer.pem", "kamera.lan", ("ec", 256, "prime256v1"), "ecdsa-with-SHA256"),
    ("bmp.pem", "Zażółć", ("ec", 384, "secp384r1"), "ecdsa-with-SHA256"),     # nazwa w UTF-16
    ("rsa.pem", "router", ("rsa", 2048, None), "sha256WithRSAEncryption"),
    ("dsa.pem", "stary", ("dsa", 1024, None), "dsa_with_SHA256"),
    ("ed25519.pem", "ed", ("ed25519", 256, None), "ED25519"),
])
def test_kinds_of_keys(file, subject, key, signature):
    found = parse_certificate(certificate(file))
    assert dict(found.subject)["commonName"] == subject
    assert (found.public_key.type, found.public_key.bits, found.public_key.curve) == key
    assert found.signature == signature
    assert (found.public_key.exponent == 65537) == (key[0] == "rsa")


def test_unknown_algorithms_are_shown_as_numbers():
    der = certificate("ed25519.pem").replace(b"\x2b\x65\x70", b"\x2b\x65\x7f")
    found = parse_certificate(der)
    assert (found.public_key.type, found.signature) == ("1.3.101.127", "1.3.101.127")


def _with_time(tag, text):
    old = certificate("ed25519.pem")
    start = old.index(b"\x17\x0d") - 2                    # SEQUENCE z dwiema datami
    new = asn1.encode(0x30, asn1.encode(tag, text), asn1.encode(tag, text))
    body = asn1.parse(old).children()
    return asn1.encode(0x30, asn1.encode(
        0x30, body[0].content.replace(old[start:start + 2 + old[start + 1]], new)),
        body[1].raw, body[2].raw)


@pytest.mark.parametrize("tag, text, date", [
    (0x17, b"991231235959Z", "1999-12-31 23:59:59"), (0x17, b"491231235959Z", "2049-12-31 23:59:59"),
    (0x17, b"5001011230Z", "1950-01-01 12:30:00"), (0x18, b"99991231235959Z", "9999-12-31 23:59:59"),
    (0x18, b"203001021530Z", "2030-01-02 15:30:00"),
])
def test_dates(tag, text, date):
    """Dwucyfrowy rok od 50 to XX wiek; sekund może nie być."""
    found = parse_certificate(_with_time(tag, text))
    assert str(found.not_before) == str(found.not_after) == date + "+00:00"


@pytest.mark.parametrize("text", [b"", b"Z", b"261332000000Z", b"000000000000Z", b"wczoraj", b"\xff" * 9])
def test_date_that_makes_no_sense(text):
    """Certyfikat z zepsutą datą nadal pokazujemy: reszta też jest ciekawa."""
    assert parse_certificate(_with_time(0x17, text)).not_before is None


@pytest.mark.parametrize("der", [
    b"", b"\x30", b"\x30\x03abc", b"HTTP/1.1 200 OK", bytes(100), b"\x30\x80" + bytes(50),
    asn1.encode(0x30), asn1.encode(0x30, asn1.encode(0x30), asn1.encode(0x30), asn1.encode(3)),
    *(certificate("rsa.pem")[:size] for size in range(1, 800, 97)),
], ids=lambda der: f"{len(der)} B")
def test_not_a_certificate(der):
    with pytest.raises(NoAnswer):
        parse_certificate(der)


# ---------------------------------------------------------------------------
# ASN.1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value, encoded", [
    (0, "020100"), (127, "02017f"), (128, "02020080"), (-1, "0201ff"), (256, "02020100"),
])
def test_integers(value, encoded):
    assert asn1.encode_integer(value).hex() == encoded
    assert asn1.parse(bytes.fromhex(encoded)).integer == value


@pytest.mark.parametrize("oid, encoded", [
    ("2.5.4.3", "0603550403"), ("1.2.840.113549.1.1.11", "06092a864886f70d01010b"),
    ("1.3.6.1.2.1.1.1.0", "06082b06010201010100"), ("2.999.3", "0603883703"),
])
def test_identifiers(oid, encoded):
    assert asn1.encode_oid(oid).hex() == encoded
    assert asn1.parse(bytes.fromhex(encoded)).oid == oid


@pytest.mark.parametrize("size", [0, 127, 128, 255, 256, 65536])
def test_lengths(size):
    encoded = asn1.encode(asn1.OCTET_STRING, bytes(size))
    assert asn1.parse(encoded) == (4, bytes(size), encoded)
    assert len(asn1.parse_all(encoded * 3)) == 3
    parts = [encoded[start:start + 999] for start in range(0, len(encoded), 999)]
    assert converse(says(*parts, b"dalsze"), asn1.read) == (4, bytes(size), encoded)


@pytest.mark.parametrize("data, reason", [
    (b"", NoAnswer), (b"\x30", NoAnswer), (b"\x30\x05abc", NoAnswer), (b"\x30\x82\1", NoAnswer),
    (b"\x30\x80", NoAnswer),                       # BER pozwala nie podać długości, a my nie
])
def test_reading_what_is_cut(data, reason):
    with pytest.raises(reason):
        converse(says(data), asn1.read)


def test_absurdly_long_element_is_not_awaited():
    with pytest.raises(NoAnswer) as refusal:
        converse(says(b"\x30\x84\xff\xff\xff\xff", None), asn1.read)
    assert not isinstance(refusal.value, Silence)
