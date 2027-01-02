"""Nazwy szyfrów TLS i ich oceny. Oczekiwane wartości zmierzono prawdziwym nmapem."""

import re

import pytest
from servers import certificate
from tls_server import SSL3, TLS10, TLS12, TLS13, dhe_key, ecdhe_key

from pynmap.ciphers import Accepted, known_ciphers
from pynmap.tls_hello import ServerHello

BY_NAME = {cipher.name: cipher for cipher in known_ciphers().values()}
RSA, EC = certificate("rsa.pem"), certificate("serwer.pem")                 # rsa 2048, prime256v1

MD5_RSA, SHA256_RSA, SHA1_RSA = (bytes.fromhex("2a864886f70d0101" + last) for last in ("04", "0b", "05"))


def accepted(name, key=b"", der=RSA, version=TLS12, **fields):
    cipher = BY_NAME["TLS_" + name]
    return Accepted.of(ServerHello(version, cipher.code, certificate=der, key_exchange=key, **fields))


# ---------------------------------------------------------------------------
# Spis szyfrów
# ---------------------------------------------------------------------------


def test_list_of_ciphers():
    known = known_ciphers()
    assert len(known) == len(BY_NAME) == 366
    assert all(0 <= code <= 0xFFFF and cipher.code == code for code, cipher in known.items())
    assert all(re.fullmatch(r"(TLS|SSL)_\w+_WITH_\w+(-draft)?", name) for name in BY_NAME)
    assert known[0xC02F].name == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    assert {code for code, cipher in known.items() if cipher.tls13} >= {0x1301, 0x1302, 0x1303}


def test_first_question_is_about_popular_ciphers():
    """Od niej zależy, ile będzie dalszych: większość serwerów nie zna niczego spoza tych 64."""
    popular = list(known_ciphers().values())[:64]
    assert not [cipher.name for cipher in popular if cipher.tls13 or cipher.anonymous]
    assert {0xC02B, 0xC02F, 0xC030, 0xCCA8, 0x9C, 0x2F, 0x35, 0x0A, 0x05} <= {one.code for one in popular}


@pytest.mark.parametrize("name, exchange, encryption", [
    ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE_RSA", "AES_128_CBC_SHA256"),
    ("TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", "DH_anon_EXPORT", "RC4_40_MD5"),
    ("TLS_PSK_DHE_WITH_AES_256_CCM_8", "PSK_DHE", "AES_256_CCM_8"),           # tak jest w rejestrze
    ("TLS_NULL_WITH_NULL_NULL", "NULL", "NULL_NULL"),
])
def test_parts_of_the_name(name, exchange, encryption):
    assert (BY_NAME[name].exchange, BY_NAME[name].encryption) == (exchange, encryption)


@pytest.mark.parametrize("name, expected", [
    ("ECDHE_RSA_WITH_RC4_128_SHA", True), ("DHE_DSS_WITH_AES_128_CBC_SHA", True),
    ("DHE_PSK_WITH_NULL_SHA", True), ("SRP_SHA_WITH_AES_128_CBC_SHA", True),
    ("AKE_WITH_AES_128_GCM_SHA256", True),
    ("RSA_WITH_AES_128_GCM_SHA256", False), ("ECDH_RSA_WITH_AES_128_CBC_SHA", False),
    ("DH_RSA_WITH_AES_128_CBC_SHA", False), ("PSK_WITH_AES_128_CBC_SHA", False),
])
def test_forward_secrecy(name, expected):
    assert BY_NAME["TLS_" + name].forward_secrecy == expected


# ---------------------------------------------------------------------------
# Klucz i ocena
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name, key, shown, strength", [
    ("ECDHE_RSA_WITH_AES_128_GCM_SHA256", ecdhe_key(0x17), "secp256r1", "A"),
    ("ECDHE_RSA_WITH_AES_256_GCM_SHA384", ecdhe_key(0x1D), "ecdh_x25519", "A"),
    ("ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", ecdhe_key(0x1E), "ecdh_x448", "A"),
    ("ECDHE_RSA_WITH_AES_128_CBC_SHA", ecdhe_key(0x15), "secp224r1", "A"),
    ("ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", ecdhe_key(0x17), "secp256r1", "C"),
    ("ECDHE_RSA_WITH_RC4_128_SHA", ecdhe_key(0x17), "secp256r1", "C"),
    ("ECDHE_RSA_WITH_NULL_SHA", ecdhe_key(0x17), "secp256r1", "F"),
    ("DHE_RSA_WITH_AES_256_CBC_SHA", dhe_key(4096), "dh 4096", "A"),
    ("DHE_RSA_WITH_AES_128_CBC_SHA", dhe_key(2048), "dh 2048", "A"),
    ("DHE_RSA_WITH_AES_128_CBC_SHA", dhe_key(1024), "dh 1024", "A"),
    ("DHE_RSA_WITH_AES_256_CBC_SHA", dhe_key(768), "dh 768", "B"),
    ("DHE_RSA_WITH_AES_128_CBC_SHA", dhe_key(768), "dh 768", "C"),
    ("DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", dhe_key(768), "dh 768", "B"),
    ("DHE_RSA_WITH_AES_128_CBC_SHA", dhe_key(504), "dh 504", "C"),
    ("DHE_RSA_WITH_DES_CBC_SHA", dhe_key(504), "dh 504", "E"),
    ("DHE_RSA_WITH_DES_CBC_SHA", dhe_key(1024), "dh 1024", "D"),
    ("DHE_RSA_WITH_AES_128_CBC_SHA", dhe_key(2047), "dh 2048", "A"),          # w pełnych bajtach
    ("RSA_WITH_AES_128_CBC_SHA", b"", "rsa 2048", "A"),
    ("RSA_WITH_IDEA_CBC_SHA", b"", "rsa 2048", "A"),
    ("RSA_WITH_RC4_128_MD5", b"", "rsa 2048", "C"),
    ("RSA_EXPORT_WITH_RC4_40_MD5", dhe_key(512), "rsa 512", "E"),              # ten sam zapis liczb
    ("DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", dhe_key(512), "dh 512", "E"),
    ("DH_anon_WITH_AES_256_CBC_SHA", dhe_key(2048), "dh 2048", "F"),
    ("ECDH_anon_WITH_AES_128_CBC_SHA", ecdhe_key(0x17), "secp256r1", "F"),
])
def test_grades(name, key, shown, strength):
    found = accepted(name, key)
    assert (found.key.name, found.strength) == (shown, strength)


@pytest.mark.parametrize("name, key, der", [
    ("PSK_WITH_AES_128_CBC_SHA", b"", None),
    ("KRB5_WITH_RC4_128_SHA", b"", None),
    ("RSA_WITH_AES_128_CBC_SHA", b"", None),                       # nie pokazał certyfikatu
    ("RSA_WITH_AES_128_CBC_SHA", b"", b"to nie certyfikat"),
    ("RSA_WITH_AES_128_CBC_SHA", b"", EC),                         # a klucz nie do tego szyfru
    ("ECDHE_RSA_WITH_AES_128_CBC_SHA", b"", RSA),
    ("ECDHE_RSA_WITH_AES_128_CBC_SHA", b"\1\0\x17", RSA),          # krzywa opisana wzorem
    ("DHE_RSA_WITH_AES_128_CBC_SHA", b"\1\0\xff", RSA),
    ("PSK_WITH_NULL_SHA", b"", None),
])
def test_key_that_cannot_be_read(name, key, der):
    """Lepiej przyznać, że nie wiadomo, niż zgadywać."""
    found = accepted(name, key, der)
    assert (found.key, found.strength) == (None, "unknown")


@pytest.mark.parametrize("name, strength", [
    ("RSA_EXPORT_WITH_RC4_40_MD5", "E"),                           # z definicji najwyżej 512 bitów
    ("NULL_WITH_NULL_NULL", "F"), ("DH_anon_WITH_AES_128_CBC_SHA", "F"),
])
def test_bad_ciphers_need_no_key_to_be_judged(name, strength):
    found = accepted(name, der=None)
    assert (found.key, found.strength) == (None, strength)


def test_number_padded_with_zeros():
    found = accepted("DHE_RSA_WITH_AES_128_CBC_SHA", b"\0\x82\0\0\xff" + b"x" * 127)
    assert found.key.name == "dh 1024"


def test_unknown_curve_has_a_number():
    found = accepted("ECDHE_RSA_WITH_AES_128_CBC_SHA", ecdhe_key(999))
    assert (found.key.name, found.key.bits, found.strength) == ("group 999", None, "unknown")
    assert not any("lower strength" in warning for warning in found.warnings)


def test_password_hint_comes_before_the_key():
    hint = b"\0\5domek"
    assert accepted("ECDHE_PSK_WITH_AES_128_CBC_SHA", hint + ecdhe_key()).key.name == "secp256r1"
    assert accepted("DHE_PSK_WITH_AES_128_CBC_SHA", hint + dhe_key()).key.name == "dh 2048"
    assert accepted("PSK_DHE_WITH_AES_128_CCM_8", hint + dhe_key()).key.name == "dh 2048"


def test_key_from_the_certificate():
    found = accepted("ECDH_ECDSA_WITH_AES_128_CBC_SHA", der=EC)
    assert (found.key.name, found.key.bits, found.strength) == ("prime256v1", 3072, "A")
    other = certificate("ed25519.pem")                             # krzywa do podpisów, nie do wymiany
    assert accepted("ECDH_ECDSA_WITH_AES_128_CBC_SHA", der=other).strength == "unknown"


@pytest.mark.parametrize("group, shown, bits", [
    (0x17, "secp256r1", 3072), (0x1D, "ecdh_x25519", 3072), (0x100, "ffdhe2048", 2048),
    (0x11EC, "X25519MLKEM768", 3072), (0x202, "MLKEM1024", 15360), (0x29, "curveSM2", 3072),
    (0x10, "secp160r1", 1024),
])
def test_groups_in_tls_1_3(group, shown, bits):
    found = accepted("AKE_WITH_AES_128_GCM_SHA256", der=None, version=TLS13, group=group)
    assert (found.key.name, found.key.bits, found.strength) == (shown, bits, "A")


# ---------------------------------------------------------------------------
# Ostrzeżenia
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name, warning", [
    ("RSA_WITH_3DES_EDE_CBC_SHA", "64-bit block cipher 3DES vulnerable to SWEET32 attack"),
    ("RSA_WITH_DES_CBC_SHA", "64-bit block cipher DES vulnerable to SWEET32 attack"),
    ("RSA_WITH_IDEA_CBC_SHA", "64-bit block cipher IDEA vulnerable to SWEET32 attack"),
    ("RSA_WITH_RC4_128_SHA", "Broken cipher RC4 is deprecated by RFC 7465"),
    ("RSA_WITH_NULL_MD5", "Ciphersuite uses MD5 for message integrity"),
    ("DH_anon_WITH_AES_128_CBC_SHA", "Anonymous key exchange, score capped at F"),
    ("NULL_WITH_NULL_NULL", "Anonymous key exchange, score capped at F"),
])
def test_warnings(name, warning):
    assert accepted(name).warnings == {warning}


def test_export_cipher_has_many_problems():
    found = accepted("RSA_EXPORT_WITH_RC2_CBC_40_MD5", dhe_key(512), version=TLS10)
    assert found.warnings == {
        "64-bit block cipher RC2 vulnerable to SWEET32 attack",
        "Ciphersuite uses MD5 for message integrity", "Export key exchange",
        "Key exchange (rsa 512) of lower strength than certificate key"}


def test_cbc_is_a_problem_only_in_ssl_3():
    name = "RSA_WITH_AES_128_CBC_SHA"
    assert accepted(name, version=SSL3).warnings == {"CBC-mode cipher in SSLv3 (CVE-2014-3566)"}
    assert accepted(name, version=TLS10).warnings == set()
    assert accepted("RSA_WITH_RC4_128_SHA", version=SSL3).warnings == {
        "Broken cipher RC4 is deprecated by RFC 7465"}


@pytest.mark.parametrize("exchange, key, der, weaker", [
    ("DHE", dhe_key(1024), RSA, "dh 1024"), ("DHE", dhe_key(2048), RSA, None),
    ("DHE", dhe_key(2048), EC, "dh 2048"), ("DHE", dhe_key(1024), None, None),
    ("ECDHE", ecdhe_key(0x10), RSA, "secp160r1"), ("ECDHE", ecdhe_key(0x17), EC, None),
])
def test_key_exchange_weaker_than_the_certificate(exchange, key, der, weaker):
    """Łańcuch pęka w najsłabszym miejscu, więc mocny certyfikat wtedy nie pomaga."""
    found = accepted(f"{exchange}_RSA_WITH_AES_128_CBC_SHA", key, der)
    assert found.warnings == (
        {f"Key exchange ({weaker}) of lower strength than certificate key"} if weaker else set())


@pytest.mark.parametrize("algorithm, digest", [(MD5_RSA, "MD5"), (SHA1_RSA, "SHA1")])
def test_certificate_that_can_be_forged(algorithm, digest):
    found = accepted("DHE_RSA_WITH_AES_256_CBC_SHA", dhe_key(1024), RSA.replace(SHA256_RSA, algorithm))
    assert found.strength == "F"
    assert found.warnings == {f"Insecure certificate signature ({digest}), score capped at F"}
