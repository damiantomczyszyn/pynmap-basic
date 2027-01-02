"""Początek rozmowy TLS: nasz ClientHello i odpowiedzi serwera."""

import asyncio
import ssl
import time

import pytest
from servers import CERTS, MemoryLink, certificate
from tls_server import (
    DONE,
    REFUSED,
    SSL3,
    TLS10,
    TLS11,
    TLS12,
    TLS13,
    WRONG_VERSION,
    Hello,
    dhe_key,
    ecdhe_key,
    record,
    server_certificate,
    server_hello,
    server_key,
)

from pynmap.ciphers import known_ciphers
from pynmap.links import Connection, NoAnswer, Silence
from pynmap.tls_hello import VERSION_NAMES, WrongVersion, client_hello, read_server_hello

POPULAR = list(known_ciphers())[:64]


@pytest.mark.parametrize("version", VERSION_NAMES)
def test_hello_says_what_it_should(version):
    hello = Hello.parse(client_hello(version, [0xC02F, 0x2F], [1, 0], "kamera.lan"))
    assert (hello.version, hello.ciphers, hello.compressors) == (version, [0xC02F, 0x2F], [1, 0])
    assert hello.written_versions == (min(version, TLS10), min(version, TLS12))
    if version == SSL3:
        assert not hello.extensions            # SSLv3 ich nie znał
        return
    assert hello.extensions[0] == b"\0\x0d\0\0\x0akamera.lan"
    assert {10, 11} <= set(hello.extensions)   # krzywe i zapis punktów
    assert (13 in hello.extensions) == (version >= TLS12)
    assert (hello.extensions.get(51) == b"\0\0") == (version == TLS13)


@pytest.mark.parametrize("server, name", [
    ("", None), ("10.0.0.5", None), ("fe80::1", None), ("kamera.lan.", b"kamera.lan"),
    ("żółw.pl", b"xn--w-uga1v8h.pl"),
])
def test_only_names_are_sent(server, name):
    """Adres IP w polu na nazwę jest błędem, a niektóre serwery zrywają przez to rozmowę."""
    sent = Hello.parse(client_hello(TLS12, [0x2F], server=server)).extensions.get(0)
    assert (sent and sent[5:]) == name


@pytest.mark.parametrize("version", VERSION_NAMES)
def test_sizes_that_hang_some_devices_are_avoided(version):
    longest = ".".join(["a" * 49] * 5)
    for length in range(len(longest)):
        hello = Hello.parse(client_hello(version, POPULAR, [1, 64, 0], longest[:length].strip(".")))
        assert hello.size < 256 or 512 <= hello.size < 600


def _openssl(hello, version, **settings):
    """Odpowiedź prawdziwego serwera (modułu ssl) na gotowy ClientHello."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERTS / "serwer.pem")
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.minimum_version = context.maximum_version = version
    for name, value in settings.items():
        setattr(context, name, value)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    server = context.wrap_bio(incoming, outgoing, server_side=True)
    incoming.write(hello)
    try:
        server.do_handshake()
    except ssl.SSLError:
        pass
    return outgoing.read()


def _read(answer, version=TLS12, timeout_s=0.1):
    """
    Odpowiedź (porcja bajtów albo ich lista) przeczytana tak, jak robi to skrypt.

    Po ostatniej porcji serwer się rozłącza, chyba że na końcu listy stoi None.
    """
    async def talk(say, listen):
        for part in [answer] if isinstance(answer, bytes) else answer:
            if part is None:
                await listen()
            await say(part)

    async def run():
        link = MemoryLink(talk)
        try:
            return await read_server_hello(Connection(link, "", timeout_s), version)
        finally:
            link.close()

    return asyncio.run(run())


def test_real_server_understands_tls_1_2():
    names = []
    hello = client_hello(TLS12, POPULAR, [1, 64, 0], "kamera.lan")
    answer = _openssl(hello, ssl.TLSVersion.TLSv1_2,
                      sni_callback=lambda _socket, name, _context: names.append(name))
    found = _read(answer)
    assert names == ["kamera.lan"]
    assert known_ciphers()[found.cipher].exchange == "ECDHE_ECDSA"
    assert (found.version, found.compressor, found.group) == (TLS12, 0, None)
    assert found.certificate == certificate("serwer.pem")
    assert found.key_exchange[:3] in (b"\3\0\x17", b"\3\0\x1d")    # krzywą wybiera OpenSSL


def test_real_server_understands_tls_1_3():
    answer = _openssl(client_hello(TLS13, [0x1301, 0x1302]), ssl.TLSVersion.TLSv1_3)
    found = _read(answer, TLS13)
    assert (found.version, found.certificate) == (TLS13, None)
    assert found.cipher in (0x1301, 0x1302)
    assert found.group in (0x17, 0x18, 0x1D, 0x11EC)             # zależy od wersji OpenSSL


def test_real_server_refuses():
    """OpenSSL zna szyfry, ale nie ten; potem nie zna wersji."""
    with pytest.raises(NoAnswer) as refusal:
        _read(_openssl(client_hello(TLS12, [0x2F]), ssl.TLSVersion.TLSv1_2))    # mamy klucz EC
    assert not isinstance(refusal.value, WrongVersion)
    with pytest.raises(WrongVersion):
        _read(_openssl(client_hello(TLS10, POPULAR), ssl.TLSVersion.TLSv1_2), TLS10)


CERT = certificate("rsa.pem")
KEY = server_key(TLS12, ecdhe_key())
MESSAGES = (server_hello(TLS12, 0xC02F), server_certificate(CERT, b"wystawca"), KEY, DONE)


def _cut(data, size):
    return [data[start:start + size] for start in range(0, len(data), size)]


@pytest.mark.parametrize("answer", [
    record(*MESSAGES),                                           # wszystko w jednym rekordzie
    b"".join(record(message) for message in MESSAGES),           # każda wiadomość osobno
    b"".join(record(part) for part in _cut(b"".join(MESSAGES), 3)),
    _cut(record(*MESSAGES), 7),                                  # po kawałku z sieci
    record(b"\1\x70", kind=21) + record(*MESSAGES),              # ostrzeżenie: nie znam tej nazwy
    record(MESSAGES[0], MESSAGES[1], b"\x16\0\0\1x", *MESSAGES[2:]),     # potwierdzenie OCSP
])
def test_every_way_of_cutting_the_answer(answer):
    found = _read(answer)
    assert (found.version, found.cipher, found.compressor) == (TLS12, 0xC02F, 0)
    assert found.certificate == CERT
    assert found.key_exchange == KEY[4:]


@pytest.mark.parametrize("answer, version", [
    (record(*MESSAGES), TLS12), (record(server_hello(TLS13, 0x1301)), TLS13),
    (record(server_hello(TLS10, 0x2F)), TLS12),
])
def test_no_waiting_for_what_will_not_come(answer, version):
    """Serwer czeka teraz na naszą odpowiedź, a my wiemy już wszystko."""
    started = time.monotonic()
    try:
        _read([answer, None], version, timeout_s=5)
    except WrongVersion:
        pass
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("rest", [
    [], [REFUSED], [None], [b"HTTP/1.1 400 Bad Request\r\n\r\n"], [b"\x16\3\1\xff\xff"],
    [record(b"\x0b\xff\xff\xff")], [record(b"\x0b\0\0\2xx")],
])
def test_chosen_cipher_counts_even_if_the_rest_is_broken(rest):
    found = _read([record(server_hello(TLS12, 0xC02F)), *rest])
    assert (found.cipher, found.certificate, found.key_exchange) == (0xC02F, None, b"")


def test_server_without_a_certificate():
    key = server_key(TLS10, dhe_key(1024))
    found = _read(record(server_hello(TLS10, 0x34), server_certificate(), key, DONE), TLS10)
    assert found.certificate is None
    assert found.key_exchange[:2] == b"\0\x80"


@pytest.mark.parametrize("answer, version", [
    (WRONG_VERSION, TLS12),
    (b"\x15\3\1\0\2\1\x46", TLS12),                              # to samo jako ostrzeżenie
    (record(server_hello(TLS10, 0x2F)), TLS12),                  # sam obniża
    (record(server_hello(TLS12, 0x2F)), TLS13),
    (record(server_hello(TLS13, 0x1301)), TLS12),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", TLS12),
    (b"SSH-2.0-OpenSSH_9.6\r\n", TLS11),
    (b"\x80\x2e\1\0\2\0\x15\0\0\0\x10", SSL3),                   # SSLv2
    (record(DONE), TLS12),
    (b"\x17\3\3\0\1x", TLS13),                                   # dane bez uzgodnienia
    (b"\x16\3\3\xff\xff", TLS12),
    (b"\x16\x47" + record(server_hello(TLS12, 0x2F))[2:], TLS12),
])
def test_version_not_supported(answer, version):
    with pytest.raises(WrongVersion):
        _read(answer, version)


@pytest.mark.parametrize("answer", [
    REFUSED, b"", b"\x15\3\1\0\1\2", b"\x15\3\1\0\2\1\0", b"\x16\3\3\0\4\2\xff\xff\xff",
    record(server_hello(TLS12, 0x2F)[:30]), record(b"\2\0\0\2\3\3"),
    record(server_hello(TLS13, 0x1301)[:-3]),
])
def test_refusal(answer):
    with pytest.raises(NoAnswer) as refusal:
        _read(answer)
    assert not isinstance(refusal.value, (WrongVersion, Silence))


def test_silence():
    with pytest.raises(Silence):
        _read([None])


def test_absurdly_long_message_is_not_awaited():
    with pytest.raises(NoAnswer) as refusal:
        _read([record(b"\2\xff\xff\xff"), None])
    assert not isinstance(refusal.value, Silence)
