"""Skrypt ssl-enum-ciphers: o co pyta serwer i co z tego wychodzi."""

import time

import pytest
from tls_server import REFUSED, SSL3, TLS10, TLS11, TLS12, TLS13, WRONG_VERSION, TlsServer, dhe_key

from pynmap import script_engine
from pynmap.ciphers import known_ciphers

KNOWN = known_ciphers()
POPULAR = list(KNOWN)[:64]
AES128, AES256, CHACHA20, RSA128, TRIPLE_DES = 0xC02F, 0xC030, 0xCCA8, 0x2F, 0x0A
RARE = [code for code, cipher in KNOWN.items() if not cipher.tls13][64:]


@pytest.fixture(autouse=True)
def impatient(monkeypatch):
    monkeypatch.setattr(script_engine, "ANSWER_TIMEOUT_S", 0.05)


def ask(network, server, port=443, rule="ssl-enum-ciphers", **options):
    network.tcp[port] = server
    (script,) = script_engine.choose(rule)
    script.action.__globals__.update(PAUSES_S=(0, 0, 0), LESS_PATIENT_S=0.02)
    report = network.scan(script, **options)
    found = [one for result in report.results for one in result.scripts]
    assert len(found) <= 1
    return found[0] if found else None


def names(result, version):
    return [cipher["name"] for cipher in result.data[version]["ciphers"]]


def with_names(codes):
    return [KNOWN[code].name for code in codes]


def test_whole_result(network):
    server = TlsServer({TLS10: [0x35, TRIPLE_DES], TLS12: [AES256, RSA128], TLS13: [0x1302]})
    found = ask(network, server)
    assert found.output == """
  TLSv1.0:\x20
    ciphers:\x20
      TLS_RSA_WITH_AES_256_CBC_SHA (rsa 2048) - A
      TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C
    compressors:\x20
      NULL
    cipher preference: server
    warnings:\x20
      64-bit block cipher 3DES vulnerable to SWEET32 attack
      Forward Secrecy not supported by any cipher
  TLSv1.2:\x20
    ciphers:\x20
      TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (secp256r1) - A
      TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A
    compressors:\x20
      NULL
    cipher preference: server
  TLSv1.3:\x20
    ciphers:\x20
      TLS_AKE_WITH_AES_256_GCM_SHA384 (ecdh_x25519) - A
    cipher preference: indeterminate
    cipher preference error: Too few ciphers supported
  least strength: C"""
    assert list(found.data) == ["TLSv1.0", "TLSv1.2", "TLSv1.3", "least strength"]
    assert found.data["TLSv1.3"] == {
        "ciphers": [{"name": "TLS_AKE_WITH_AES_256_GCM_SHA384", "kex_info": "ecdh_x25519",
                     "strength": "A"}],
        "cipher preference": "indeterminate", "cipher preference error": "Too few ciphers supported"}


def test_order_of_the_server_and_of_the_client(network):
    codes = [RSA128, AES256, AES128]
    found = ask(network, TlsServer({TLS12: codes}))
    assert (names(found, "TLSv1.2"), found.data["TLSv1.2"]["cipher preference"]) == (
        with_names(codes), "server")
    found = ask(network, TlsServer({TLS12: codes}, own_order=False))
    assert (names(found, "TLSv1.2"), found.data["TLSv1.2"]["cipher preference"]) == (
        sorted(with_names(codes)), "client")


class ChaChaFirst(TlsServer):
    """Jak OpenSSL z PrioritizeChaCha: ustępuje klientom, którzy stawiają go na początku."""

    def answer(self, hello):
        self.own_order = hello.ciphers[0] != CHACHA20
        return super().answer(hello)


@pytest.mark.parametrize("server", [
    ChaChaFirst({TLS12: [AES256, AES128, CHACHA20]}), TlsServer({TLS12: [AES128, CHACHA20]}),
])
def test_exception_for_chacha20_is_still_the_servers_order(network, server):
    assert ask(network, server).data["TLSv1.2"]["cipher preference"] == "server"


@pytest.mark.parametrize("own_order", [True, False])
def test_ciphers_outside_the_first_question(network, own_order):
    """Kolejność serwera ma być jego, a nie naszych pytań, które dzielą szyfry na grupy."""
    codes = [RARE[200], AES128, RARE[5], RSA128, RARE[70]]
    found = ask(network, TlsServer({TLS12: codes}, own_order))
    assert names(found, "TLSv1.2") == (with_names(codes) if own_order else sorted(with_names(codes)))


@pytest.mark.parametrize("version", [SSL3, TLS10, TLS11, TLS12, TLS13])
def test_server_that_accepts_everything(network, version):
    codes = [code for code, cipher in KNOWN.items() if cipher.tls13 == (version == TLS13)]
    found = ask(network, TlsServer({version: codes[::-1]}))
    assert names(found, next(iter(found.data))) == with_names(codes[::-1])
    assert max(len(hello.ciphers) for hello in network.tcp[443].heard[:len(codes)]) <= 64


def test_number_of_questions(network):
    """Każde pytanie to połączenie, które widać w dzienniku serwera."""
    server = TlsServer({TLS12: [AES128, AES256, RSA128]})
    ask(network, server)
    asked = {version: sum(hello.version == version for hello in server.heard)
             for version in (SSL3, TLS10, TLS11, TLS12, TLS13)}
    # trzy szyfry, sześć odmów (po jednej na grupę), kolejność i kontrola na koniec
    assert asked == {SSL3: 1, TLS10: 1, TLS11: 1, TLS12: 3 + 6 + 1 + 1, TLS13: 1}


@pytest.mark.parametrize("compressors, shown", [
    ((0,), ["NULL"]), ((1, 0), ["DEFLATE", "NULL"]), ((1, 64, 0), ["DEFLATE", "LZS", "NULL"]),
])
def test_compression(network, compressors, shown):
    """Kompresja w TLS pozwala odgadnąć zaszyfrowane ciasteczka (atak CRIME)."""
    found = ask(network, TlsServer({TLS10: [RSA128, 0x35, 0x3C]}, compressors=compressors))
    assert found.data["TLSv1.0"]["compressors"] == shown


@pytest.mark.parametrize("refusal", [REFUSED, b"", b"\x15\3\1\0\2\1\0"])
def test_ways_of_refusing(network, refusal):
    """Alert, a na Windowsie samo rozłączenie."""
    server = TlsServer({TLS12: [AES128, AES256]}, no_cipher=refusal, no_version=refusal)
    found = ask(network, server)
    assert list(found.data) == ["TLSv1.2", "least strength"]
    assert len(names(found, "TLSv1.2")) == 2


def test_no_common_cipher_called_a_wrong_version(network):
    """Mylący alert. Skoro serwer wybrał już szyfr, to tę wersję zna."""
    codes = [AES128, RARE[5], RARE[90]]
    found = ask(network, TlsServer({TLS12: codes}, no_cipher=WRONG_VERSION))
    assert names(found, "TLSv1.2") == with_names(codes)


class PicksItsOwn(TlsServer):
    """Wybiera szyfr, którego nikt mu nie proponował."""

    def answer(self, hello):
        return super().answer(hello._replace(ciphers=[AES128]))


def test_cipher_not_offered_is_a_refusal(network):
    found = ask(network, PicksItsOwn({TLS12: [AES128]}))
    assert names(found, "TLSv1.2") == with_names([AES128])


# ---------------------------------------------------------------------------
# Serwer, z którym trudno się rozmawia
# ---------------------------------------------------------------------------

NOTE = "some questions got no answer, this list may be incomplete"


def test_silence_about_one_version(network):
    """Zapora potrafi połknąć pytanie o SSLv3. O pozostałe wersje trzeba zapytać mimo to."""
    server = TlsServer({TLS12: [AES128, AES256]}, no_version=None)
    found = ask(network, server)
    assert names(found, "TLSv1.2") == with_names([AES128, AES256])
    assert found.data["note"] == NOTE
    assert [hello.version for hello in server.heard][:4] == [SSL3, TLS10, TLS11, TLS12]


def test_silence_after_the_known_ciphers(network):
    found = ask(network, TlsServer({TLS12: [AES128, AES256]}, no_cipher=None))
    assert set(names(found, "TLSv1.2")) == set(with_names([AES128, AES256]))
    assert found.data["TLSv1.2"]["cipher preference"] == "indeterminate"
    assert found.data["note"] == NOTE


def test_shorter_waiting_after_the_first_silence(network, monkeypatch):
    """Pięć wersji po 10 s to prawie minuta na porcie, który i tak nic nie powie."""
    monkeypatch.setattr(script_engine, "ANSWER_TIMEOUT_S", 0.5)
    started = time.monotonic()
    assert ask(network, TlsServer({}, no_version=None)) is None
    assert 0.5 <= time.monotonic() - started < 1


# Pytania: 3 o starsze wersje, 8 o szyfry (2 zgody i 6 odmów), o kolejność i 2 o nią całą
@pytest.mark.parametrize("answers", [4, 6, 11, 12, 13])
def test_server_that_had_enough(network, answers):
    """Po kilku pytaniach rozłącza się bez słowa. To nie znaczy, że innych szyfrów nie zna."""
    found = ask(network, TlsServer({TLS12: [AES128, RARE[90]]}, answers=answers))
    assert names(found, "TLSv1.2") == with_names([AES128, RARE[90]] if answers > 7 else [AES128])
    assert found.data["note"] == NOTE


class ChangesItsMind(TlsServer):
    def answer(self, hello):
        return super().answer(hello) if len(hello.ciphers) > 50 else REFUSED


def test_server_that_changes_its_mind(network):
    found = ask(network, ChangesItsMind({TLS12: [AES128, AES256]}))
    assert names(found, "TLSv1.2") == with_names([AES128, AES256])
    assert found.data["TLSv1.2"]["cipher preference"] == "indeterminate"
    assert found.data["note"] == NOTE


class Busy(TlsServer):
    """Przyjmuje połączenie co któryś raz, jak ESP32, któremu skończyły się gniazda."""

    def __init__(self, *args, every, **fields):
        super().__init__(*args, **fields)
        self.every, self.tries = every, 0

    def refuses(self):
        self.tries += 1
        return self.tries % self.every != 0


@pytest.mark.parametrize("every, complete", [(1, True), (2, True), (3, True), (4, False)])
def test_refused_connection_is_tried_again(network, monkeypatch, every, complete):
    server = Busy({TLS12: [AES128, AES256]}, every=every)
    opening = network._open_tcp

    async def sometimes(target, port, opts, tls=None):
        if server.refuses():
            raise ConnectionRefusedError("zajęty")
        return await opening(target, port, opts, tls)

    monkeypatch.setattr(script_engine.TcpLink, "open", sometimes)
    found = ask(network, server)
    if complete:
        assert names(found, "TLSv1.2") == with_names([AES128, AES256])
        assert "note" not in found.data
    else:
        assert found is None
        assert server.tries == 3               # a nie po trzy na każdą wersję


@pytest.mark.parametrize("server, questions", [
    (TlsServer({}), 5),
    (TlsServer({}, no_version=None), 5),
    (TlsServer({}, no_version=b"HTTP/1.1 400 Bad Request\r\n\r\n"), 5),
])
def test_nothing_to_say(network, server, questions):
    server.heard.clear()
    assert ask(network, server) is None
    assert len(server.heard) == questions


# ---------------------------------------------------------------------------
# Gdzie pytać
# ---------------------------------------------------------------------------


def _starttls(server, *steps):
    async def talk(say, listen):
        for question, answer in steps:
            if question:
                assert await listen() == question
            await say(answer)
        await server(say, listen)

    return talk


SMTP = [(b"", b"220 poczta\r\n"), (b"EHLO pynmap\r\n", b"250-poczta\r\n250 STARTTLS\r\n"),
        (b"STARTTLS\r\n", b"220 Go ahead\r\n")]


def test_starttls(network):
    server = TlsServer({TLS12: [AES128, AES256]})
    found = ask(network, _starttls(server, *SMTP), port=25)
    assert names(found, "TLSv1.2") == with_names([AES128, AES256])
    assert network.opened == [(25, False)] * len(server.heard)


@pytest.mark.parametrize("steps, connections", [
    ([*SMTP[:2], (b"STARTTLS\r\n", b"502 5.5.1 Error: command not implemented\r\n")], 1),
    ([(b"", b"421 4.7.0 Too many connections\r\n")], 3),          # może się jeszcze zwolni
])
def test_server_that_does_not_want_to_encrypt(network, steps, connections):
    assert ask(network, _starttls(TlsServer({}, no_version=b""), *steps), port=25) is None
    assert len(network.opened) == connections


def test_tarpit(network):
    """Powitanie poczty nie przychodzi. Skoro tyle czekaliśmy, drugi raz nie ma po co."""
    async def quiet(_say, listen):
        await listen()

    assert ask(network, quiet, port=25) is None
    assert network.opened == [(25, False)]


@pytest.mark.parametrize("name, sent", [("kamera.lan", b"kamera.lan"), (None, None)])
def test_name_of_the_server(network, name, sent):
    """Pod jednym adresem może być kilka stron, każda z innymi ustawieniami."""
    server = TlsServer({TLS12: [AES128]})
    ask(network, server, name=name)
    assert {hello.extensions.get(0, b"")[5:] or None for hello in server.heard
            if hello.version != SSL3} == {sent}


def test_only_ports_that_can_encrypt(network):
    server = TlsServer({TLS12: [AES128]})
    assert ask(network, server, port=444) is None
    assert network.opened == []
    assert names(ask(network, server, port=444, rule="+ssl-enum-ciphers"), "TLSv1.2")


def test_datagrams_are_not_encrypted_this_way(network):
    network.udp[443] = TlsServer({TLS12: [AES128]})
    assert not network.scan("+ssl-enum-ciphers, +ssl-cert").results[0].scripts
    assert network.udp[443].heard == []


@pytest.mark.parametrize("key, strength", [(dhe_key(1024), "A"), (dhe_key(768), "C")])
def test_least_strength_comes_from_the_weakest_version(network, key, strength):
    server = TlsServer({TLS11: [0x33], TLS12: [RSA128, 0x9C]}, key=key)
    assert ask(network, server).data["least strength"] == strength
