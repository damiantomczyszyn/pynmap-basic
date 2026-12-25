"""Klient HTTP dla skryptów. Odpowiedzi układa obcy serwer, więc połowa testów to nieuprzejmości."""

import asyncio
import gzip
import time
import zlib
from contextlib import asynccontextmanager

import pytest
from servers import MemoryLink, MemoryTls, Web, page

from pynmap import webclient
from pynmap.links import Connection, NoAnswer, Silence
from pynmap.webclient import AT_ONCE, MAX_BODY, Response, Website


class Site(Website):
    """Website połączona z serwerem w pamięci, który mówi tylko tak: szyfrowanie albo nie."""

    def __init__(self, talk, encrypted=False, name="kamera.lan", port=80, tls=None, guess=None):
        self.opened = []
        self.open_now = self.most_open = 0

        @asynccontextmanager
        async def connect(tls):
            self.opened.append(tls)
            if tls != encrypted:
                if not encrypted:
                    raise ConnectionResetError("to nie TLS")
                link = MemoryLink(Web({"/": page("The plain HTTP request was sent to HTTPS port",
                                                 "400 Bad Request")}))
            else:
                link = MemoryLink(talk, MemoryTls() if tls else None)
            self.open_now += 1
            self.most_open = max(self.most_open, self.open_now)
            try:
                yield Connection(link, name, 0.3)
            finally:
                self.open_now -= 1
                link.close()

        super().__init__(connect, name, port, tls, encrypted if guess is None else guess)


def _get(answer, path="/", **options):
    """Strona z serwera, który na wszystko odpowiada tym samym."""
    async def talk(say, listen):
        await listen()
        await say(answer)

    return asyncio.run(Site(talk, **options).get(path))


# ---------------------------------------------------------------------------
# Zapytanie i odpowiedź
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name, port, encrypted, host", [
    ("kamera.lan", 80, False, "kamera.lan"), ("kamera.lan", 8080, False, "kamera.lan:8080"),
    ("10.0.0.1", 443, True, "10.0.0.1"), ("10.0.0.1", 80, True, "10.0.0.1:80"),
    ("[fe80::1]", 81, False, "[fe80::1]:81"),
])
def test_request(name, port, encrypted, host):
    web = Web({"/": "x"})
    asyncio.run(Site(web, encrypted, name, port).get())
    assert web.requests == [
        f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (compatible; pynmap-basic)\r\n"
        "Connection: close\r\n\r\n".encode()]


def test_own_method_headers_and_body():
    web = Web({"/": "x", "POST /api": page('{"ok": true}')})
    answer = asyncio.run(Site(web).request("POST", "/api", {"Accept": "*/*", "Host": "inny"}, b"abc"))
    assert answer.json() == {"ok": True}
    assert web.requests[-1].split(b"\r\n") == [
        b"POST /api HTTP/1.1", b"Host: inny", b"User-Agent: Mozilla/5.0 (compatible; pynmap-basic)",
        b"Connection: close", b"Content-Length: 3", b"Accept: */*", b"", b"abc"]


def test_headers():
    answer = _get(b"HTTP/1.0 200 OK\nServer:  kamera \nset-cookie: a=1\nSet-Cookie: b=2\n"
                  b"X-Dlugi: raz\n  dwa\nto nie naglowek\n\ntresc")
    assert (answer.status, answer.status_line, answer.body) == (200, "HTTP/1.0 200 OK", b"tresc")
    assert answer.header("SERVER") == "kamera" and answer.header("Brak") is None
    assert answer.header("Set-Cookie") == "a=1, b=2" and answer.all_headers("Set-Cookie") == ["a=1", "b=2"]
    assert answer.header("X-Dlugi") == "raz dwa"
    assert [name for name, _value in answer.headers] == ["Server", "set-cookie", "Set-Cookie", "X-Dlugi"]


@pytest.mark.parametrize("answer, body", [
    (page("abc") + b"smieci", b"abc"),
    (b"HTTP/1.1 200 OK\r\n\r\nbez dlugosci", b"bez dlugosci"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nurwane", b"urwane"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nabc", b"abc"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n3\r\nabc\r\n2;opis\r\nde\r\n0\r\n\r\n", b"abcde"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nzle\r\n", b"abc"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nFF\r\nurw", b"abc"),
    (page(gzip.compress(b"spakowana"), Content_Encoding="gzip"), b"spakowana"),
    (page(zlib.compress(b"spakowana"), Content_Encoding="Deflate"), b"spakowana"),
    (page(gzip.compress(b"spakowana")[:-8], Content_Encoding="gzip"), b"spakowana"),
    (page(b"wcale nie gzip", Content_Encoding="gzip"), b"wcale nie gzip"),
    (b"HTTP/1.1 100 Continue\r\n\r\n" + page("abc"), b"abc"),
    (page("abc", "304 Not Modified"), b""),
])
def test_body(answer, body):
    assert _get(answer).body == body


def test_answer_to_head_has_no_body():
    """Content-Length mówi, ile by było. Czekanie na treść trwałoby do końca limitu."""
    web = Web({"/": "x", "HEAD /": b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nto nie tresc"})
    assert asyncio.run(Site(web).request("HEAD")).body == b""


@pytest.mark.parametrize("headers, body, text", [
    ({"Content-Type": "text/html; charset=iso-8859-2"}, "żółw".encode("iso-8859-2"), "żółw"),
    ({"Content-Type": 'text/html; charset="UTF-8"'}, "żółw".encode(), "żółw"),
    ({}, "żółw".encode(), "żółw"),
    ({}, b"\xff", "\ufffd"),
    ({}, '<meta charset="windows-1250">żółw'.encode("cp1250"), '<meta charset="windows-1250">żółw'),
    ({"Content-Type": "text/html; charset=wymyslone"}, b"\xf3", "ó"),
    ({"Content-Type": "text/html; charset=rot13"}, b"abc", "abc"),     # to nie jest kodowanie bajtów
])
def test_text(headers, body, text):
    assert Response(200, "", list(headers.items()), body).text == text


@pytest.mark.parametrize("body, value", [
    (b'{"a": [1, null]}', {"a": [1, None]}), (b"<html>", None), (b"", None), (b"[" * 100000, None),
])
def test_json(body, value):
    assert Response(200, "", [], body).json() == value


# ---------------------------------------------------------------------------
# Przekierowania
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("target", [
    "/panel", "panel", "http://kamera.lan/panel", "http://KAMERA.LAN:80/panel", "//kamera.lan/panel",
])
def test_redirect_on_the_same_server(target):
    web = Web({"/": page(status="302 Found", Location=target), "/panel": "to tu"})
    answer = asyncio.run(Site(web).get())
    assert (answer.status, answer.text, answer.redirects) == (200, "to tu", [target])


@pytest.mark.parametrize("target", [
    "http://obcy.lan/x", "https://kamera.lan/x", "http://kamera.lan:8080/x", "ftp://kamera.lan/x",
    "http://kamera.lan@obcy.lan/x", "http://ja@kamera.lan/x", "http://kamera.lan:99999/x",
    "http://[zepsuty/x", "javascript:alert(1)", "/", "",
])
def test_redirect_we_do_not_follow(target):
    """Obcego serwera nikt nie kazał skanować. Dokąd nas wysyłano, wiadomo z `redirects`."""
    web = Web({"/": page(status="301 Moved Permanently", Location=target), "/x": "tu nie zaglądamy"})
    answer = asyncio.run(Site(web).get())
    assert answer.status == 301 and web.asked == ["GET /"]
    assert answer.redirects == ([target] if target else [])


def test_ipv6_redirect():
    web = Web({"/": page(status="302 Found", Location="http://[fe80::1]:81/a?b=1#c"), "/a?b=1": "tu"})
    assert asyncio.run(Site(web, name="[fe80::1]", port=81).get()).text == "tu"


def test_redirects_have_a_limit():
    web = Web({f"/{n or ''}": page(status="302 Found", Location=f"/{n + 1}") for n in range(20)})
    answer = asyncio.run(Site(web).get())
    assert web.asked == [f"GET /{n or ''}" for n in range(6)]
    assert (answer.status, answer.redirects[-1]) == (302, "/6")
    assert asyncio.run(Site(web).get(redirects=0)).redirects == ["/1"]


def test_location_matters_only_with_a_redirect_status():
    assert _get(page("abc", Location="/x")).redirects == []


# ---------------------------------------------------------------------------
# Pamięć i liczba połączeń
# ---------------------------------------------------------------------------


def test_page_is_downloaded_once():
    web = Web({"/": page(status="302 Found", Location="/panel"), "/panel": "x"})

    async def run():
        site = Site(web)
        await asyncio.gather(*(site.get("/") for _ in range(8)), site.get("/panel"))
        await site.request("GET", "/panel")          # request() pyta za każdym razem

    asyncio.run(run())
    assert sorted(web.asked) == ["GET /", "GET /panel", "GET /panel"]


def test_answers_do_not_share_their_redirects():
    web = Web({"/": page(status="302 Found", Location="/panel"), "/panel": "x"})

    async def run():
        site = Site(web)
        return (await site.get("/")).redirects, (await site.get("/panel")).redirects

    assert asyncio.run(run()) == (["/panel"], [])


def test_small_device_is_not_flooded():
    web = Web({f"/{n}": "x" for n in range(20)} | {"/": "x"})

    async def run():
        site = Site(web)
        await asyncio.gather(*(site.get(f"/{n}") for n in range(20)))
        return site.most_open

    assert asyncio.run(run()) == AT_ONCE
    assert len(web.asked) == 21


def test_script_that_ran_out_of_time_does_not_spoil_the_page_for_others():
    async def slow(say, listen):
        await listen()
        await asyncio.sleep(0.1)
        await say(page("jest"))

    async def run():
        site = Site(slow)
        impatient = asyncio.ensure_future(site.get())
        await asyncio.sleep(0.02)
        impatient.cancel()
        answer = await site.get()
        return impatient.cancelled(), answer.text, site.opened

    assert asyncio.run(run()) == (True, "jest", [False])


# ---------------------------------------------------------------------------
# Czy to w ogóle HTTP i czy szyfrowane
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("encrypted, guess, opened", [
    (False, False, [False, False]), (True, True, [True, True]),
    (False, True, [True, False, False]), (True, False, [False, True, True]),
])
def test_encryption_is_settled_by_the_first_answer(encrypted, guess, opened):
    async def run():
        site = Site(Web({"/": "x", "/a": "y"}), encrypted, guess=guess)
        page = await site.get("/a")                  # o "/" pyta samo, żeby się dowiedzieć
        return page.text, site.tls, site.scheme, site.opened

    assert asyncio.run(run()) == ("y", encrypted, "https" if encrypted else "http", opened)


def test_encryption_known_from_version_detection():
    web = Web({"/a": "x"})
    asyncio.run(Site(web, encrypted=True, tls=True).get("/a"))
    assert web.asked == ["GET /a"]


def test_ordinary_400_is_an_answer():
    web = Web({"/": page("zle pytanie", "400 Bad Request")})
    assert asyncio.run(Site(web).get()).status == 400


@pytest.mark.parametrize("answer", [
    b"220 to jest FTP\r\n", b"\x00\x01\x02\n", b"HTTP/1.1 abc\r\n\r\n", b"ICY 200 OK\r\n\r\n", b""])
def test_something_else_than_http(answer):
    with pytest.raises((NoAnswer, OSError)):
        _get(answer)


def test_port_without_http_is_asked_only_once():
    """Kilkanaście skryptów po 10 sekund na każde pytanie to byłyby minuty ciszy."""
    connections = []

    async def silent(say, listen):
        connections.append(1)
        while await listen():
            pass

    async def run():
        site = Site(silent)
        for ask in (site.get("/"), site.get("/robots.txt"), site.request("OPTIONS", "/"),
                    site.request("HEAD", "/")):
            with pytest.raises(Silence):
                await ask

    started = time.monotonic()
    asyncio.run(run())
    assert len(connections) == 1 and time.monotonic() - started < 1


# ---------------------------------------------------------------------------
# Złośliwy serwer
# ---------------------------------------------------------------------------


def test_endless_body_is_cut():
    async def endless(say, listen):
        await listen()
        await say(b"HTTP/1.1 200 OK\r\n\r\n")
        while True:
            await say(b"x" * 100_000)
            await asyncio.sleep(0)

    assert len(asyncio.run(Site(endless).get()).body) == MAX_BODY


def test_gzip_bomb():
    bomb = gzip.compress(bytes(50 * 1024 * 1024))
    assert len(bomb) < 60_000
    assert len(_get(page(bomb, Content_Encoding="gzip")).body) == MAX_BODY


def test_endless_chunk():
    answer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFF\r\n" + b"x" * (MAX_BODY + 9)
    assert len(_get(answer).body) == MAX_BODY


@pytest.mark.parametrize("answer", [
    b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 5000 + b"\r\n", b"HTTP/1.1 200 OK\r\nX: " + b"y" * 200_000,
], ids=["dużo", "długi"])
def test_endless_headers(answer):
    with pytest.raises(NoAnswer):
        _get(answer, tls=False)


def test_limits_are_reasonable():
    assert webclient.MAX_REDIRECTS == 5 and MAX_BODY == 1024 * 1024
