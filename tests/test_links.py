"""Połączenia, na których rozmawiają -sV i skrypty: prawdziwe gniazda na localhost."""

import asyncio
import signal
import socket
import struct
import sys
import threading
import time

import pytest
from servers import MemoryLink, certificate, server_tls

from pynmap import links
from pynmap.engine import ScanOptions
from pynmap.links import (
    Connection,
    NoAnswer,
    Silence,
    TcpLink,
    UdpLink,
    in_time,
    run_conversations,
    tls_context,
    tls_name,
)
from pynmap.targets import Target

LOCALHOST = Target(ip="127.0.0.1")
OPTS = ScanOptions()


async def _connection(port, timeout_s=5, trace=None, **options):
    link = await TcpLink.open(LOCALHOST, port, OPTS, **options)
    return Connection(link, "kamera.lan", timeout_s, trace)


def _talk(port, conversation, **options):
    """Wykonuje conversation(połączenie) i zwraca jego wynik."""
    async def run():
        connection = await _connection(port, **options)
        try:
            return await conversation(connection)
        finally:
            connection.close()

    return asyncio.run(run())


def _says(*pieces, pause=0.0, then=None):
    """Serwer, który mówi to po kawałku, a potem milczy, aż klient się rozłączy."""
    async def talk(say, listen):
        for piece in pieces:
            await say(piece)
            await asyncio.sleep(pause)
        if then != "koniec":
            while await listen():
                pass

    return talk


# ---------------------------------------------------------------------------
# Limit czasu i Ctrl+C
# ---------------------------------------------------------------------------


def test_work_in_time_and_too_late():
    async def run():
        assert await in_time(asyncio.sleep(0, "wynik"), 5) == "wynik"
        assert await in_time(asyncio.sleep(0.02, "wynik"), None) == "wynik"
        for limit_s in (0, 0.01):
            with pytest.raises(asyncio.TimeoutError):
                await in_time(asyncio.sleep(5), limit_s)

    asyncio.run(asyncio.wait_for(run(), 2))


def test_cancellation_is_not_lost_when_the_work_has_just_ended():
    async def run():
        answer = asyncio.get_running_loop().create_future()

        async def talk():
            await in_time(answer, 5)
            pytest.fail("rozmowa trwa mimo anulowania")

        task = asyncio.ensure_future(talk())
        await asyncio.sleep(0)
        answer.set_result(b"dane")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())


def test_ctrl_c_lets_the_conversation_clean_up():
    ended = []

    async def talk():
        signal.raise_signal(signal.SIGINT)
        try:
            await asyncio.sleep(5)
        finally:
            await asyncio.sleep(0)               # gdyby pętla stanęła, tu by się skończyło
            ended.append(True)

    with pytest.raises(KeyboardInterrupt):
        run_conversations(talk())
    assert ended
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_conversations_outside_the_main_thread():
    """Sygnały może ustawiać tylko główny wątek, a skrypt da się uruchomić i z innego."""
    seen = []
    thread = threading.Thread(target=lambda: run_conversations(asyncio.sleep(0)) or seen.append(1))
    thread.start()
    thread.join(5)
    assert seen


# ---------------------------------------------------------------------------
# Czytanie
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pieces", [
    [b"220 witaj\r\nnastepny\nABCDEF"], [b"220 wi", b"taj\r", b"\nnastepny\nABC", b"DEF"],
])
def test_reading_by_line_and_by_size(servers, pieces):
    """Granice pakietów nie mają znaczenia, a to, co przyszło za wcześnie, nie ginie."""
    async def conversation(connection):
        return (await connection.read_line(), await connection.read_line(),
                await connection.read_exactly(2), await connection.read_until(b"E"),
                await connection.receive())

    assert _talk(servers.tcp(_says(*pieces, pause=0.02)), conversation) == (
        b"220 witaj", b"nastepny", b"AB", b"CDE", b"F")


def test_receive_after_the_end_is_empty(servers):
    async def conversation(connection):
        return await connection.receive(), await connection.receive(), await connection.receive()

    assert _talk(servers.tcp(_says(b"juz", then="koniec")), conversation) == (b"juz", b"", b"")


@pytest.mark.parametrize("read", [
    lambda connection: connection.read_line(),
    lambda connection: connection.read_exactly(10),
    lambda connection: connection.read_until(b"koniec"),
])
def test_conversation_cut_in_half(servers, read):
    with pytest.raises(NoAnswer, match="urwana"):
        _talk(servers.tcp(_says(b"polowa", then="koniec")), read)


def test_silence_has_its_own_exception(servers):
    started = time.monotonic()
    with pytest.raises(Silence, match=r"cisza przez 0\.1 s"):
        _talk(servers.tcp(_says(b"tylko tyle")), lambda c: c.read_line(), timeout_s=0.1)
    assert time.monotonic() - started < 3


def test_line_without_an_end_has_a_limit(servers):
    async def endless(say, listen):
        while True:
            await say(b"x" * 10000)

    with pytest.raises(NoAnswer, match="bez końca"):
        _talk(servers.tcp(endless), lambda c: c.read_line())


def test_server_cannot_fill_the_memory(servers):
    """Kto nie czyta, ten nie odbiera dalej: bufor ma granicę."""
    async def flood(say, listen):
        for _ in range(400):
            await say(b"x" * 65536)                  # 25 MB, o ile ktoś to odbierze

    async def conversation(connection):
        await asyncio.sleep(0.5)
        held = len(connection._link._buffer)
        received = 0
        while data := await connection.receive():
            received += len(data)
        return held, received

    held, received = _talk(servers.tcp(flood), conversation)
    assert held < 3 * links.BUFFER_LIMIT
    assert received == 400 * 65536                   # wstrzymane, a nie zgubione


def test_last_words_survive_a_reset(closed_port):
    """
    Usługa odpisuje i zrywa połączenie z RST. Strumienie z asyncio zgubiłyby
    odpowiedź, a tu najpierw są dane, a dopiero potem błąd.
    """
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            client, _address = listener.accept()
            client.sendall(b"ostatnie slowa")
            time.sleep(0.2)
            layout = "hh" if sys.platform == "win32" else "ii"
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(layout, 1, 0))
            client.close()                           # zerowy linger: RST zamiast FIN

        threading.Thread(target=serve, daemon=True).start()

        async def conversation(connection):
            await asyncio.sleep(0.6)
            words = await connection.receive()
            with pytest.raises(OSError):
                await connection.receive()
            with pytest.raises(OSError):
                await connection.send(b"halo")
            return words

        assert _talk(listener.getsockname()[1], conversation) == b"ostatnie slowa"


def test_trace_shows_both_directions(servers):
    async def echo(say, listen):
        await say(b"odp:" + await listen())

    async def conversation(connection):
        await connection.send("pytanie")             # napis wychodzi jako UTF-8
        while await connection.receive():
            pass

    seen = []
    _talk(servers.tcp(echo), conversation, trace=lambda *event: seen.append(event))
    assert seen == [(">", b"pytanie"), ("<", b"odp:pytanie")]


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------


def test_encrypted_from_the_start(servers):
    async def conversation(connection):
        return connection.certificate, connection.alpn, await connection.read_line()

    port = servers.tcp(_says(b"tajne\n"), tls=server_tls(alpn=["mqtt", "h2"]))
    assert _talk(port, conversation, tls=tls_context(["http/1.1", "h2"])) == (
        certificate("serwer.pem"), "h2", b"tajne")


def test_plain_connection_has_no_certificate(servers):
    async def conversation(connection):
        return connection.certificate, connection.alpn

    assert _talk(servers.tcp(_says(b"x")), conversation) == (None, None)


def test_encryption_in_the_middle_of_a_conversation():
    """STARTTLS: pierwsze słowa otwartym tekstem, reszta już nie."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def serve():
            client, _address = listener.accept()
            client.sendall(b"220 witaj\r\n")
            assert client.recv(100) == b"STARTTLS\r\n"
            client.sendall(b"220 prosze\r\n")
            with server_tls().wrap_socket(client, server_side=True) as tunnel:
                tunnel.sendall(b"tajne: " + tunnel.recv(100))

        threading.Thread(target=serve, daemon=True).start()

        async def conversation(connection):
            assert await connection.read_line() == b"220 witaj"
            await connection.send("STARTTLS\r\n")
            assert await connection.read_line() == b"220 prosze"
            assert connection.certificate is None
            await connection.start_tls()
            await connection.send(b"haslo\n")
            return connection.certificate, await connection.read_line()

        assert _talk(listener.getsockname()[1], conversation) == (
            certificate("serwer.pem"), b"tajne: haslo")


@pytest.mark.parametrize("target, name", [
    (Target(ip="10.0.0.1", hostname="kamera.lan"), "kamera.lan"),
    (Target(ip="10.0.0.1"), "10.0.0.1"), (Target(ip="fe80::1%eth0"), "fe80::1"),
])
def test_name_given_to_the_server(target, name):
    assert tls_name(target) == name


# ---------------------------------------------------------------------------
# UDP
# ---------------------------------------------------------------------------


def _ask_udp(port, *questions, timeout_s=5):
    async def run():
        connection = Connection(await UdpLink.open(LOCALHOST, port, OPTS), "", timeout_s)
        try:
            for question in questions:
                await connection.send(question)
            return [await connection.receive() for _ in questions]
        finally:
            connection.close()

    return asyncio.run(run())


def test_datagrams(udp_server):
    assert _ask_udp(udp_server(lambda data: b"odp " + data).port, b"1", b"2") == [b"odp 1", b"odp 2"]


def test_udp_silence(udp_server):
    with pytest.raises(Silence):
        _ask_udp(udp_server(None).port, b"halo", timeout_s=0.1)


def test_refused_datagram(closed_udp_port):
    with pytest.raises(OSError):                     # odmowa ICMP
        _ask_udp(closed_udp_port, b"halo")


# ---------------------------------------------------------------------------
# Udawane połączenie z servers.py musi zachowywać się tak samo
# ---------------------------------------------------------------------------


def test_memory_link_behaves_like_a_real_one():
    async def echo(say, listen):
        await say(b"raz\ndwa")
        await say(await listen())

    async def run():
        connection = Connection(MemoryLink(echo), "", 5)
        await connection.send(b" trzy\n")
        lines = [await connection.read_line(), await connection.read_line()]
        with pytest.raises(NoAnswer):
            await connection.read_line()
        return lines

    assert asyncio.run(run()) == [b"raz", b"dwa trzy"]
