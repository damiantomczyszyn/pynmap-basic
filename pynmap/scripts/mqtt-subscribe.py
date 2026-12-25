"""
Tematy brokera MQTT i ostatnie wartości, które w nich były.

Jeśli broker wpuszcza bez hasła, widać wszystko, co wysyłają czujniki, a zwykle da
się też włączać nimi światło. Słucha 5 s albo do 100 wiadomości.

Argumenty: mqtt-subscribe.topic (domyślnie {$SYS/#,#}), .username, .password,
.listen-time (sekundy) i .listen-msgs.
"""

import asyncio
import os

from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("discovery", "safe")

portrule = port_or_service((1883, 8883), ("mqtt", "mqtts", "secure-mqtt"))

CONNECT, CONNACK, PUBLISH, SUBSCRIBE, DISCONNECT = 1, 2, 3, 8, 14
REFUSALS = {4: "Bad username or password", 5: "Not authorized"}


async def action(host, port, net):
    topics = net.arg("topic", ["$SYS/#", "#"])
    seconds, messages = float(net.arg("listen-time", 5)), int(net.arg("listen-msgs", 100))
    async with net.connect() as connection:
        await connection.send(greeting(net.arg("username"), net.arg("password")))
        kind, _flags, body = await packet(connection)
        if kind != CONNACK or len(body) < 2:
            raise NoAnswer("to nie MQTT")
        if body[1]:
            return f"Connection rejected: {REFUSALS.get(body[1], f'code {body[1]}')}"
        wanted = b"".join(text(topic) + b"\0" for topic in ([topics] if isinstance(topics, str) else topics))
        await connection.send(wrap(SUBSCRIBE << 4 | 2, b"\0\1" + wanted))
        found = await listen(connection, seconds, messages)
        await connection.send(wrap(DISCONNECT << 4, b""))
    return {"Topics and their most recent payloads": found} if found else None


async def listen(connection, seconds, messages):
    found, loop = {}, asyncio.get_running_loop()
    end = loop.time() + seconds
    try:
        while messages > 0:
            connection.timeout_s = max(0.01, end - loop.time())
            kind, flags, body = await packet(connection)
            if kind != PUBLISH:                              # np. potwierdzenie subskrypcji
                continue
            messages -= 1
            size = 2 + int.from_bytes(body[:2], "big")
            skip = 2 if flags & 6 else 0                     # numer wiadomości, tylko gdy QoS > 0
            topic = body[2:size].decode("utf-8", "replace")
            found[topic] = body[size + skip:][:200].decode("utf-8", "backslashreplace")
    except NoAnswer:                                         # czas minął
        pass
    return found


def text(value):
    data = str(value).encode()
    return len(data).to_bytes(2, "big") + data


def wrap(first_byte, body):
    """Długość MQTT zapisuje po siedem bitów, od najmłodszych."""
    size, length = len(body), b""
    while True:
        size, part = divmod(size, 128)
        length += bytes([part | (0x80 if size else 0)])
        if not size:
            return bytes([first_byte]) + length + body


def greeting(username, password):
    flags = 0x02 | (0x80 if username else 0) | (0x40 if password else 0)
    # Nazwa klienta musi być inna za każdym razem: broker rozłącza poprzedniego o tej samej
    body = text("MQTT") + bytes([4, flags, 0, 60]) + text(f"pynmap-{os.urandom(4).hex()}")
    for value in (username, password):
        body += text(value) if value else b""
    return wrap(CONNECT << 4, body)


async def packet(connection):
    first = (await connection.read_exactly(1))[0]
    size = shift = 0
    while True:
        byte = (await connection.read_exactly(1))[0]
        size |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
        if shift > 21:
            raise NoAnswer("to nie MQTT")
    if size > 1024 * 1024:
        raise NoAnswer("zbyt duża wiadomość")
    return first >> 4, first & 0x0F, await connection.read_exactly(size)
