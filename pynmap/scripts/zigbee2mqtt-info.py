"""
Zigbee2MQTT: wersja, koordynator, kanał, liczba urządzeń i czy panel ma hasło.

Panel bez hasła (auth_token) opowiada o sobie każdemu i od każdego przyjmuje polecenia.
Przyjmie też rozszerzenie, czyli cudzy program, i uruchomi go na swoim serwerze.
"""

import base64
import contextlib
import json
import os

from pynmap.scripting import NoAnswer, http, pick

CATEGORIES = ("default", "discovery", "safe")

portrule = http

TEXT, CLOSE = 1, 8
UNAUTHORIZED = (4401).to_bytes(2, "big")
MAX_MESSAGE = 8 * 1024 * 1024


async def action(host, port, net):
    page = (await net.http_get("/")).text
    if "<title>Zigbee2MQTT" not in page:
        return None                              # innych serwerów WWW o nic nie pytamy
    net.identify_app("Zigbee2MQTT")
    if "<title>Zigbee2MQTT Onboarding" in page:
        setup = (await net.http_get("/data")).json()
        if pick(setup, "page") == "failure":
            return {"Configuration errors": pick(setup, "errors")}
        return {"WARNING": "Not set up yet: whoever opens it first chooses the settings"}
    async with net.connect(encrypted=net.https()) as connection:
        await connection.send(
            f"GET /api HTTP/1.1\r\nHost: {connection.name}:{port.number}\r\nConnection: Upgrade\r\n"
            "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n")
        if b" 101 " not in await connection.read_line():
            return None
        await connection.read_until(b"\r\n\r\n")
        told = {}
        with contextlib.suppress(NoAnswer, ValueError, RecursionError):      # cisza albo nie JSON
            while "bridge/devices" not in told:          # opis (bridge/info) przychodzi wcześniej
                kind, body = await frame(connection)
                if kind == CLOSE:
                    if body.startswith(UNAUTHORIZED):
                        return {"Password": "required"}
                    break
                if kind == TEXT:                         # a nie ping
                    message = json.loads(body)
                    told[str(pick(message, "topic"))] = pick(message, "payload")
    info = told.get("bridge/info")
    net.identify_app("Zigbee2MQTT", pick(info, "version"))
    return describe(info, told.get("bridge/devices")) if info else None


async def frame(connection):
    """Rodzaj i treść wiadomości websocketu. Serwer wysyła je w jednym kawałku i bez maskowania."""
    kind, size = await connection.read_exactly(2)
    if size > 125:
        size = int.from_bytes(await connection.read_exactly(2 if size == 126 else 8), "big")
    if size > MAX_MESSAGE:
        raise NoAnswer("zbyt duża wiadomość")
    return kind & 0x0F, await connection.read_exactly(size)


def describe(info, devices):
    settings = pick(info, "config")
    coordinator = pick(info, "coordinator", "type"), pick(info, "coordinator", "meta", "revision")
    # adres bywa z hasłem: mqtt://ja:tajne@broker:1883
    broker = str(pick(settings, "mqtt", "server") or "").rpartition("//")[2].rpartition("@")[2]
    runs_code = pick(settings, "advanced", "enable_external_js") is not False
    return {
        "Version": pick(info, "version"),
        "Coordinator": " ".join(str(part) for part in coordinator if part) or None,
        "Channel": pick(info, "network", "channel"),
        "Devices": sum(pick(device, "type") != "Coordinator" for device in devices)
        if isinstance(devices, list) else None,
        "MQTT server": broker or None,
        "Permit join": "yes" if pick(info, "permit_join") is True else None,
        "WARNING": "No password (auth_token): anyone on the network can control these devices"
                   + " and run code on this server" * runs_code,
    }
