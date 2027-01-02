"""
Urządzenie ESPHome: nazwa, płytka, wersja i czy rozmowa z nim jest szyfrowana.

Pyta tak jak Home Assistant (port 6053). Bez szyfrowania każdy w sieci może odczytać
czujniki i sterować urządzeniem. Z szyfrowaniem widać tylko nazwę i adres MAC.
"""

from pynmap.scripting import NoAnswer, port_or_service
from pynmap.vendors import pretty_mac

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(6053, "esphome")

HELLO, HELLO_ANSWER, INFO, INFO_ANSWER = 1, 2, 9, 10
FIELDS = {2: "Name", 13: "Friendly name", 4: "ESPHome version", 6: "Board", 12: "Manufacturer",
          8: "Project", 9: "Project version", 5: "Compiled", 3: "MAC address"}
USES_PASSWORD = 1
CPE = "cpe:/a:esphome:esphome"

# W wersji szyfrowanej urządzenie przedstawia się, zanim sprawdzi klucz
NOISE_HELLO = b"\x01\x00\x00"


async def action(host, port, net):
    async with net.connect() as connection:
        await connection.send(message(HELLO, b"\x0a\x06pynmap\x10\x01\x18\x0a") + message(INFO))
        if (await connection.read_exactly(1))[0] == 0:
            found = describe(await answer(connection, INFO_ANSWER))
            net.identify("esphome", "ESPHome native API", found.get("ESPHome version"), cpe=CPE)
            return found
    async with net.connect() as connection:
        await connection.send(NOISE_HELLO)
        if (await connection.read_exactly(1))[0] != 1:
            raise NoAnswer("to nie ESPHome")
        size = int.from_bytes(await connection.read_exactly(2), "big")
        introduction = (await connection.read_exactly(size))[1:]        # pierwszy bajt: algorytm
    name, mac, *_rest = [*introduction.decode("utf-8", "replace").split("\0"), ""]
    net.identify("esphome", "ESPHome native API", cpe=CPE)
    return {"Name": name, "MAC address": pretty_mac(mac), "Encryption": "yes"}


def describe(fields):
    known = {name: fields[number].decode("utf-8", "replace")
             for number, name in FIELDS.items() if isinstance(fields.get(number), bytes)}
    how = "with a password sent in plain text" if fields.get(USES_PASSWORD) else "without a password"
    return known | {"Encryption": "no",
                    "WARNING": f"Anyone on the network can control this device {how}"}


def message(kind, body=b""):
    return bytes([0, len(body), kind]) + body


async def answer(connection, wanted):
    """Pola wiadomości tego rodzaju. Wcześniejsze pomija; pierwszy bajt już przeczytano."""
    while True:
        size, kind = await number(connection), await number(connection)
        if size > 65536:
            raise NoAnswer("to nie ESPHome")
        body = await connection.read_exactly(size)
        if kind == wanted:
            return protobuf(body)
        if (await connection.read_exactly(1))[0] != 0:
            raise NoAnswer("to nie ESPHome")


async def number(connection):
    value = shift = 0
    while True:
        byte = (await connection.read_exactly(1))[0]
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value
        shift += 7
        if shift > 28:
            raise NoAnswer("to nie ESPHome")


def protobuf(body):
    """{numer pola: wartość}. Wystarczają dwa rodzaje: liczba i napis."""
    fields, position = {}, 0

    def varint():
        nonlocal position
        value = shift = 0
        while True:
            byte = body[position]
            position += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return value

    try:
        while position < len(body):
            key = varint()
            if key & 7 == 0:
                fields[key >> 3] = varint()
            elif key & 7 == 2:
                size = varint()
                fields[key >> 3] = body[position:position + size]
                position += size
            else:
                break
    except IndexError:
        pass
    return fields
