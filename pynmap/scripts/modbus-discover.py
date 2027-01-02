"""
Sterowniki, falowniki i liczniki energii z Modbusem: numer, producent, model i wersja.

Modbus nie zna haseł: kto łączy się z portem 502, zwykle może też zmieniać ustawienia.
Za jednym adresem IP bywa cała magistrala RS-485, a każde urządzenie na niej ma numer (sid).
Skrypt pyta kolejne numery i kończy na pierwszym, który się odezwie. Z argumentem
modbus-discover.aggressive=true szuka wszystkich, czasem ponad minutę.

O nic poza przedstawieniem się nie prosi, ale stary sterownik może źle znieść i to.
"""

import asyncio
import struct
from contextlib import AsyncExitStack, suppress

from pynmap.links import Silence
from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("discovery", "intrusive")

portrule = port_or_service(502, ("modbus", "mbap"))

# Zwykle 1. Sterownik z własną kartą sieciową zna też 255, a niektóre falowniki tylko 247
LIKELY = (1, 255, 247)
# 0 na końcu: bywa, że odpowiada pod nim pierwsze lepsze urządzenie, i to bez swojego numeru
UNITS = (*LIKELY, *range(2, 247), 0)
WHO_ARE_YOU, DESCRIBE_YOURSELF = b"\x11", b"\x2b\x0e\x01\0"
REFUSED = 0x80                           # z tym bitem funkcja w odpowiedzi znaczy odmowę
NOBODY_THERE = b"\x0a", b"\x0b"          # brama: pod tym numerem nie ma urządzenia
REASONS = {
    1: "ILLEGAL FUNCTION", 2: "ILLEGAL DATA ADDRESS", 3: "ILLEGAL DATA VALUE",
    4: "SLAVE DEVICE FAILURE", 5: "ACKNOWLEDGE", 6: "SLAVE DEVICE BUSY", 8: "MEMORY PARITY ERROR",
    10: "GATEWAY PATH UNAVAILABLE", 11: "GATEWAY TARGET DEVICE FAILED TO RESPOND",
}

LONG_WAIT_S, SHORT_WAIT_S = 3.0, 0.3     # na odpowiedź, a gdy poprzedni numer milczał, krócej
PATIENCE_S = 90.0                        # na wszystkie numery razem
PAUSE_S = 1.0


async def action(host, port, net):
    everyone = str(net.arg("aggressive")).lower() in ("true", "yes", "1")
    async with AsyncExitStack() as visit:
        bus = Bus(net, visit)
        complete = await bus.call_roll(everyone)
        # Gdy za bramą nie ma urządzeń, zostaje to, co powiedziała o pierwszym numerze
        units = bus.present() or [unit for unit, _question in bus.answers][:1]
        result = {}
        for unit in units:
            answer = bus.answers.get((unit, WHO_ARE_YOU)) or bus.answers[unit, DESCRIBE_YOURSELF]
            result[f"sid 0x{unit:x}"] = {
                **identity(answer), "Device identification": await description(bus, unit)}
    if result:
        net.identify("modbus")
    if result and not complete:
        result["note"] = "not every sid was checked, this list may be incomplete"
    return result


def identity(answer):
    """Opis urządzenia albo powód odmowy. Pierwsze bajty opisu to zwykle jego numer i stan."""
    function, size, data = answer[0], int.from_bytes(answer[1:2], "big"), answer[2:]
    if function & REFUSED:
        return {"error": REASONS.get(size, f"Unknown exception (0x{size:x})")}
    return {"Slave ID data": visible(data[:size]) or "<unknown>"} if function == WHO_ARE_YOU[0] else {}


async def description(bus, unit):
    """Producent, model i wersja, czyli napisy 0, 1 i 2. Urządzenie podaje je naraz albo na raty."""
    texts, place = {}, 0
    while True:
        answer = await bus.ask(unit, DESCRIBE_YOURSELF[:-1] + bytes([place]))
        if not answer or len(answer) < 7:                      # cisza albo odmowa
            break
        more, following, count, rest = answer[4], answer[5], answer[6], answer[7:]
        for _ in range(count):
            if len(rest) < 2:
                break
            number, end = rest[0], 2 + rest[1]
            texts[number], rest = rest[2:end].strip(b"\0 "), rest[end:]
        if not more or following <= place:
            break
        place = following
    return " ".join(visible(text) for _number, text in sorted(texts.items()) if text) or None


def visible(data):
    return "".join(chr(byte) if 32 <= byte < 127 else f"\\x{byte:02X}" for byte in data)


class NotModbus(Exception):
    """Druga strona mówi czymś innym."""


class Bus:
    """
    Urządzenia za jednym portem. Rozmowa trwa na jednym połączeniu, dopóki go nie zerwą.

    Pytania mają numery, więc spóźniona odpowiedź też trafia na swoje miejsce.
    """

    def __init__(self, net, visit):
        self._net, self._visit, self._connection = net, visit, None
        self._patience_s, self._forgiving, self._lost = LONG_WAIT_S, True, False
        self._asked = []                # (numer urządzenia, pytanie)
        self.answers = {}               # (numer urządzenia, pytanie) -> odpowiedź

    def present(self):
        """Numery, pod którymi ktoś jest."""
        return sorted({unit for (unit, _question), answer in self.answers.items()
                       if answer[1:] not in NOBODY_THERE})

    async def call_roll(self, everyone):
        """Pyta kolejne numery, kim są. False, gdy na któreś nie starczyło czasu."""
        clock = asyncio.get_running_loop().time
        deadline = clock() + PATIENCE_S
        for unit in UNITS:
            if clock() > deadline or self._lost:
                return False
            if not await self.ask(unit, WHO_ARE_YOU) and unit in LIKELY:
                await self.ask(unit, DESCRIBE_YOURSELF)        # niektóre znają tylko to pytanie
            if self.present() and not everyone:
                return True
        self._patience_s = LONG_WAIT_S
        with suppress(NoAnswer, OSError, NotModbus):           # spóźnialscy
            while self._connection and len(self.answers) < len(self._asked):
                await self._hear()
        return True

    async def ask(self, unit, question):
        """Odpowiedź albo None, gdy jej nie ma."""
        if self._lost or (unit, question) in self.answers:
            return self.answers.get((unit, question))
        try:
            return await self._ask(unit, question)
        except (NoAnswer, OSError, NotModbus):
            self._lost = True

    async def _ask(self, unit, question):
        while True:
            fresh = not self._connection
            if fresh:
                self._connection = await self._visit.enter_async_context(self._net.connect())
            try:
                return await self._exchange(unit, question)
            except Silence:
                self._patience_s = SHORT_WAIT_S
                return None
            except (NoAnswer, OSError):                        # rozłączenie
                self._connection = None
                await self._visit.aclose()
            if fresh and not self._forgiving:
                return None                                    # tak reaguje na to pytanie
            if fresh:
                # Zajęte? Niejedno urządzenie przyjmuje naraz tylko jedno połączenie
                self._forgiving = False
                await asyncio.sleep(PAUSE_S)

    async def _exchange(self, unit, question):
        self._asked.append((unit, question))
        header = struct.pack("!3HB", len(self._asked), 0, len(question) + 1, unit)
        await self._connection.send(header + question)
        while (unit, question) not in self.answers:
            await self._hear()
        return self.answers[unit, question]

    async def _hear(self):
        """Następna odpowiedź. Gdy ma obcy numer, dotyczy ostatniego pytania."""
        self._connection.timeout_s = self._patience_s
        number, protocol, size, _unit = struct.unpack("!3HB", await self._connection.read_exactly(7))
        if protocol or size < 2:
            raise NotModbus
        answer = await self._connection.read_exactly(size - 1)
        late = 0 < number < len(self._asked)
        if late:
            self._patience_s = LONG_WAIT_S                     # wolne, ale odpowiada
        unit, question = self._asked[number - 1 if late else -1]
        if answer[0] & ~REFUSED == question[0]:
            self.answers[unit, question] = answer
