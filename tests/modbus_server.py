"""Urządzenia Modbus za jednym portem, a na życzenie zachowania, których w sieci nie brakuje."""

import asyncio
import struct

WHO, DESCRIBE = 0x11, 0x2B
SILENCE, HANG_UP = None, "rozłączenie"


def introduction(data):
    return bytes([WHO, len(data)]) + data


def description(texts, more=0, following=0):
    """Napisy: {numer: treść}. `more` znaczy, że dalsze są od numeru `following`."""
    parts = b"".join(bytes([number, len(text)]) + text for number, text in texts.items())
    return bytes([DESCRIBE, 0x0E, 1, 1, more, following, len(texts)]) + parts


def refusal(function, reason):
    return bytes([function | 0x80, reason])


METER = {WHO: introduction(b"\x0c\xffPM710"),
         DESCRIBE: description({0: b"Schneider Electric", 1: b"PM710", 2: b"v03.110"})}


class Line:
    """
    `units` to numer urządzenia -> {funkcja: odpowiedź}; odpowiedzi może być kilka, zależnie od
    całego pytania: {funkcja: {pytanie: odpowiedź}}. `others` to odpowiedź spod pozostałych numerów.

    `numbered=False`: nie odsyła numerów pytań. `delay_s`: odpowiada po takim czasie, a pytania
    tymczasem przyjmuje. `answers_per_call`: po tylu odpowiedziach zrywa połączenie.
    """

    def __init__(self, units, others=SILENCE, numbered=True, delay_s=0, answers_per_call=None):
        self.units, self.others, self.numbered = units, others, numbered
        self.delay_s, self.answers_per_call = delay_s, answers_per_call
        self.asked = []                                       # (numer urządzenia, pytanie)
        self.waiting = []                                     # ile odpowiedzi było wtedy w drodze
        self.calls = 0
        self._late = set()

    async def __call__(self, say, listen):
        self.calls += 1
        heard, said = b"", 0
        while data := await listen():
            heard += data
            while len(heard) >= 8:
                number, protocol, size, unit = struct.unpack("!3HB", heard[:7])
                if protocol or len(heard) < 6 + size:
                    return                                    # to nie Modbus
                question, heard = heard[7:6 + size], heard[6 + size:]
                self.asked.append((unit, question))
                self.waiting.append(len(self._late))
                answer = self._answer(unit, question)
                if answer == SILENCE:
                    continue
                if answer == HANG_UP:
                    return
                answer = struct.pack("!3HB", number if self.numbered else 0, 0, len(answer) + 1, unit) + answer
                if self.delay_s:
                    task = asyncio.ensure_future(self._say_later(say, answer))
                    self._late.add(task)
                    task.add_done_callback(self._late.discard)
                else:
                    await say(answer)
                said += 1
                if said == self.answers_per_call:
                    return

    async def _say_later(self, say, answer):
        await asyncio.sleep(self.delay_s)
        await say(answer)

    def _answer(self, unit, question):
        if unit not in self.units:
            return refusal(question[0], self.others) if isinstance(self.others, int) else self.others
        answer = self.units[unit].get(question[0])
        return answer.get(question) if isinstance(answer, dict) else answer
