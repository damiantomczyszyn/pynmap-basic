"""
Wersje TLS i szyfry, na które godzi się serwer. Każdy szyfr ma ocenę od A do F.

Serwer sam nie powie, co potrafi. Dostaje listę i wybiera z niej jeden szyfr. Dlatego
pytamy wiele razy: skreślamy wybrany i podajemy resztę, aż serwer odmówi. To zwykle
20-40 połączeń, jedno po drugim, i wszystkie widać w jego dzienniku.

"least strength" to ocena najsłabszego szyfru: ktoś po drodze może próbować namówić obie
strony właśnie na niego. SSLv3, TLS 1.0 i 1.1 warto wyłączyć niezależnie od ocen.
"""

import asyncio

from pynmap.ciphers import Accepted, known_ciphers
from pynmap.links import Silence
from pynmap.scripting import NoAnswer
from pynmap.starttls import NoEncryption, can_encrypt, connection_before_tls
from pynmap.tls_hello import (
    TLS13,
    VERSION_NAMES,
    WrongVersion,
    client_hello,
    read_server_hello,
)

CATEGORIES = ("discovery", "intrusive")

portrule = can_encrypt

AT_ONCE = 64                            # stare urządzenia nie radzą sobie z dłuższą listą
COMPRESSORS = {1: "DEFLATE", 64: "LZS", 0: "NULL"}
PAUSES_S = (0, 1, 3)                    # przed kolejnymi próbami połączenia
LESS_PATIENT_S = 3                      # kto raz przemilczał pytanie, na tego krócej czekamy
CHANGED_MIND = "serwer odmawia, choć wcześniej te szyfry mu pasowały"


class Unreachable(Exception):
    """Serwer przestał przyjmować połączenia."""


async def action(host, port, net):
    server, complete = Server(net), True
    inquiries = [Inquiry(server, version) for version in VERSION_NAMES]
    for inquiry in inquiries:
        try:
            await inquiry.run()
        except NoAnswer:                # cisza; o inną wersję warto jeszcze zapytać
            complete = False
        except Unreachable:
            complete = False
            break
    found = [inquiry for inquiry in inquiries if inquiry.accepted]
    if not found:
        return None
    data = {VERSION_NAMES[inquiry.version]: inquiry.data() for inquiry in found}
    text = {name: table | {"ciphers": [in_one_line(**cipher) for cipher in table["ciphers"]]}
            for name, table in data.items()}
    complete = complete and await found[0].still_valid()
    ending = {
        "note": None if complete else "some questions got no answer, this list may be incomplete",
        # "unknown" jest w alfabecie za wszystkimi ocenami
        "least strength": max(one.strength for inquiry in found for one in inquiry.accepted),
    }
    return data | ending, text | ending


def in_one_line(name, kex_info, strength):
    return f"{name}{f' ({kex_info})' if kex_info else ''} - {strength}"


class Inquiry:
    """Pytania o jedną wersję TLS i to, czego się z nich dowiedzieliśmy."""

    def __init__(self, server, version):
        self.server, self.version = server, version
        self.accepted = []              # w kolejności serwera, a gdy jej nie ma, po nazwach
        self.preference = "indeterminate"

    def data(self):
        ciphers = [{"name": one.cipher.name, "kex_info": one.key and one.key.name,
                    "strength": one.strength} for one in self.accepted]
        warnings = set().union(*(one.warnings for one in self.accepted))
        if not any(one.cipher.forward_secrecy for one in self.accepted):
            warnings.add("Forward Secrecy not supported by any cipher")
        used = {0, *(one.compressor for one in self.accepted)}
        return {
            "ciphers": ciphers,
            "compressors": None if self.version == TLS13 else [
                name for number, name in COMPRESSORS.items() if number in used],
            "cipher preference": self.preference,
            "cipher preference error": "Too few ciphers supported" if len(ciphers) == 1 else None,
            "warnings": sorted(warnings) or None,
        }

    async def run(self):
        known = [code for code, cipher in known_ciphers().items()
                 if cipher.tls13 == (self.version == TLS13)]
        async for answer in self.choices(known, AT_ONCE):
            self.accepted.append(answer)
        if len(self.accepted) < 2:
            return
        self.preference = await self.who_decides()
        codes = [one.cipher.code for one in self.accepted]
        if self.preference == "client":
            self.accepted.sort(key=lambda one: one.cipher.name)
        elif not set(codes) <= set(known[:AT_ONCE]):
            # Kolejność znamy tylko wewnątrz grup, a teraz niech ustawi wszystkie
            ordered = [answer async for answer in self.choices(codes, len(codes))]
            if len(ordered) < len(codes):
                raise Silence(CHANGED_MIND)
            self.accepted = ordered

    async def choices(self, codes, at_once):
        """Szyfry, które serwer wybiera jeden po drugim, zawsze z tych jeszcze nieskreślonych."""
        compressors, heard = [0] if self.version == TLS13 else list(COMPRESSORS), False
        for start in range(0, len(codes), at_once):
            left = codes[start:start + at_once]
            while left:
                try:
                    answer = await self.server.choose(self.version, left, compressors)
                except WrongVersion:
                    if heard:
                        break           # tak też można powiedzieć, że żaden szyfr nie pasuje
                    return
                if answer is None:
                    break
                yield answer
                heard = True
                left.remove(answer.cipher.code)
                compressors = [number for number in compressors if number != answer.compressor
                               ] if answer.compressor else [0]

    async def who_decides(self):
        """
        Serwer z własną kolejnością wybierze to samo, jakkolwiek ułożymy listę.

        Dla ChaCha20 robi czasem wyjątek: kto stawia go na początku, ten pewnie nie ma
        AES-a w procesorze, tak jak tanie telefony. Dlatego pytamy bez niego, jeśli się da.
        """
        codes = [one.cipher.code for one in self.accepted]
        usual = [one.cipher.code for one in self.accepted if "CHACHA20" not in one.cipher.name]
        codes = usual if len(usual) > 1 else codes
        for order in (codes[::-1], codes):
            answer = await self.server.choose(self.version, order[:AT_ONCE])
            if answer is None:
                raise Silence(CHANGED_MIND)
            if answer.cipher.code != order[0]:
                return "server"
        return "client"

    async def still_valid(self):
        """
        Czy serwer dalej godzi się na to, co wybrał na początku.

        Odmowa nie różni się niczym od „mam cię dość”, a po tym pytaniu już wiadomo.
        """
        first = self.accepted[0].cipher.code
        try:
            return await self.server.choose(self.version, [first]) is not None
        except (NoAnswer, Unreachable):
            return False


class Server:
    """Serwer, któremu na każdym połączeniu zadajemy jedno pytanie."""

    def __init__(self, net):
        self.net, self.was_silent = net, False

    async def choose(self, version, codes, compressors=(0,)):
        """Co wybrał z tej listy. None, gdy nic mu nie pasuje."""
        for pause_s in PAUSES_S:
            await asyncio.sleep(pause_s)
            connected = False
            try:
                async with connection_before_tls(self.net) as connection:
                    connected = True
                    if self.was_silent:
                        connection.timeout_s = min(connection.timeout_s, LESS_PATIENT_S)
                    await connection.send(client_hello(version, codes, compressors, connection.name))
                    answer = await read_server_hello(connection, version)
                    return Accepted.of(answer) if answer.cipher in codes else None
            except Silence:
                self.was_silent = True
                if connected:
                    raise
                break                   # nie doczekaliśmy się nawet powitania
            except WrongVersion:
                raise
            except NoEncryption:
                break
            except (NoAnswer, OSError):
                if connected:           # tak odmawia Windows: bez słowa
                    return None
        raise Unreachable
