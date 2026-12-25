r"""
Baza sond: co wysłać do nieznanej usługi i jak rozpoznać odpowiedź.

Odpowiednik klas ServiceProbe, ServiceProbeMatch i AllProbes z service_scan.cc.
Plik ma format nmap-service-probes, więc działa i systemowa baza nmapa, i nasza
własna, `service-probes` obok tego modułu:

    Probe TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|
    rarity 1
    ports 80,8000-8010
    sslports 443
    match http m|^HTTP/1\.[01] .*\r\nServer: nginx/([\d.]+)|s p/nginx/ v/$1/

`match` kończy szukanie. `softmatch` zdradza tylko rodzaj usługi, więc dalej
pytamy już wyłącznie sondami, które mogą powiedzieć o niej coś więcej. Pola po
wzorcu: p/produkt/ v/wersja/ i/informacje/ h/nazwa hosta/ o/system/
d/urządzenie/ cpe:/identyfikator/.

Wzorce to wyrażenia regularne Perla. Wszystkie 11 917 z nmapa 7.94 kompiluje
bez zmian `re` z Pythona. Dwie rzeczy robimy inaczej:

  * najpierw sprawdzamy, czy stałe fragmenty wzorca w ogóle występują w odpowiedzi
    (landmarks()). Prawie zawsze któregoś brakuje i nie trzeba nawet kompilować,
  * PCRE ma limit kroków, a `re` nie. Usługa mogłaby odesłać tekst, na którym
    wzorzec sprawdza miliardy kombinacji, i zawiesić skaner. Pilnują tego
    _simplify() i _search().
"""

from __future__ import annotations

import codecs
import re
import time
import warnings
from collections.abc import Iterator, Sequence
from copy import copy
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from .constants import Protocol
from .ports import PortSpecError, parse_port_spec
from .services import ServiceInfo, find_nmap_file

BUILTIN_PROBES = Path(__file__).with_name("service-probes")


class ProbeFileError(ValueError):
    """Plik z sondami jest uszkodzony albo nieczytelny."""


class Finding(NamedTuple):
    """Rozpoznana odpowiedź i miejsce w pliku, które ją rozpoznało."""

    info: ServiceInfo
    soft: bool
    line: int

    def better_than(self, other: Finding | None) -> bool:
        """Dokładne dopasowanie jest lepsze od ogólnego, a potem liczy się, ile mówi."""
        return other is None or (
            (not self.soft, self.info.details) > (not other.soft, other.info.details)
        )

    def completed_by(self, other: Finding) -> Finding:
        """
        Uzupełnia dokładne dopasowanie o to, co z tej samej odpowiedzi odczytała druga baza.

        Baza nmapa poprzestaje zwykle na serwerze HTTP, a nasza rozpoznaje po stronie,
        co za nim stoi. Razem dają `nginx 1.24.0 (Frigate NVR)`.
        """
        info, more = self.info, other.info
        if other.soft or not more.product:
            return self
        missing = {name: getattr(info, name) or getattr(more, name)
                   for name in ("hostname", "ostype", "devicetype", "cpe")}
        if more.product.split()[0].lower() in info.full_version().lower():      # ten sam program
            missing |= {name: getattr(info, name) or getattr(more, name)
                        for name in ("version", "extrainfo")}
        else:
            program = f"{more.product} {more.version or ''}".strip()
            missing["extrainfo"] = "; ".join(filter(None, (info.extrainfo, program)))
        return self._replace(info=replace(info, **missing))


# ---------------------------------------------------------------------------
# Wzorce
# ---------------------------------------------------------------------------

_ESCAPES = {b"0": 0, b"a": 7, b"b": 8, b"t": 9, b"n": 10, b"v": 11, b"f": 12, b"r": 13}


def unescape(text: bytes) -> bytes:
    r"""Zapis w stylu C: \r, \0, \x1b. Pozostałe znaki po ukośniku znaczą siebie."""
    def value(found: re.Match) -> bytes:
        if found[1]:
            return bytes([int(found[1], 16)])
        return bytes([_ESCAPES[found[2]]]) if found[2] in _ESCAPES else found[2]

    return re.sub(rb"\\(?:x([0-9a-fA-F]{2})|(.))", value, text, flags=re.S)


_REGEX_TOKEN = re.compile(
    rb"""
      (?P<plain>   [^\\\[\](){}.*+?^$|]+ )
    | (?P<escape>  \\x[0-9a-fA-F]{2} | \\0[0-7]{0,2} | \\[^\w] | \\[nrtfa] )
    | (?P<repeat>  [*+?] | \{\d+(?:,\d*)?\} )
    | (?P<open>    \( ) | (?P<close> \) ) | (?P<either> \| )
    | (?P<other>   \\. | \[\^?\]?(?:\\.|[^\]\\])*\] | [.^$] )
    | (?P<brace>   . )
    """,
    re.X | re.S,
)


def landmarks(pattern: bytes) -> tuple[bytes, ...]:
    """
    Stałe fragmenty, które muszą wystąpić w dopasowanym tekście, po kolei.

    Czytamy tylko najwyższy poziom wzorca: grupy pomijamy, a przy alternatywie
    na tym poziomie albo fladze w środku poddajemy się i zwracamy pustą krotkę.
    Zbyt krótka lista nie szkodzi, bo wzorzec i tak sprawdzi resztę.
    """
    if b"[:" in pattern or b"(?" in pattern and re.search(rb"\(\?[a-zA-Z]", pattern):
        return ()
    found, run, depth = [], b"", 0
    for token in _REGEX_TOKEN.finditer(pattern):
        kind, text = token.lastgroup, token[0]
        if depth:
            depth += (kind == "open") - (kind == "close")
        elif kind == "plain" or kind == "brace":
            run += text
        elif kind == "escape":
            run += bytes([int(text[1:], 8)]) if text[1:2] == b"0" else unescape(text)
        elif kind == "either":
            return ()
        else:
            if kind == "repeat" and (text in (b"*", b"?") or text.startswith(b"{0")):
                run = run[:-1]                   # ten znak wcale nie musi wystąpić
            if len(run) > 1:
                found.append(run)
            run = b""
            depth = kind == "open"
    if len(run) > 1:
        found.append(run)
    return tuple(found)


_FIELD = re.compile(r"\s*(?:(cpe:)(?=/)|([A-Za-z]{1,3}))(.)", re.S)
_FIELD_NAMES = {
    "p": "product", "v": "version", "i": "extrainfo",
    "h": "hostname", "o": "ostype", "d": "devicetype",
}
_CPE_PARTS = "aho"          # aplikacja, sprzęt, system: w tej kolejności w -oX

# Tyle znaków mieści nmap; dłuższe napisy porzuca, my je skracamy
_LIMITS = {"product": 78, "version": 78, "extrainfo": 254, "hostname": 78,
           "ostype": 30, "devicetype": 30, "cpe": 78}


class Match:
    """
    Jeden wiersz `match` albo `softmatch`.

    Wiersz czytamy przy pierwszym użyciu, a wzorzec kompilujemy, dopiero gdy
    odpowiedź zawiera jego stałe fragmenty. Większość nigdy się nie przyda.
    """

    __slots__ = ("broken", "cpe", "flags", "landmarks", "line", "pattern", "regex", "service",
                 "soft", "templates", "text")

    def __init__(self, text: str, line: int):
        keyword, service, self.text = (text.split(None, 2) + ["", ""])[:3]
        self.service = service if service.isascii() else _as_text(service)
        self.soft = keyword == "softmatch"
        self.line = line
        self.pattern: bytes | None = None
        self.regex: re.Pattern[bytes] | None = None
        self.broken = False

    def check(self) -> None:
        """Rzuca ProbeFileError, jeśli wiersz jest niepoprawny."""
        self._read()
        self._compile()

    def _read(self) -> None:
        fields = self._fields()
        mode, pattern, flags = next(fields, ("", "", ""))
        if mode != "m" or not set(flags) <= {"i", "s"}:
            raise ProbeFileError(f"wiersz {self.line}: po nazwie usługi ma być m|wzorzec|, "
                                 "ewentualnie z flagami i oraz s")
        self.templates: dict[str, str] = {}
        self.cpe: list[str] = []
        for mode, value, _flags in fields:
            if mode == "cpe:":
                self.cpe.append(value)
            elif mode in _FIELD_NAMES:
                self.templates[_FIELD_NAMES[mode]] = _as_text(value)
            else:
                raise ProbeFileError(f"wiersz {self.line}: nieznane pole '{mode}'")
        self.pattern = pattern.encode("latin-1")
        self.flags = (re.I if "i" in flags else 0) | (re.S if "s" in flags else 0)
        self.landmarks = () if "i" in flags else landmarks(self.pattern)

    def _compile(self) -> None:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")      # "possible nested set" i podobne
                self.regex = re.compile(_simplify(self.pattern), self.flags)
        except re.error as exc:
            raise ProbeFileError(f"wiersz {self.line}: niepoprawny wzorzec: {exc}") from exc

    def _fields(self) -> Iterator[tuple[str, str, str]]:
        """Pola (rodzaj, treść, flagi): m|...|s, p/.../, cpe:/.../."""
        position = 0
        while self.text[position:].strip():
            head = _FIELD.match(self.text, position)
            end = self.text.find(head[3], head.end()) if head else -1
            if end < 0:
                raise ProbeFileError(f"wiersz {self.line}: niedomknięte pole "
                                     f"'{self.text[position:position + 20].strip()}'")
            flags = re.compile(r"[A-Za-z]*").match(self.text, end + 1)
            start = head.start(1) if head[1] else head.end()
            yield head[1] or head[2], self.text[start:end], flags[0]
            position = flags.end()

    def test(self, data: bytes) -> Finding | None:
        """
        Czy to ta usługa. Zepsuty wiersz nie pasuje do niczego.

        Plik użytkownika sprawdziliśmy przed skanem, więc chodzi o bazę nmapa: nowsza
        może użyć składni, której `re` nie zna, a jeden wzorzec to nie powód do awarii.
        """
        if self.broken:
            return None
        try:
            return self._test(data)
        except ProbeFileError:
            self.broken = True
            return None

    def _test(self, data: bytes) -> Finding | None:
        if self.pattern is None:
            self._read()
        position = 0
        for fragment in self.landmarks:
            position = data.find(fragment, position)
            if position < 0:
                return None
            position += len(fragment)
        if self.regex is None:
            self._compile()
        found = _search(self.regex, data)
        if found is None:
            return None

        values = {name: _fill(text, found, name) for name, text in self.templates.items()}
        by_part = {text[5:6]: _fill(text, found, "cpe") for text in self.cpe}
        cpe = tuple(by_part[part] for part in _CPE_PARTS if by_part.get(part))
        return Finding(ServiceInfo(self.service, cpe=cpe, **values), self.soft, self.line)


# ---------------------------------------------------------------------------
# Wzorce kontra wrogie odpowiedzi
# ---------------------------------------------------------------------------

_ATOM = rb"(\[\^?\]?[^\]]*\]|\\?[^()\[\]])"        # jeden znak: [a-z], \w, x
_NESTED = tuple((re.compile(nested), simpler) for nested, simpler in (
    (rb"\(" + _ATOM + rb"\+\)\+(?!\?)", rb"(\1+)"),                          # (x+)+
    # (?:x+ ?)+ albo (?:x+(?:, )?)+
    (rb"\(\?:" + _ATOM + rb"\+( |\(\?:[^()]*\))\?\)\+(?!\?)", rb"\1(?:\2?\1)*\2?"),
    # (?:[^<]+|<(?!/a>))*<
    (rb"\(\?:\[\^(.)\]\+(\|\1[^()]*(?:\([^()]*\)[^()]*)*\)[+*]\??\)?)(?=\1)", rb"(?:[^\1]\2"),
))


def _simplify(pattern: bytes) -> bytes:
    """
    Usuwa z wzorca powtórzenia w powtórzeniach, nie zmieniając jego znaczenia.

    Każdy znak podwaja przez nie liczbę kombinacji do sprawdzenia, więc na
    niepasującym tekście już 50 liter wystarcza na lata. W bazie nmapa 7.94 jest
    osiem takich wzorców.
    """
    for nested, simpler in _NESTED:
        pattern = nested.sub(simpler, pattern)
    return pattern


MAX_SEARCH_S = 0.25          # zwykłym odpowiedziom wystarcza ułamek milisekundy


def _search(regex: re.Pattern[bytes], data: bytes) -> re.Match[bytes] | None:
    """
    regex.search(data), które się poddaje, gdy trwa to za długo.

    Samego `re` nie da się przerwać, więc najpierw próbujemy na coraz dłuższych
    początkach odpowiedzi. Na tekście dobranym złośliwie czas rośnie z każdym
    krokiem i kończymy, zanim zrobią się z tego minuty.
    """
    started = time.process_time()
    for size in range(32, len(data), 32):
        regex.search(data[:size])
        if time.process_time() - started > MAX_SEARCH_S:
            return None
    return regex.search(data)


# ---------------------------------------------------------------------------
# Szablony: $1, $P(1), $SUBST(1,"_","."), $I(1,">")
# ---------------------------------------------------------------------------

_VARIABLE = re.compile(r'\$(?:(\d)|([A-Z]+)\((\d)((?:\s*,\s*"(?:\\.|[^"\\])*")*)\s*\))')
_TRAILING = " \t\r\n\v\f,"          # tego na końcu pola nie chcemy
_QUOTED = re.compile(r'"((?:\\.|[^"\\])*)"')


def _fill(template: str, found: re.Match, field: str) -> str | None:
    """Wstawia do szablonu dopasowane fragmenty; None, gdy któregoś nie ma."""
    parts, position = [], 0
    while (start := template.find("$", position)) >= 0:
        variable = _VARIABLE.match(template, start)
        value = _variable(variable, found) if variable else None
        if value is None:
            return None
        if variable.end() == len(template):      # zanim koniec wiersza zmieni się w kropki
            value = value.rstrip(_TRAILING.encode())
        text = _printable(value)
        parts += [template[position:start], _cpe_escape(text) if field == "cpe" else text]
        position = variable.end()
    text = "".join([*parts, template[position:]]).rstrip(_TRAILING)
    limit = _LIMITS[field]
    return (text if len(text) <= limit else text[:limit - 3] + "...") or None


def _variable(variable: re.Match, found: re.Match) -> bytes | None:
    number = int(variable[1] or variable[3])
    if not 1 <= number <= found.re.groups or found[number] is None:
        return None
    value, command = found[number], variable[2]
    arguments = [unescape(a.encode("latin-1")) for a in _QUOTED.findall(variable[4] or "")]
    if command is None and not arguments:
        return value.split(b"\0")[0]
    if command == "P" and not arguments:              # "W\0O\0R\0K\0" -> "WORK"
        return bytes(byte for byte in value if 0x20 <= byte < 0x7F)
    if command == "SUBST" and len(arguments) == 2 and arguments[0]:
        return value.replace(*arguments).split(b"\0")[0]
    if command == "I" and arguments in ([b">"], [b"<"]) and len(value) <= 8:
        return b"%d" % int.from_bytes(value, "big" if arguments == [b">"] else "little")
    return None


def _as_text(value: str) -> str:
    """Plik czytamy bajt po bajcie, ale nazwa produktu może mieć polskie litery."""
    try:
        return value.encode("latin-1").decode("utf-8")
    except UnicodeDecodeError:
        return value


def _printable(value: bytes) -> str:
    """Tekst z obcego serwera trafia na terminal, więc bez znaków sterujących."""
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        text = value.decode("ascii", errors="replace")
    return "".join(ch if ch.isprintable() and ch != "\ufffd" else "." for ch in text)


def _cpe_escape(text: str) -> str:
    """Znaki specjalne CPE (specyfikacja 2.2, sekcja 5.4) i podkreślenia zamiast spacji."""
    return "".join(
        f"%{ord(ch):02X}" if ch in ":/?#[]@!$&'()*+,;=%<>\"" else "_" if ch.isspace() else ch
        for ch in text.lower()
    )


# ---------------------------------------------------------------------------
# Sondy i cały plik
# ---------------------------------------------------------------------------


class ServiceProbe:
    """Jedno pytanie i wzorce odpowiedzi na nie."""

    def __init__(self, protocol: Protocol, name: str, payload: bytes):
        self.protocol = protocol
        self.name = name
        self.payload = payload
        self.ports: frozenset[int] = frozenset()
        self.tls_ports: frozenset[int] = frozenset()
        self.rarity = 5                 # 1 = pytaj prawie zawsze, 9 = prawie nigdy
        self.wait_s = 5.0               # tyle czekamy na (całą) odpowiedź
        self.wrapped_s = 2.0            # rozłączenie szybsze niż to = "tcpwrapped"
        self.fallback: tuple[str, ...] = ()
        self.matches: list[Match] = []
        # gdzie szukać wzorców: tu, w `fallback`, a w TCP jeszcze w sondzie NULL
        self.chain: tuple[ServiceProbe, ...] = (self,)
        # to samo pytanie w drugiej bazie (ProbeDB.extend)
        self.second: ServiceProbe | None = None

    def __repr__(self) -> str:
        return f"<{self.protocol} {self.name}>"

    @property
    def is_null(self) -> bool:
        """Sonda bez treści: łączymy się i czekamy, czy usługa sama się przedstawi."""
        return self.protocol is Protocol.TCP and not self.payload

    def expects(self, port: int, tls: bool) -> bool:
        return port in (self.tls_ports if tls else self.ports)

    def can_detect(self, service: str) -> bool:
        return any(match.service == service for match in self.matches) or (
            self.second is not None and self.second.can_detect(service)
        )

    def recognise(self, data: bytes) -> Finding | None:
        """Pierwszy pasujący wzorzec, a jeśli jest druga baza, to razem z jej zdaniem."""
        first = next(filter(None, (_first_match(probe, data) for probe in self.chain)), None)
        second = self.second.recognise(data) if self.second else None
        if second is None:
            return first
        if first and not first.soft:
            return first.completed_by(second)
        return second if second.better_than(first) else first


@lru_cache(maxsize=1024)
def _first_match(probe: ServiceProbe, data: bytes) -> Finding | None:
    """Z pamięcią, bo wiele usług na każde z kilkudziesięciu pytań odpisuje to samo."""
    return next(filter(None, (match.test(data) for match in probe.matches)), None)


class ProbeDB:
    """Cały plik z sondami."""

    def __init__(self, text: str, source: str):
        self.source = source
        self.null: ServiceProbe | None = None
        self.probes: list[ServiceProbe] = []
        # porty, których nie pytamy: drukarki wydrukowałyby każdą sondę
        self.excluded: dict[Protocol, frozenset[int]] = dict.fromkeys(Protocol, frozenset())
        self._read(text)
        self._link_fallbacks()

    def is_excluded(self, port: int, protocol: Protocol) -> bool:
        return port in self.excluded[protocol]

    def extend(self, other: ProbeDB) -> None:
        """
        Uzupełnia bazę o drugą, na przykład bazę nmapa o naszą.

        Pierwszeństwo ma ta, którą uzupełniamy. Druga rozpoznaje to, czego nie zna
        pierwsza, i dopisuje brakujące szczegóły. Dokłada też pytania, ale tylko na
        porty, dla których je napisano. Zadawane wszędzie wydłużyłyby każdy skan.
        """
        if self.null and other.null:
            self.null.second = other.null
        known = {(probe.protocol, probe.payload): probe for probe in reversed(self.probes)}
        for probe in other.probes:
            same = known.get((probe.protocol, probe.payload))
            if same:
                same.second = probe
                same.ports |= probe.ports
                same.tls_ports |= probe.tls_ports
            else:
                extra = copy(probe)
                extra.rarity = 9
                self.probes.append(extra)

    def add_own(self, own: ProbeDB) -> None:
        """
        Dokłada plik użytkownika (--versiondb-add).

        Własne wzorce i pytania idą przed pozostałymi, bo kto je napisał, ten wie
        o swoim urządzeniu więcej niż baza.
        """
        known = {(probe.protocol, probe.payload): probe for probe in reversed(self.probes)}
        if own.null and self.null:
            self.null.matches = own.null.matches + self.null.matches
        self.null = self.null or own.null
        added = []
        for probe in own.probes:
            same = known.get((probe.protocol, probe.payload))
            if same:
                same.matches = probe.matches + same.matches
                same.ports |= probe.ports
                same.tls_ports |= probe.tls_ports
                continue
            chain = [link for link in probe.chain if link is not own.null]
            if probe.protocol is Protocol.TCP and self.null:
                chain.append(self.null)
            probe.chain = tuple(chain)
            added.append(probe)
        self.probes = added + self.probes
        self.excluded = {
            protocol: ports | own.excluded[protocol] for protocol, ports in self.excluded.items()
        }

    def check(self) -> None:
        """Czyta od razu wszystkie wzorce, żeby błąd wyszedł przed skanem, a nie w trakcie."""
        for probe in filter(None, [self.null, *self.probes]):
            for match in probe.matches:
                match.check()

    def _read(self, text: str) -> None:
        probe = None
        for number, line in enumerate(text.split("\n"), 1):
            keyword, _, value = line.partition(" ")
            if not line.strip() or line.startswith("#"):
                continue
            try:
                if keyword == "Probe":
                    probe = self._new_probe(value)
                elif keyword == "Exclude":
                    self.excluded = {
                        protocol: frozenset(ports) for protocol, ports
                        in parse_port_spec(value, protocols=tuple(Protocol)).items()
                    }
                elif probe is None:
                    raise ProbeFileError(f"'{keyword}' przed pierwszą sondą")
                elif keyword in ("match", "softmatch"):
                    probe.matches.append(Match(line, number))
                elif keyword == "ports":
                    probe.ports = _port_set(value)
                elif keyword == "sslports":
                    probe.tls_ports = _port_set(value)
                elif keyword == "rarity":
                    probe.rarity = _number(value, 1, 9)
                elif keyword == "totalwaitms":
                    probe.wait_s = _number(value, 100, 300_000) / 1000
                elif keyword == "tcpwrappedms":
                    probe.wrapped_s = _number(value, 100, 300_000) / 1000
                elif keyword == "fallback":
                    probe.fallback = tuple(re.split(r"[,\s]+", value.strip()))
                else:
                    raise ProbeFileError(f"nieznane polecenie '{keyword}'")
            except (ProbeFileError, PortSpecError) as exc:
                raise ProbeFileError(f"{self.source}, wiersz {number}: {exc}") from None
        if not self.probes and self.null is None:
            raise ProbeFileError(f"{self.source}: nie ma tu ani jednej sondy")

    def _new_probe(self, value: str) -> ServiceProbe:
        found = re.match(r"(TCP|UDP) (\w[^ ]*) q(.)", value)
        end = value.find(found[3], found.end()) if found else -1
        if end < 0:
            raise ProbeFileError("ma być: Probe TCP|UDP nazwa q|treść|")
        payload = unescape(value[found.end():end].encode("latin-1"))
        probe = ServiceProbe(Protocol(found[1].lower()), found[2], payload)
        if probe.is_null:
            self.null = probe
        else:
            self.probes.append(probe)
        return probe

    def _link_fallbacks(self) -> None:
        by_name = {(probe.protocol, probe.name): probe for probe in reversed(self.probes)}
        for probe in self.probes:
            chain = [probe]
            for name in probe.fallback:
                # DNS odpowiada tak samo przez oba protokoły, więc sonda TCP może
                # korzystać z wzorców UDP, jeśli nie ma własnej o tej nazwie
                other = Protocol.UDP if probe.protocol is Protocol.TCP else Protocol.TCP
                found = by_name.get((probe.protocol, name)) or by_name.get((other, name))
                if found is None:
                    raise ProbeFileError(
                        f"{self.source}: sonda {probe.name} odsyła do nieznanej '{name}'"
                    )
                chain.append(found)
            if probe.protocol is Protocol.TCP and self.null is not None:
                chain.append(self.null)
            probe.chain = tuple(chain)


def _number(text: str, low: int, high: int) -> int:
    if not text.strip().isdecimal() or not low <= int(text) <= high:
        raise ProbeFileError(f"'{text.strip()}' to nie liczba od {low} do {high}")
    return int(text)


def _port_set(text: str) -> frozenset[int]:
    ports: set[int] = set()
    for part in text.split(","):
        low, dash, high = part.strip().partition("-")
        first = _number(low, 0, 65535)
        ports.update(range(first, (_number(high, first, 65535) if dash else first) + 1))
    return frozenset(ports)


def _load(path: str) -> ProbeDB:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ProbeFileError(f"nie udało się odczytać '{path}': {exc.strerror or exc}") from exc
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):      # tak zapisuje PowerShell
        raw = raw.decode("utf-16", errors="replace").encode()
    # latin-1, bo każdy bajt wzorca ma znaczyć dokładnie siebie
    text = raw.removeprefix(codecs.BOM_UTF8).decode("latin-1")
    return ProbeDB(text.replace("\r\n", "\n"), path)


def _load_checked(path: str) -> ProbeDB:
    probes = _load(path)
    probes.check()
    return probes


def _load_default() -> ProbeDB:
    builtin = _load(str(BUILTIN_PROBES))
    system = find_nmap_file("nmap-service-probes")
    if system is None:
        return builtin
    probes = _load(system)
    probes.extend(builtin)
    return probes


_default = lru_cache(maxsize=1)(_load_default)


def load_probes(path: str | None = None, own: Sequence[str] = ()) -> ProbeDB:
    """
    Baza podana przez użytkownika, a bez niej systemowa uzupełniona o wbudowaną.
    `own` to pliki, które do niej dokładamy.

    Pliki użytkownika sprawdzamy w całości od razu. Pozostałym ufamy, a wzorce
    czytamy dopiero, gdy są potrzebne.
    """
    if path is None and not own:
        return _default()
    probes = _load_default() if path is None else _load_checked(path)
    for extra in own:
        probes.add_own(_load_checked(extra))
    return probes
