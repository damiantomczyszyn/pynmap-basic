"""
Baza odcisków systemów i dopasowanie — odpowiednik osscan.cc.

Wpis w bazie wygląda tak:

    Fingerprint Linux 6.8 - 6.14
    Class Linux | Linux | 6.X | general purpose
    CPE cpe:/o:linux:linux_kernel:6 auto
    SEQ(SP=FB-105%GCD=1-6%ISR=105-10F%TI=Z%CI=Z%II=I%TS=A)
    ...

Zamiast wartości jest w nim wyrażenie: kilka możliwości (A|A+), zakres liczb
szesnastkowych (FB-105), nierówność (>0), a od nmapa 7.95 także zakres w środku
tekstu (M[4D8-5B4]ST11NW[5|6]). Każdy test ma swoją wagę (MatchPoints), a
dokładność dopasowania to suma wag testów zgodnych podzielona przez sumę wag
testów, które są i w bazie, i w badanym odcisku.

Nmap 7.94 i starsze mylą się przy alternatywach: "S|A" pasuje u nich do "S+"
(porównują tylko początek), a "40|50-60" nie pasuje do 40. Tu liczymy tak jak
nmap 7.95 i nowsze.

Do własnego wpisu (--osdb-add) wystarczy wkleić odcisk z ekranu, razem z "OS:".
Wartości, które cel losuje, same zamienią się wtedy w zakresy.
"""

from __future__ import annotations

import codecs
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from functools import cached_property, lru_cache
from pathlib import Path

from .os_fingerprint import Fingerprint, Tests, initial_ttl
from .services import find_nmap_file

BUILTIN_OS_DB = Path(__file__).with_name("os-db")

# Gorszych dopasowań nie bierzemy pod uwagę (OSSCAN_GUESS_THRESHOLD)
MIN_ACCURACY = 0.85
MAX_MATCHES = 36

_TEST_LINE = re.compile(r"[A-Z][A-Z0-9]*\(([^()]*)\)")

LINES = ("SEQ", "OPS", "WIN", "ECN", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "U1", "IE")


class OsDatabaseError(ValueError):
    """Bazy odcisków nie da się odczytać."""


@dataclass(frozen=True)
class OsClass:
    """Rodzaj systemu. Kilka wpisów w bazie może mieć ten sam."""

    vendor: str
    family: str
    generation: str                      # "6.X"; puste, gdy nie dotyczy
    device: str                          # "general purpose", "router"...
    cpes: tuple[str, ...] = ()


class TestLine:
    """Linia testów z bazy, np. T5(R=Y%DF=N). Czytamy ją dopiero, gdy jest potrzebna."""

    def __init__(self, text: str):
        self.text = text

    @cached_property
    def name(self) -> str:
        return self.text.partition("(")[0]

    @cached_property
    def tests(self) -> tuple[tuple[str, str], ...]:
        """(("R", "Y"), ("DF", "N"))"""
        found = _TEST_LINE.fullmatch(self.text)
        if found is None:
            raise OsDatabaseError(f"to nie jest linia testów: '{self.text}'")
        pairs = (item.partition("=") for item in found[1].split("%") if item)
        return tuple((test, value) for test, _, value in pairs)


@dataclass(frozen=True)
class Reference:
    """Jeden wpis: system i odcisk, jaki zostawia."""

    name: str
    line: int                            # w którym wierszu pliku
    classes: tuple[OsClass, ...]
    tests: tuple[TestLine, ...]


@dataclass(frozen=True)
class Match:
    reference: Reference
    accuracy: float                      # 1.0 = zgadza się wszystko

    @property
    def is_perfect(self) -> bool:
        return self.accuracy == 1


class OsDatabase:
    """Odciski z jednego pliku i z tych, które do niego dołożono."""

    def __init__(self, text: str, source: str):
        self.points: dict[str, dict[str, int]] = {}
        self.references: list[Reference] = []
        # Baza nmapa ma 74 tysiące linii testów, ale tylko 15 tysięcy różnych
        self._lines: dict[str, TestLine] = {}
        self._grades = lru_cache(maxsize=100)(self._no_grades_yet)
        for number, block in _blocks(text):
            if block[0] == "MatchPoints":
                self.points = {line.name: {test: int(value) for test, value in line.tests}
                               for line in map(TestLine, block[1:])}
            elif self.points:            # wcześniej jest nagłówek: od której wersji ta baza
                self.references.append(self._entry(source, number, block))
        if not self.points:
            raise OsDatabaseError(f"{source}: brak wpisu MatchPoints, "
                                  "to nie jest baza odcisków systemów")

    def add(self, text: str, source: str, own: bool = False) -> None:
        """
        Dokłada wpisy z innego pliku. Wagi testów zostają te, które już są.

        Przy równym wyniku wpisy użytkownika (`own`) mają być na liście pierwsze.
        """
        added = [self._entry(source, number, block) for number, block in _blocks(text)
                 if block[0] != "MatchPoints"]
        if own:
            check(added, source)
        self.references = added + self.references if own else self.references + added
        vars(self).pop("_search_order", None)

    def _entry(self, source: str, number: int, block: list[str]) -> Reference:
        keyword, _, name = block[0].partition(" ")
        if keyword != "Fingerprint" or not name:
            raise OsDatabaseError(f"{source}:{number}: nieznany wpis '{block[0]}'")
        classes: list[tuple[list[str], list[str]]] = []
        tests = []
        for line in block[1:]:
            if line.startswith("Class "):
                fields = [part.strip() for part in line[6:].split("|")]
                if len(fields) != 4:
                    raise OsDatabaseError(f"{source}:{number}: zła klasa '{line}'")
                classes.append((fields, []))
            elif line.startswith("CPE "):
                if classes:
                    classes[-1][1].append(line.split()[1])
            else:
                tests.append(line)
        if any(line.startswith(("OS:", "SCAN(")) for line in tests):
            tests = pasted_tests(tests)
        return Reference(name.strip(), number, tuple(OsClass(*fields, tuple(cpes))
                                                     for fields, cpes in classes),
                         tuple(self._lines.get(line) or self._remember(line) for line in tests))

    def _remember(self, line: str) -> TestLine:
        self._lines[line] = TestLine(line)
        return self._lines[line]

    # -- dopasowanie ----------------------------------------------------------

    @cached_property
    def _search_order(self) -> list[tuple[Reference, list[TestLine]]]:
        """
        Wpisy z liniami ułożonymi od najczęstszych w całej bazie.

        Ocenę linii pamiętamy, więc zaczynając od powtarzalnych, prawie wszystkie wpisy
        odrzucamy, zanim przyjdzie kolej na linie, których nie ma nikt inny. Dla bazy
        nmapa to cztery razy szybciej.
        """
        uses = Counter(line for reference in self.references for line in reference.tests)
        return [(reference, sorted(reference.tests, key=uses.__getitem__, reverse=True))
                for reference in self.references]

    def match(self, fingerprint: Fingerprint, at_least: float = MIN_ACCURACY) -> list[Match]:
        """Najlepiej pasujące wpisy, od najlepszego. Przy tej samej nazwie jeden."""
        # Kolejne próby różnią się zwykle tylko linią SEQ, więc oceny pozostałych pamiętamy
        grades = {name: self._grades(name, tuple(tests.items()))
                  for name, tests in fingerprint.items()}
        points = sum(self.points.get(name, {}).get(test, 0)
                     for name, tests in fingerprint.items() for test in tests)
        spare = points * (1 - at_least)              # więcej stracić nie wolno, dalej nie liczymy

        best: dict[str, Match] = {}
        for reference, lines in self._search_order:
            lost = possible = 0
            for line in lines:
                known = grades.get(line.name)
                if known is None:
                    continue                         # o to nie pytaliśmy
                grade = known.get(line)
                if grade is None:
                    grade = known[line] = self._grade(line, fingerprint[line.name])
                lost += grade[0]
                possible += grade[1]
                if lost > spare:
                    break
            else:
                accuracy = (possible - lost) / possible if possible else 0.0
                previous = best.get(reference.name)
                if accuracy >= at_least and (previous is None or accuracy > previous.accuracy):
                    best.pop(reference.name, None)
                    best[reference.name] = Match(reference, accuracy)
        return sorted(best.values(), key=lambda match: -match.accuracy)[:MAX_MATCHES]

    @staticmethod
    def _no_grades_yet(name: str, tests: tuple[tuple[str, str], ...]) -> dict[TestLine, tuple]:
        """Miejsce na oceny linii z bazy przy takich, a nie innych wartościach w odcisku."""
        return {}

    def _grade(self, line: TestLine, found: Tests) -> tuple[int, int]:
        """Punkty stracone i możliwe do zdobycia w jednej linii."""
        points = self.points.get(line.name, {})
        lost = possible = 0
        for test, expression in line.tests:
            if test in found:
                possible += points.get(test, 0)
                if not satisfies(found[test], expression):
                    lost += points.get(test, 0)
        return lost, possible


def check(references: Iterable[Reference], source: str) -> None:
    """Szuka w liniach testów pomyłek, które przy dopasowaniu wyszłyby jako "nie pasuje"."""
    for reference in references:
        for line in reference.tests:
            known = _TESTS.get(line.name)
            wrong = [f"nieznany test {line.name}"] if known is None else [
                f"nieznany test {test}" for test, _ in line.tests if test not in (*known, "R")
            ] + [f"niedomknięty nawias w {test}" for test, expression in line.tests
                 if expression.count("[") != expression.count("]")]
            if wrong:
                raise OsDatabaseError(f"{source}:{reference.line}: {wrong[0]}: {line.text}")


def _blocks(text: str) -> Iterator[tuple[int, list[str]]]:
    """Wpisy oddzielone pustymi wierszami: (numer pierwszego wiersza, wiersze)."""
    block: list[str] = []
    start = 0
    for number, line in enumerate(text.split("\n"), 1):
        line = line.rstrip()
        if line.startswith("#"):
            continue
        if line:
            start = start if block else number
            block.append(line)
        elif block:
            yield start, block
            block = []
    if block:
        yield start, block


_ALTERNATIVE = re.compile(r"\|(?![^\[]*\])")          # kreska poza nawiasem
_NESTED = re.compile(r"\[([^\]]*)\]")


@lru_cache(maxsize=100_000)
def satisfies(value: str, expression: str) -> bool:
    """Czy wartość spełnia wyrażenie z bazy, np. "FF" i "FB-105|0"."""
    return any(_satisfies_one(value, option) for option in _ALTERNATIVE.split(expression))


def _satisfies_one(value: str, option: str) -> bool:
    if value == option:
        return True
    if "[" in option:                    # M[4D8-5B4]ST11 to na przemian tekst i wyrażenie
        parts = _NESTED.split(option)
        found = re.fullmatch("([0-9A-F]+)".join(map(re.escape, parts[::2])), value)
        return found is not None and all(map(satisfies, found.groups(), parts[1::2]))
    try:
        if option.startswith(">"):
            return int(value, 16) > int(option[1:], 16)
        if option.startswith("<"):
            return int(value, 16) < int(option[1:], 16)
        low, dash, high = option.partition("-")
        return int(low, 16) <= int(value, 16) <= int(high if dash else low, 16)
    except ValueError:
        return False                     # nie liczby, np. "O" i "S+"


# ---------------------------------------------------------------------------
# Wpis z odcisku
# ---------------------------------------------------------------------------

_IP_TESTS = ("R", "DF", "T", "TG")
_TCP_TESTS = (*_IP_TESTS, "W", "S", "A", "F", "O", "RD", "Q")
_TESTS = {
    "SEQ": ("SP", "GCD", "ISR", "TI", "CI", "II", "SS", "TS"),
    "OPS": tuple(f"O{n}" for n in range(1, 7)), "WIN": tuple(f"W{n}" for n in range(1, 7)),
    "ECN": (*_IP_TESTS, "W", "O", "CC", "Q"),
    **{f"T{n}": _TCP_TESTS for n in range(1, 8)},
    "U1": (*_IP_TESTS, "TOS", "IPL", "UN", "RIPL", "RID", "RIPCK", "RUCK", "RUD"),
    "IE": ("R", "DFI", "T", "TG", "CD"),
}
# Liczby, które wychodzą za każdym razem inne, i zapas z każdej strony. SP i ISR to logarytmy
# z sześciu numerów: gdy cel je losuje, rozrzut sięga 24, czyli trzech podwojeń.
_WOBBLY = {("SEQ", "SP"): 24, ("SEQ", "ISR"): 24, ("SEQ", "TS"): 2}
_SLOW_CLOCK = 16                         # TS poniżej to prawdziwe tempo zegara, więc się nie zmienia
_TTL_MARGIN = 5                          # droga powrotna bywa o kilka skoków inna


def pasted_tests(lines: Iterable[str]) -> list[str]:
    """Linie testów z odcisku skopiowanego z ekranu: z "OS:" albo bez."""
    text = "".join(line.removeprefix("OS:") for line in lines)
    found = [TestLine(line) for line in re.findall(r"\w+\([^()]*\)", text)]
    if "".join(line.text for line in found) != text:
        raise OsDatabaseError(f"niekompletny odcisk, zaczyna się od '{text[:30]}'")
    return generalised((line.name, dict(line.tests)) for line in found if line.name != "SCAN")


def generalised(lines: Iterable[tuple[str, Tests]]) -> list[str]:
    """
    Wpis do bazy z jednego albo kilku odcisków tego samego systemu.

    Wartości, które się zmieniają, stają się alternatywami, a te, które cel losuje,
    zakresami.
    """
    seen: dict[str, dict[str, list[str]]] = {}
    for name, tests in lines:
        values = seen.setdefault(name, defaultdict(list))
        for test, value in tests.items():
            if value not in values[test]:
                values[test].append(value)
    found = []
    for name in sorted(seen, key=LINES.index):
        tests = {test: _expression(name, test, values) for test, values in seen[name].items()}
        exact = [int(value, 16) for value in seen[name].get("T", seen[name].get("TG", ()))]
        if exact:
            tests["T"] = f"{min(exact) - _TTL_MARGIN:X}-{max(exact) + _TTL_MARGIN:X}"
            tests["TG"] = "|".join(dict.fromkeys(f"{initial_ttl(min(ttl, 255)):X}" for ttl in exact))
        order = [test for test in _TESTS[name] if test in tests]
        found.append(f"{name}({'%'.join(f'{test}={tests[test]}' for test in order)})")
    return found


def _expression(name: str, test: str, values: list[str]) -> str:
    margin = _WOBBLY.get((name, test))
    if test == "GCD" and all(1 <= int(value, 16) <= 6 for value in values):
        return "1-6"                     # przy losowych numerach zdarza się wspólny dzielnik
    if margin is None or not all(re.fullmatch("[0-9A-F]+", value) for value in values):
        return "|".join(values)
    low, high = (pick(int(value, 16) for value in values) for pick in (min, max))
    if test == "TS" and high < _SLOW_CLOCK or not high:
        return "|".join(values)
    return f"{max(low - margin, 0):X}-{high + margin:X}"


# ---------------------------------------------------------------------------
# Skąd wziąć bazę
# ---------------------------------------------------------------------------


def _read(path: str | Path) -> str:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise OsDatabaseError(f"nie udało się odczytać '{path}': {exc.strerror or exc}") from exc
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):      # tak zapisuje PowerShell
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.removeprefix(codecs.BOM_UTF8).decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n")


def load_os_database(path: str | None = None, own: Sequence[str] = ()) -> OsDatabase:
    """
    Baza podana przez użytkownika, a bez niej systemowa uzupełniona o wbudowaną.
    `own` to pliki, które do niej dokładamy: przy równym wyniku ich wpisy są pierwsze.
    """
    system = find_nmap_file("nmap-os-db") if path is None else None
    source = path or system or str(BUILTIN_OS_DB)
    database = OsDatabase(_read(source), source)
    if path:
        check(database.references, path)
    if system:
        database.add(_read(BUILTIN_OS_DB), str(BUILTIN_OS_DB))
    for extra in reversed(own):
        database.add(_read(extra), extra, own=True)
    return database
