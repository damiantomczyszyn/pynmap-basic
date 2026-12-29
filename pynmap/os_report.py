"""
Co -O mówi o systemie: które dopasowania pokazać i ile są warte.

Odpowiednik printosscanoutput() z output.cc. Zasady wyboru są te same co w nmapie,
a sprawdziliśmy je, podsuwając mu bazy z wymyślonymi systemami.
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from .os_db import LINES, Match, OsClass
from .os_fingerprint import Counters, Fingerprint
from .os_probes import OsPorts

MAX_PERFECT = 8                          # gdy pasuje więcej, nie wiadomo, co wybrać
MAX_GUESSES = 10
GUESS_MARGIN = 0.1                       # tyle najwyżej dzieli zgadywane od najlepszego
MAX_KINDS = 8                            # rodzajów urządzeń, rodzin systemów albo CPE

FINGERPRINT_WIDTH = 75

_DIFFICULTIES = ((3, "Trivial joke"), (6, "Easy"), (11, "Medium"), (12, "Formidable"),
                 (16, "Worthy challenge"))


@dataclass(frozen=True)
class Attempt:
    """Jedna próba: szesnaście pytań i to, co z odpowiedzi wynika."""

    fingerprint: Fingerprint
    matches: list[Match]                 # od najlepszego
    counters: Counters
    distance: int | None                 # skoki do celu, policzone z odpowiedzi na U1
    started_at: float                    # czas zegarowy pierwszej sondy

    @property
    def accuracy(self) -> float:
        return self.matches[0].accuracy if self.matches else 0.0

    @property
    def is_silent(self) -> bool:
        """Cel nie odpowiedział na żadną sondę."""
        return all(tests.get("R", "N") == "N" for tests in self.fingerprint.values())

    @property
    def sequence_index(self) -> int | None:
        """SP dziesiętnie: jak trudno zgadnąć numer sekwencyjny następnego połączenia."""
        found = self.fingerprint["SEQ"].get("SP")
        return None if found is None else int(found, 16)

    @property
    def difficulty(self) -> str:
        """To samo słownie, od "Trivial joke" do "Good luck!"."""
        return next((words for limit, words in _DIFFICULTIES if self.sequence_index < limit),
                    "Good luck!")

    @property
    def last_boot(self) -> float | None:
        """Kiedy cel wystartował, jeśli zdradza to jego zegar."""
        uptime = self.counters.uptime_s()
        return None if uptime is None else self.started_at - uptime


@dataclass
class OsReport:
    """Wynik wykrywania systemu na jednym hoście."""

    ports: OsPorts
    hops: int | None = None              # 0 = to my, 1 = sąsiad, None = nie wiadomo
    attempts: list[Attempt] = field(default_factory=list)
    problems: tuple[str, ...] = ()       # czemu warunki nie były idealne
    guess: bool = False                  # --osscan-guess

    @property
    def best(self) -> Attempt:
        """Pierwsza z najlepiej dopasowanych prób."""
        return max(self.attempts, key=lambda attempt: attempt.accuracy)

    @property
    def distance(self) -> int | None:
        return self.best.distance if self.hops is None else self.hops

    # -- dopasowania ------------------------------------------------------------

    @property
    def perfect(self) -> list[Match]:
        return [match for match in self.best.matches if match.is_perfect]

    @property
    def is_ambiguous(self) -> bool:
        """
        Idealnie pasuje tyle systemów, że wymienianie ich nic nie da.

        Milczenie pasuje do każdego, kto stoi za zaporą, więc samo nikogo nie wskazuje, nawet
        gdy w małej bazie jest takich systemów niewiele.
        """
        return len(self.perfect) > MAX_PERFECT or self.best.is_silent

    @property
    def guesses(self) -> list[Match]:
        """Najlepsze z niedokładnych dopasowań."""
        return [] if self.perfect else self._close_enough()[:MAX_GUESSES]

    @property
    def candidates(self) -> list[Match]:
        """Systemy dla programów (XML, JSON): idealnie pasujące albo zgadywane."""
        return [] if self.is_ambiguous else self.perfect or self.guesses

    @property
    def shows_guesses(self) -> bool:
        """
        Czy wypisywać zgadywanie na ekranie.

        W dobrych warunkach brak idealnego dopasowania znaczy, że bazie brakuje tego
        systemu, więc zgadujemy tylko na prośbę (--osscan-guess).
        """
        return self.guess or bool(self.problems)

    def _close_enough(self) -> list[Match]:
        return [match for match in self.best.matches
                if match.accuracy > self.best.accuracy - GUESS_MARGIN]

    # -- rodzaj systemu -----------------------------------------------------------

    @property
    def classes(self) -> list[tuple[OsClass, float]]:
        """Rodzaje pasujących systemów bez powtórzeń, z najlepszą dokładnością każdego."""
        if self.best.is_silent:
            return []
        found: dict[tuple[str, ...], tuple[OsClass, float]] = {}
        for match in self.perfect or self._close_enough():
            for kind in match.reference.classes:
                key = kind.vendor, kind.family, kind.generation, kind.device
                found.setdefault(key, (kind, match.accuracy))
        kinds = list(found.values())
        distinct = ({kind.device for kind, _ in kinds}, {(kind.vendor, kind.family) for kind, _ in kinds},
                    {cpe for kind, _ in kinds for cpe in kind.cpes})
        return kinds if max(map(len, distinct)) <= MAX_KINDS else []

    @property
    def devices(self) -> list[str]:
        """Np. ["general purpose", "router"]."""
        return _unique(kind.device for kind, _ in self.classes)

    @property
    def families(self) -> list[tuple[str, float]]:
        """Np. [("Linux 4.X|5.X", 0.97), ("OpenWrt Linux 5.X", 0.91)]."""
        generations: dict[str, list[str]] = {}
        accuracy: dict[str, float] = {}
        for kind, value in self.classes:
            name = kind.family if kind.vendor == kind.family else f"{kind.vendor} {kind.family}"
            generations.setdefault(name, []).append(kind.generation)
            accuracy.setdefault(name, value)
        return [(" ".join(filter(None, (name, "|".join(_unique(filter(None, found)))))),
                 accuracy[name]) for name, found in generations.items()]

    @property
    def cpes(self) -> list[str]:
        return _unique(cpe for kind, _ in self.classes for cpe in kind.cpes)

    # -- odcisk ------------------------------------------------------------------

    def fingerprint_lines(self, version: str) -> list[str]:
        """
        Odcisk ze wszystkich prób. Linia, która się między nimi różniła, jest w kilku wersjach:
        po tym widać, które wartości cel losuje.
        """
        ports, started = self.ports, self.attempts[0].started_at
        day = time.localtime(started)
        answered = self.best.fingerprint["U1"]["R"] == "Y"
        lines = [_line("SCAN", {
            "V": version, "E": 4, "D": f"{day.tm_mon}/{day.tm_mday}", "OT": ports.open_tcp,
            "CT": ports.closed_tcp if ports.closed_tcp_is_known else None,
            "CU": ports.closed_udp if answered else None,
            "DS": self.distance, "G": "N" if self.problems else "Y", "TM": f"{int(started):X}",
        })]
        for name in LINES:
            lines += _unique(_line(name, attempt.fingerprint[name])
                             for attempt in self.attempts if name in attempt.fingerprint)
        return lines


    def fingerprint_text(self, version: str) -> list[str]:
        """
        Odcisk do wydrukowania, połamany na wiersze "OS:...", jak w nmapie.

        Zebrany w złych warunkach nie ma "OS:" i widać po tym, że trudno mu ufać.
        """
        lines = self.fingerprint_lines(version)
        if self.problems:
            return lines
        text, width = "".join(lines), FINGERPRINT_WIDTH - len("OS:")
        return [f"OS:{text[at:at + width]}" for at in range(0, len(text), width)]


def _line(name: str, tests: dict) -> str:
    values = "%".join(f"{test}={'' if value is None else value}" for test, value in tests.items())
    return f"{name}({values})"


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(values))
