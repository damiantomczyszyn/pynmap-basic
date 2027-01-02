"""
Postęp skanu: co się dzieje i ile to jeszcze potrwa.

Odpowiednik ScanProgressMeter (timing.cc) i nmap_tty.cc. Stan pojawia się po
naciśnięciu Enter, co --stats-every, a z -v także sam, gdy skan się przeciąga.
Idzie na stderr, więc nie miesza się z raportem.
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable

from .constants import ScanType

PING_STAGE = "Ping Scan"
SERVICE_STAGE = "Service Scan"
OS_STAGE = "OS Scan"
TRACE_STAGE = "Traceroute"
SCRIPT_STAGE = "Script Scan"
SCAN_STAGES = {
    ScanType.CONNECT: "Connect Scan", ScanType.SYN: "SYN Stealth Scan",
    ScanType.ACK: "ACK Scan", ScanType.WINDOW: "Window Scan", ScanType.FIN: "FIN Scan",
    ScanType.NULL: "NULL Scan", ScanType.XMAS: "XMAS Scan", ScanType.MAIMON: "Maimon Scan",
    ScanType.UDP: "UDP Scan",
}

# Tak często skaner zagląda, czy ktoś pyta o postęp
CHECK_EVERY_S = 0.2

# Sam z siebie (-v) odzywa się dopiero, gdy etap trwa i potrwa jeszcze tyle sekund
WORTH_MENTIONING_S = 30


class Progress:
    """Etap, w którym jesteśmy, liczba hostów i prognoza końca."""

    def __init__(
        self,
        every_s: float = 0.0,
        key_pressed: Callable[[], bool] | None = None,
        verbose: bool = False,
        write: Callable[[str], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.completed = 0               # hosty, z którymi skończyliśmy, także martwe
        self.up = 0
        self.every_s = every_s
        self.verbose = verbose
        self._key_pressed = key_pressed or (lambda: False)
        self._write = write or (lambda text: print(text, file=sys.stderr, flush=True))
        self._clock = clock
        self._started = self._next_check = clock()
        self._next_report = self._started + every_s if every_s else float("inf")
        self.begin("", 0)

    def begin(self, stage: str, hosts: int) -> None:
        """Zaczyna się nowy etap, na tylu hostach naraz."""
        self._stage, self._hosts = stage, hosts
        self._begun = self._quiet_since = self._clock()
        self._expected_end: float | None = None

    def tick(self, completion: Callable[[], float]) -> None:
        """Wołane z pętli skanera; `completion` liczy ułamek pracy zrobionej w tym etapie."""
        now = self._clock()
        if now < self._next_check:
            return
        self._next_check = now + CHECK_EVERY_S
        asked = self._key_pressed()
        if now >= self._next_report:
            asked = True
            self._next_report = max(self._next_report + self.every_s, now + CHECK_EVERY_S)
        if asked:
            self._write(
                f"Stats: {_hms(now - self._started)} elapsed; {self.completed} hosts completed "
                f"({self.up} up), {self._hosts} undergoing {self._stage}"
            )
            self._report(completion(), now)
        elif self.verbose and now - self._quiet_since >= WORTH_MENTIONING_S:
            done = completion()
            if self._forecast_changed(done, now):
                self._report(done, now)

    def _time_left(self, done: float, now: float) -> float:
        return (now - self._begun) * (1 - done) / done

    def _forecast_changed(self, done: float, now: float) -> bool:
        """Czy poprzednia prognoza (jeśli była) jest już wyraźnie nieprawdziwa."""
        if done < 0.01 or self._time_left(done, now) < WORTH_MENTIONING_S:
            return False
        if self._expected_end is None or now > self._expected_end:
            return True
        change = abs(now + self._time_left(done, now) - self._expected_end)
        return change > max(15, 0.05 * (self._expected_end - self._begun))

    def _report(self, done: float, now: float) -> None:
        text = f"{self._stage} Timing: About {done * 100:.2f}% done"
        if done >= 0.01:                 # wcześniej prognoza byłaby wróżeniem
            left = self._time_left(done, now)
            self._expected_end = now + left
            end = time.strftime("%H:%M", time.localtime(time.time() + left))
            text += f"; ETC: {end} ({_hms(left)} remaining)"
        self._quiet_since = now
        self._write(text)


def _hms(seconds: float) -> str:
    whole = round(seconds)
    return f"{whole // 3600}:{whole // 60 % 60:02}:{whole % 60:02}"


def keyboard() -> Callable[[], bool] | None:
    """Funkcja mówiąca, czy naciśnięto Enter (na Windowsie: cokolwiek); None bez terminala."""
    if sys.stdin is None or not sys.stdin.isatty():
        return None
    if sys.platform == "win32":
        import msvcrt

        def pressed() -> bool:
            found = False
            while msvcrt.kbhit():
                msvcrt.getwch()
                found = True
            return found
    else:
        import select

        terminal = sys.stdin.fileno()

        def pressed() -> bool:
            try:
                # Po "pynmap ... &" klawiatura należy do powłoki, a czytanie z niej
                # zatrzymałoby nasz proces
                if os.tcgetpgrp(terminal) != os.getpgrp():
                    return False
                ready, _, _ = select.select([terminal], [], [], 0)
                return bool(ready and os.read(terminal, 1024))
            except OSError:
                return False
    return pressed
