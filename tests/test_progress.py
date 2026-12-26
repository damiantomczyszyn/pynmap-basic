"""Postęp skanu: kiedy się pokazuje, co mówi i czy prognoza się sprawdza."""

import contextlib
import os
import select
import sys
import time
import types

import pytest
from simnet import SimNet, UdpHost, closed

from pynmap import engine, progress
from pynmap.constants import ScanType
from pynmap.progress import Progress, keyboard
from pynmap.targets import Target
from pynmap.timing import TIMING_TEMPLATES


class Screen:
    """Progress z zegarem i klawiaturą, którymi steruje test."""

    def __init__(self, **options):
        self.now, self.lines, self.pressed, self.asked = 100.0, [], False, 0
        self.progress = Progress(key_pressed=self._key, write=self.lines.append,
                                 clock=lambda: self.now, **options)
        self.progress.begin("SYN Stealth Scan", 1)

    def _key(self):
        self.asked += 1
        pressed, self.pressed = self.pressed, False
        return pressed

    def at(self, seconds, done):
        """Tyle sekund od startu zrobione jest `done` całości. Zwraca nowe wiersze."""
        self.now, self.lines[:] = 100.0 + seconds, []
        self.progress.tick(lambda: done)
        return list(self.lines)


@pytest.fixture(autouse=True)
def wall_clock(monkeypatch):
    monkeypatch.setattr(progress.time, "time", lambda: 0.0)
    monkeypatch.setattr(progress.time, "strftime",
                        lambda _format, moment: f"{moment.tm_min:02}:{moment.tm_sec:02}")


def test_key_shows_the_status_once():
    screen = Screen()
    screen.progress.completed, screen.progress.up = 3, 2
    assert screen.at(5, 0.25) == []
    screen.pressed = True
    assert screen.at(10, 0.25) == [
        "Stats: 0:00:10 elapsed; 3 hosts completed (2 up), 1 undergoing SYN Stealth Scan",
        "SYN Stealth Scan Timing: About 25.00% done; ETC: 00:30 (0:00:30 remaining)",
    ]
    assert screen.at(11, 0.3) == []


def test_no_forecast_at_the_very_beginning():
    screen = Screen(every_s=1)
    assert screen.at(1, 0.0099)[1] == "SYN Stealth Scan Timing: About 0.99% done"
    assert "ETC" in screen.at(2, 0.01)[1]


def test_forecast_starts_from_the_current_stage():
    screen = Screen(every_s=1)
    screen.now += 3600
    screen.progress.begin("Service Scan", 4)
    first, second = screen.at(3610, 0.5)
    assert first == ("Stats: 1:00:10 elapsed; 0 hosts completed (0 up), "
                     "4 undergoing Service Scan")
    assert second.endswith("(0:00:10 remaining)")


def test_periodic_status():
    """Spóźniony raport nie jest nadrabiany serią kilku naraz."""
    screen = Screen(every_s=5)
    shown = [second for second in range(1, 21) if screen.at(second, 0.5)]
    assert shown == [5, 10, 15, 20]
    assert screen.at(43, 0.5) and not screen.at(43.1, 0.5)
    assert [second for second in range(44, 56) if screen.at(second, 0.5)] == [44, 49, 54]


def test_keyboard_is_not_asked_in_every_turn_of_the_loop():
    screen = Screen()
    for step in range(1000):
        screen.at(step / 1000, 0.1)
    assert 4 <= screen.asked <= 6


@pytest.mark.parametrize("verbose, shown", [(False, []), (True, [30, 70, 100])])
def test_long_scan_speaks_up_only_with_verbose(verbose, shown):
    """
    Pierwszy raz po 30 s, potem dopiero, gdy prognoza przestaje być prawdziwa.
    Tu zapowiada koniec po 100 s, ale w sześćdziesiątej sekundzie skan staje.
    """
    screen = Screen(verbose=verbose)
    done = {second: second / 100 for second in range(1, 61)}
    done |= dict.fromkeys(range(61, 101), 0.6)
    assert [second for second in done if screen.at(second, done[second])] == shown


def test_missed_forecast_is_corrected():
    """Zmiana o 35 s to za mało przy tysiącu, chyba że zapowiedziany koniec już minął."""
    screen = Screen(verbose=True)
    assert screen.at(30, 0.03)
    assert screen.at(990, 990 / 1035) == []
    assert screen.at(1001, 1001 / 1035)


def test_verbose_is_quiet_about_what_ends_soon():
    screen = Screen(verbose=True)
    assert [second for second in range(1, 60) if screen.at(second, second / 59)] == []


# ---------------------------------------------------------------------------
# Ułamek zrobionej pracy
# ---------------------------------------------------------------------------


def _forecasts(net, ips, **options):
    """(sekunda skanu, przewidywany czas całego skanu) w kolejnych chwilach."""
    seen = []

    def note(completion):
        done, elapsed = completion(), net.elapsed
        assert 0 <= done <= 1
        if done > 0.01:
            seen.append((elapsed, elapsed / done))

    net.scan(ips, on_progress=note, **options)
    return seen


def test_forecast_of_a_steady_scan():
    """100 portów na sekundę: od pierwszej sekundy wiadomo, że to potrwa 10 s."""
    net = SimNet(lambda probe: closed(0.01))
    seen = _forecasts(net, ["10.0.0.1"], ports=list(range(1, 1001)), max_rate=100,
                      timing=TIMING_TEMPLATES[4])
    assert net.elapsed == pytest.approx(10, abs=0.5)
    assert all(total == pytest.approx(10, abs=1.5) for elapsed, total in seen if elapsed > 1)


def test_finished_hosts_count_too(monkeypatch):
    """A czekające w kolejce, bo naraz skanujemy ograniczoną liczbę, jeszcze nie."""
    monkeypatch.setattr(engine, "MAX_ACTIVE_HOSTS", 2)
    net = SimNet(lambda probe: closed(0.01))
    seen = _forecasts(net, [f"10.0.0.{n}" for n in range(1, 9)], ports=list(range(1, 101)),
                      max_rate=100, timing=TIMING_TEMPLATES[4], randomize_ports=False)
    assert all(total == pytest.approx(net.elapsed, rel=0.15)
               for elapsed, total in seen if elapsed > 1)


def test_forecast_for_a_target_with_an_icmp_limit():
    """Liczba wysłanych sond nic tu nie mówi: ważne, że cel odpowiada raz na sekundę."""
    net = SimNet(UdpHost(closed=range(1, 101), limit=(6, 1)))
    seen = _forecasts(net, ["10.0.0.1"], ports=list(range(1, 101)), scan_type=ScanType.UDP,
                      timing=TIMING_TEMPLATES[4])
    assert net.elapsed > 80
    late = [total for elapsed, total in seen if elapsed > 20]
    assert all(total == pytest.approx(net.elapsed, rel=0.25) for total in late)


def test_repeated_questions_do_not_exceed_the_whole():
    """Pingi czasowe i ponowienia po limicie ICMP też liczą się jako wysłane sondy."""
    host = SimNet(lambda probe: None).scanner_for(ports=[1, 2])._make_host(Target(ip="10.0.0.1"))
    host.probes_sent = 100
    assert host.completion() == 0.9999


def test_scan_without_progress_sleeps_longer():
    """Bez pytającego nie ma po co budzić pętli cztery razy na sekundę."""
    def turns(**options):
        net = SimNet(lambda probe: None)
        polls = []
        scanner = net.scanner_for(ports=[1], scan_type=ScanType.SYN,
                                  timing=TIMING_TEMPLATES[2], **options)
        poll = scanner._poll
        scanner._poll = lambda timeout: polls.append(timeout) or poll(timeout)
        net.run(scanner, ["10.0.0.1"])
        return max(polls)

    assert turns(on_progress=lambda _completion: None) <= 0.25 < turns()


# ---------------------------------------------------------------------------
# Klawiatura
# ---------------------------------------------------------------------------


def test_no_keyboard_without_a_terminal(monkeypatch, tmp_path):
    path = tmp_path / "cele"
    path.touch()
    with path.open() as file:                        # pynmap ... < plik
        monkeypatch.setattr(sys, "stdin", file)
        assert keyboard() is None
    monkeypatch.setattr(sys, "stdin", None)          # np. pythonw na Windowsie
    assert keyboard() is None


def test_windows_console(monkeypatch):
    """
    CI nie ma konsoli, więc udajemy ją. Strzałki to na Windowsie dwa kody, a jedno
    naciśnięcie ma dać jeden raport, dlatego opróżniamy cały bufor.
    """
    keys = []
    console = types.SimpleNamespace(kbhit=lambda: bool(keys), getwch=lambda: keys.pop(0))
    monkeypatch.setitem(sys.modules, "msvcrt", console)
    monkeypatch.setattr(progress.sys, "platform", "win32")
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    pressed = keyboard()
    assert not pressed()
    keys += ["\xe0", "H"]
    assert pressed() and not pressed()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="pseudoterminal jest tylko na Uniksach")
def test_enter_during_a_real_scan():
    import pty

    child, terminal = pty.fork()
    if child == 0:                                   # tu działa program, z własnym terminalem
        with contextlib.suppress(BaseException):
            os.execv(sys.executable, [sys.executable, "-m", "pynmap", "-sT", "-Pn", "-n",
                                      "-p", "1-400", "--max-rate", "100", "127.0.0.1"])
        os._exit(1)
    output, pressed, deadline = b"", False, time.monotonic() + 30
    try:
        while b"done:" not in output and time.monotonic() < deadline:
            if select.select([terminal], [], [], 0.1)[0]:
                try:
                    output += os.read(terminal, 65536)
                except OSError:                      # Linux tak zgłasza koniec programu
                    break
            if b"Starting" in output and not pressed:
                time.sleep(1.5)
                os.write(terminal, b"\n")
                pressed = True
    finally:
        os.close(terminal)
        os.waitpid(child, 0)
    text = output.decode()
    assert text.count("undergoing Connect Scan") == 1, text
    assert "Connect Scan Timing: About " in text and "remaining)" in text
