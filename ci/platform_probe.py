#!/usr/bin/env python3
"""
Jak ten system odpowiada skanerowi — i czy skaner mówi o nim prawdę.

Windows i macOS różnią się od Linuksa w szczegółach, które decydują o
POPRAWNOŚCI wyniku, a nie tylko o wygodzie: kody błędów connect(), czas, po
którym widać odmowę, dostęp do surowych pakietów. Ten skrypt mierzy je
wprost, a na końcu skanuje porty, których stan sam ustawił.

    python3 ci/platform_probe.py

Nie wymaga uprawnień administratora. Poza localhost wysyła najwyżej jedno
pytanie ARP do routera (tylko na Windowsie). Jako root na Linuksie sprawdza też
-sS, a gdzie indziej to, czy -sS odmawia. Kod wyjścia 1 znaczy, że skaner podał
nieprawdziwy stan portu.
"""

from __future__ import annotations

import contextlib
import errno
import os
import platform
import selectors
import socket
import struct
import sys
import threading
import time
from collections import Counter

# uruchamiany jako `python3 ci/platform_probe.py`, więc sys.path[0] to ci/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pynmap.engine import (                                             # noqa: E402
    ScanOptions,
    max_sockets_allowed,
    raw_scan_available,
)
from pynmap.scan_connect import connect_scan                           # noqa: E402
from pynmap.scan_raw import RawSocketError, syn_scan                   # noqa: E402
from pynmap.targets import Target                                      # noqa: E402
from pynmap.timing import TIMING_TEMPLATES                             # noqa: E402
from pynmap.winsock import (                                           # noqa: E402
    arp_lookup,
    best_route,
    disable_syn_retransmissions,
)

LOCAL = "127.0.0.1"
LINGER_RST = struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)


def section(title: str) -> None:
    print(f"\n--- {title} ---")


def line(label: str, value: object) -> None:
    print(f"  {label:<38} {value}")


# ---------------------------------------------------------------------------
# Porty o znanym stanie
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def server(on_connection):
    """Serwer w wątku; zwraca numer portu."""
    srv = socket.socket()
    srv.bind((LOCAL, 0))
    srv.listen(64)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            on_connection(conn)
            conn.close()

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield srv.getsockname()[1]
    finally:
        srv.close()


def accept(_conn) -> None:
    pass


def accept_and_reset(conn) -> None:
    # macOS zgłasza EINVAL, gdy klient zdążył się już rozłączyć
    with contextlib.suppress(OSError):
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER_RST)


def closed_port() -> int:
    with socket.socket() as tmp:
        tmp.bind((LOCAL, 0))
        return tmp.getsockname()[1]


# ---------------------------------------------------------------------------
# Pomiary
# ---------------------------------------------------------------------------


def watch_connect(port: int, prepare=None, patience_s: float = 5.0) -> tuple[str, float]:
    """Nieblokujący connect() krok po kroku: (co zgłosił system, po jakim czasie)."""
    with socket.socket() as sock, selectors.DefaultSelector() as selector:
        sock.setblocking(False)
        if prepare:
            prepare(sock)
        started = time.perf_counter()
        code = sock.connect_ex((LOCAL, port))
        steps = [f"connect_ex={errno.errorcode.get(code, code)}"]
        if code != 0:
            selector.register(sock, selectors.EVENT_WRITE)
            if not selector.select(patience_s):
                return f"{steps[0]}, cisza", time.perf_counter() - started
            code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            steps.append(f"SO_ERROR={errno.errorcode.get(code, code)}")
        elapsed = time.perf_counter() - started
        try:
            sock.getpeername()
            steps.append("połączone")
        except OSError as exc:
            steps.append(f"getpeername={errno.errorcode.get(exc.errno, exc.errno)}")
        return ", ".join(steps), elapsed


def report_connect(label: str, port: int, repeats: int, prepare=None) -> None:
    outcomes = [watch_connect(port, prepare) for _ in range(repeats)]
    for text, count in Counter(text for text, _ in outcomes).most_common():
        times = sorted(t for seen, t in outcomes if seen == text)
        line(label if count else "", f"{count}x {text}  [{times[0] * 1000:.1f}"
                                     f"–{times[-1] * 1000:.1f} ms]")


def show_system() -> None:
    section("system")
    line("platforma", platform.platform())
    line("Python", sys.version.split()[0])
    line("selektor", type(selectors.DefaultSelector()).__name__)
    line("limit gniazd", max_sockets_allowed())
    for name in ("monotonic", "perf_counter"):
        line(f"ziarno time.{name}()", f"{time.get_clock_info(name).resolution * 1000:.4f} ms")


def show_connect_behaviour() -> None:
    section("co system zgłasza dla connect()")
    with server(accept) as open_port:
        report_connect("port otwarty", open_port, 5)
    report_connect("port zamknięty", closed_port(), 3)
    if sys.platform == "win32":
        with socket.socket() as sock:
            line("wyłączenie ponowień SYN", disable_syn_retransmissions(sock))
        report_connect("zamknięty, bez ponowień SYN", closed_port(), 3,
                       prepare=disable_syn_retransmissions)
    with server(accept_and_reset) as port:
        report_connect("port zrywający połączenie", port, 40)


def show_raw_sockets() -> None:
    section("surowe sockety")
    for name in ("IPPROTO_RAW", "IPPROTO_TCP", "IPPROTO_ICMP"):
        try:
            socket.socket(socket.AF_INET, socket.SOCK_RAW, getattr(socket, name)).close()
            line(name, "otwarty")
        except OSError as exc:
            line(name, f"{errno.errorcode.get(exc.errno, exc.errno)}: {exc.strerror}")


def show_system_arp() -> None:
    """Tak na Windowsie znajdujemy urządzenia, które nie odpowiadają na TCP."""
    section("ARP przez system")
    direct, router = best_route("192.0.2.1") or (False, None)
    if router is None or direct:
        line("router", "brak trasy domyślnej, nie ma kogo zapytać")
        return
    mac = arp_lookup(router)
    # tylko producent karty: ten wynik bywa wklejany w publiczne miejsca
    line("odpowiedź routera", f"{mac[:8]}:.." if mac else "BRAK")


# ---------------------------------------------------------------------------
# Skaner kontra rzeczywistość
# ---------------------------------------------------------------------------


def check_scanner(label: str, scan) -> bool:
    """Skanuje porty o znanym stanie; True, jeśli wszystkie się zgadzają."""
    truthful = True
    for level in (3, 4, 5):
        with server(accept) as open_port, server(accept_and_reset) as resetting:
            expected = {open_port: "open", resetting: "open"}
            expected.update((closed_port(), "closed") for _ in range(5))
            options = ScanOptions(ports=list(expected), timing=TIMING_TEMPLATES[level])
            started = time.perf_counter()
            report = scan([Target(ip=LOCAL)], options)[0]
            elapsed = time.perf_counter() - started
        wrong = {
            port: f"{report.portlist.get(port).state} ({report.portlist.get(port).reason})"
            for port, state in expected.items()
            if report.portlist.get(port).state.value != state
        }
        truthful &= not wrong
        verdict = "zgodne" if not wrong else f"NIEPRAWDA: {wrong}, a miało być {expected}"
        line(f"{label} -T{level}", f"{elapsed:.2f} s, sond {report.probes_sent}: {verdict}")
    return truthful


def main() -> int:
    sys.stdout.reconfigure(errors="replace")   # konsola może nie znać polskich liter
    show_system()
    show_connect_behaviour()
    show_raw_sockets()
    if sys.platform == "win32":
        show_system_arp()

    section("skaner kontra rzeczywistość")
    truthful = check_scanner("-sT", connect_scan)
    if raw_scan_available():
        truthful &= check_scanner("-sS", syn_scan)
    else:
        try:
            syn_scan([Target(ip=LOCAL)], ScanOptions(ports=[80]))
        except RawSocketError as exc:
            line("-sS", f"odmowa: {exc}")
        else:
            truthful = False
            line("-sS", "NIEPRAWDA: skan ruszył, choć nie ma prawa działać")

    print("\nSkaner podaje prawdziwe stany portów." if truthful
          else "\nSKANER PODAJE NIEPRAWDZIWE STANY PORTÓW na tym systemie.")
    return 0 if truthful else 1


if __name__ == "__main__":
    raise SystemExit(main())
