#!/usr/bin/env python3
"""
Jak ten system odpowiada skanerowi — i czy skaner mówi o nim prawdę.

Windows i macOS różnią się od Linuksa w szczegółach, które decydują o
POPRAWNOŚCI wyniku, a nie tylko o wygodzie: kody błędów connect(), czas, po
którym widać odmowę, dostęp do surowych pakietów. Ten skrypt mierzy je
wprost, a na końcu skanuje porty, których stan sam ustawił.

    python3 ci/platform_probe.py

Nie wymaga uprawnień administratora. Poza localhost pyta tylko router, i tylko na
Windowsie: przez ARP i kilkoma pustymi datagramami UDP. Jako root na Linuksie i na
Windowsie z Npcapem sprawdza też -sS, a gdzie indziej to, czy -sS odmawia. Kod wyjścia 1
znaczy, że skaner podał nieprawdziwy stan portu albo że nie działa echo, na
którym opiera się --traceroute, lub Npcap.
"""

from __future__ import annotations

import contextlib
import errno
import functools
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

from pynmap.discovery import discover                                   # noqa: E402
from pynmap.engine import ScanOptions, max_sockets_allowed               # noqa: E402
from pynmap.npcap import loopback_card, npcap_problem, npcap_version     # noqa: E402
from pynmap.route_probes import ECHO, Probe, ask                       # noqa: E402
from pynmap.scan_connect import connect_scan                           # noqa: E402
from pynmap.scan_raw import syn_scan                                   # noqa: E402
from pynmap.scan_udp import udp_scan                                   # noqa: E402
from pynmap.targets import Target                                      # noqa: E402
from pynmap.timing import TIMING_TEMPLATES                             # noqa: E402
from pynmap.winsock import (                                           # noqa: E402
    arp_lookup,
    best_route,
    disable_syn_retransmissions,
    network_card,
)
from pynmap.wire import RawSocketError, path_problem, raw_scan_available  # noqa: E402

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


def closed_port(kind: int = socket.SOCK_STREAM) -> int:
    with socket.socket(type=kind) as tmp:
        tmp.bind((LOCAL, 0))
        return tmp.getsockname()[1]


@contextlib.contextmanager
def udp_server(answers: bool):
    """Usługa UDP, która odsyła to, co dostała, albo milczy; zwraca numer portu."""
    srv = socket.socket(type=socket.SOCK_DGRAM)
    srv.bind((LOCAL, 0))

    def loop():
        while True:
            try:
                data, peer = srv.recvfrom(2048)
                srv.sendto(b"echo " + data, peer)
            except ConnectionResetError:
                pass                     # Windows: ICMP po wcześniejszej odpowiedzi
            except OSError:
                return

    if answers:
        threading.Thread(target=loop, daemon=True).start()
    try:
        yield srv.getsockname()[1]
    finally:
        srv.close()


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


def watch_udp(port: int, sends: int = 1, patience_s: float = 1.0) -> tuple[str, float]:
    """Połączone gniazdo UDP krok po kroku. Odmowa ICMP wraca jako błąd gniazda."""
    with socket.socket(type=socket.SOCK_DGRAM) as sock, selectors.DefaultSelector() as selector:
        sock.setblocking(False)
        sock.connect((LOCAL, port))
        selector.register(sock, selectors.EVENT_READ)
        started = time.perf_counter()
        steps = []
        for _ in range(sends):
            try:
                sock.send(b"")
            except OSError as exc:
                steps.append(f"send={errno.errorcode.get(exc.errno, exc.errno)}")
        if not selector.select(patience_s):
            return ", ".join([*steps, "cisza"]), time.perf_counter() - started
        elapsed = time.perf_counter() - started
        try:
            steps.append(f"recv={sock.recv(2048)!r}")
        except OSError as exc:
            steps.append(f"recv={errno.errorcode.get(exc.errno, exc.errno)}")
        return ", ".join(steps), elapsed


def shared_source_port() -> str:
    """Czy gniazda z tym samym portem źródłowym (-g) dostają każde swoją odpowiedź."""
    with udp_server(True) as first, udp_server(True) as second:
        clients = []
        try:
            port = closed_port(socket.SOCK_DGRAM)
            for target in (first, second):
                sock = socket.socket(type=socket.SOCK_DGRAM)
                clients.append(sock)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((LOCAL, port))
                sock.connect((LOCAL, target))
                sock.settimeout(0.5)
            for number, sock in enumerate(clients):
                sock.send(b"%d" % number)
            return ", ".join(repr(sock.recv(64)) for sock in clients)
        except OSError as exc:
            return f"{type(exc).__name__}: {exc}"
        finally:
            for sock in clients:
                sock.close()


def show_udp_behaviour() -> bool:
    """Zwraca, czy system mówi o zamkniętym porcie UDP. Bez tego nie wie tego i skaner."""
    section("co system zgłasza dla UDP")
    with udp_server(True) as answering, udp_server(False) as silent:
        for label, port, sends, repeats in (
            ("port otwarty, odpowiada", answering, 1, 3),
            ("port otwarty, milczy", silent, 1, 1),
            ("port zamknięty", closed_port(socket.SOCK_DGRAM), 1, 5),
            ("zamknięty, dwa datagramy", closed_port(socket.SOCK_DGRAM), 2, 5),
        ):
            outcomes = [watch_udp(port, sends) for _ in range(repeats)]
            seen = Counter(text for text, _ in outcomes)
            if label == "port zamknięty":
                refused = set(seen) != {"cisza"}
            for text, count in seen.most_common():
                slowest = max(t for outcome, t in outcomes if outcome == text)
                line(label, f"{count}x {text}  [do {slowest * 1000:.1f} ms]")
    line("wspólny port źródłowy", shared_source_port())
    line("recvmsg / IP_RECVERR", f"{hasattr(socket.socket, 'recvmsg')} / "
                                 f"{sys.platform.startswith('linux')}")
    return refused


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


def check_echo() -> bool:
    """Z echa ICMP z ustawionym TTL korzysta --traceroute, gdy nie ma surowych pakietów."""
    section("echo ICMP bez uprawnień")
    answered = True
    for ttl in (1, 64):
        started = time.perf_counter()
        try:
            answer = ask(Probe(Target(ip=LOCAL), (ECHO,), ttl), ECHO)
        except OSError as exc:
            line(f"TTL {ttl}", f"{errno.errorcode.get(exc.errno, exc.errno)}: {exc.strerror}")
            answered = False
            continue
        took_ms = (time.perf_counter() - started) * 1000
        line(f"TTL {ttl}", f"{answer.sender}, błąd: {answer.error}, TTL odpowiedzi: {answer.ttl}, "
                           f"{answer.rtt_ms:.2f} ms" if answer else f"cisza po {took_ms:.0f} ms")
        answered &= answer is not None and (answer.sender, answer.error) == (LOCAL, None)
    return answered or sys.platform.startswith("linux")      # tam są jeszcze inne sposoby


def check_windows_arp() -> bool:
    """Tak na Windowsie znajdujemy sąsiadów: przez Npcapa, a bez niego przez system."""
    section("Npcap i ARP")
    problem = npcap_problem()
    line("Npcap", problem or npcap_version())
    if not problem:
        line("skan samego siebie", path_problem(Target(ip=LOCAL)) or loopback_card())
    route = best_route("192.0.2.1")
    if route is None or route.direct:
        line("router", "brak trasy domyślnej, nie ma kogo zapytać")
        return True
    mac = arp_lookup(route.next_hop)
    # tylko producent karty: ten wynik bywa wklejany w publiczne miejsca
    line("router odpowiada systemowi", f"{mac[:8]}:.." if mac else "NIE")
    if problem:
        return True
    router = Target(ip=route.next_hop)
    problem = path_problem(router)
    line("karta do routera", f"{network_card(route.card)}{problem and f': {problem}' or ''}")
    if problem or not mac:
        return True                      # zostaje -sT, które działa bez Npcapa
    discover([router], ScanOptions(timing=TIMING_TEMPLATES[4]))
    line("router odpowiada Npcapowi", f"{router.mac[:8]}:.., {router.rtt.srtt / 1000:.1f} ms"
         if router.mac else "NIE")
    show_refusal_from_another_computer(route.next_hop)
    return router.mac == mac


def show_refusal_from_another_computer(ip: str) -> None:
    """Zapora Windows zwykle ukrywa odmowy UDP przed gniazdem, a Npcap je słyszy."""
    port = 40125                         # tu raczej nikt nie słucha; o ten pyta też -PU
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        try:
            sock.connect((ip, port))
            sock.send(b"")
            sock.recv(1)
            heard = "odpowiedź"
        except TimeoutError:
            heard = "cisza"
        except OSError as exc:
            heard = errno.errorcode.get(exc.errno, exc.errno)
    report, = udp_scan([Target(ip=ip)], ScanOptions(ports=[port]))
    seen = report.skip_reason or [f"{port.state} ({port.reason})" for port in report.results][0]
    line("port UDP routera", f"dla gniazda: {heard}, dla skanera: {seen}")


# ---------------------------------------------------------------------------
# Skaner kontra rzeczywistość
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def tcp_ports():
    """Porty TCP o znanym stanie: {port: stan}."""
    with server(accept) as open_port, server(accept_and_reset) as resetting:
        yield {open_port: "open", resetting: "open",
               **{closed_port(): "closed" for _ in range(5)}}


@contextlib.contextmanager
def udp_ports(closed: str):
    """`closed` to stan, w którym na tym systemie ma wyjść port zamknięty."""
    with udp_server(True) as answering, udp_server(False) as silent:
        yield {answering: "open", silent: "open|filtered",
               **{closed_port(socket.SOCK_DGRAM): closed for _ in range(5)}}


def check_scanner(label: str, scan, ports=tcp_ports, source_port: int | None = None) -> bool:
    """Skanuje porty o znanym stanie; True, jeśli wszystkie się zgadzają."""
    truthful = True
    for level in (3, 4, 5):
        with ports() as expected:
            options = ScanOptions(
                ports=list(expected), timing=TIMING_TEMPLATES[level], source_port=source_port
            )
            started = time.perf_counter()
            report = scan([Target(ip=LOCAL)], options)[0]
            elapsed = time.perf_counter() - started
        wrong = {
            port: f"{report.portlist.get(port).state} ({report.portlist.get(port).reason})"
            for port, state in expected.items()
            if report.portlist.get(port).state.value != state
        }
        if report.skip_reason:
            wrong["host"] = f"pominięty: {report.skip_reason}"
        truthful &= not wrong
        verdict = "zgodne" if not wrong else f"NIEPRAWDA: {wrong}, a miało być {expected}"
        line(f"{label} -T{level}", f"{elapsed:.2f} s, sond {report.probes_sent}: {verdict}")
    return truthful


def main() -> int:
    sys.stdout.reconfigure(errors="replace")   # konsola może nie znać polskich liter
    show_system()
    show_connect_behaviour()
    udp_refusals = show_udp_behaviour()
    show_raw_sockets()
    arp_works = sys.platform != "win32" or check_windows_arp()
    echo_works = check_echo()

    section("skaner kontra rzeczywistość")
    truthful = check_scanner("-sT", connect_scan)
    if not udp_refusals:                 # zmierzone na Windowsie ze starym Npcapem (0.96)
        line("-sU", "system nie zgłasza tu zamkniętych portów UDP, więc zostaje open|filtered")
    ports = functools.partial(udp_ports, "closed" if udp_refusals else "open|filtered")
    truthful &= check_scanner("-sU", udp_scan, ports)
    truthful &= check_scanner("-sU -g", udp_scan, ports, closed_port(socket.SOCK_DGRAM))
    if raw_scan_available() and path_problem(Target(ip=LOCAL)):
        line("-sS", f"odmowa: {syn_scan([Target(ip=LOCAL)], ScanOptions(ports=[80]))[0].skip_reason}")
    elif raw_scan_available():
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
    if not echo_works:
        print("ECHO ICMP NIE DZIAŁA, więc --traceroute nie pokaże routerów.")
    if not arp_works:
        print("NPCAP NIE WIDZI ODPOWIEDZI Z SIECI, więc zostaje -sT.")
    return 0 if truthful and echo_works and arp_works else 1


if __name__ == "__main__":
    raise SystemExit(main())
