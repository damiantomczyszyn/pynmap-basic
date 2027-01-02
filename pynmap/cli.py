"""
Interfejs wiersza poleceń — odpowiednik parsowania opcji z nmap.cc.

Flagi nazwane tak jak w nmapie, żeby dało się przełożyć polecenie 1:1:

    nmap -sS -p 1-1000 --open -T4 10.0.0.0/24
    pynmap -sS -p 1-1000 --open -T4 10.0.0.0/24
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shlex
import socket
import sys
import textwrap
import time
from collections.abc import Iterator
from dataclasses import replace
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING

from . import wire
from .constants import Protocol, ScanType, TcpFlags
from .discovery import PingKind, PingProbe
from .engine import ScanOptions, ScanReport
from .output import (
    VERSION,
    GrepableFormat,
    JsonFormat,
    NormalFormat,
    XmlFormat,
)
from .ports import PortSpecError, parse_port_spec
from .progress import Progress, keyboard
from .scan_raw import check_raw_access
from .services import ServiceDB, ServiceDBError
from .session import Plan, run
from .targets import TargetSpecError, iter_targets, read_target_file
from .timing import TIMING_TEMPLATES, TimingTemplate, seconds
from .trace import PacketTrace
from .wire import RawSocketError, raw_problem, raw_scan_available

if TYPE_CHECKING:
    from .os_scan import OsOptions
    from .script_engine import ScriptOptions
    from .service_scan import VersionOptions
    from .traceroute import TraceOptions

DEFAULT_TOP_PORTS = 1000
DEFAULT_INTENSITY = 7            # -sV; --version-light to 2, --version-all to 9
FAST_TOP_PORTS = 100        # -F

# Opcje nmapa, których tu nie ma. Kto przychodzi od nmapa, ma się dowiedzieć,
# czego brakuje, a nie tylko, że argument jest nieznany.
_UNSUPPORTED = {
    "-sI": "idle scan",
    "-sO": "skan protokołów IP",
    "-sY": "skan SCTP",
    "-sZ": "skan SCTP",
    "-b": "FTP bounce scan",
    "-PY": "ping SCTP",
    "-PO": "ping protokołów IP",
    "-PM": "ping ICMP address mask",
    "-D": "wabiki",
    "-f": "fragmentacja",
    "-e": "wybór interfejsu",
    "-iR": "losowe cele z internetu",
    "--script-updatedb": "niepotrzebne: katalog ze skryptami jest czytany za każdym razem",
    "--privileged": "niepotrzebne: uprawnienia są sprawdzane wprost, a nie po nazwie konta",
}


# ---------------------------------------------------------------------------
# Wartości opcji
# ---------------------------------------------------------------------------


def parse_time(value: str) -> float:
    try:
        return seconds(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _positive_time(value: str) -> float:
    seconds = parse_time(value)
    if seconds <= 0:
        raise argparse.ArgumentTypeError("czas musi być większy od zera")
    return seconds


def _bounded_int(name: str, low: int, high: int | None = None):
    """
    Fabryka walidatora liczb całkowitych.

    Bez niego wartości spoza zakresu docierały do środka skanu: --ttl 999
    kończyło się wyjątkiem przy budowaniu pakietu, a --max-parallelism -1
    pętlą na 100% CPU, bo ujemne okno nigdy się nie otwiera.
    """

    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"'{value}' nie jest liczbą całkowitą"
            ) from exc
        if number < low or (high is not None and number > high):
            limits = f"w zakresie {low}-{high}" if high is not None else f"co najmniej {low}"
            raise argparse.ArgumentTypeError(f"{name} musi być {limits}, otrzymano {number}")
        return number

    return parse


def _rate(value: str) -> float:
    try:
        rate = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"'{value}' nie jest liczbą") from exc
    if not 0 < rate < float("inf"):
        raise argparse.ArgumentTypeError("tempo musi być liczbą większą od zera")
    return rate


def _ip_literal(value: str) -> str:
    """-S musi być literalnym adresem IP."""
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"'{value}' nie jest adresem IP (-S wymaga literału, nie nazwy)"
        ) from exc
    return value


def _timing_level(value: str) -> int:
    """-T przyjmuje numer 0-5 albo nazwę szablonu, np. aggressive."""
    for level, template in TIMING_TEMPLATES.items():
        if value.lower() in (str(level), template.name):
            return level
    names = ", ".join(template.name for template in TIMING_TEMPLATES.values())
    raise argparse.ArgumentTypeError(f"nieznany szablon '{value}'; użyj 0-5 albo: {names}")


def parse_tcp_flags(value: str) -> TcpFlags:
    """--scanflags: liczba (9, 0x09) albo sklejone nazwy (SYNFIN, URGPSH)."""
    try:
        number = int(value, 0)
    except ValueError:
        flags = TcpFlags(0)
        rest = value.upper()
        while rest:
            name = next((n for n in TcpFlags.__members__ if rest.startswith(n)), None)
            if name is None:
                raise argparse.ArgumentTypeError(
                    f"'{value}' to nie są flagi TCP; użyj np. SYNFIN, URGPSH albo 0x29"
                ) from None
            flags |= TcpFlags[name]
            rest = rest[len(name):]
        return flags
    if not 0 <= number <= 255:
        raise argparse.ArgumentTypeError(f"flagi TCP to jeden bajt, otrzymano {number}")
    return TcpFlags(number)


def _ping_ports(kind: PingKind, protocol: Protocol = Protocol.TCP, default: int = 80):
    def parse(value: str) -> list[PingProbe]:
        try:
            ports = (
                parse_port_spec(value, protocols=[protocol])[protocol] if value else [default]
            )
        except PortSpecError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc
        return [PingProbe(kind, port) for port in ports]

    return parse


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def normalize_argv(argv: list[str]) -> Iterator[str]:
    """
    Tłumaczy zapisy nmapa, których argparse nie zna.

    -PS22,80 ma wartość doklejoną do opcji, a samo -PS jej nie ma; argparse
    wziąłby za nią następny argument, czyli cel skanu. -v3 to trzy razy -v,
    a `-p -1024` (porty 1-1024) wyglądałoby jak opcja -1024.
    """
    rest = iter(argv)
    for arg in rest:
        if arg in ("-p", "--ports", "--exclude-ports"):
            value = next(rest, None)
            if value is None:
                yield arg
            else:
                yield f"{'--ports' if arg == '-p' else arg}={value}"
        elif arg[:3] in ("-PS", "-PA", "-PU") and arg[3:4] != "=":
            yield f"{arg[:3]}={arg[3:]}"
        elif re.fullmatch(r"-[vd]\d", arg):
            yield from [arg[:2]] * int(arg[2])
        else:
            yield arg


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pynmap",
        usage="pynmap [opcje] CEL [CEL ...]\n       pynmap --help",
        description=(
            "pynmap-basic — skaner portów nmapa napisany od nowa w Pythonie "
            "(projekt edukacyjny). Opcje nazywają się jak w nmapie."
        ),
        epilog=(
            "Skanuj tylko hosty, na które masz zgodę właściciela. "
            "Skanowanie obcej infrastruktury bez zgody może być nielegalne."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )

    goals = parser.add_argument_group("cele")
    goals.add_argument(
        "targets", nargs="*", metavar="CEL",
        help="IP, nazwa DNS, CIDR (10.0.0.0/24), zakres (10.0.0.1-50)",
    )
    goals.add_argument("-iL", dest="target_file", metavar="PLIK",
                       help="wczytaj cele z pliku (- = standardowe wejście)")
    goals.add_argument("--exclude", metavar="CELE",
                       help="cele do pominięcia, po przecinku")
    goals.add_argument("--excludefile", metavar="PLIK",
                       help="cele do pominięcia z pliku")
    goals.add_argument("-6", dest="ipv6", action="store_true",
                       help="nazwy DNS zamieniaj na adresy IPv6")
    goals.add_argument("--resolve-all", action="store_true",
                       help="skanuj wszystkie adresy nazwy DNS, nie tylko pierwszy")
    dns = goals.add_mutually_exclusive_group()
    dns.add_argument("-n", dest="resolve_dns", action="store_false", default=True,
                     help="bez odwrotnego DNS")
    dns.add_argument("-R", dest="resolve_dead", action="store_true",
                     help="odwrotny DNS także dla martwych adresów")

    disc = parser.add_argument_group("wykrywanie hostów")
    stage = disc.add_mutually_exclusive_group()
    stage.add_argument("-sL", dest="list_only", action="store_true",
                       help="tylko wypisz cele, niczego nie wysyłaj")
    stage.add_argument("-sn", dest="no_port_scan", action="store_true",
                       help="tylko sprawdź, które hosty żyją")
    disc.add_argument("-Pn", dest="skip_ping", action="store_true",
                      help="nie sprawdzaj, skanuj każdy adres")
    disc.add_argument("--traceroute", action="store_true",
                      help="pokaż routery na drodze do każdego żywego hosta")
    disc.add_argument("-PE", dest="ping_probes", action="append_const",
                      const=[PingProbe(PingKind.ECHO)], help="pytaj przez ICMP echo")
    disc.add_argument("-PP", dest="ping_probes", action="append_const",
                      const=[PingProbe(PingKind.TIMESTAMP)], help="pytaj przez ICMP timestamp")
    disc.add_argument("-PS", dest="ping_probes", action="append", metavar="[PORTY]",
                      type=_ping_ports(PingKind.SYN), help="pytaj przez TCP SYN, np. -PS22,443")
    disc.add_argument("-PA", dest="ping_probes", action="append", metavar="[PORTY]",
                      type=_ping_ports(PingKind.ACK), help="pytaj przez TCP ACK, np. -PA80")
    disc.add_argument("-PU", dest="ping_probes", action="append", metavar="[PORTY]",
                      type=_ping_ports(PingKind.UDP, Protocol.UDP, 40125),
                      help="pytaj przez UDP; najlepiej o port zamknięty, np. -PU40125")
    disc.add_argument("--disable-arp-ping", dest="use_arp", action="store_false",
                      help="nie używaj ARP w sieci lokalnej")

    scan = parser.add_argument_group("typ skanu (-sT i -sU wszędzie, reszta na Linuksie z "
                                     "CAP_NET_RAW, na Windowsie z Npcapem)")
    group = scan.add_mutually_exclusive_group()
    scan.add_argument(ScanType.UDP.option, dest="udp_scan", action="store_true",
                      help="UDP, bez uprawnień; można łączyć z jednym ze skanów TCP")
    for scan_type, text in (
        (ScanType.SYN, "TCP SYN, domyślny z uprawnieniami"),
        (ScanType.CONNECT, "TCP connect, domyślny bez uprawnień"),
        (ScanType.ACK, "TCP ACK: które porty przepuszcza firewall"),
        (ScanType.WINDOW, "jak -sA, ale czyta też okno TCP"),
        (ScanType.FIN, "TCP FIN"),
        (ScanType.NULL, "TCP bez flag"),
        (ScanType.XMAS, "TCP FIN+PSH+URG"),
        (ScanType.MAIMON, "TCP FIN+ACK"),
    ):
        group.add_argument(scan_type.option, dest="scan_type", action="store_const",
                           const=scan_type, help=text)
    scan.add_argument("--scanflags", type=parse_tcp_flags, metavar="FLAGI",
                      help="własne flagi TCP, np. SYNFIN; znaczenie odpowiedzi wg typu skanu")

    ports = parser.add_argument_group("porty")
    ports.add_argument("-p", "--ports", dest="port_spec", metavar="SPEC",
                       help="np. 80 | 1-1024 | 22,80 | - (wszystkie) | http,ssh | T:80,U:53")
    ports.add_argument("-F", dest="fast", action="store_true",
                       help=f"tylko {FAST_TOP_PORTS} najczęstszych portów")
    ports.add_argument("--top-ports", type=int, metavar="N",
                       help=f"N najczęstszych portów (domyślnie {DEFAULT_TOP_PORTS})")
    ports.add_argument("--exclude-ports", metavar="SPEC", help="porty do pominięcia")
    ports.add_argument("-r", dest="randomize", action="store_false", default=True,
                       help="skanuj porty po kolei, bez losowania")
    ports.add_argument("--services", metavar="PLIK",
                       help="ścieżka do nmap-services (domyślnie szukane w systemie)")

    versions = parser.add_argument_group("usługi i ich wersje")
    versions.add_argument("-sV", dest="version_scan", action="store_true",
                          help="zapytaj otwarte porty, co na nich działa")
    versions.add_argument("--version-intensity", metavar="0-9", default=DEFAULT_INTENSITY,
                          type=_bounded_int("--version-intensity", 0, 9),
                          help=f"ile różnych pytań zadawać (domyślnie {DEFAULT_INTENSITY})")
    versions.add_argument("--version-light", dest="version_intensity", action="store_const",
                          const=2, help="tylko najczęściej skuteczne (--version-intensity 2)")
    versions.add_argument("--version-all", dest="version_intensity", action="store_const",
                          const=9, help="wszystkie (--version-intensity 9)")
    versions.add_argument("--version-trace", action="store_true",
                          help="pokazuj każde pytanie i to, co z niego wynikło")
    versions.add_argument("--allports", action="store_true",
                          help="pytaj też porty drukarek (wydrukują pytania)")
    versions.add_argument("--versiondb-add", metavar="PLIK", action="append", default=[],
                          help="dołóż do bazy własne pytania i wzorce odpowiedzi")
    versions.add_argument("--versiondb", metavar="PLIK",
                          help="użyj tego pliku zamiast domyślnej bazy")

    system = parser.add_argument_group("system operacyjny (uprawnienia jak do -sS)")
    system.add_argument("-O", dest="os_scan", action="store_true",
                        help="rozpoznaj system po tym, jak odpowiada na nietypowe pakiety")
    system.add_argument("--osscan-limit", action="store_true",
                        help="tylko hosty z otwartym i zamkniętym portem TCP")
    system.add_argument("--osscan-guess", "--fuzzy", dest="osscan_guess", action="store_true",
                        help="gdy nic nie pasuje idealnie, zawsze pokaż najbardziej podobne")
    system.add_argument("--max-os-tries", metavar="N", default=5,
                        type=_bounded_int("--max-os-tries", 1, 50),
                        help="najwyżej tyle prób na host (domyślnie 5, w złych warunkach 2)")
    system.add_argument("--osdb-add", metavar="PLIK", action="append", default=[],
                        help="dołóż do bazy własne odciski systemów")
    system.add_argument("--osdb", metavar="PLIK",
                        help="użyj tego pliku zamiast domyślnej bazy")

    scripts = parser.add_argument_group("skrypty")
    scripts.add_argument("-sC", dest="default_scripts", action="store_true",
                         help="uruchom skrypty domyślne (--script=default)")
    scripts.add_argument("--script", dest="scripts", metavar="WYBÓR", action="append", default=[],
                         help="nazwy, http-*, kategorie, wyrażenia (default and not http-*), "
                              "pliki i katalogi, po przecinku")
    scripts.add_argument("--script-args", metavar="N=W,...", action="append", default=[],
                         help="argumenty skryptów, np. http-title.path=/panel")
    scripts.add_argument("--script-args-file", metavar="PLIK",
                         help="argumenty skryptów z pliku")
    scripts.add_argument("--script-timeout", type=parse_time, metavar="CZAS",
                         help="przerwij skrypt, który trwa dłużej (domyślnie 2m, 0 = nigdy)")
    scripts.add_argument("--script-trace", action="store_true",
                         help="pokazuj wszystko, co skrypty wysyłają i odbierają")
    scripts.add_argument("--script-help", metavar="WYBÓR",
                         help="opisz wybrane skrypty (all = wszystkie) i zakończ")
    scripts.add_argument("-A", dest="aggressive", action="store_true",
                         help="to samo co -O -sV -sC --traceroute")

    timing = parser.add_argument_group("tempo (czas: 500ms, 30s, 5m, 2h)")
    timing.add_argument("-T", dest="timing_level", type=_timing_level, metavar="0-5", default=3,
                        help="szablon: 0 paranoid ... 3 normal ... 5 insane")
    timing.add_argument("--min-rate", type=_rate, default=0.0, metavar="N",
                        help="wysyłaj co najmniej N sond na sekundę")
    timing.add_argument("--max-rate", type=_rate, default=0.0, metavar="N",
                        help="wysyłaj najwyżej N sond na sekundę")
    timing.add_argument("--max-retries", type=_bounded_int("--max-retries", 0), metavar="N",
                        help="najwyżej tyle ponowień na port")
    timing.add_argument("--host-timeout", type=parse_time, metavar="CZAS",
                        help="porzuć host po tym czasie")
    timing.add_argument("--scan-delay", type=parse_time, metavar="CZAS",
                        help="przerwa między sondami do jednego hosta")
    timing.add_argument("--defeat-icmp-ratelimit", action="store_true",
                        help="-sU: nie czekaj na cele, które odpowiadają raz na sekundę; porty "
                             "bez odpowiedzi będą closed|filtered")
    timing.add_argument("--max-scan-delay", type=parse_time, metavar="CZAS",
                        help="do ilu wolno samoczynnie wydłużyć tę przerwę")
    for name, text in (("initial", "początkowy timeout sondy"),
                       ("min", "najkrótszy timeout sondy"),
                       ("max", "najdłuższy timeout sondy")):
        timing.add_argument(f"--{name}-rtt-timeout", type=_positive_time, metavar="CZAS",
                            help=text)
    for name, text in (("min", "co najmniej tyle"), ("max", "najwyżej tyle")):
        timing.add_argument(f"--{name}-parallelism", default=0, metavar="N",
                            type=_bounded_int(f"--{name}-parallelism", 0),
                            help=f"{text} sond w locie (0 = dynamicznie)")
    timing.add_argument("--min-hostgroup", type=_bounded_int("--min-hostgroup", 1),
                        default=1, metavar="N", help="skanuj równolegle co najmniej N hostów")
    timing.add_argument("--max-hostgroup", type=_bounded_int("--max-hostgroup", 1),
                        default=100_000, metavar="N", help="skanuj równolegle najwyżej N hostów")
    timing.add_argument("--seed", type=int, metavar="N",
                        help="ziarno losowania kolejności portów (powtarzalne testy)")

    packets = parser.add_argument_group("pakiety")
    packets.add_argument("-g", "--source-port", metavar="PORT",
                         type=_bounded_int("-g/--source-port", 0, 65535),
                         help="port źródłowy (0 = losowy)")
    packets.add_argument("-S", "--source-ip", type=_ip_literal, metavar="IP",
                         help="adres źródłowy")
    packets.add_argument("--ttl", type=_bounded_int("--ttl", 1, 255), metavar="N",
                         help="TTL wysyłanych pakietów")
    packets.add_argument("--unprivileged", action="store_true",
                         help="nie używaj surowych pakietów, nawet jeśli można")

    out = parser.add_argument_group("wyjście (PLIK równy - to ekran)")
    out.add_argument("--open", dest="only_open", action="store_true",
                     help="pokaż tylko porty otwarte i być może otwarte")
    out.add_argument("--reason", dest="show_reason", action="store_true",
                     help="pokaż, skąd wiadomo, jaki jest stan")
    out.add_argument("--packet-trace", action="store_true",
                     help="pokazuj każdy wysłany i odebrany pakiet")
    out.add_argument("--stats-every", type=_positive_time, metavar="CZAS",
                     help="pokazuj postęp co tyle czasu (na żądanie: Enter)")
    out.add_argument("--noninteractive", action="store_true",
                     help="nie reaguj na klawiaturę")
    out.add_argument("-v", dest="verbose", action="count", default=0,
                     help="więcej szczegółów (-vv, -v3: jeszcze więcej)")
    out.add_argument("-d", dest="debug", action="count", default=0,
                     help="nie zwijaj portów")
    out.add_argument("-oN", dest="out_normal", metavar="PLIK", help="zapisz to, co na ekranie")
    out.add_argument("-oG", dest="out_grepable", metavar="PLIK", help="format dla grep i awk")
    out.add_argument("-oX", dest="out_xml", metavar="PLIK", help="XML nmapa")
    out.add_argument("-oJ", dest="out_json", metavar="PLIK", help="JSON")
    out.add_argument("-oA", dest="out_all", metavar="NAZWA",
                     help="zapisz NAZWA.nmap, NAZWA.gnmap i NAZWA.xml")
    out.add_argument("--append-output", action="store_true",
                     help="dopisuj do plików zamiast je nadpisywać")
    out.add_argument("-V", "--version", action="version", version=f"pynmap-basic {VERSION}")

    return parser


class UsageError(Exception):
    """Błędne użycie: komunikat bez śladu stosu i kod wyjścia 2."""


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = build_parser()
    args, unknown = parser.parse_known_args(list(normalize_argv(argv)))
    for arg in unknown:
        name = arg.partition("=")[0]
        for option, meaning in _UNSUPPORTED.items():
            if name == option or (len(option) < 4 and name.startswith(option)):
                raise UsageError(f"{option} ({meaning}) nie jest obsługiwane")
        parser.error(f"nieznany argument: {arg}")
    return args


# ---------------------------------------------------------------------------
# Od argumentów do planu skanu
# ---------------------------------------------------------------------------


def scan_types(args: argparse.Namespace) -> list[ScanType]:
    """
    Zamówione skany w kolejności wykonania, jak w nmapie: surowe TCP, UDP, -sT.

    Bez podanego typu: -sS, jeśli tylko się da, a inaczej -sT (patrz też
    connect_fallback w ScanOptions).
    """
    tcp = args.scan_type
    if tcp is None and not args.udp_scan:
        tcp = ScanType.SYN if raw_scan_available() else ScanType.CONNECT
    chosen = [tcp] if tcp else []
    if args.udp_scan:
        chosen.insert(0 if tcp is ScanType.CONNECT else len(chosen), ScanType.UDP)
    return chosen


def resolve_ports(
    args: argparse.Namespace, services: ServiceDB, protocols: list[Protocol]
) -> dict[Protocol, list[int]]:
    """
    Decyduje, które porty skanować: -p, -F, --top-ports albo domyślne.

    "Nie podano" odróżniamy od wartości pustej przez `is not None`. Inaczej
    `-p ""` (literówka albo nierozwinięta zmienna środowiskowa) dawałoby skan
    domyślny, o który nikt nie prosił, z kodem wyjścia 0.
    """
    chosen = [
        name for name, given in (("-p", args.port_spec is not None), ("-F", args.fast),
                                 ("--top-ports", args.top_ports is not None)) if given
    ]
    if len(chosen) > 1:
        raise UsageError(f"{' i '.join(chosen)} wykluczają się")

    if args.port_spec is not None:
        ports = parse_port_spec(args.port_spec, services.ports_for_name, protocols)
    else:
        count = FAST_TOP_PORTS if args.fast else DEFAULT_TOP_PORTS
        if args.top_ports is not None:
            if args.top_ports <= 0:
                raise PortSpecError("--top-ports wymaga liczby > 0")
            count = args.top_ports
        ports = {protocol: services.top_ports(count, protocol) for protocol in protocols}
        if not any(ports.values()):
            names = " ani ".join(protocol.value.upper() for protocol in protocols)
            raise PortSpecError(f"baza usług {services.source} nie ma portów {names}; podaj -p")

    if args.exclude_ports is not None:
        excluded = parse_port_spec(args.exclude_ports, services.ports_for_name, protocols)
        ports = {
            protocol: sorted(set(found).difference(excluded[protocol]))
            for protocol, found in ports.items()
        }
        if not any(ports.values()):
            raise PortSpecError("po --exclude-ports nie został żaden port do skanowania")
    return ports


def build_timing(args: argparse.Namespace) -> TimingTemplate:
    """
    Szablon -T z nałożonymi opcjami szczegółowymi.

    Sprzeczne wartości dopasowujemy jak nmap: późniejsza z kolejności initial,
    min, max przesuwa pozostałe, żeby zawsze było min <= initial <= max.
    """
    template = TIMING_TEMPLATES[args.timing_level]
    low, high = template.min_rtt_timeout_ms, template.max_rtt_timeout_ms
    initial = template.initial_rtt_timeout_ms
    if args.initial_rtt_timeout is not None:
        initial = round(args.initial_rtt_timeout * 1000)
        low, high = min(low, initial), max(high, initial)
    if args.min_rtt_timeout is not None:
        low = round(args.min_rtt_timeout * 1000)
        initial, high = max(initial, low), max(high, low)
    if args.max_rtt_timeout is not None:
        high = round(args.max_rtt_timeout * 1000)
        initial, low = min(initial, high), min(low, high)
    template = replace(template, min_rtt_timeout_ms=low, max_rtt_timeout_ms=high,
                       initial_rtt_timeout_ms=initial)
    if args.max_scan_delay is not None:
        limit = round(args.max_scan_delay * 1000)
        template = replace(template, max_scan_delay_ms=limit, max_udp_scan_delay_ms=limit)
    return template


class _SlowTargetNotice:
    """
    Wyjaśnia, raz na przebieg, czemu skan UDP trwa kwadrans.

    Na stderr, żeby nie trafiło do raportu.
    """

    WORTH_MENTIONING_S = 30

    def __init__(self) -> None:
        self.shown = False

    def __call__(self, ip: str, ports_left: int, seconds_left: float) -> None:
        if self.shown or seconds_left < self.WORTH_MENTIONING_S:
            return
        self.shown = True
        left = f"{seconds_left:.0f} s" if seconds_left < 90 else f"{seconds_left / 60:.0f} min"
        print(
            f"pynmap: {ip} odpowiada za zamknięte porty UDP tylko raz na sekundę (limit ICMP). "
            f"Zostało portów: {ports_left}, czyli ok. {left}. "
            "Szybciej: mniej portów, np. -F, albo --defeat-icmp-ratelimit.",
            file=sys.stderr, flush=True,
        )


def build_options(args: argparse.Namespace) -> ScanOptions:
    """Opcje wspólne dla wszystkich skanów, bez typu i portów."""
    if 0 < args.max_parallelism < args.min_parallelism:
        raise UsageError(
            f"--min-parallelism ({args.min_parallelism}) nie może być większe "
            f"niż --max-parallelism ({args.max_parallelism})"
        )
    if 0 < args.max_rate < args.min_rate:
        raise UsageError(
            f"--min-rate ({args.min_rate:g}) nie może być większe "
            f"niż --max-rate ({args.max_rate:g})"
        )
    return ScanOptions(
        timing=build_timing(args),
        max_retries=args.max_retries,
        host_timeout_s=args.host_timeout or 0.0,
        scan_delay_s=args.scan_delay,
        randomize_ports=args.randomize,
        source_port=args.source_port,
        source_ip=args.source_ip,
        ttl=args.ttl,
        min_parallelism=args.min_parallelism,
        max_parallelism=args.max_parallelism,
        min_rate=args.min_rate,
        max_rate=args.max_rate,
        tcp_flags=args.scanflags,
        defeat_icmp_ratelimit=args.defeat_icmp_ratelimit,
        on_slow=_SlowTargetNotice(),
        seed=args.seed,
    )


def build_scans(
    args: argparse.Namespace, opts: ScanOptions, services: ServiceDB
) -> tuple[ScanOptions, ...]:
    """Po jednym ScanOptions na każdy zamówiony skan portów."""
    types = scan_types(args)
    if args.scanflags is not None and not any(t.is_raw for t in types):
        raise UsageError("--scanflags wymaga skanu surowymi pakietami, np. -sS")
    ports = resolve_ports(args, services, [t.protocol for t in types])
    scans = []
    for scan_type in types:
        if ports[scan_type.protocol]:
            scans.append(replace(
                opts, scan_type=scan_type, ports=ports[scan_type.protocol],
                connect_fallback=scan_type.is_raw and not args.scan_type and args.scanflags is None,
            ))
        else:
            print(f"pynmap: pomijam {scan_type.option}, bo nie podano portów "
                  f"{scan_type.protocol.value.upper()}", file=sys.stderr)
    return tuple(scans)


def build_version_options(args: argparse.Namespace) -> VersionOptions | None:
    if not (args.version_scan or args.aggressive):
        return None
    # Import dopiero tutaj, żeby zwykły skan nie czekał na asyncio i bazę wzorców
    from .service_probes import ProbeFileError, load_probes
    from .service_scan import VersionOptions

    try:
        probes = load_probes(args.versiondb, args.versiondb_add)
    except ProbeFileError as exc:
        raise UsageError(str(exc)) from exc
    return VersionOptions(
        probes=probes,
        intensity=args.version_intensity,
        all_ports=args.allports,
        trace=(lambda text: print(text, file=sys.stderr))
        if args.version_trace or args.packet_trace else None,
    )


def build_os_options(args: argparse.Namespace) -> OsOptions | None:
    if not (args.os_scan or args.aggressive):
        return None
    problem = raw_problem()
    if problem and args.os_scan:
        raise RawSocketError(f"-O nie zadziała, bo {problem}")
    if problem:
        print(f"pynmap: pomijam -O: {problem}", file=sys.stderr)
        return None
    from .os_db import OsDatabaseError, load_os_database
    from .os_scan import OsOptions

    try:
        database = load_os_database(args.osdb, args.osdb_add)
    except OsDatabaseError as exc:
        raise UsageError(str(exc)) from exc
    return OsOptions(database, args.max_os_tries, args.osscan_guess, args.osscan_limit)


def build_trace_options(
    args: argparse.Namespace, scans: tuple[ScanOptions, ...]
) -> TraceOptions | None:
    if not (args.traceroute or args.aggressive):
        return None
    from .route_probes import tracing_problem
    from .traceroute import TraceOptions

    problem = tracing_problem()
    if problem and args.traceroute:
        raise UsageError(f"--traceroute: {problem}")
    if problem:
        print(f"pynmap: pomijam --traceroute: {problem}", file=sys.stderr)
        return None
    return TraceOptions(scans=scans, resolve=args.resolve_dns)


def script_rules(args: argparse.Namespace) -> str:
    """Wszystko, co wybrano, w postaci jednej wartości --script."""
    default = ["default"] if args.default_scripts or args.aggressive else []
    return ",".join(default + args.scripts)


def build_script_options(args: argparse.Namespace, services: ServiceDB) -> ScriptOptions | None:
    rules = script_rules(args)
    if not rules:
        return None
    from .script_engine import ScriptError, ScriptOptions, choose, parse_arguments

    given = list(args.script_args)
    if args.script_args_file:
        try:
            given.insert(0, Path(args.script_args_file).read_text(encoding="utf-8").strip())
        except (OSError, UnicodeDecodeError) as exc:
            raise UsageError(f"--script-args-file {args.script_args_file}: {exc}") from exc
    try:
        options = ScriptOptions(
            scripts=choose(rules),
            service_name=services.lookup,
            arguments=parse_arguments(",".join(given)),
            verbose=args.verbose + args.debug,       # w nmapie -d zawiera w sobie -v
            debug=args.debug > 0,
            trace=(lambda text: print(text, file=sys.stderr))
            if args.script_trace or args.packet_trace else None,
        )
    except ScriptError as exc:
        raise UsageError(str(exc)) from exc
    if args.script_timeout is not None:
        options.timeout_s = args.script_timeout
    return options


def describe_scripts(rules: str) -> str:
    """--script-help: nazwa, kategorie i opis każdego wybranego skryptu."""
    from .script_engine import ScriptError, choose

    try:
        chosen = choose(rules)
    except ScriptError as exc:
        raise UsageError(str(exc)) from exc
    return "\n".join(
        f"{script.id}\nKategorie: {' '.join(sorted(script.categories))}\n"
        f"{textwrap.indent(script.description, '  ')}\n" for script in chosen
    )


def build_plan(
    args: argparse.Namespace, scans: tuple[ScanOptions, ...] = (),
    services: ServiceDB | None = None,
) -> Plan:
    return Plan(
        list_only=args.list_only,
        scans=scans,
        version=build_version_options(args),
        os=build_os_options(args),
        traceroute=build_trace_options(args, scans),
        scripts=build_script_options(args, services or ServiceDB(prefer_system=False)),
        ping=not (args.skip_ping or args.list_only),
        ping_probes=tuple(chain.from_iterable(args.ping_probes or ())),
        use_arp=args.use_arp,
        resolve=args.resolve_dns,
        resolve_dead=args.resolve_dead,
        min_hostgroup=args.min_hostgroup,
        max_hostgroup=max(args.max_hostgroup, args.min_hostgroup),
    )


def build_progress(args: argparse.Namespace) -> Progress:
    """Postęp na żądanie. Przy `-iL -` klawiatura jest zajęta, bo podaje cele."""
    listening = not args.noninteractive and args.target_file != "-"
    return Progress(every_s=args.stats_every or 0.0, verbose=args.verbose > 0,
                    key_pressed=keyboard() if listening else None)


def check_no_port_options(args: argparse.Namespace) -> None:
    """-sn i -sL nie skanują portów, więc opcje portów to sprzeczne polecenie."""
    stage = "-sn" if args.no_port_scan else "-sL"
    for option, given in ((args.scan_type and args.scan_type.option, args.scan_type),
                          (ScanType.UDP.option, args.udp_scan), ("-sV", args.version_scan),
                          ("-O", args.os_scan),
                          ("-A", args.aggressive), ("--script", script_rules(args)),
                          ("-p", args.port_spec is not None), ("-F", args.fast),
                          ("--top-ports", args.top_ports is not None)):
        if given:
            raise UsageError(f"{option} nie ma sensu z {stage}, bo nie będzie skanu portów")
    if args.traceroute and args.list_only:
        raise UsageError("--traceroute nie ma sensu z -sL, bo -sL niczego nie wysyła")


def collect_targets(args: argparse.Namespace):
    """Cele z wiersza poleceń i z -iL, bez --exclude i --excludefile."""
    specs, excluded = list(args.targets), (args.exclude or "").split(",")
    for path, into in ((args.target_file, specs), (args.excludefile, excluded)):
        if path is not None:
            try:
                into.extend(read_target_file(path, sys.stdin))
            except (OSError, UnicodeDecodeError) as exc:
                raise UsageError(f"nie udało się odczytać {path}: {exc}") from exc
    if not specs:
        raise UsageError("nie podano żadnego celu")

    targets = iter_targets(
        specs, excluded, family=socket.AF_INET6 if args.ipv6 else None,
        all_addresses=args.resolve_all,
    )
    first = next(targets, None)
    if first is None:
        raise UsageError("po zastosowaniu --exclude nie został żaden cel")
    return chain([first], targets)


# ---------------------------------------------------------------------------
# Wyjście
# ---------------------------------------------------------------------------


class Outputs:
    """
    Ekran i pliki wynikowe.

    Pliki otwieramy PRZED skanem: literówka w ścieżce ma wyjść od razu, a nie
    po godzinie, razem z utratą wyników.
    """

    def __init__(self, args: argparse.Namespace, services: ServiceDB):
        settings = {
            "services": services, "only_open": args.only_open,
            "show_reason": args.show_reason, "versions": args.version_scan or args.aggressive,
            "verbose": args.verbose, "debug": args.debug,
        }
        wanted = [
            ("-oN", args.out_normal, NormalFormat), ("-oG", args.out_grepable, GrepableFormat),
            ("-oX", args.out_xml, XmlFormat), ("-oJ", args.out_json, JsonFormat),
        ]
        if args.out_all is not None:
            if not args.out_all.strip():
                raise UsageError("-oA wymaga niepustej nazwy")
            wanted += [("-oA", f"{args.out_all}.nmap", NormalFormat),
                       ("-oA", f"{args.out_all}.gnmap", GrepableFormat),
                       ("-oA", f"{args.out_all}.xml", XmlFormat)]

        on_screen = [flag for flag, path, _format in wanted if path == "-"]
        if len(on_screen) > 1:
            raise UsageError(f"na ekran może iść tylko jeden format, a są: {', '.join(on_screen)}")
        self.failed = False
        self.interactive = not on_screen
        self._sinks = [(NormalFormat(**settings), sys.stdout, None)] if self.interactive else []
        for flag, path, make_format in wanted:
            if path is None:
                continue
            if not path.strip():
                raise UsageError(f"{flag} wymaga niepustej ścieżki")
            if path == "-":
                stream = sys.stdout
            else:
                try:
                    stream = open(path, "a" if args.append_output else "w",  # noqa: SIM115
                                  encoding="utf-8")
                except OSError as exc:
                    raise UsageError(f"nie udało się zapisać {path}: {exc.strerror}") from exc
            self._sinks.append((make_format(**settings), stream, path))

    def emit(self, step: str, subject) -> None:
        """Woła begin/host/end na każdym formacie i od razu zapisuje wynik."""
        for sink in list(self._sinks):
            fmt, stream, path = sink
            text = getattr(fmt, step)(subject)
            if not text:
                continue
            try:
                stream.write(text)
                stream.flush()
            except BrokenPipeError:
                raise                        # np. `pynmap ... | head`
            except OSError as exc:
                # pełny dysk nie może zabrać wyników z pozostałych miejsc
                print(f"pynmap: zapis do {path} przerwany: {exc.strerror}", file=sys.stderr)
                self._sinks.remove(sink)
                self.failed = True

    def close(self) -> None:
        for _format, stream, _path in self._sinks:
            if stream is not sys.stdout:
                stream.close()


def _never_fail_on_encoding() -> None:
    """
    Znak, którego strumień nie umie zapisać, ma stać się "?", a nie wyjątkiem.

    Na Windowsie `pynmap ... > plik.txt` koduje wyjście stroną kodową systemu.
    Jedna polska litera w cp1252 wywracała program po zakończonym skanie,
    czyli gubiła gotowy raport.
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    _never_fail_on_encoding()
    argv = sys.argv[1:] if argv is None else argv
    try:
        return _main(argv)
    except (UsageError, PortSpecError, TargetSpecError, ServiceDBError) as exc:
        print(f"pynmap: {exc}", file=sys.stderr)
        return 2
    except RawSocketError as exc:
        print(f"pynmap: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\npynmap: przerwano przez użytkownika", file=sys.stderr)
        return 130
    except BrokenPipeError:
        # Czytelnik zamknął potok. Podmiana stdout, żeby Python nie zgłosił
        # tego samego błędu drugi raz przy wychodzeniu.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


def _main(argv: list[str]) -> int:
    if not argv:
        build_parser().print_help()
        return 0
    args = parse_args(argv)
    wire.unprivileged = args.unprivileged
    if args.script_help:
        print(describe_scripts(args.script_help))
        return 0
    services = ServiceDB(services_path=args.services)
    opts = build_options(args)
    if args.no_port_scan or args.list_only:
        check_no_port_options(args)
        scans = ()
    else:
        scans = build_scans(args, opts, services)
    for scan in scans:
        if scan.scan_type.is_raw:
            check_raw_access(scan.scan_type)     # przed wykrywaniem hostów, nie po nim
    plan = build_plan(args, scans, services)
    plan.progress = build_progress(args)
    trace = PacketTrace() if args.packet_trace else None
    for scan in (opts, *scans):
        scan.on_progress = plan.progress.tick
        scan.trace = trace
    targets = collect_targets(args)

    outputs = Outputs(args, services)
    if args.verbose and outputs.interactive:
        for scan in scans:
            scan.on_open = lambda ip, port, protocol: print(
                f"Discovered open port {port}/{protocol.value} on {ip}", flush=True
            )

    report = ScanReport(
        scans=[(scan.scan_type, scan.ports) for scan in scans],
        started_at=time.time(),
        command_line="pynmap " + " ".join(map(shlex.quote, argv)),
        services_source=services.source,
        pinged=plan.ping,
    )
    started = time.monotonic()
    try:
        outputs.emit("begin", report)
        try:
            for host in run(targets, opts, plan):
                report.count(host)
                outputs.emit("host", host)
        except KeyboardInterrupt:
            report.interrupted = True
        report.elapsed_s = time.monotonic() - started
        outputs.emit("end", report)
    finally:
        outputs.close()

    if report.interrupted:
        raise KeyboardInterrupt
    return 1 if outputs.failed else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
