"""
Parsowanie specyfikacji celów — odpowiednik TargetGroup.cc / targets.cc.

Obsługiwane formaty (jak w nmapie):
  192.168.1.1            - pojedynczy host
  scanme.nmap.org        - nazwa DNS
  192.168.1.0/24         - CIDR, ze WSZYSTKIMI adresami (także .0 i .255)
  scanme.nmap.org/24     - sieć wokół adresu, na który wskazuje nazwa
  192.168.1.1-50         - zakres w ostatnim oktecie
  10.0.0-2.1-5           - zakresy w wielu oktetach
  192.168.1.1,5,9        - lista wartości w oktecie
  2001:db8::1            - IPv6 (tylko pojedynczy adres / CIDR)

Cele powstają leniwie, więc `10.0.0.0/8` nie buduje w pamięci listy
szesnastu milionów obiektów, zanim wyjdzie pierwsza sonda.
"""

from __future__ import annotations

import ipaddress
import queue
import re
import socket
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import product
from typing import TYPE_CHECKING, TypeVar

from .constants import Reason
from .timing import TimeoutInfo

if TYPE_CHECKING:
    from .discovery import PingProbe

_Subject = TypeVar("_Subject")


class TargetSpecError(ValueError):
    """Niepoprawna specyfikacja celu."""


@dataclass
class Target:
    """
    Jeden cel skanowania — odpowiednik klasy Target z Target.cc.

    nmapowy Target trzyma też interfejs, porty, trasę i wyniki detekcji systemu;
    tu wystarczą adres, nazwa i to, co ustaliło wykrywanie hostów.
    """

    ip: str
    hostname: str | None = None
    family: int = socket.AF_INET
    reverse_dns: str | None = None
    # Wynik wykrywania hostów (discovery.py). None = jeszcze nie sprawdzano.
    up: bool | None = None
    up_reason: Reason = Reason.NORESPONSE
    up_reason_ttl: int | None = None
    answered: PingProbe | None = None    # pytanie, na które odpowiedział
    rtt: TimeoutInfo | None = field(default=None, repr=False)
    # ile już trwały skany portów tego hosta; --host-timeout liczy je łącznie
    scan_time_s: float = 0.0
    mac: str | None = None
    # dlaczego nie dało się go nawet zapytać (np. brak trasy)
    problem: str | None = None
    # pozostałe adresy tej samej nazwy DNS, których nie skanujemy
    other_addresses: tuple[str, ...] = ()

    @property
    def name(self) -> str | None:
        """Nazwa podana przez użytkownika albo z odwrotnego DNS."""
        return self.hostname or self.reverse_dns

    @property
    def display_name(self) -> str:
        """Jak nmap pokazuje cel w nagłówku raportu."""
        if self.name and self.name != self.ip:
            return f"{self.name} ({self.ip})"
        return self.ip

    @property
    def is_ipv6(self) -> bool:
        return self.family == socket.AF_INET6


def _expand_octet(part: str, octet_index: int) -> list[int]:
    """
    Rozwija jeden oktet specyfikacji: '5', '1-20', '1,5,9', '*', '-'.

    nmap robi to w TargetGroup::parse_expr(); limit 0-255 i walidacja
    kolejności zakresu są takie same.
    """
    if part in ("*", "-", ""):
        return list(range(256))

    values: set[int] = set()
    for chunk in part.split(","):
        chunk = chunk.strip()
        if not chunk:
            raise TargetSpecError(f"Pusty element w oktecie {octet_index + 1}")

        if "-" in chunk:
            lo_s, _, hi_s = chunk.partition("-")
            lo = 0 if lo_s == "" else _parse_octet_value(lo_s, octet_index)
            hi = 255 if hi_s == "" else _parse_octet_value(hi_s, octet_index)
            if lo > hi:
                raise TargetSpecError(
                    f"Zakres odwrócony w oktecie {octet_index + 1}: {chunk}"
                )
            values.update(range(lo, hi + 1))
        else:
            values.add(_parse_octet_value(chunk, octet_index))

    return sorted(values)


def _parse_octet_value(text: str, octet_index: int) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise TargetSpecError(
            f"'{text}' nie jest liczbą (oktet {octet_index + 1})"
        ) from exc
    if not 0 <= value <= 255:
        raise TargetSpecError(f"Oktet {octet_index + 1} poza zakresem 0-255: {value}")
    return value


def _looks_like_octet_spec(spec: str) -> bool:
    """Czy to IPv4 z zakresami/listami, a nie nazwa DNS?"""
    parts = spec.split(".")
    if len(parts) != 4:
        return False
    allowed = set("0123456789-,*")
    return all(part != "" and set(part) <= allowed for part in parts)


# IPv4 zawsze się mieści, a IPv6 /64 to 2^64 adresów: pętla bez końca.
MAX_IPV6_ADDRESSES = 1 << 20


def expand_spec(
    spec: str, family: int | None = None, all_addresses: bool = False
) -> Iterator[Target]:
    """
    Zamienia jedną specyfikację w strumień celów.

    family=AF_INET6 odpowiada opcji -6 i ma znaczenie tylko dla nazw DNS.
    Nazwa z kilkoma adresami daje jeden cel, jak w nmapie; all_addresses
    (--resolve-all) skanuje wszystkie.
    """
    spec = spec.strip()
    if not spec:
        return

    base, slash, prefix = spec.partition("/")
    if slash:
        yield from _expand_network(spec, base, prefix, family)
        return

    if _looks_like_octet_spec(spec):
        for combo in product(*_octets(spec)):
            yield Target(ip=".".join(map(str, combo)))
        return

    try:
        addr = ipaddress.ip_address(spec)
    except ValueError:
        pass
    else:
        yield Target(ip=str(addr), family=_family_of(addr))
        return

    addresses = _resolve(spec, family)
    if all_addresses:
        for ip in addresses:
            yield Target(ip=ip, hostname=spec, family=_family_of(ipaddress.ip_address(ip)))
        return
    first = addresses[0]
    yield Target(
        ip=first, hostname=spec, family=_family_of(ipaddress.ip_address(first)),
        other_addresses=tuple(addresses[1:]),
    )


def _family_of(addr) -> int:
    return socket.AF_INET6 if addr.version == 6 else socket.AF_INET


def _octets(spec: str) -> list[list[int]]:
    return [_expand_octet(part, index) for index, part in enumerate(spec.split("."))]


def _expand_network(
    spec: str, base: str, prefix: str, family: int | None
) -> Iterator[Target]:
    hostname = None
    try:
        ipaddress.ip_address(base)
    except ValueError:
        if _looks_like_octet_spec(base) or not prefix.isdigit():
            raise TargetSpecError(f"Niepoprawny CIDR: {spec}") from None
        hostname, base = base, _resolve(base, family)[0]

    try:
        net = ipaddress.ip_network(f"{base}/{prefix}", strict=False)
    except ValueError as exc:
        raise TargetSpecError(f"Niepoprawny CIDR: {spec} ({exc})") from exc
    if net.version == 6 and net.num_addresses > MAX_IPV6_ADDRESSES:
        raise TargetSpecError(
            f"{spec} to 2^{128 - net.prefixlen} adresów; w IPv6 podaj /108 lub węższą sieć"
        )
    for addr in net:
        ip = str(addr)
        yield Target(ip=ip, family=_family_of(addr), hostname=hostname if ip == base else None)


def _resolve(name: str, family: int | None) -> list[str]:
    """
    Adresy nazwy DNS. Bez -6 wolimy IPv4, a po IPv6 sięgamy, gdy nie ma innych.
    """
    try:
        infos = socket.getaddrinfo(name, None, family or 0, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        reason = getattr(exc, "strerror", None) or exc
        raise TargetSpecError(f"Nie udało się rozwiązać nazwy '{name}': {reason}") from exc
    infos.sort(key=lambda info: info[0] != socket.AF_INET)   # sort jest stabilny
    return list(dict.fromkeys(info[4][0] for info in infos))


def read_target_file(path: str, stdin=None) -> list[str]:
    """
    Specyfikacje z pliku -iL albo --excludefile; "-" oznacza standardowe wejście.

    Oddziela je dowolny biały znak, a `#` zaczyna komentarz do końca wiersza.
    """
    if path == "-" and stdin is not None:
        text = stdin.read()
    else:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    return [spec for line in text.splitlines() for spec in line.partition("#")[0].split()]


def _exclusion(spec: str) -> Callable[[str], bool]:
    """Zamienia jeden wpis --exclude w funkcję: czy ten adres wykluczyć?"""
    base, slash, prefix = spec.partition("/")
    if slash:
        try:
            nets = [
                ipaddress.ip_network(f"{target.ip}/{prefix}", strict=False)
                for target in expand_spec(base, all_addresses=True)
            ]
        except ValueError as exc:
            raise TargetSpecError(f"niepoprawna sieć {spec} ({exc})") from exc
        return lambda ip: any(ipaddress.ip_address(ip) in net for net in nets)
    if _looks_like_octet_spec(spec):
        allowed = [set(octet) for octet in _octets(spec)]
        return lambda ip: ":" not in ip and all(
            int(part) in octet for part, octet in zip(ip.split("."), allowed, strict=True)
        )
    # nazwa: wykluczamy każdy jej adres, bo skan któregokolwiek byłby pomyłką
    ips = {target.ip for target in expand_spec(spec, all_addresses=True)}
    return ips.__contains__


def iter_targets(
    specs: Iterable[str],
    exclude: Iterable[str] = (),
    family: int | None = None,
    all_addresses: bool = False,
) -> Iterator[Target]:
    """
    Cele ze wszystkich specyfikacji, bez powtórzeń i bez wykluczonych.

    Odpowiada nextTarget() z targets.cc, z jedną różnicą: nmap adres podany
    dwa razy skanuje dwa razy.
    """
    specs = list(specs)
    exclusions = []
    for spec in filter(None, map(str.strip, exclude)):
        try:
            exclusions.append(_exclusion(spec))
        except TargetSpecError as exc:
            raise TargetSpecError(f"--exclude: {exc}") from exc

    seen: set[str] = set()
    for spec in specs:
        for target in expand_spec(spec, family, all_addresses):
            if target.ip in seen or any(excluded(target.ip) for excluded in exclusions):
                continue
            if len(specs) > 1:   # jedna specyfikacja sama się nie powtarza
                seen.add(target.ip)
            yield target


def expand_specs(specs: Iterable[str], exclude: Iterable[str] = (), **options) -> list[Target]:
    """iter_targets() jako lista."""
    return list(iter_targets(specs, exclude, **options))


def _safe_name(name: str) -> str:
    """
    Zamienia na "*" wszystko, co nie pasuje do nazwy hosta, jak nmap.

    Nazwę z odwrotnego DNS ustala właściciel skanowanej sieci. Znak nowej
    linii dopisałby nam do raportu -oG zmyślony host, a sekwencje sterujące
    trafiłyby prosto na terminal. Resolver glibc takie znaki koduje, inne nie
    muszą.
    """
    return re.sub(r"[^A-Za-z0-9._~:=+*-]", "*", name)


def ask_in_background(
    subjects: Iterable[_Subject], ask: Callable[[_Subject], None], workers: int
) -> Callable[[float], None]:
    """
    Wywołuje ask() dla każdego elementu w wątkach i od razu wraca.

    Dla pytań, na które system odpowiada po sekundach i których nie da się
    przerwać (DNS, ARP). Zwraca funkcję, która czeka na odpowiedzi najwyżej
    podaną liczbę sekund, a potem nie zadaje już nowych pytań. Wątki są typu
    "daemon", żeby żadne pytanie nie wstrzymało wyjścia z programu.
    """
    pending: queue.SimpleQueue[_Subject] = queue.SimpleQueue()
    for subject in subjects:
        pending.put(subject)
    given_up = threading.Event()

    def work() -> None:
        while not given_up.is_set():
            try:
                subject = pending.get_nowait()
            except queue.Empty:
                return
            ask(subject)

    threads = [
        threading.Thread(target=work, daemon=True) for _ in range(min(workers, pending.qsize()))
    ]
    for thread in threads:
        thread.start()

    def wait(timeout_s: float) -> None:
        deadline = time.monotonic() + timeout_s
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        given_up.set()

    return wait


def reverse_lookup(targets: Iterable[Target], timeout_s: float = 10.0, workers: int = 32) -> None:
    """
    Uzupełnia reverse_dns, pytając o wiele adresów naraz.

    Serwer DNS domowego routera na pytanie o nieznany adres często nie
    odpowiada wcale, a wtedy każde z osobna trwa kilka sekund. Po timeout_s
    idziemy dalej z tym, co jest: nazwa to ozdoba, nie wynik skanu.
    """
    def ask(target: Target) -> None:
        try:
            name = socket.getnameinfo((target.ip, 0), socket.NI_NAMEREQD)[0]
        except OSError:
            return
        target.reverse_dns = _safe_name(name)

    ask_in_background((t for t in targets if not t.hostname), ask, workers)(timeout_s)
