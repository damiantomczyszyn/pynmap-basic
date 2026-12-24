"""
Przebieg całego skanu — odpowiednik pętli z nmap_main().

    cele ─> bloki ─> wykrywanie hostów ─> odwrotny DNS ─> skan portów ─> raporty

Raporty wychodzą po jednym hoście, gdy tylko są gotowe, więc wyniki dużej
sieci pojawiają się na bieżąco, a w pamięci nie rośnie lista martwych adresów.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import islice

from .constants import Reason, ScanType
from .discovery import PingProbe, discover
from .engine import HostReport, ScanInterrupted, ScanOptions
from .scan_connect import connect_scan
from .scan_raw import raw_scan
from .targets import Target, reverse_lookup

# Tyle adresów naraz pytamy, czy żyją (nmap.h: PING_GROUP_SZ)
PING_BLOCK = 4096

# Najwięcej wyników portów trzymanych w pamięci (ok. 170 bajtów każdy).
# Przy -p- jeden host to 11 MB, a grupa 64 hostów byłaby już 700 MB.
MAX_PORTS_IN_GROUP = 1_000_000


@dataclass
class Plan:
    """Które etapy wykonać. Szczegóły samego skanu są w ScanOptions."""

    list_only: bool = False                    # -sL
    port_scan: bool = True                     # False = -sn
    ping: bool = True                          # False = -Pn
    ping_probes: tuple[PingProbe, ...] = ()    # puste = zestaw domyślny
    use_arp: bool = True
    resolve: bool = True                       # False = -n
    resolve_dead: bool = False                 # -R
    min_hostgroup: int = 1
    max_hostgroup: int = 100_000


def host_group_size(plan: Plan, opts: ScanOptions, first: bool) -> int:
    """
    Ile hostów skanować równolegle — odpowiednik determineScanGroupSize().

    Większa grupa jest szybsza, ale jej wyniki pojawiają się dopiero, gdy
    skończy najwolniejszy host. Przy dużej liczbie portów pierwsza grupa jest
    mała, żeby szybko było co oglądać.
    """
    ports = max(len(opts.ports), 1)
    size = min(max(1024 // ports, 64), MAX_PORTS_IN_GROUP // ports)
    if first and ports > 1000 and opts.timing.level <= 4:
        size = 8 if opts.timing.level == 4 else 4
    return max(plan.min_hostgroup, min(size, plan.max_hostgroup))


def run(targets: Iterable[Target], opts: ScanOptions, plan: Plan) -> Iterator[HostReport]:
    """Wykonuje plan i zwraca raporty kolejnych hostów."""
    targets = iter(targets)
    first_group = True

    while block := list(islice(targets, PING_BLOCK)):
        if plan.list_only:
            if plan.resolve:
                reverse_lookup(block)
            for target in block:
                target.up_reason = Reason.USERSET
                yield HostReport.without_ports(target, listed=True)
            continue

        # Przed skanem surowymi pakietami ARP działa mimo -Pn, jak w nmapie
        raw_scan_follows = plan.port_scan and opts.scan_type is not ScanType.CONNECT
        use_arp = plan.use_arp and (plan.ping or raw_scan_follows)
        discover(block, opts, plan.ping_probes, use_arp, plan.ping)
        if plan.resolve:
            reverse_lookup(t for t in block if t.up or plan.resolve_dead)

        waiting: list[Target] = []
        for target in block:
            if target.up and plan.port_scan:
                waiting.append(target)
            else:
                yield HostReport.without_ports(target)
            if len(waiting) >= host_group_size(plan, opts, first_group):
                yield from _scan_ports(waiting, opts)
                waiting, first_group = [], False
        if waiting:
            yield from _scan_ports(waiting, opts)
            first_group = False


def _scan_ports(targets: list[Target], opts: ScanOptions) -> Iterator[HostReport]:
    scan = connect_scan if opts.scan_type is ScanType.CONNECT else raw_scan
    try:
        yield from scan(targets, opts)
    except ScanInterrupted as interrupted:
        # Ctrl+C: oddajemy to, co już wiadomo, i dopiero potem kończymy
        yield from interrupted.reports
        raise
