"""
Przebieg całego skanu — odpowiednik pętli z nmap_main().

    cele ─> bloki ─> wykrywanie hostów ─> odwrotny DNS ─> skan portów
         ─> usługi ─> system ─> trasa ─> skrypty ─> raporty

Raporty wychodzą po jednym hoście, gdy tylko są gotowe, więc wyniki dużej
sieci pojawiają się na bieżąco, a w pamięci nie rośnie lista martwych adresów.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from itertools import islice
from typing import TYPE_CHECKING

from .constants import Reason, ScanType
from .discovery import PingProbe, ask_system_arp, discover
from .engine import HostReport, ScanInterrupted, ScanOptions
from .progress import (
    OS_STAGE,
    PING_STAGE,
    SCAN_STAGES,
    SCRIPT_STAGE,
    SERVICE_STAGE,
    TRACE_STAGE,
    Progress,
)
from .scan_connect import connect_scan
from .scan_raw import raw_scan
from .scan_udp import udp_scan
from .targets import Target, reverse_lookup
from .wire import path_problem

if TYPE_CHECKING:
    from .os_scan import OsOptions
    from .script_engine import ScriptOptions
    from .service_scan import VersionOptions
    from .traceroute import TraceOptions

# Tyle adresów naraz pytamy, czy żyją (nmap.h: PING_GROUP_SZ)
PING_BLOCK = 4096

# Najwięcej wyników portów trzymanych w pamięci (ok. 170 bajtów każdy).
# Przy -p- jeden host to 11 MB, a grupa 64 hostów byłaby już 700 MB.
MAX_PORTS_IN_GROUP = 1_000_000


@dataclass
class Plan:
    """Które etapy wykonać. Szczegóły każdego skanu są w jego ScanOptions."""

    list_only: bool = False                    # -sL
    scans: tuple[ScanOptions, ...] = ()        # kolejne skany portów; puste = -sn
    version: VersionOptions | None = None      # -sV
    os: OsOptions | None = None                # -O
    traceroute: TraceOptions | None = None     # --traceroute
    scripts: ScriptOptions | None = None       # -sC, --script
    ping: bool = True                          # False = -Pn
    ping_probes: tuple[PingProbe, ...] = ()    # puste = zestaw domyślny
    use_arp: bool = True
    resolve: bool = True                       # False = -n
    resolve_dead: bool = False                 # -R
    min_hostgroup: int = 1
    max_hostgroup: int = 100_000
    progress: Progress = field(default_factory=Progress)


def host_group_size(plan: Plan, opts: ScanOptions, first: bool) -> int:
    """
    Ile hostów skanować równolegle — odpowiednik determineScanGroupSize().

    Większa grupa jest szybsza, ale jej wyniki pojawiają się dopiero, gdy
    skończy najwolniejszy host. Przy dużej liczbie portów pierwsza grupa jest
    mała, żeby szybko było co oglądać. Skan UDP to głównie czekanie na każdy
    host z osobna, więc tam grupa jest od razu duża.
    """
    ports = max(sum(len(scan.ports) for scan in plan.scans), 1)
    if not plan.scans:
        size = 16                              # samo --traceroute
    elif any(scan.scan_type is ScanType.UDP for scan in plan.scans):
        size = 128
    elif first and ports > 1000 and opts.timing.level <= 4:
        size = 8 if opts.timing.level == 4 else 4
    else:
        size = max(1024 // ports, 64)
    size = max(min(size, MAX_PORTS_IN_GROUP // ports), 1)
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

        # Gdy coś poza -sT będzie wysyłać własne pakiety, ARP działa mimo -Pn, jak w nmapie
        arp_despite_pn = plan.os or plan.traceroute or any(
            scan.scan_type is not ScanType.CONNECT for scan in plan.scans)
        use_arp = plan.use_arp and bool(plan.ping or arp_despite_pn)
        plan.progress.begin(PING_STAGE, len(block))
        discover(block, opts, plan.ping_probes, use_arp, plan.ping)
        if plan.scans and not plan.ping:
            # Dla sąsiada, którego adresu MAC jeszcze nie zna, Windows trzyma tylko ostatni
            # pakiet (zmierzone), więc z pierwszej serii sond -sT i -sU dotarłaby jedna
            ask_system_arp([target for target in block if target.up and not target.mac])()
        plan.progress.up += sum(bool(target.up) for target in block)
        if plan.resolve:
            reverse_lookup(t for t in block if t.up or plan.resolve_dead)

        waiting: list[Target] = []
        for target in block:
            if target.up and (plan.scans or plan.traceroute):
                waiting.append(target)
            else:
                plan.progress.completed += 1
                yield HostReport.without_ports(target)
            if len(waiting) >= host_group_size(plan, opts, first_group):
                yield from _examine(waiting, opts, plan)
                waiting, first_group = [], False
        if waiting:
            yield from _examine(waiting, opts, plan)
            first_group = False


def _examine(targets: list[Target], opts: ScanOptions, plan: Plan) -> Iterator[HostReport]:
    """Wszystko, co zamówiono dla grupy żywych hostów; wynik to jeden raport na host."""
    reports: dict[int, HostReport] = {}
    if not plan.scans:
        reports = {id(target): HostReport.without_ports(target) for target in targets}

    def collect(results: list[HostReport]) -> None:
        for report in results:
            known = reports.setdefault(id(report.target), report)
            if known is not report:
                known.add_scan(report)
            # kolejny skan zaczyna od zmierzonego RTT i wlicza się w --host-timeout
            report.target.scan_time_s += report.elapsed_s
            if report.srtt_us is not None:
                report.target.rtt = report.rtt

    interrupted: BaseException | None = None
    for opts in plan.scans:                     # następne etapy wezmą opcje ostatniego skanu
        left = [t for t in targets if id(t) not in reports or not reports[id(t)].timed_out]
        plan.progress.begin(SCAN_STAGES[opts.scan_type], len(left))
        try:
            for results in _scan_ports(left, opts):
                collect(results)
        except ScanInterrupted as exc:
            # Ctrl+C: oddajemy to, co już wiadomo, i dopiero potem kończymy
            interrupted = exc
            collect(exc.reports)
            break
    if not interrupted:
        try:
            _ask_more([report for report in reports.values() if not report.timed_out], opts, plan)
        except KeyboardInterrupt as exc:
            interrupted = exc                   # porty już znamy, więc i tak je pokazujemy
    plan.progress.completed += len(reports)
    yield from (reports[id(target)] for target in targets if id(target) in reports)
    if interrupted:
        raise interrupted


def _scan_ports(targets: list[Target], opts: ScanOptions) -> Iterator[list[HostReport]]:
    """Jeden skan portów. Przy domyślnym typie część celów może dostać -sT zamiast -sS."""
    problems = {id(t): path_problem(t) for t in targets} if opts.connect_fallback else {}
    usual = [target for target in targets if not problems.get(id(target))]
    scan = {ScanType.CONNECT: connect_scan, ScanType.UDP: udp_scan}.get(opts.scan_type, raw_scan)
    if usual:
        yield scan(usual, opts)
    if len(usual) < len(targets):
        others = [target for target in targets if problems.get(id(target))]
        reports = connect_scan(others, replace(opts))
        for report in reports:
            problem = problems[id(report.target)]
            report.notes.append(f"{opts.scan_type.option} {problem}, więc użyto -sT")
        yield reports


def _ask_more(reports: list[HostReport], opts: ScanOptions, plan: Plan) -> None:
    """Etapy, które korzystają ze znalezionych portów: usługi, system, trasa i skrypty."""
    stages = []
    # Importy dopiero tutaj: z asyncio każdy inny skan startowałby o 15 ms dłużej
    if plan.version:
        from .service_scan import service_scan
        stages.append((SERVICE_STAGE, service_scan, plan.version))
    if plan.os:
        from .os_scan import os_scan
        stages.append((OS_STAGE, os_scan, plan.os))
    if plan.traceroute:
        from .traceroute import traceroute
        stages.append((TRACE_STAGE, traceroute, plan.traceroute))
    if plan.scripts:
        from .script_engine import script_scan
        stages.append((SCRIPT_STAGE, script_scan, plan.scripts))
    for name, stage, options in stages:
        plan.progress.begin(name, len(reports))
        started = time.monotonic()
        stage(reports, opts, options)
        if name == TRACE_STAGE:
            continue                            # nie zużywa --host-timeout, jak w nmapie
        for report in reports:                  # następny etap mieści się w tym samym limicie
            report.elapsed_s += time.monotonic() - started
