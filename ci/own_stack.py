#!/usr/bin/env python3
"""
Odcisk palca tego komputera: co widzi -O, gdy ktoś skanuje go przez sieć.

Zwykły skan samego siebie idzie przez pętlę lokalną, a na niej systemy zachowują się inaczej.
Ten program zakłada wirtualną kartę z tunnel_lab.py i wysyła sondy z jej drugiego
końca, więc dla systemu przychodzą one z sieci.

    sudo python3 ci/own_stack.py

Wypisuje gotowy wpis do bazy i sprawdza, czy wbudowana baza zna ten system. Tak powstały
w niej wpisy Windowsa i macOS. Na Windowsie: patrz tunnel_lab.py.
"""

from __future__ import annotations

import os
import platform
import queue
import socket
import sys
import threading
from collections.abc import Iterator

from tunnel_lab import HOST, ME, WINDOWS, open_card, run

from pynmap import os_scan
from pynmap.constants import PortState, Protocol, Reason
from pynmap.engine import HostReport, ScanOptions
from pynmap.os_db import BUILTIN_OS_DB, OsDatabase, generalised, load_os_database
from pynmap.ports import PortList
from pynmap.targets import Target

TRIES = 5
FAMILY = {"Darwin": "macOS"}.get(platform.system(), platform.system())


class FarEnd:
    """Drugi koniec kabla w roli karty sieciowej dla os_scan()."""

    def __init__(self) -> None:
        receive, self._send = open_card()
        self._arrived: queue.Queue[bytes] = queue.Queue()

        def listen() -> None:
            while True:
                self._arrived.put(receive())

        threading.Thread(target=listen, daemon=True).start()

    def send(self, packet: bytes, ip: str) -> None:
        self._send(packet)

    def receive(self, timeout_s: float) -> Iterator[bytes]:
        try:
            yield self._arrived.get(timeout=max(timeout_s, 0.001))
            while True:
                yield self._arrived.get_nowait()
        except queue.Empty:
            return

    def close(self) -> None:
        """Karta znika razem z programem."""


def measure(wire: FarEnd) -> HostReport:
    """Kilka prób bez zaglądania do bazy, żeby żadna nie była ostatnia za wcześnie."""
    listener = socket.create_server((ME, 0))
    with socket.create_server((ME, 0)) as closed:
        numbers = {listener.getsockname()[1]: PortState.OPEN,
                   closed.getsockname()[1]: PortState.CLOSED}
    ports = PortList(protocol=Protocol.TCP, requested=list(numbers))
    for port, state in numbers.items():
        ports.set_state(port, state, Reason.SYNACK)
    report = HostReport(Target(ME), portlists=[ports])
    # Własny adres prowadziłby w pętlę lokalną
    os_scan.open_wire = lambda *_filter: wire
    os_scan.path_problem = lambda _target: None
    nothing_known = OsDatabase("MatchPoints\nIE(R=1)", "pusta")
    os_scan.os_scan([report], ScanOptions(source_ip=HOST), os_scan.OsOptions(nothing_known, TRIES))
    listener.close()
    return report


def main() -> int:
    sys.stdout.reconfigure(errors="replace")         # konsola Windowsa nie zna polskich liter
    if not WINDOWS and os.geteuid():
        print("Wirtualną kartę może założyć tylko root: sudo python3 ci/own_stack.py")
        return 2
    wire = FarEnd()
    if WINDOWS:                                      # Wintun ma domyślnie 65535
        run("netsh", "interface", "ipv4", "set", "subinterface", "pynmap", "mtu=1500")
    found = measure(wire).os
    database = load_os_database(str(BUILTIN_OS_DB))
    fingerprints = [attempt.fingerprint for attempt in found.attempts]
    best = [(database.match(fingerprint) or [None])[0] for fingerprint in fingerprints]

    print(f"Fingerprint {platform.platform()}")
    print("\n".join(generalised(line for lines in fingerprints for line in lines.items())))
    for fingerprint, match in zip(fingerprints, best, strict=True):
        numbers = "%".join(f"{test}={value}" for test, value in fingerprint["SEQ"].items())
        print(f"  {numbers}: " + (f"{match.reference.name} ({match.accuracy:.1%})" if match else "nieznany"))
    known = [match for match in best if match and match.is_perfect
             and FAMILY in match.reference.name]
    print(f"baza rozpoznała ten system w {len(known)} z {len(best)} prób")
    # Zwykłe -O kończy na pierwszej takiej próbie, a nieudaną może zepsuć obciążona maszyna
    return 0 if len(known) > len(best) / 2 else 1


if __name__ == "__main__":
    raise SystemExit(main())
