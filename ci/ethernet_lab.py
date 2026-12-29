#!/usr/bin/env python3
"""
Skany surowymi pakietami w udawanej sieci ethernetowej: Windows z Npcapem albo Linux.

Dwie wirtualne karty są połączone jak kablem. Z pierwszej korzysta system i pynmap,
a na drugiej ten program odpowiada za wszystko, co stoi w sieci lokalnej i za nią:

    ten komputer ═╦═ sąsiad      port 80 otwarty, reszta zamknięta
                  ╠═ milczek     odpowiada tylko na ARP
                  ╠═ "Windows"   zachowuje się jak system z wbudowanej bazy -O
                  ╚═ router 1 ── router 2 (milczy) ── router 3 ─┬─ hosty z tunnel_lab.py
                                                                └─ "Linux", też z tej bazy

    sudo python3 ci/ethernet_lab.py

Na Windowsie uruchom go w konsoli administratora. Karty łączy tam wirtualny
przełącznik Hyper-V, więc ta funkcja systemu musi być włączona. Npcap sprzed wersji
0.9983 widzi tylko karty, które były przy starcie sterownika, dlatego do starego
najpierw załóż karty, a dopiero potem go zainstaluj:

    python ci/ethernet_lab.py --cards

Od tunnel_lab.py różni się tym, że każdy pakiet trzeba tu zaadresować: znaleźć
kartę, zapytać przez ARP o adres MAC sąsiada albo routera i złożyć ramkę. Na
Linuksie robi to jądro, a na Windowsie pynmap.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from tunnel_lab import HOST, ME, NETWORK, NO_PING, NOWHERE, ROOT, WINDOWS, answer, run

from pynmap.npcap import Card, _receive
from pynmap.os_db import BUILTIN_OS_DB, load_os_database
from pynmap.wire import raw_problem

sys.path.insert(0, str(ROOT / "tests"))
from impostor import Impostor  # noqa: E402

# Router 1 stoi w naszej sieci, więc ma z niej adres
ROUTERS = ("198.18.0.254", None, "198.18.3.1")
NEIGHBOUR, SILENT, NOBODY = "198.18.0.10", "198.18.0.11", "198.18.0.77"
WINDOWS_PC, LINUX_BOX = "198.18.0.12", "198.18.9.12"
IN_OUR_NETWORK = NEIGHBOUR, SILENT, WINDOWS_PC, ROUTERS[0]
SYSTEMS = {WINDOWS_PC: "Microsoft Windows 11 24H2 - 25H2", LINUX_BOX: "Linux 6.16 - 7.4"}
ARP, IPV4 = b"\x08\x06", b"\x08\x00"
ARP_FIELDS = struct.Struct("!HHBBH6s4s6s4s")


# ---------------------------------------------------------------------------
# Sieć
# ---------------------------------------------------------------------------


def impostors() -> dict[str, Impostor]:
    """Komputery, które na sondy -O odpowiadają dokładnie tak, jak każe wpis z bazy."""
    entries = {entry.name: entry.tests for entry in load_os_database(str(BUILTIN_OS_DB)).references}
    return {address: Impostor(
        {line.name: {test: value.replace("Y|N", "Y") for test, value in line.tests}
         for line in entries[system]}, address, hops=0 if address == WINDOWS_PC else len(ROUTERS))
        for address, system in SYSTEMS.items()}


def reply_to(frame: bytes, mac: bytes, systems: dict[str, Impostor]) -> bytes | None:
    """Co odpowiedziałaby sieć na tę ramkę. Wszyscy jej mieszkańcy mają jeden adres MAC."""
    destination, sender, kind, body = frame[:6], frame[6:12], frame[12:14], frame[14:]
    if kind == ARP:
        *kinds, operation, _mac, asking, _zeros, wanted = ARP_FIELDS.unpack_from(body)
        if operation != 1 or socket.inet_ntoa(wanted) not in IN_OUR_NETWORK:
            return None
        reply = ARP_FIELDS.pack(*kinds, 2, mac, wanted, sender, asking)
    elif kind == IPV4 and destination == mac:
        target = socket.inet_ntoa(body[16:20])
        near = target.startswith("198.18.0.")
        if target in (SILENT, NOBODY):
            return None
        if target in systems:
            size = int.from_bytes(body[2:4], "big")          # krótką ramkę dopełniają zera
            reply = systems[target].answer(body[:size], time.monotonic())
        else:
            reply = answer(body, () if near else ROUTERS)
    else:
        return None                                  # rozgłoszenia samego systemu
    return reply and (sender + mac + kind + reply).ljust(60, b"\0")


# ---------------------------------------------------------------------------
# Dwie karty połączone kablem
# ---------------------------------------------------------------------------

Cable = tuple[Callable[[], bytes], Callable[[bytes], object], bytes]     # odbierz, wyślij, MAC


def linux_cards() -> None:
    run("ip", "link", "add", "pynmap0", "type", "veth", "peer", "name", "pynmap1")
    for command in (f"address add {ME}/24 dev pynmap0", "link set pynmap1 up",
                    "link set pynmap0 up", f"route add {NETWORK} via {ROUTERS[0]}"):
        run("ip", *command.split())


def linux_cable() -> Cable:
    card = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    card.bind(("pynmap1", 0))

    def receive() -> bytes:
        while True:
            frame, address = card.recvfrom(65535)
            if address[2] != socket.PACKET_OUTGOING:             # nie nasze własne odpowiedzi
                return frame

    return receive, card.send, card.getsockname()[4]


WINDOWS_CARDS = f"""
New-VMSwitch -Name pynmap -SwitchType Internal | Out-Null
Add-VMNetworkAdapter -ManagementOS -SwitchName pynmap -Name pynmap1
$ours = 'vEthernet (pynmap)'
Set-NetIPInterface -InterfaceAlias $ours -AddressFamily IPv4 -Dhcp Disabled -DadTransmits 0
New-NetIPAddress -InterfaceAlias $ours -IPAddress {ME} -PrefixLength 24 | Out-Null
New-NetRoute -InterfaceAlias $ours -DestinationPrefix {NETWORK} -NextHop {ROUTERS[0]} | Out-Null
"""
THEIR_CARD = """
$card = Get-NetAdapter -Name 'vEthernet (pynmap1)'
"$($card.InterfaceGuid) $($card.MacAddress)"
"""


def powershell(script: str) -> str:
    script = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\n" + script
    done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, errors="replace", timeout=90, check=False)
    if done.returncode:
        raise RuntimeError(done.stdout + done.stderr)
    return done.stdout


def windows_cards() -> None:
    if not powershell("Get-VMSwitch | Where-Object Name -eq pynmap"):    # nikt nie użył --cards
        powershell(WINDOWS_CARDS)


def wait_for_card(name: str) -> Card:
    """Otwiera kartę, która dopiero powstała: Npcap podłącza się do niej po chwili."""
    deadline = time.monotonic() + 20
    while True:
        try:
            return Card(name, "arp or ip")
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def windows_cable() -> Cable:
    guid, mac = powershell(THEIR_CARD).split()
    card = wait_for_card(f"NPF_{guid}")
    waiting: list[bytes] = []

    def receive() -> bytes:
        while not waiting:
            waiting.extend(frame for _card, frame in _receive([card], 1.0))
        return waiting.pop(0)

    return receive, card.send, bytes.fromhex(mac.replace("-", ""))


def remove_cable() -> None:
    """Usuwa obie karty, o ile są."""
    if WINDOWS:
        powershell("Get-VMSwitch | Where-Object Name -eq pynmap | Remove-VMSwitch -Force")
    else:
        subprocess.run(["ip", "link", "delete", "pynmap0"], capture_output=True, check=False)


def ask_too_early() -> None:
    """
    Niech system przekona się, że nikogo tu nie ma, choć za chwilę wszyscy odpowiedzą.

    Windows omija takich sąsiadów jeszcze przez kilkadziesiąt sekund i wysyła pakiety do
    nich przez bramę domyślną. Po drugiej próbie zwykle nie zadaje im nawet nowych pytań
    ARP. Skaner ma mimo to znaleźć urządzenie włączone przed chwilą.
    """
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        for pause_s in 4, 0.5:                       # trzy pytania ARP, co sekundę jedno
            for address in (*IN_OUR_NETWORK, NOBODY):
                sock.sendto(b"", (address, 9))
            time.sleep(pause_s)


def start_network() -> None:
    """Od tej chwili sieć 198.18.0.0/16 istnieje."""
    (windows_cards if WINDOWS else linux_cards)()
    ask_too_early()
    receive, send, mac = (windows_cable if WINDOWS else linux_cable)()
    systems = impostors()

    def serve() -> None:
        with contextlib.suppress(OSError):           # remove_cable() zabrało nam kartę
            while True:
                reply = reply_to(receive(), mac, systems)
                if reply:
                    send(reply)

    threading.Thread(target=serve, daemon=True).start()


# ---------------------------------------------------------------------------
# Scenariusze
# ---------------------------------------------------------------------------

UP, ARPED = "echo-reply", "arp-response"
OPEN, CLOSED = "open syn-ack", "closed reset"
ONLY_ARP = {"22": "filtered no-response", "80": "filtered no-response"}
ROUTE = [*ROUTERS, HOST]

# argumenty -> {adres: (po czym widać, że żyje; stany portów; trasa; a przy -O system i odległość)}
SCENARIOS = {
    # Najpierw bez surowych pakietów, bo pytania ARP zadane przez pynmapa budzą też system
    # (bez ponowień, więc żadna sonda nie może przepaść w oczekiwaniu na adres MAC)
    f"--unprivileged -Pn --max-retries 0 -p 22,80 {NEIGHBOUR}": {
        NEIGHBOUR: ("user-set", {"22": "closed conn-refused", "80": OPEN}, None)},
    "-sn 198.18.0.0/24": {
        ME: ("localhost-response", {}, None), NEIGHBOUR: (ARPED, {}, None),
        SILENT: (ARPED, {}, None), WINDOWS_PC: (ARPED, {}, None), ROUTERS[0]: (ARPED, {}, None)},
    # -PE, bo pierwszy pakiet do sąsiada czeka w jądrze na jego adres MAC i kolejny umie go
    # wyprzedzić. Przy czterech domyślnych pytaniach pierwszy bywa więc RST, a nie echo.
    f"-sn -PE --disable-arp-ping {NEIGHBOUR} {NOBODY}": {NEIGHBOUR: (UP, {}, None)},
    f"-sn -PE {HOST} {NO_PING} {NOWHERE}": {HOST: (UP, {}, None)},
    f"-sn -PS22 {NO_PING}": {NO_PING: ("reset", {}, None)},
    # własny adres: te pakiety nie wychodzą na kartę, tylko wracają pętlą lokalną
    f"-sS -p 1 {ME}": {ME: ("localhost-response", {"1": CLOSED}, None)},
    f"-sS -p 22,80 {NEIGHBOUR} {SILENT} {HOST}": {
        NEIGHBOUR: (ARPED, {"22": CLOSED, "80": OPEN}, None), SILENT: (ARPED, ONLY_ARP, None),
        HOST: (UP, {"22": CLOSED, "80": OPEN}, None)},
    f"-sT -p 22,80 {HOST}": {HOST: (UP, {"22": "closed conn-refused", "80": OPEN}, None)},
    f"-sA -p 22,80 {NEIGHBOUR}": {
        NEIGHBOUR: (ARPED, {"22": "unfiltered reset", "80": "unfiltered reset"}, None)},
    f"-sX -p 22,80 {HOST}": {
        HOST: (UP, {"22": CLOSED, "80": "open|filtered no-response"}, None)},
    # o trasę pyta tu datagram UDP, a nie echo ani SYN
    # (odmowy zatrzymuje zapora Windows, więc skan UDP musi je tam podsłuchać przez Npcapa)
    f"-sU -p 53 --traceroute {HOST}": {HOST: (UP, {"53": "closed port-unreach"}, ROUTE)},
    f"-sU -p 53 -Pn {NOWHERE}": {NOWHERE: ("user-set", {"53": "filtered host-unreach"}, None)},
    f"-sS -p 1-1000 --open -T4 198.18.0.0/24 --exclude {ME}": {
        NEIGHBOUR: (ARPED, {"80": OPEN}, None), ROUTERS[0]: (ARPED, {"80": OPEN}, None),
        WINDOWS_PC: (ARPED, {"22": OPEN}, None)},
    f"-O -p 22,81 --osdb pynmap/os-db {WINDOWS_PC} {LINUX_BOX}": {
        WINDOWS_PC: (ARPED, {"22": OPEN, "81": CLOSED}, None, ([SYSTEMS[WINDOWS_PC]], 1, [])),
        LINUX_BOX: (UP, {"22": OPEN, "81": CLOSED}, None, ([SYSTEMS[LINUX_BOX]], 4, []))},
    f"-p 22,80 --traceroute {HOST} {NEIGHBOUR}": {
        HOST: (UP, {"22": CLOSED, "80": OPEN}, ROUTE),
        NEIGHBOUR: (ARPED, {"22": CLOSED, "80": OPEN}, [NEIGHBOUR])},
    f"-sn --traceroute {HOST}": {HOST: (UP, {}, ROUTE)},
}
if WINDOWS:
    # Milczka zdradza tylko ARP, a tu może o nie zapytać także zwykły użytkownik
    SCENARIOS[f"--unprivileged -sn {SILENT} {NOBODY}"] = {SILENT: (ARPED, {}, None)}
    # O adres MAC pyta tu pynmap; na Linuksie jądro, i samo decyduje, kiedy się poddać
    SCENARIOS[f"-sS -p 22 -Pn --disable-arp-ping {NOBODY}"] = {
        NOBODY: ("user-set", {"22": "filtered host-unreach"}, None)}


def scan(arguments: str) -> dict[str, tuple]:
    """Co znalazł pynmap, w takiej postaci jak w SCENARIOS."""
    done = subprocess.run(
        [sys.executable, "-X", "utf8", "-m", "pynmap", "-n", "-oJ", "-", *arguments.split()],
        cwd=ROOT, capture_output=True, encoding="utf-8", timeout=60, check=False)
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[-1000:])
    return {
        host["ip"]: (
            host["up_reason"],
            {str(port["port"]): f"{port['state']} {port['reason']}" for port in host["ports"]},
            [hop["ip"] for hop in host["trace"]["hops"]] if "trace" in host else None,
            *([([match["name"] for match in found["matches"]], found["distance"], found["problems"])]
              if (found := host.get("os")) else []),
        )
        for host in json.loads(done.stdout)["hosts"] if host["up"]
    }


def main() -> int:
    # konsola Windowsa nie zna polskich liter, a po zawieszeniu ma zostać to, co już wiadomo
    sys.stdout.reconfigure(errors="replace", line_buffering=True)
    if not WINDOWS and os.geteuid():
        print("Wirtualne karty może założyć tylko root: sudo python3 ci/ethernet_lab.py")
        return 2
    if WINDOWS and sys.argv[1:] == ["--cards"]:
        windows_cards()
        return 0
    if raw_problem():
        print(f"Nie ma czego sprawdzać: {raw_problem()}")
        return 2

    def check(arguments: str) -> bool:
        started = time.perf_counter()
        try:
            found: object = scan(arguments)
        except (RuntimeError, KeyError, ValueError, subprocess.TimeoutExpired) as exc:
            found = exc
        right = found == SCENARIOS[arguments]
        print(f"  {'zgadza się' if right else 'NIEPRAWDA '}  "
              f"{time.perf_counter() - started:4.1f} s  {arguments}"
              + ("" if right else f"\n      jest: {found}\n      ma być: {SCENARIOS[arguments]}"))
        return right

    if not WINDOWS:
        remove_cable()
    try:
        start_network()
        results = []
        with ThreadPoolExecutor(4) as pool:
            for raw in False, True:
                results += pool.map(check, [arguments for arguments in SCENARIOS
                                            if ("--unprivileged" in arguments) != raw])
    finally:
        remove_cable()
    print(f"{sum(results)} z {len(results)} skanów zgodnych z prawdą")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
