"""Jednorazowy pomiar: czy trasa z tablicy wystarczy, gdy sasiad przed chwila milczal."""
import ctypes
import os
import re
import socket
import struct
import subprocess
import sys
import time

import ethernet_lab as lab

from pynmap import winsock
from pynmap.winsock import _in_addr, best_route, source_address

sys.stdout.reconfigure(errors="replace", line_buffering=True)
API = ctypes.windll.iphlpapi
START = time.monotonic()


def shell(script, limit=60):
    try:
        done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                              capture_output=True, text=True, errors="replace", timeout=limit)
        return (done.stdout + done.stderr).rstrip()
    except subprocess.TimeoutExpired:
        return "PRZEKROCZONY CZAS"


def system_route(ip):
    row = (ctypes.c_ulong * 14)()
    if API.GetBestRoute(_in_addr(ip), 0, ctypes.byref(row)):
        return None
    return row[5] == 3, socket.inet_ntoa(struct.pack("=L", row[3])), row[4]


def system_source(ip):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        try:
            sock.connect((ip, 9))
        except OSError as exc:
            return exc.errno
        return sock.getsockname()[0]


def neighbours():
    out = shell("Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '198.1*' } | "
                "Where-Object State -ne Permanent | ForEach-Object { \"$($_.ifIndex) $($_.IPAddress) $($_.State)\" }")
    return "; ".join(out.split("\n"))


def show(title, *ips):
    print(f"[{time.monotonic() - START:6.1f} s] {title}")
    for ip in ips:
        route = best_route(ip)
        print(f"     {ip:15} system: {system_route(ip)} z {system_source(ip)}   my: {route and tuple(route)} z {source_address(ip)}")


def traffic():
    try:
        socket.create_connection(("github.com", 443), timeout=5).close()
    except OSError as exc:
        print("   github:", exc)


def send_arp(ip, source):
    mac, length = (ctypes.c_ubyte * 8)(), ctypes.c_ulong(8)
    started = time.perf_counter()
    status = API.SendARP(_in_addr(ip), _in_addr(source or "0.0.0.0"), ctypes.byref(mac), ctypes.byref(length))
    return f"wynik {status}, {bytes(mac[:length.value]).hex(':') if not status else '-'}, {time.perf_counter() - started:.3f} s"


HIDDEN = """
import sys
from pynmap import npcap, wire
npcap.npcap_problem = wire.raw_problem = lambda: 'ukryty'
import pynmap.discovery, pynmap.cli
for module in list(sys.modules.values()):
    for name in ('raw_problem', 'npcap_problem'):
        if getattr(module, '__name__', '').startswith('pynmap') and hasattr(module, name):
            setattr(module, name, lambda: 'ukryty')
    if getattr(module, '__name__', '').startswith('pynmap') and hasattr(module, 'raw_scan_available'):
        module.raw_scan_available = lambda: False
sys.exit(pynmap.cli.main(sys.argv[1:]))
"""


def scan(arguments, hidden):
    start = ["-c", HIDDEN] if hidden else ["-m", "pynmap"]
    started = time.perf_counter()
    done = subprocess.run([sys.executable, "-X", "utf8", *start, "-n", "--reason", *arguments.split()],
                          cwd=lab.ROOT, capture_output=True, encoding="utf-8", timeout=90)
    lines = [line for line in (done.stdout + done.stderr).split("\n")
             if re.search("Host is|scan report|tcp|udp|done|Error|MAC", line)]
    print(f"   skan {'bez Npcapa' if hidden else 'z Npcapem '} {arguments}  ({time.perf_counter() - started:.1f} s)")
    for line in lines[:14]:
        print("        |", line[:150])


ROUTER, DEAD, REMOTE = lab.ROUTERS[0], lab.NOBODY, lab.HOST
print("adresy kart:", [(card, socket.inet_ntoa(a.to_bytes(4, "big")), hex(m)) for card, a, m in winsock._own_addresses(0)])
lab.windows_cards()
traffic()
show("na poczatku", ROUTER, lab.NEIGHBOUR, DEAD, REMOTE, lab.ME, "192.0.2.1", "127.0.0.1", "127.0.0.5", "255.255.255.255")
lab.ask_too_early()
traffic()
show("po ciszy", ROUTER, lab.NEIGHBOUR, DEAD, REMOTE)
print("sasiedzi:", neighbours())
receive, send, mac = lab.windows_cable()
import threading
systems = lab.impostors()


def serve():
    while True:
        reply = lab.reply_to(receive(), mac, systems)
        if reply:
            send(reply)


threading.Thread(target=serve, daemon=True).start()
show("siec wlasnie ozyla", ROUTER, lab.NEIGHBOUR, DEAD, REMOTE)
if sys.argv[1] == "arp":
    print("SendARP bez zrodla:", send_arp(lab.NEIGHBOUR, None))
    print("sasiedzi:", neighbours())
    print("SendARP ze zrodlem:", send_arp(lab.NEIGHBOUR, lab.ME))
    show("po SendARP sasiada", ROUTER, lab.NEIGHBOUR, REMOTE)
    print("SendARP ze zrodlem:", send_arp(ROUTER, lab.ME))
    show("po SendARP routera", ROUTER, lab.NEIGHBOUR, REMOTE)
    print("sasiedzi:", neighbours())
    print("SendARP martwego:", send_arp(DEAD, lab.ME))
    show("martwy sasiad, a router na tej samej karcie zyje", DEAD, REMOTE)
    print("sasiedzi:", neighbours())
    print(shell(f"ping -n 1 -w 1000 {DEAD}"))
    show("po pingu martwego", DEAD, REMOTE)
elif sys.argv[1] == "npcap":
    for arguments in (f"-sn {lab.NEIGHBOUR} {ROUTER} {lab.SILENT}", f"-sn -PE {REMOTE}", f"-sT -p 22,80 {REMOTE}", f"-sT -p 22,80 {lab.NEIGHBOUR}"):
        scan(arguments, False)
else:
    for arguments in (f"-sn {lab.NEIGHBOUR} {ROUTER} {lab.SILENT} {DEAD}", f"-sT -p 22,80 {lab.NEIGHBOUR}", "-sn 198.18.0.0/24", f"-sT -p 22,80 {REMOTE}"):
        scan(arguments, True)
show("na koniec", ROUTER, lab.NEIGHBOUR, DEAD, REMOTE)
print("sasiedzi:", neighbours())

# Karta bez sesji Wintuna jest dla systemu odlaczona. Czy jej trasa jest w tablicy?
wintun = ctypes.WinDLL(os.environ["WINTUN_DLL"], use_last_error=True)
wintun.WintunCreateAdapter.restype = ctypes.c_void_p
wintun.WintunCreateAdapter.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p]
card = wintun.WintunCreateAdapter("odlaczona", "pynmap", None)
print(shell("netsh interface ipv4 set address odlaczona static 198.19.0.1 255.255.0.0; Start-Sleep 3; "
            "Get-NetAdapter -Name odlaczona | Format-List Status, MediaConnectionState, ifOperStatus; "
            "Get-NetIPAddress -InterfaceAlias odlaczona | Format-Table IPAddress, AddressState; "
            "Get-NetRoute -InterfaceAlias odlaczona -AddressFamily IPv4 | Format-Table DestinationPrefix, NextHop, State, Store"))
time.sleep(1.1)
print("trasy przez nia:", [r for r in winsock._routes(int(time.monotonic())) if r.network >> 16 == 0xC613])
print("adresy na niej:", [a for a in winsock._own_addresses(int(time.monotonic())) if a[1] >> 16 == 0xC613])
show("odlaczona karta", "198.19.0.5", "198.19.0.1")
lab.remove_cable()
