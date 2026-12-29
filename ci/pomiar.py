"""Jednorazowy pomiar: ktoredy Windows wysyla do sasiada, ktory raz nie odpowiedzial na ARP."""
import ctypes
import socket
import struct
import subprocess
import sys
import time

import ethernet_lab as lab

from pynmap.tcpip import get_source_address
from pynmap.winsock import _in_addr, arp_lookup, best_route, network_card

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


def table():
    size = ctypes.c_ulong(0)
    API.GetIpForwardTable(None, ctypes.byref(size), 0)
    buffer = (ctypes.c_ubyte * size.value)()
    status = API.GetIpForwardTable(buffer, ctypes.byref(size), 0)
    if status:
        raise OSError(status)
    data = bytes(buffer)
    count, = struct.unpack_from("=L", data)
    return [struct.unpack_from("=14L", data, 4 + 56 * number) for number in range(count)]


def text(number):
    return socket.inet_ntoa(struct.pack("=L", number))


def from_table(ip):
    wanted, = struct.unpack("=L", socket.inet_aton(ip))
    fitting = [row for row in table() if wanted & row[1] == row[0]]
    if not fitting:
        return None
    row = max(fitting, key=lambda row: (socket.ntohl(row[1]), -row[9]))
    return row[5], text(row[3]), row[4], row[9]


def neighbours():
    out = shell("Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '198.18.*' -or $_.IPAddress -like '10.*' -or $_.IPAddress -like '172.*' -or $_.IPAddress -like '192.168.*' } | "
                "Where-Object State -ne Permanent | ForEach-Object { \"$($_.ifIndex) $($_.IPAddress) $($_.State)\" }")
    return "; ".join(out.split("\n"))


def show(title, *ips):
    print(f"[{time.monotonic() - START:6.1f} s] {title}")
    for ip in ips:
        route = best_route(ip)
        print(f"     {ip:15} GetBestRoute: {tuple(route) if route else None}  tablica: {from_table(ip)}  connect(): {get_source_address(ip)}")


def traffic():
    """Zwykly ruch przez brame, zeby system wiedzial, ze ona dziala."""
    try:
        socket.create_connection(("github.com", 443), timeout=5).close()
    except OSError as exc:
        print("   github:", exc)


def send_arp(ip, source):
    mac, length = (ctypes.c_ubyte * 8)(), ctypes.c_ulong(8)
    started = time.perf_counter()
    status = API.SendARP(_in_addr(ip), _in_addr(source) if source else ctypes.c_ulong(0), ctypes.byref(mac), ctypes.byref(length))
    return f"wynik {status}, {bytes(mac[:length.value]).hex(':') if not status else '-'}, {time.perf_counter() - started:.2f} s"


ROUTER, DEAD, FRESH, REMOTE, OUT = "198.18.0.254", "198.18.0.77", "198.18.0.78", "198.18.9.1", "192.0.2.1"
print(shell("Get-VMSwitch | Format-Table Name, SwitchType | Out-String"))
print("cala tablica:")
for row in table():
    print("   ", text(row[0]), text(row[1]), text(row[3]), "karta", row[4], "typ", row[5], "proto", row[6], "metryka", row[9:14])
print(shell("Get-NetRoute -AddressFamily IPv4 | Format-Table ifIndex, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric, State -AutoSize | Out-String -Width 160"))
print(shell("Get-NetIPInterface -AddressFamily IPv4 | Format-Table ifIndex, InterfaceAlias, InterfaceMetric, ConnectionState, Dhcp -AutoSize | Out-String -Width 160"))
started = time.perf_counter()
for _ in range(1000):
    best_route(DEAD)
print(f"GetBestRoute: {(time.perf_counter() - started) * 1000:.1f} us")
started = time.perf_counter()
for _ in range(200):
    table()
print(f"GetIpForwardTable: {(time.perf_counter() - started) * 5000:.1f} us")

traffic()
print("sasiedzi:", neighbours())
show("na poczatku", ROUTER, DEAD, FRESH, REMOTE, OUT, lab.ME, "127.0.0.1", "255.255.255.255", "224.0.0.1", "198.18.0.255", "198.18.0.0")
print("SendARP do routera, ktorego nie ma:", send_arp(ROUTER, None))
print("SendARP do sasiada, ktorego nie ma:", send_arp(DEAD, None))
traffic()
print("sasiedzi:", neighbours())
show("zaraz po nieudanym ARP", ROUTER, DEAD, FRESH, REMOTE, OUT)
print("SendARP drugi raz, bez adresu zrodla:", send_arp(DEAD, None))
print("SendARP drugi raz, z adresem zrodla: ", send_arp(DEAD, lab.ME))
print(shell(f"ping -n 1 -w 1000 {ROUTER}; ping -n 1 -w 1000 {REMOTE}; ping -n 1 -w 1000 {DEAD}"))
traffic()
print("sasiedzi:", neighbours())
show("po pingu", ROUTER, DEAD, FRESH, REMOTE, OUT)

if len(sys.argv) > 1:
    # Teraz sasiedzi ozywaja. Po jakim czasie zauwazy to system, a po jakim skaner?
    send_arp(lab.NEIGHBOUR, None)
    traffic()
    show("sasiad jeszcze milczy", lab.NEIGHBOUR)
    lab.start_network()
    print("siec dziala")
    for wait in (0, 1, 2, 3, 5, 10, 20, 30):
        time.sleep(wait)
        traffic()
        show(f"siec dziala, po {wait} s", ROUTER, lab.NEIGHBOUR, REMOTE)
        if wait in (0, 3, 30):
            for arguments in (f"-sn {lab.NEIGHBOUR} {ROUTER}", f"-sn -PE {REMOTE}", f"-sT -p 22,80 {lab.NEIGHBOUR}"):
                try:
                    print("     skan", arguments, "->", lab.scan(arguments))
                except Exception as exc:
                    print("     skan", arguments, "->", repr(exc)[:200])
        print("     sasiedzi:", neighbours())
    print("SendARP bez adresu zrodla:", send_arp(lab.NEIGHBOUR, None), "| z adresem:", send_arp(lab.NEIGHBOUR, lab.ME))
    print("sasiedzi:", neighbours())
    show("po SendARP", ROUTER, lab.NEIGHBOUR, REMOTE)
    print(shell(f"ping -n 2 -w 1000 {ROUTER}; ping -n 2 -w 1000 {REMOTE}"))
    show("po pingu", ROUTER, lab.NEIGHBOUR, REMOTE)
