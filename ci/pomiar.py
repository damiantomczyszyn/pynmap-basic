"""Jednorazowy pomiar: co budzi wpis sasiada, ktory Windows uwaza za nieosiagalnego."""
import ctypes
import socket
import struct
import subprocess
import sys
import threading
import time

import ethernet_lab as lab

from pynmap.winsock import _in_addr, best_route

sys.stdout.reconfigure(errors="replace", line_buffering=True)
API = ctypes.windll.iphlpapi
START = time.monotonic()
CARD = None
heard, alive = [], False


def now():
    return time.monotonic() - START


def shell(script, limit=60):
    done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, errors="replace", timeout=limit)
    return (done.stdout + done.stderr).rstrip()


STATES = "Unreachable Incomplete Probe Delay Stale Reachable Permanent".split()


def neighbours():
    """GetIpNetTable2 bez powloki: {(karta, adres): stan}"""
    table = ctypes.c_void_p()
    API.GetIpNetTable2(2, ctypes.byref(table))
    count = ctypes.c_ulong.from_address(table.value).value
    found = {}
    for number in range(count):
        row = ctypes.string_at(table.value + 8 + 88 * number, 88)
        address, card = socket.inet_ntoa(row[4:8]), struct.unpack_from("=L", row, 28)[0]
        state = struct.unpack_from("=L", row, 76)[0]
        found[card, address] = STATES[state] if state < 7 else state
    API.FreeMibTable(table)
    return found


def state(ip):
    return "/".join(f"{card}:{what}" for (card, address), what in neighbours().items() if address == ip) or "brak"


def serve(receive, send, mac):
    while True:
        frame = receive()
        if frame[12:14] == lab.ARP and frame[20:22] == b"\0\1":
            asked = socket.inet_ntoa(frame[38:42])
            heard.append((now(), asked, frame[:6] == b"\xff" * 6))
            if alive and asked.startswith("198.18.0.") and asked != lab.ME and not asked.endswith(".77"):
                *kinds, _op, _mac, asking, _zeros, wanted = lab.ARP_FIELDS.unpack_from(frame, 14)
                send((frame[6:12] + mac + lab.ARP + lab.ARP_FIELDS.pack(*kinds, 2, mac, wanted, frame[6:12], asking)).ljust(60, b"\0"))


def questions(ip, since):
    return [f"+{when - since:.2f}{'' if broadcast else ' unicast'}" for when, asked, broadcast in heard if asked == ip and when >= since]


def send_arp(ip, source=lab.ME):
    mac, length = (ctypes.c_ubyte * 8)(), ctypes.c_ulong(8)
    return API.SendARP(_in_addr(ip), _in_addr(source), ctypes.byref(mac), ctypes.byref(length))


def resolve2(ip):
    row = (ctypes.c_ubyte * 88)()                  # MIB_IPNET_ROW2
    struct.pack_into("=HH4s", row, 0, 2, 0, socket.inet_aton(ip))
    struct.pack_into("=L", row, 28, CARD)
    source = (ctypes.c_ubyte * 28)()
    struct.pack_into("=HH4s", source, 0, 2, 0, socket.inet_aton(lab.ME))
    return API.ResolveIpNetEntry2(row, source)


def udp(ip, bind=None, unicast_if=False, dontroute=False):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        if bind:
            sock.bind((bind, 0))
        if unicast_if:
            sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!L", CARD))
        if dontroute:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
        return sock.sendto(b"x", (ip, 9))


def tcp(ip, bind=None):
    with socket.socket() as sock:
        sock.settimeout(4)
        if bind:
            sock.bind((bind, 0))
        return sock.connect_ex((ip, 9))


def ping(ip, source):
    done = subprocess.run(["ping", "-n", "1", "-w", "3000", *(["-S", source] if source else []), ip], capture_output=True, text=True, errors="replace")
    return done.stdout.strip().split("\n")[1][:60] if len(done.stdout.split("\n")) > 1 else "?"


def delete(ip):
    return shell(f"Remove-NetNeighbor -IPAddress {ip} -Confirm:$false 2>&1; 'usuniete'")[-60:] + f" -> SendARP {send_arp(ip)}"


WAKERS = {
    20: ("nic (kontrola)", lambda ip: None),
    21: ("SendARP ze zrodlem", send_arp),
    22: ("SendARP bez zrodla", lambda ip: send_arp(ip, "0.0.0.0")),
    23: ("ResolveIpNetEntry2", resolve2),
    24: ("UDP z adresu karty", lambda ip: udp(ip, lab.ME)),
    25: ("UDP przez IP_UNICAST_IF", lambda ip: udp(ip, None, True)),
    26: ("TCP z adresu karty", lambda ip: tcp(ip, lab.ME)),
    27: ("TCP zwykle", tcp),
    28: ("ping -S", lambda ip: ping(ip, lab.ME)),
    29: ("ping zwykly", lambda ip: ping(ip, None)),
    30: ("UDP DONTROUTE z adresu karty", lambda ip: udp(ip, lab.ME, False, True)),
    31: ("SendARP dwa razy", lambda ip: (send_arp(ip), send_arp(ip))),
    32: ("usuniecie wpisu i SendARP", delete),
    33: ("UDP zwykle", udp),
}

lab.windows_cards()
CARD = best_route("198.18.0.20").card
threading.Thread(target=serve, args=lab.windows_cable(), daemon=True).start()
print("karta", CARD)

mode = sys.argv[1]
ips = {f"198.18.0.{last}": WAKERS[last] for last in WAKERS}
began = now()
threads = [threading.Thread(target=send_arp, args=(ip,)) for ip in ips]
[thread.start() for thread in threads]
[thread.join() for thread in threads]
print(f"[{now():6.1f}] cisza, SendARP do wszystkich: stany", {ip[9:]: state(ip) for ip in ips}, "pytania o .20:", questions("198.18.0.20", began))
if mode != "unreachable":
    began = now()
    for ip in ips:                                  # tak samo robi skan przez connect()
        with socket.socket() as sock:
            sock.setblocking(False)
            sock.connect_ex((ip, 80))
    time.sleep(0.5)
    print(f"[{now():6.1f}] po connect(): stany", {ip[9:]: state(ip) for ip in ips}, "pytania:", questions("198.18.0.20", began))
    time.sleep(8)
    print(f"[{now():6.1f}] 8 s pozniej: stany", {ip[9:]: state(ip) for ip in ips}, "pytania:", questions("198.18.0.20", began))
alive = True
if mode == "czas":
    # nic nie robimy, tylko patrzymy, kiedy system sam zapyta
    began, before = now(), {}
    while now() - began < 150:
        states = {ip[9:]: state(ip) for ip in ips}
        if states != before:
            print(f"[+{now() - began:6.1f}]", states)
            before = states
        time.sleep(1)
    print("pytania o .20 i .21:", questions("198.18.0.20", began), questions("198.18.0.21", began))
else:
    def wake(ip, name, action):
        since = now()
        try:
            result = action(ip)
        except Exception as exc:
            result = repr(exc)
        took = now() - since
        time.sleep(1)
        print(f"  {name:30} wynik {result!s:28} po {took:4.1f} s   pytania {questions(ip, since)}   stan {state(ip)}")

    threads = [threading.Thread(target=wake, args=(ip, *what)) for ip, what in ips.items()]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    print(f"[{now():6.1f}] na koniec", {ip[9:]: state(ip) for ip in ips})
lab.remove_cable()
