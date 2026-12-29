"""Jednorazowy pomiar: ile trwa pytanie ARP zadane w tunelu, gdzie ARP nie ma."""
import ctypes
import socket
import subprocess
import sys
import time

import tunnel_lab as lab

from pynmap.winsock import _in_addr, arp_lookup, arp_lookup_all, best_route, neighbour_card

sys.stdout.reconfigure(errors="replace", line_buffering=True)
lab.start_network()
API = ctypes.windll.iphlpapi


def timed(what, call, *args):
    began = time.monotonic()
    result = call(*args)
    print(f"{what:44} {time.monotonic() - began:6.3f} s  {result}")


def send_arp(ip, source=lab.ME):
    mac, length = (ctypes.c_ubyte * 8)(), ctypes.c_ulong(8)
    return API.SendARP(_in_addr(ip), _in_addr(source), ctypes.byref(mac), ctypes.byref(length)), length.value


print(best_route(lab.HOST), neighbour_card(lab.HOST), socket.gethostname() and "")
for number in range(3):
    timed("SendARP w tunelu", send_arp, f"198.18.9.{20 + number}")
    timed("arp_lookup w tunelu", arp_lookup, f"198.18.9.{30 + number}")
timed("arp_lookup_all, 64 adresy w tunelu", arp_lookup_all([f"198.18.8.{n}" for n in range(1, 65)]))
timed("arp_lookup_all, 1024 adresy w tunelu", arp_lookup_all([f"198.18.{a}.{n}" for a in range(20, 24) for n in range(256)]))
timed("SendARP do siebie", send_arp, lab.ME)
timed("SendARP do 127.0.0.1", send_arp, "127.0.0.1", "127.0.0.1")
timed("SendARP do 127.0.0.1 bez zrodla", send_arp, "127.0.0.1", "0.0.0.0")
for arguments in ("-Pn -p 22,80 198.18.9.2", "-Pn -p 22,80 198.18.9.1", "-p 22,80 198.18.9.1", "-Pn -p 22,80 127.0.0.1"):
    began = time.monotonic()
    done = subprocess.run([sys.executable, "-X", "utf8", "-m", "pynmap", "-n", *arguments.split()],
                          cwd=lab.ROOT, capture_output=True, encoding="utf-8")
    print(f"--- {arguments}: {time.monotonic() - began:.2f} s\n{done.stdout[-500:]}{done.stderr[-500:]}")
