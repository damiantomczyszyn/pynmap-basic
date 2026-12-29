"""Jednorazowy pomiar: ile pakietow Windows trzyma dla sasiada, ktorego adresu MAC nie zna."""
import ctypes
import socket
import sys
import threading
import time

import ethernet_lab as lab

from pynmap.winsock import (
    _in_addr,
    arp_lookup,
    best_route,
    disable_syn_retransmissions,
    send_through,
)

sys.stdout.reconfigure(errors="replace", line_buffering=True)
API = ctypes.windll.iphlpapi
SILENT = {f"198.18.0.{last}" for last in range(20, 28)}
PORTS = range(9001, 9009)
silent, questions, packets = set(SILENT), [], []


def serve(receive, send, mac):
    while True:
        frame = receive()
        if frame[12:14] == lab.ARP and frame[20:22] == b"\0\1":
            asked = socket.inet_ntoa(frame[38:42])
            questions.append((time.monotonic(), asked))
            if asked not in silent and asked.startswith("198.18.0.") and asked != lab.ME:
                *kinds, _op, _mac, asking, _zeros, wanted = lab.ARP_FIELDS.unpack_from(frame, 14)
                reply = lab.ARP_FIELDS.pack(*kinds, 2, mac, wanted, frame[6:12], asking)
                threading.Timer(DELAY, send, [
                    (frame[6:12] + mac + lab.ARP + reply).ljust(60, b"\0")]).start()
        elif frame[12:14] == lab.IPV4:
            body = frame[14:]
            start = (body[0] & 15) * 4
            packets.append((time.monotonic(), socket.inet_ntoa(body[16:20]),
                            int.from_bytes(body[start + 2:start + 4], "big")))


def send_arp(ip):
    mac, length = (ctypes.c_ubyte * 8)(), ctypes.c_ulong(8)
    return API.SendARP(_in_addr(ip), _in_addr(lab.ME), ctypes.byref(mac), ctypes.byref(length))


def burst(what, ip, kind, card, first=None):
    began = time.monotonic()
    result = first(ip) if first else ""
    after = time.monotonic() - began
    began = time.monotonic()
    sockets = []
    for port in PORTS:
        sock = socket.socket(type=kind)
        sockets.append(sock)
        sock.setblocking(False)
        if kind == socket.SOCK_STREAM:
            disable_syn_retransmissions(sock)
        if card:
            send_through(sock, CARD)
        try:
            if kind == socket.SOCK_STREAM:
                sock.connect_ex((ip, port))
            else:
                sock.sendto(b"x", (ip, port))
        except OSError as exc:
            print("   blad", exc)
    time.sleep(2.5)
    for sock in sockets:
        sock.close()
    came = [f"{port - 9000}@{(when - began) * 1000:.0f}ms" for when, to, port in packets
            if to == ip and when >= began and port in PORTS]
    asked = [f"{(when - began) * 1000:.0f}ms" for when, to in questions if to == ip and when >= began - after]
    print(f"{what:44} {ip:12} doszlo {len(came)}/8 {came}  pytania ARP {asked} {result} {after:.1f} s")


DELAY = 0.03
receive, send, mac = lab.windows_cable()
CARD = best_route("198.18.0.20").card
threading.Thread(target=serve, args=(receive, send, mac), daemon=True).start()
TCP, UDP = socket.SOCK_STREAM, socket.SOCK_DGRAM

print("nieznany sasiad, odpowiedz ARP po 30 ms")
burst("UDP", "198.18.0.40", UDP, False)
burst("TCP", "198.18.0.41", TCP, False)
burst("UDP z wybrana karta", "198.18.0.42", UDP, True)
burst("TCP z wybrana karta", "198.18.0.43", TCP, True)
burst("TCP po SendARP", "198.18.0.44", TCP, False, send_arp)
burst("TCP po arp_lookup", "198.18.0.45", TCP, True, arp_lookup)
burst("TCP drugi raz, sasiad znany", "198.18.0.45", TCP, True)

print("sasiad, ktory najpierw milczal")
threads = [threading.Thread(target=send_arp, args=(ip,)) for ip in SILENT]
[thread.start() for thread in threads]
[thread.join() for thread in threads]
for ip in sorted(SILENT)[4:]:                       # .24-.27: jeszcze druga proba
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.connect((ip, 9))
        sock.send(b"x")
time.sleep(0.5)
silent.clear()
for number, state in ((20, "Unreachable"), (24, "Incomplete")):
    burst(f"{state}: TCP", f"198.18.0.{number}", TCP, False)
    burst(f"{state}: TCP z wybrana karta", f"198.18.0.{number + 1}", TCP, True)
    burst(f"{state}: TCP po arp_lookup", f"198.18.0.{number + 2}", TCP, True, arp_lookup)
    burst(f"{state}: UDP z wybrana karta", f"198.18.0.{number + 3}", UDP, True)
