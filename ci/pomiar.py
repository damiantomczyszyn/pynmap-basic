"""Jednorazowy pomiar: ktora sonda ginie przy -Pn bez ponowien i co wtedy robi system."""
import contextlib
import ctypes
import json
import socket
import struct
import subprocess
import sys
import time

FILETIME = ctypes.c_ulonglong()
API = ctypes.windll.iphlpapi
STATES = ["Unreachable", "Incomplete", "Probe", "Delay", "Stale", "Reachable", "Permanent"]


def now():
    """Ten sam dokladny zegar w obu procesach."""
    ctypes.windll.kernel32.GetSystemTimePreciseAsFileTime(ctypes.byref(FILETIME))
    return FILETIME.value / 1e7


def state(ip):
    """GetIpNetTable2: [karta:stan]"""
    table = ctypes.c_void_p()
    API.GetIpNetTable2(2, ctypes.byref(table))
    found = []
    for number in range(ctypes.c_ulong.from_address(table.value).value):
        row = ctypes.string_at(table.value + 8 + 88 * number, 88)
        if socket.inet_ntoa(row[4:8]) == ip:
            what = struct.unpack_from("=L", row, 76)[0]
            found.append(f"{struct.unpack_from('=L', row, 28)[0]}:{STATES[what] if what < 7 else what}")
    API.FreeMibTable(table)
    return " ".join(found) or "brak"


def child(ip, variant):
    """Skaner z podsluchem: kiedy pyta system, kiedy laczy sie z portami."""
    sys.path.insert(0, ".")
    from pynmap import cli, discovery, winsock

    log = []
    lookup = winsock.arp_lookup

    class SendArp:
        def __getattr__(self, name):
            return getattr(API, name)

        def SendARP(self, *args):
            began, before = now(), state(ip)
            code = API.SendARP(*args)
            log.append((began, f"SendARP -> {code} po {(now() - began) * 1000:.1f} ms, przed: {before}, po: {state(ip)}"))
            return code

    class Windll:
        iphlpapi = SendArp()

        def __getattr__(self, name):
            return getattr(REAL, name)

    REAL = ctypes.windll

    def arp_lookup(address):
        log.append((now(), f"arp_lookup, stan {state(ip)}"))
        ctypes.windll = Windll()
        try:
            return lookup(address)
        finally:
            ctypes.windll = REAL

    winsock.arp_lookup = arp_lookup
    if variant == "bez pytania":
        discovery.ask_system_arp = lambda _targets: lambda: None
    connect_ex = socket.socket.connect_ex

    class Spy(socket.socket):
        def connect_ex(self, address):
            began = now()
            code = connect_ex(self, address)
            log.append((began, f"connect {address[1]} -> {code}, stan {state(ip)}"))
            return code

        def sendto(self, *args):
            log.append((now(), f"datagram budzacy, stan {state(ip)}"))
            return super().sendto(*args)

    socket.socket = Spy
    with (open("skan.txt", "w", encoding="utf-8") as out, contextlib.redirect_stdout(out),
          contextlib.suppress(SystemExit)):
        cli.main(["-n", "-oJ", "skan.json", "--unprivileged", "-Pn", "--max-retries", "0", "-p", "22,80", ip])
    log.append((now(), f"koniec, stan {state(ip)}"))
    with open("skan.json", encoding="utf-8") as file:
        ports = {port["port"]: port["state"] for port in json.load(file)["hosts"][0]["ports"]}
    print(json.dumps({"log": log, "ports": ports}))


def main():
    import ethernet_lab as lab

    sys.stdout.reconfigure(errors="replace", line_buffering=True)
    extra = [f"198.18.0.{last}" for last in range(20, 60)]
    lab.IN_OUR_NETWORK = (*lab.IN_OUR_NETWORK, *extra)
    wire, real = [], lab.reply_to

    def reply_to(frame, mac, systems):
        when = now()
        reply = real(frame, mac, systems)
        if frame[12:14] == lab.ARP:
            question = frame[20:22] == b"\0\1"
            to = "wszystkich" if frame[:6] == b"\xff" * 6 else "jednego"
            wire.append((when, socket.inet_ntoa(frame[38:42]),
                         f"    kabel: {'pytanie' if question else 'odpowiedz'} ARP do {to}, odpowiadamy: {bool(reply)}"))
        elif frame[12:14] == lab.IPV4:
            body = frame[14:]
            start = (body[0] & 15) * 4
            port = int.from_bytes(body[start + 2:start + 4], "big")
            wire.append((when, socket.inet_ntoa(body[16:20]),
                         f"    kabel: pakiet proto {body[9]} port {port} flagi {body[start + 13] if body[9] == 6 else '-'}, odpowiadamy: {bool(reply)}"))
        return reply

    lab.reply_to = reply_to
    began = now()
    lab.start_network()
    alive = now()
    print(f"siec odpowiada po {alive - began:.1f} s")
    failed = 0
    for number, ip in enumerate([lab.NEIGHBOUR, *extra]):
        variant = "bez pytania" if number % 4 == 3 else "z pytaniem"
        before, started = state(ip), now()
        done = subprocess.run([sys.executable, "-X", "utf8", __file__, ip, variant],
                              capture_output=True, text=True, encoding="utf-8")
        time.sleep(0.05)
        try:
            result = json.loads(done.stdout.strip().split("\n")[-1])
        except (ValueError, IndexError):
            print(done.stdout[-500:], done.stderr[-1500:])
            continue
        bad = "filtered" in result["ports"].values()
        failed += bad
        print(f"{'ZGUBIONE' if bad else 'dobrze  '} {ip} {variant} +{started - alive:.1f} s {result['ports']} stan przed: {before}")
        if bad or number < 2:
            events = [(when, what) for when, what in result["log"]]
            events += [(when, what) for when, address, what in list(wire) if address == ip and when >= started - 0.5]
            for when, what in sorted(events):
                print(f"     {(when - started) * 1000:8.1f} ms  {what}")
    print("zgubione:", failed)
    print("wszystko do .10 przed skanem:", [f"{(when - alive) * 1000:.0f}" for when, address, _what in wire if address == lab.NEIGHBOUR][:6])


if __name__ == "__main__":
    child(*sys.argv[1:]) if len(sys.argv) > 1 else main()
