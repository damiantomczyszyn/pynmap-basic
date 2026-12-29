"""Jednorazowy pomiar: czy ponowny start sterownika Npcap 0.96 potrafi zawiesic system i w ktorym miejscu."""
import subprocess
import sys
import time

import ethernet_lab as lab

sys.stdout.reconfigure(errors="replace", line_buffering=True)
START = time.monotonic()
BUDGET = float(sys.argv[1])


def command(*words, limit=60):
    started = time.monotonic()
    process = subprocess.Popen(words, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    try:
        out = process.communicate(timeout=limit)[0]
    except subprocess.TimeoutExpired:
        process.kill()
        return None, time.monotonic() - started, "PRZEKROCZONY CZAS"
    return process.returncode, time.monotonic() - started, " | ".join(out.split("\n"))[-300:]


def powershell(script):
    return command("powershell", "-NoProfile", "-NonInteractive", "-Command",
                   "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\n" + script)


def open_card():
    started = time.monotonic()
    guid, _mac = lab.powershell(lab.THEIR_CARD).split()
    card = lab.wait_for_card(f"NPF_{guid}")
    card.close()
    return 0, time.monotonic() - started, ""


def loopback():
    code, took, out = command(sys.executable, "-X", "utf8", "-m", "pynmap", "-n", "-Pn", "-sS", "-p", "1", "127.0.0.1", "--reason")
    return (0 if "1/tcp closed" in out else 99), took, "" if "1/tcp closed" in out else out


STAGES = (
    ("usuniecie kart", lambda: powershell("Get-VMSwitch | Where-Object Name -eq pynmap | Remove-VMSwitch -Force")),
    ("nowe karty", lambda: powershell(lab.NEW_CARDS)),
    ("net stop", lambda: command("net", "stop", "npcap")),
    ("net start", lambda: command("net", "start", "npcap")),
    ("otwarcie karty", open_card),
    ("petla lokalna", loopback),
)
number = 0
while time.monotonic() - START < BUDGET:
    number += 1
    times = []
    for name, stage in STAGES:
        try:
            code, took, out = stage()
        except Exception as exc:
            code, took, out = 98, 0, repr(exc)[-300:]
        times.append(f"{name} {took:.1f}")
        if code:
            print(f"#{number} ZLE na etapie: {name}, kod {code}, {took:.1f} s: {out}")
            print("   wczesniej:", ", ".join(times))
            for words in (("sc", "queryex", "npcap"), ("netsh", "advfirewall", "show", "currentprofile", "state"),
                          (sys.executable, "-c", "import socket,time; t=time.time(); print(socket.getaddrinfo('localhost', 80)[:1], time.time()-t)")):
                print("  ", words[:2], command(*words, limit=40))
            raise SystemExit(1)
    print(f"#{number} dobrze: " + ", ".join(times))
print(f"{number} razy bez klopotu")
