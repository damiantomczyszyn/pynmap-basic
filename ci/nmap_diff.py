#!/usr/bin/env python3
"""
Test różnicowy: pynmap kontra prawdziwy nmap, te same polecenia, ten sam cel.

Stawia odizolowaną sieć (przestrzeń nazw + veth, bez wyjścia na świat) z
hostem, którego każdy port zachowuje się inaczej, uruchamia oba programy
i porównuje wyniki z -oX. Każda różnica oblewa test.

    sudo python3 ci/nmap_diff.py            # wymaga: nmap, nft, ip (iproute2)
    sudo python3 ci/nmap_diff.py xmas       # tylko scenariusze z "xmas" w nazwie

To jedyny test, który sprawdza projekt względem jego celu. Testy jednostkowe
mówią tylko, że kod robi to, co autor uznał za zachowanie nmapa.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

NETNS = "pynmap-lab"
OUTSIDE, INSIDE = "pynmap-lab0", "pynmap-lab1"
SCANNER, TARGET, NETWORK = "198.18.99.1", "198.18.99.2", "198.18.99.0"   # RFC 2544
BROADCAST = "198.18.99.255"

# Najdłuższy scenariusz trwa w obu programach niecałe 4 s
TIME_LIMIT_S = 40

# Co robi port. Reszta odpowiada zwykłym RST od jądra.
LISTENING = (22, 80, 3306)
FIREWALL = """
table inet lab {
  chain input {
    type filter hook input priority 0; policy accept;
    tcp dport 100-1099 drop
    tcp dport 81-84 reject with icmp type admin-prohibited
    tcp dport 85 reject with icmp type port-unreachable
    tcp dport 86 reject with icmp type host-unreachable
    tcp dport 87 reject with icmp type net-unreachable
    tcp dport 88 reject with icmp type host-prohibited
    tcp dport 89 reject with icmp type net-prohibited
    tcp dport 90 reject with icmp type prot-unreachable
    tcp dport 91 reject with tcp reset
  }
}
"""
SERVER = """
import selectors, socket, sys
selector = selectors.DefaultSelector()
for port in map(int, sys.argv[1:]):
    server = socket.create_server(("0.0.0.0", port), backlog=128)
    selector.register(server, selectors.EVENT_READ)
print("gotowe", flush=True)
while True:
    for key, _ in selector.select():
        key.fileobj.accept()[0].close()
"""


def sh(*command: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs)


@contextlib.contextmanager
def lab():
    """Izolowana sieć z jednym hostem; sprząta po sobie także po błędzie."""
    inside = ("ip", "netns", "exec", NETNS)
    server = None
    remove_lab()     # pozostałość po przebiegu zabitym przez SIGKILL
    try:
        sh("ip", "netns", "add", NETNS)
        sh("ip", "link", "add", OUTSIDE, "type", "veth", "peer", "name", INSIDE, "netns", NETNS)
        sh("ip", "addr", "add", f"{SCANNER}/24", "dev", OUTSIDE)
        sh("ip", "link", "set", OUTSIDE, "up")
        sh(*inside, "ip", "addr", "add", f"{TARGET}/24", "dev", INSIDE)
        sh(*inside, "ip", "link", "set", INSIDE, "up")
        sh(*inside, "ip", "link", "set", "lo", "up")
        # Bez limitu błędów ICMP powody są powtarzalne. Z limitem część portów
        # odpowiadałaby raz "admin-prohibited", a raz wcale.
        sh(*inside, "sysctl", "-qw", "net.ipv4.icmp_ratelimit=0")
        sh(*inside, "nft", "-f", "-", input=FIREWALL)
        server = subprocess.Popen(
            [*inside, sys.executable, "-I", "-c", SERVER, *map(str, LISTENING)],
            stdout=subprocess.PIPE, text=True,
        )
        server.stdout.readline()
        yield
    finally:
        if server is not None:
            server.kill()
            server.wait()
        remove_lab()


def remove_lab() -> None:
    subprocess.run(["ip", "link", "del", OUTSIDE], capture_output=True)
    subprocess.run(["ip", "netns", "del", NETNS], capture_output=True)


# ---------------------------------------------------------------------------
# Odczyt i porównanie wyników
# ---------------------------------------------------------------------------


def expand(ranges: str) -> list[int]:
    ports = []
    for part in filter(None, ranges.split(",")):
        low, _, high = part.partition("-")
        ports.extend(range(int(low), int(high or low) + 1))
    return ports


def read_report(path: Path, what: str) -> dict:
    """
    Wynik jako słownik, niezależny od tego, które porty program zwinął.

    what: "ports"   {adres: {port: (stan, powód)}}
          "hosts"   {adres: (stan, powód)}
          "targets" {adres: "cel"}
          "scanned" {port: "skanowany"} — z samej listy zamówionych portów
    """
    root = ET.parse(path).getroot()
    if what == "scanned":
        return dict.fromkeys(expand(root.find("scaninfo").get("services")), "skanowany")
    result = {}
    for host in root.findall("host"):
        address = next(a.get("addr") for a in host.findall("address") if "ip" in a.get("addrtype"))
        status = host.find("status")
        if what == "targets":
            result[address] = "cel"
        elif what == "hosts":
            result[address] = (status.get("state"), status.get("reason"))
        else:
            ports = {}
            for extra in host.iterfind("ports/extraports"):
                for reason in extra:
                    for port in expand(reason.get("ports")):
                        ports[port] = (extra.get("state"), reason.get("reason"))
            for port in host.iterfind("ports/port"):
                state = port.find("state")
                ports[int(port.get("portid"))] = (state.get("state"), state.get("reason"))
            result[address] = ports
    return result


def differences(nmap: dict, pynmap: dict, prefix: str = "") -> list[str]:
    lines = []
    for key in sorted(nmap.keys() | pynmap.keys(), key=str):
        theirs, ours = nmap.get(key), pynmap.get(key)
        if isinstance(theirs, dict) and isinstance(ours, dict):
            lines += differences(theirs, ours, f"{prefix}{key}:")
        elif theirs != ours:
            lines.append(f"{prefix}{key}  nmap: {theirs}  pynmap: {ours}")
    return lines


@dataclass(frozen=True)
class Scenario:
    name: str
    arguments: str
    what: str = "ports"

    def run(self, directory: Path) -> tuple[list[str], float, float]:
        times, reports = [], []
        for program in (["nmap"], [sys.executable, "-m", "pynmap"]):
            path = directory / f"{self.name}-{len(times)}.xml".replace(" ", "_")
            started = time.perf_counter()
            problem = ""
            try:
                done = subprocess.run(
                    [*program, "-n", *self.arguments.split(), "-oX", str(path)],
                    cwd=ROOT, capture_output=True, text=True, timeout=TIME_LIMIT_S,
                )
                if done.returncode != 0:
                    problem = f"kod wyjścia {done.returncode}: {done.stderr.strip()[-300:]}"
            except subprocess.TimeoutExpired:
                problem = f"nie skończył w {TIME_LIMIT_S} s"
            times.append(time.perf_counter() - started)
            if problem:
                return [f"{program[-1]}: {problem}"], *[*times, 0.0][:2]
            reports.append(path)
        problems = differences(*(read_report(path, self.what) for path in reports))
        problems += invalid_xml(reports[1])
        # Zapas na start interpretera i losową kolejność. Poprzedni silnik
        # potrzebował na skan "syn" ponad dwóch minut.
        if times[1] > 2 * times[0] + 3:
            problems.append(f"za wolno: nmap {times[0]:.1f} s, pynmap {times[1]:.1f} s")
        return problems, *times


def invalid_xml(path: Path) -> list[str]:
    """Zgodność ze schematem nmapa, jeśli jest pod ręką razem z xmllint."""
    dtd = Path("/usr/share/nmap/nmap.dtd")
    if not (dtd.exists() and shutil.which("xmllint")):
        return []
    # schemat dopuszcza wyłącznie scanner="nmap", a my się nie podszywamy
    text = path.read_text(encoding="utf-8").replace('scanner="pynmap-basic"', 'scanner="nmap"')
    done = subprocess.run(["xmllint", "--noout", "--dtdvalid", str(dtd), "-"],
                          input=text, capture_output=True, text=True)
    return [f"XML niezgodny z nmap.dtd: {done.stderr.strip()[:300]}"] if done.returncode else []


# Portów własnego adresu nie porównujemy. nmap 7.98 podaje je wszystkie jako
# "filtered" (7.94 na tej samej maszynie: "closed", zgodnie z prawdą). Naszego
# skanera pilnuje tam tests/test_scan_raw.py.
SUBNET = f"--exclude {SCANNER} {NETWORK}"

WIDE = f"-T4 -p 1-1200 {TARGET}"
NARROW = f"-T4 -p 1-130 {TARGET}"

SCENARIOS = [
    Scenario("syn", f"-sS {WIDE}"),
    Scenario("connect", f"-sT {WIDE}"),
    Scenario("syn -Pn", f"-sS -Pn --disable-arp-ping -T5 -p 20-90,1095-1110 {TARGET}"),
    Scenario("syn port źródłowy", f"-sS -g 53 {NARROW}"),
    Scenario("ack", f"-sA {NARROW}"),
    Scenario("window", f"-sW {NARROW}"),
    Scenario("fin", f"-sF {NARROW}"),
    Scenario("null", f"-sN {NARROW}"),
    Scenario("xmas", f"-sX {NARROW}"),
    Scenario("maimon", f"-sM {NARROW}"),
    Scenario("scanflags", f"-sS --scanflags SYNPSH {NARROW}"),
    Scenario("bez retransmisji", f"-sS --max-retries 0 {NARROW}"),
    Scenario("kilka hostów", f"-sS -T4 -p 22,80,85,100,2000 {SUBNET}/29"),
    Scenario("cała sieć", f"-sS -T4 -p 22,80,85,2000 {SUBNET}/24"),
    # -Pn nie wyłącza ARP przed skanem surowym, tylko przed -sT
    Scenario("sieć lokalna z -Pn", f"-sS -Pn -T4 -p 22,80 {NETWORK}/24", "hosts"),
    Scenario("-Pn bez arp", f"-sS -Pn --disable-arp-ping -T4 -p 22,80 {SUBNET}/29"),
    Scenario("connect -Pn", f"-sT -Pn -T4 -p 22,80 {NETWORK}/29", "hosts"),
    Scenario("rozgłoszeniowy syn", f"-sS -Pn --disable-arp-ping -T4 -p 22,80 {BROADCAST}"),
    Scenario("rozgłoszeniowy connect", f"-sT -Pn -T4 -p 22,80 {BROADCAST}"),
    Scenario("wykrywanie arp", f"-sn {NETWORK}/24", "hosts"),
    Scenario("wykrywanie domyślne", f"-sn --disable-arp-ping {TARGET} {SCANNER}", "hosts"),
    Scenario("wykrywanie echo", f"-sn -PE --disable-arp-ping {TARGET}", "hosts"),
    Scenario("wykrywanie timestamp", f"-sn -PP --disable-arp-ping {TARGET}", "hosts"),
    Scenario("wykrywanie syn", f"-sn -PS22 --disable-arp-ping {TARGET}", "hosts"),
    Scenario("wykrywanie syn zamknięty", f"-sn -PS2000 --disable-arp-ping {TARGET}", "hosts"),
    Scenario("wykrywanie ack", f"-sn -PA --disable-arp-ping {TARGET}", "hosts"),
    Scenario("wykrywanie zablokowane", f"-sn -v -PS100,200 -PA300 --disable-arp-ping {TARGET}",
             "hosts"),
    Scenario("lista celów", f"-sL {NETWORK}/28 198.18.98-99.7,30-32 --exclude {NETWORK}/30",
             "targets"),
    Scenario("porty domyślne", "-sS 127.0.0.1", "scanned"),
    Scenario("porty -F", "-sS -F 127.0.0.1", "scanned"),
    Scenario("porty --top-ports", "-sS --top-ports 2345 127.0.0.1", "scanned"),
    Scenario("porty zakresy", "-sS -p -20,ssh,http,8000-8010,65530- "
                              "--exclude-ports 5-7,8005 127.0.0.1", "scanned"),
]


def main() -> int:
    if os.geteuid() != 0:
        print("nmap_diff: wymaga roota (przestrzenie nazw i surowe sockety)", file=sys.stderr)
        return 2
    missing = [tool for tool in ("nmap", "nft", "ip") if not shutil.which(tool)]
    if missing:
        print(f"nmap_diff: brakuje: {', '.join(missing)}", file=sys.stderr)
        return 2

    # przerwany z zewnątrz też ma posprzątać sieć
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    wanted = sys.argv[1] if len(sys.argv) > 1 else ""
    scenarios = [s for s in SCENARIOS if wanted in s.name]
    failed = 0
    with lab(), tempfile.TemporaryDirectory() as tmp, \
            concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {s: pool.submit(s.run, Path(tmp)) for s in scenarios}
        for scenario, job in jobs.items():
            problems, nmap_s, pynmap_s = job.result()
            failed += bool(problems)
            print(f"{'RÓŻNICA' if problems else 'zgodne ':<8} {scenario.name:<26} "
                  f"nmap {nmap_s:5.1f} s   pynmap {pynmap_s:5.1f} s   {scenario.arguments}")
            for line in problems[:15]:
                print(f"           {line}")
            if len(problems) > 15:
                print(f"           ... i {len(problems) - 15} dalszych")

    print(f"\n{len(scenarios) - failed} z {len(scenarios)} scenariuszy zgodnych z nmapem")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
