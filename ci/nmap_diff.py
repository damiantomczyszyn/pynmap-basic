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
import json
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
# Drugi host, z domyślnym w Linuksie limitem: jeden błąd ICMP na sekundę
LIMITED_NETNS, LIMITED_OUTSIDE, LIMITED_INSIDE = "pynmap-lim", "pynmap-lim0", "pynmap-lim1"
LIMITED_SCANNER, LIMITED = "198.18.97.1", "198.18.97.2"

# Najdłuższy scenariusz trwa w obu programach kilkanaście sekund
TIME_LIMIT_S = 60

# Co robi port. Reszta odpowiada jak zwykle: RST albo ICMP port unreachable.
LISTENING = (22, 80, 3306)
UDP_ECHO, UDP_EMPTY, UDP_SILENT = (7, 53, 5353), (301,), (300,)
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
    udp dport 100-109 drop
    udp dport 200 reject with icmp type admin-prohibited
    udp dport 201 reject with icmp type port-unreachable
    udp dport 202 reject with icmp type host-unreachable
    udp dport 203 reject with icmp type net-unreachable
    udp dport 204 reject with icmp type host-prohibited
    udp dport 205 reject with icmp type net-prohibited
    udp dport 206 reject with icmp type prot-unreachable
  }
}
"""
SERVER = """
import json, selectors, socket, sys
tcp, echo, empty, silent = json.loads(sys.argv[1])
selector = selectors.DefaultSelector()
for port in tcp:
    server = socket.create_server(("0.0.0.0", port), backlog=128)
    selector.register(server, selectors.EVENT_READ, lambda s: s.accept()[0].close())
def answer(reply):
    def handle(sock):
        data, peer = sock.recvfrom(2048)
        if reply is not None:
            sock.sendto(reply(data), peer)
    return handle
for ports, reply in ((echo, lambda data: data or b"?"), (empty, lambda _: b""), (silent, None)):
    for port in ports:
        sock = socket.socket(type=socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", port))
        selector.register(sock, selectors.EVENT_READ, answer(reply))
print("gotowe", flush=True)
while True:
    for key, _ in selector.select():
        key.data(key.fileobj)
"""


def sh(*command: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs)


def add_host(netns: str, outside: str, inside: str, scanner: str, target: str, limit: int):
    """Host w osobnej przestrzeni nazw, połączony z nami kablem veth."""
    run_inside = ("ip", "netns", "exec", netns)
    sh("ip", "netns", "add", netns)
    sh("ip", "link", "add", outside, "type", "veth", "peer", "name", inside, "netns", netns)
    sh("ip", "addr", "add", f"{scanner}/24", "dev", outside)
    sh("ip", "link", "set", outside, "up")
    sh(*run_inside, "ip", "addr", "add", f"{target}/24", "dev", inside)
    sh(*run_inside, "ip", "link", "set", inside, "up")
    sh(*run_inside, "ip", "link", "set", "lo", "up")
    sh(*run_inside, "sysctl", "-qw", f"net.ipv4.icmp_ratelimit={limit}")
    if not limit:
        # Jest jeszcze limit wspólny dla wszystkich odbiorców, a scenariusze
        # idą równolegle. Osobny w każdej przestrzeni nazw od Linuksa 6.12;
        # starszego nie ruszamy, bo dotyczyłby całej maszyny.
        for name in ("icmp_msgs_per_sec", "icmp_msgs_burst"):
            subprocess.run([*run_inside, "sysctl", "-qw", f"net.ipv4.{name}=100000"],
                           capture_output=True)
    return run_inside


@contextlib.contextmanager
def lab():
    """Izolowana sieć; sprząta po sobie także po błędzie."""
    server = None
    remove_lab()     # pozostałość po przebiegu zabitym przez SIGKILL
    try:
        # Bez limitu błędów ICMP powody są powtarzalne. Z limitem część portów
        # odpowiadałaby raz "admin-prohibited", a raz wcale.
        inside = add_host(NETNS, OUTSIDE, INSIDE, SCANNER, TARGET, limit=0)
        add_host(LIMITED_NETNS, LIMITED_OUTSIDE, LIMITED_INSIDE, LIMITED_SCANNER, LIMITED,
                 limit=1000)
        sh(*inside, "nft", "-f", "-", input=FIREWALL)
        ports = json.dumps([LISTENING, UDP_ECHO, UDP_EMPTY, UDP_SILENT])
        server = subprocess.Popen(
            [*inside, sys.executable, "-I", "-c", SERVER, ports],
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
    for interface, netns in ((OUTSIDE, NETNS), (LIMITED_OUTSIDE, LIMITED_NETNS)):
        subprocess.run(["ip", "link", "del", interface], capture_output=True)
        subprocess.run(["ip", "netns", "del", netns], capture_output=True)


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

    what: "ports"   {adres: {port/protokół: (stan, powód)}}
          "hosts"   {adres: (stan, powód)}
          "targets" {adres: "cel"}
          "scanned" {port/protokół: "skanowany"} — z samej listy zamówionych portów
    """
    root = ET.parse(path).getroot()
    if what == "scanned":
        return {
            f"{port}/{info.get('protocol')}": "skanowany"
            for info in root.findall("scaninfo") for port in expand(info.get("services"))
        }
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
                        ports[f"{port}/{reason.get('proto')}"] = (
                            extra.get("state"), reason.get("reason"))
            for port in host.iterfind("ports/port"):
                state = port.find("state")
                ports[f"{port.get('portid')}/{port.get('protocol')}"] = (
                    state.get("state"), state.get("reason"))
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
    pause_s: float = 0.0       # przerwa między programami, żeby cel doszedł do siebie

    def run(self, directory: Path) -> tuple[list[str], float, float]:
        times, reports = [], []
        for program in (["nmap"], [sys.executable, "-m", "pynmap"]):
            time.sleep(self.pause_s if times else 0)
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
        if problems:      # np. "Skipping 198.18.99.2 (...)", czego w XML-u nie widać
            problems += [f"pynmap: {line}" for line in (done.stdout + done.stderr).splitlines()
                         if line.startswith(("Skipping", "Skan przerwany", "Uwaga", "pynmap:"))]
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
UDP_PORTS = "-p 1-130,200-206,300-301,5353"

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
    Scenario("wykrywanie udp", f"-sn -PU --disable-arp-ping {TARGET}", "hosts"),
    Scenario("wykrywanie udp otwarty", f"-sn -PU7 --disable-arp-ping {TARGET}", "hosts"),
    Scenario("wykrywanie udp odmowa", f"-sn -PU2000 --disable-arp-ping {TARGET}", "hosts"),
    Scenario("wykrywanie udp cisza", f"-sn -v -PU100 --disable-arp-ping {TARGET}", "hosts"),
    Scenario("udp", f"-sU -T4 {UDP_PORTS} {TARGET}"),
    Scenario("udp -T3", f"-sU {UDP_PORTS} {TARGET}"),
    Scenario("udp port źródłowy", f"-sU -g 53 -T4 {UDP_PORTS} {TARGET}"),
    Scenario("udp cała sieć", f"-sU -T4 -p 7,53,69,100,200 {SUBNET}/24"),
    Scenario("udp rozgłoszeniowy", f"-sU -Pn --disable-arp-ping -T4 -p 53,69 {BROADCAST}"),
    Scenario("syn i udp", f"-sS -sU -T4 -p T:20-100,U:50-60,100,200-206,300 {TARGET}"),
    Scenario("connect i udp", f"-sT -sU -T4 -p 22,53,80,201,300 {TARGET}"),
    # Zamknięte porty odpowiadają tu raz na sekundę. Kto nie zwolni, uzna je za otwarte.
    Scenario("udp z limitem icmp", f"-sU -p 400-414 {LIMITED}", pause_s=7),
    Scenario("lista celów", f"-sL {NETWORK}/28 198.18.98-99.7,30-32 --exclude {NETWORK}/30",
             "targets"),
    Scenario("porty domyślne", "-sS 127.0.0.1", "scanned"),
    Scenario("porty -F", "-sS -F 127.0.0.1", "scanned"),
    Scenario("porty --top-ports", "-sS --top-ports 2345 127.0.0.1", "scanned"),
    Scenario("porty zakresy", "-sS -p -20,ssh,http,8000-8010,65530- "
                              "--exclude-ports 5-7,8005 127.0.0.1", "scanned"),
    Scenario("porty domyślne udp", "-sU 127.0.0.1", "scanned"),
    Scenario("porty -F udp", "-sU -sS -F 127.0.0.1", "scanned"),
    Scenario("porty obu protokołów", "-sS -sU -p domain,T:http*,U:-5,snmp* 127.0.0.1", "scanned"),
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
