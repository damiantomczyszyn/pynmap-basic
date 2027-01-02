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

import base64
import concurrent.futures
import contextlib
import functools
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

import impostor_host

from pynmap.os_db import TestLine, generalised, satisfies

ROOT = Path(__file__).resolve().parent.parent
NMAP_DATA = Path("/usr/share/nmap")

# Każdy host to przestrzeń nazw pynmap-<nazwa>. W sieci numer N (RFC 2544) skaner ma
# adres 198.18.N.1, a cel 198.18.N.2.
SCANNER, TARGET, NETWORK = "198.18.99.1", "198.18.99.2", "198.18.99.0"
BROADCAST = "198.18.99.255"
LIMITED = "198.18.97.2"                 # z domyślnym w Linuksie limitem: jeden błąd ICMP na sekundę
SERVICE_HOST = "198.18.96.2"            # na każdym porcie inna odpowiedź z tests/service_samples.py
SCRIPT_HOST = "198.18.95.2"             # rozmawia ze skryptami: ci/script_host.py
SILENT_PORT, FIRST_SERVICE_PORT = 30000, 30001

# Sieć do --traceroute. Host 83.4 odpowiada tylko na echo, 83.5 na nic, a router r4 nie
# przyznaje się, że wyrzucił pakiet. W IPv6 sieć numer N to fd00:N::/64.
#
#     skaner ─80─ r1 ─81─ r2 ─82─ r3 ─83─ lan3 (83.2 do 83.5)
#                         └──84─ r4 ─85─ lan4 (85.2 i 85.3)
CABLES = (("", 80, "r1"), ("r1", 81, "r2"), ("r2", 82, "r3"), ("r3", 83, "lan3"),
          ("r2", 84, "r4"), ("r4", 85, "lan4"))
ROUTES = (                              # kto, do jakiej sieci (None: wszędzie), przez jaki adres
    *(("", net, "80.2") for net in range(81, 86)),
    ("r1", None, "81.2"), ("r2", 80, "81.1"), ("r2", 83, "82.2"), ("r2", 85, "84.2"),
    ("r3", None, "82.1"), ("r4", None, "84.1"), ("lan3", None, "83.1"), ("lan4", None, "85.1"),
)
MORE_ADDRESSES = (("lan3", "83.3"), ("lan3", "83.4"), ("lan3", "83.5"), ("lan4", "85.3"))
HOSTS = ("lab", "lim", "srv", "skr", *(right for _left, _net, right in CABLES),
         *(f"stado{net}" for net in impostor_host.HERDS))
HAS_IPV6 = Path("/proc/net/if_inet6").exists()
SILENT_HOSTS = """
table inet lab {
  chain input {
    type filter hook input priority 0; policy accept;
    ip daddr 198.18.83.4 icmp type != echo-request drop
    ip daddr 198.18.83.4 meta l4proto != icmp drop
    ip daddr 198.18.83.5 drop
  }
}
"""
SILENT_ROUTER = """
table inet lab {
  chain output {
    type filter hook output priority 0; policy accept;
    icmp type time-exceeded drop
    icmpv6 type time-exceeded drop
  }
}
"""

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


# Usługi do -sV. Każda to [protokół, port, zachowanie, dane w base64]:
#   banner   przedstawia się od razu      reply    odpowiada na cokolwiek
#   split    baner w dwóch częściach      late     baner po 3 s
#   wrapped  rozłącza się od razu         hangup   rozłącza się po pierwszym słowie
#   silent   słucha i milczy              tls      jak reply, ale wewnątrz TLS
# Poza milczącą każda rozłącza się po pierwszym pytaniu, żeby nierozpoznane nie
# kosztowały kilkunastu timeoutów.
SERVICES = """
import asyncio, base64, json, ssl, sys
services = json.load(sys.stdin)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1])
class Datagrams(asyncio.DatagramProtocol):
    def __init__(self, data): self.data = data
    def connection_made(self, transport): self.transport = transport
    def datagram_received(self, _data, peer): self.transport.sendto(self.data, peer)
def handler(mode, data):
    async def handle(reader, writer):
        try:
            if mode in ("banner", "split", "late"):
                await asyncio.sleep(3 if mode == "late" else 0)
                half = len(data) // 2 if mode == "split" else 0
                writer.write(data[:half])
                await asyncio.sleep(0.5 if half else 0)
                writer.write(data[half:])
                await reader.read(4096)
            elif mode == "silent":
                while await reader.read(4096): pass
            elif mode != "wrapped" and await reader.read(4096) and mode != "hangup":
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        writer.close()
    return handle
async def main():
    loop = asyncio.get_running_loop()
    for protocol, port, mode, text in services:
        data = base64.b64decode(text)
        if protocol == "udp":
            await loop.create_datagram_endpoint(
                lambda data=data: Datagrams(data), local_addr=("0.0.0.0", port))
        else:
            await asyncio.start_server(handler(mode, data), "0.0.0.0", port,
                                       ssl=context if mode == "tls" else None, backlog=50)
    print("gotowe", flush=True)
    await asyncio.Event().wait()
asyncio.run(main())
"""


def fake_services() -> list[tuple[str, int, str, bytes]]:
    """Po jednej usłudze na każdą próbkę odpowiedzi i kilka o dziwnych zwyczajach."""
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    from service_samples import BUILT, LIVE

    from pynmap.service_probes import BUILTIN_PROBES, load_probes

    ssh, web = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n", b"HTTP/1.1 200 OK\r\n" \
        b"Server: nginx/1.24.0 (Ubuntu)\r\nContent-Length: 2\r\n\r\nok"
    tcp = [
        ("split", ssh), ("late", ssh), ("wrapped", b""), ("hangup", b""), ("tls", web),
        ("banner", b"witaj, to moj serwer\r\n"), ("reply", b"nie rozumiem\r\n"),
    ]
    udp: dict[int, bytes] = {}
    ports = {(probe.protocol.value, probe.name): sorted(probe.ports)
             for probe in load_probes(str(BUILTIN_PROBES)).probes}
    for sample in LIVE + BUILT:
        if sample.protocol == "udp":
            udp.setdefault(ports["udp", sample.probe][0], sample.reply)
        elif sample.name != "ssl":              # sam początek TLS to dla nmapa zerwana rozmowa
            tcp.append(("banner" if sample.probe == "NULL" else "reply", sample.reply))
    return [
        ("tcp", SILENT_PORT, "silent", b""),
        *(("tcp", FIRST_SERVICE_PORT + n, *service) for n, service in enumerate(tcp)),
        *(("udp", port, "reply", data) for port, data in udp.items()),
    ]


def sh(*command: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=True, capture_output=True, text=True, **kwargs)


def inside(name: str) -> tuple[str, ...]:
    """Początek polecenia, które ma się wykonać na danym hoście; "" to my."""
    return ("ip", "netns", "exec", f"pynmap-{name}") if name else ()


def add_host(name: str, icmp_limit_ms: int = 0) -> None:
    """
    Nowa przestrzeń nazw. Bez limitu błędów ICMP powody są powtarzalne.

    Z limitem część portów odpowiadałaby raz "admin-prohibited", a raz wcale.
    Przekazywanie pakietów przestrzeń dziedziczy po maszynie, a włącza je tam na przykład
    Docker. Host, który nie jest routerem, odsyłałby wtedy błędy zamiast milczeć.
    """
    sh("ip", "netns", "add", f"pynmap-{name}")
    sh(*inside(name), "ip", "link", "set", "lo", "up")
    limit = f"icmp_ratelimit={icmp_limit_ms}" if icmp_limit_ms else "icmp_ratemask=0"
    sh(*inside(name), "sysctl", "-qw", f"net.ipv4.{limit}", "net.ipv4.ip_forward=0")


def cable(left: str, net: int, right: str) -> None:
    """Łączy dwa hosty kablem veth i nadaje końcom adresy .1 i .2."""
    ours, theirs = f"pynmap-{right}", f"pynmap-{left or 'my'}"
    sh(*inside(left), "ip", "link", "add", ours, "type", "veth",
       "peer", "name", theirs, "netns", f"pynmap-{right}")
    for name, interface, address in ((left, ours, f"{net}.1"), (right, theirs, f"{net}.2")):
        sh(*inside(name), "ip", "link", "set", interface, "up")
        add_address(name, interface, address)


def add_address(name: str, interface: str, address: str) -> None:
    sh(*inside(name), "ip", "addr", "add", f"198.18.{address}/24", "dev", interface)
    if HAS_IPV6:
        sh(*inside(name), "ip", "addr", "add", f"{ipv6(address)}/64", "dev", interface, "nodad")


def ipv6(address: str) -> str:
    net, _, host = address.partition(".")
    return f"fd00:{net}::{host}"


def add_routers() -> None:
    for _left, _net, name in CABLES:
        add_host(name)
        sh(*inside(name), "sysctl", "-qw", "net.ipv4.ip_forward=1")
        if HAS_IPV6:
            sh(*inside(name), "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1",
               "net.ipv6.icmp.ratelimit=0")
    for ends in CABLES:
        cable(*ends)
    for name, address in MORE_ADDRESSES:
        add_address(name, f"pynmap-r{name[-1]}", address)
    for name, net, via in ROUTES:
        sh(*inside(name), "ip", "route", "add", f"198.18.{net}.0/24" if net else "default",
           "via", f"198.18.{via}")
        if HAS_IPV6:
            sh(*inside(name), "ip", "-6", "route", "add", f"fd00:{net}::/64" if net else "default",
               "via", ipv6(via))
    sh(*inside("lan3"), "nft", "-f", "-", input=SILENT_HOSTS)
    sh(*inside("r4"), "nft", "-f", "-", input=SILENT_ROUTER)


@contextlib.contextmanager
def lab(directory: Path):
    """Izolowana sieć; sprząta po sobie także po błędzie."""
    servers = []

    def serve(name: str, *script: str, **kwargs) -> subprocess.Popen:
        servers.append(subprocess.Popen(
            [*inside(name), sys.executable, *script], stdout=subprocess.PIPE, text=True, **kwargs))
        return servers[-1]

    remove_lab()     # pozostałość po przebiegu zabitym przez SIGKILL
    try:
        add_host("lab")
        cable("", 99, "lab")
        sh(*inside("lab"), "nft", "-f", "-", input=FIREWALL)
        serve("lab", "-I", "-c", SERVER, json.dumps([LISTENING, UDP_ECHO, UDP_EMPTY, UDP_SILENT]))
        add_host("lim", icmp_limit_ms=1000)
        cable("", 97, "lim")
        add_routers()
        serve("lan3", "-I", "-c", SERVER, json.dumps([[80], [53], [], []]))

        certificate = directory / "cert.pem"
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
           "-subj", "/C=PL/ST=Mazowieckie/O=Laboratorium/CN=lab.example",
           "-addext", "subjectAltName=DNS:lab.example,DNS:*.lab.example,IP:198.18.95.2",
           "-keyout", str(directory / "key.pem"), "-out", str(certificate))
        with certificate.open("a") as file:
            file.write((directory / "key.pem").read_text())
        add_host("srv")
        cable("", 96, "srv")
        services = serve("srv", "-I", "-c", SERVICES, str(certificate), stdin=subprocess.PIPE)
        json.dump([[*service, base64.b64encode(data).decode()]
                   for *service, data in FAKE_SERVICES], services.stdin)
        services.stdin.close()
        add_host("skr")
        cable("", 95, "skr")
        serve("skr", str(ROOT / "ci/script_host.py"), str(certificate), SCRIPT_HOST)
        for net in impostor_host.HERDS:
            add_host(f"stado{net}")
            cable("", net, f"stado{net}")
            sh("ip", "route", "add", f"198.19.{net}.0/24", "via", impostor_host.router(net))
            serve(f"stado{net}", str(ROOT / "ci/impostor_host.py"), "pynmap-my", str(net))
        # Tu jądro też próbuje przesłać pakiet dalej i nie ma dokąd, więc skaner dostaje
        # "network unreachable" tuż przed odpowiedzią udawanego hosta
        sh(*inside(f"stado{impostor_host.NOISY}"), "sysctl", "-qw", "net.ipv4.ip_forward=1")
        for server in servers:
            server.stdout.readline()
        yield
    finally:
        for server in servers:
            server.kill()
            server.wait()
        remove_lab()


def nmap_without_scripts(directory: Path) -> Path:
    """
    Katalog danych nmapa bez skryptów.

    -sV uruchamia też skrypty NSE z kategorii "version". Dopisują do wyniku rzeczy
    spoza silnika, który porównujemy, np. wersję brokera MQTT.
    """
    copy = directory / "nmap"
    (copy / "scripts").mkdir(parents=True)
    (copy / "scripts/script.db").touch()
    for path in NMAP_DATA.iterdir():
        if path.name != "scripts":
            (copy / path.name).symlink_to(path)
    return copy


def os_database(directory: Path) -> Path:
    """Katalog danych nmapa z wymyśloną bazą odcisków; resztę plików znajdzie w swoim."""
    data = directory / "systems"
    data.mkdir()
    (data / "nmap-os-db").write_text(impostor_host.database(), encoding="utf-8")
    return data


def remove_lab() -> None:
    for name in HOSTS:
        subprocess.run(["ip", "link", "del", f"pynmap-{name}"], capture_output=True)
        subprocess.run(["ip", "netns", "del", f"pynmap-{name}"], capture_output=True)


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
          "services" {port/protokół: wszystko, co wiadomo o usłudze}
          "scripts"  {port/protokół albo "host": {skrypt albo "usługa": {"tekst": ..., "dane": ...}}}
          "trace"    {wiersz z --packet-trace: "tak"}
          "route"    {adres: {"pytanie": ..., numer skoku: adres}}
    """
    root = ET.parse(path).getroot()
    if what == "scanned":
        return {
            f"{port}/{info.get('protocol')}": "skanowany"
            for info in root.findall("scaninfo") for port in expand(info.get("services"))
        }
    if what == "services":
        return {
            f"{port.get('portid')}/{port.get('protocol')}": _service(port)
            for port in root.iter("port")
        }
    if what == "scripts":
        owners = [(f"{port.get('portid')}/{port.get('protocol')}", port) for port in root.iter("port")]
        owners += [("host", found) for found in root.iter("hostscript")]
        skipped = NEWER_FORMAT if nmap_version() < (7, 98) else set()
        found = {name: {script.get("id"): _script(script) for script in owner.findall("script")
                        if script.get("id") not in skipped} for name, owner in owners}
        for name, owner in owners:
            if owner.tag == "port":                        # modbus-discover zmienia też nazwę usługi
                found[name]["usługa"] = {"tekst": _service(owner), "dane": []}
        return found
    result = {}
    for host in root.findall("host"):
        address = next(a.get("addr") for a in host.findall("address") if "ip" in a.get("addrtype"))
        status = host.find("status")
        if what == "targets":
            result[address] = "cel"
        elif what == "hosts":
            result[address] = (status.get("state"), status.get("reason"))
        elif what == "route":
            result[address] = _route(host.find("trace"), ":" in address)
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


def trace_lines(output: str) -> dict:
    """
    --packet-trace bez tego, co losowe: czasu, numerów i naszych portów. TTL losuje nmap.

    Gniazdo ICMP słyszy też błędy wywołane przez scenariusze, które idą równolegle.
    Nasza sonda SYN ma 44 bajty, więc błąd, który ją cytuje, ma ich 72.
    """
    lines = {}
    for line in output.splitlines():
        if line.startswith("RCVD") and " ICMP " in line and "iplen=72 " not in line:
            continue
        if line.startswith(("SENT", "RCVD", "CONN")):
            line = re.sub(r"\(\d+\.\d+s\)", "", line)
            line = re.sub(r"\b(id|seq|ack)=\d+", r"\1=?", line)
            line = re.sub(rf"({re.escape(SCANNER)}):\d+", r"\1:?", line)
            line = re.sub(r"^(SENT.*ttl=)\d+", r"\1?", line)
            lines[" ".join(line.split())] = "tak"
    return lines


SYSTEM_LINES = re.compile(
    "Warning: OSScan|OS fingerprint not ideal|Device type|Running|OS CPE|Too many|OS details"
    "|Aggressive OS guesses|No (exact )?OS matches|Network Distance|IP ID Sequence")


def systems(path: Path, screen: str) -> dict:
    """Wszystko, co -O mówi o każdym hoście, w XML-u i na ekranie."""
    sections = dict(re.findall(r"scan report for (\S+)\n(.*?)(?=\n\S+ scan report for |\Z)", screen, re.S))
    result = {}
    for host in ET.parse(path).getroot().findall("host"):
        address = next(a.get("addr") for a in host.findall("address") if "ip" in a.get("addrtype"))
        printed = [line for line in sections.get(address, "").splitlines() if SYSTEM_LINES.match(line)]
        result[address] = {
            "odcisk": _fingerprint(host.find("os/osfingerprint")),
            "porty": [port.attrib for port in host.iterfind("os/portused") if port.get("proto") == "tcp"],
            "dopasowania": [(match.get("name"), match.get("accuracy"), match.get("line"),
                             [(kind.attrib, [cpe.text for cpe in kind]) for kind in match])
                            for match in host.iterfind("os/osmatch")],
            "liczniki": {name: (host.find(name).attrib.get(what) if host.find(name) is not None else None)
                         for name, what in (("distance", "value"), ("ipidsequence", "class"),
                                            ("tcptssequence", "class"))},
            # Z powodów złych warunków nmap podaje tylko pierwszy, a o wpisy prosi na nmap.org
            "ekran": [re.sub(r"(because: [^;]*);.*|(OS matches for host)(?: \(If|\. ).*", r"\1\2", line)
                      for line in printed],
        }
    return result


def _fingerprint(element: ET.Element | None) -> dict:
    """{linia: {test: wartość}}; bez SCAN, w którym jest wersja programu i losowy port."""
    if element is None:
        return {}
    text = re.sub(r"\n(OS:)?", "", element.get("fingerprint")).removeprefix("OS:")
    lines = map(TestLine, re.findall(r"\w+\([^()]*\)", text))
    return {line.name: dict(line.tests) for line in lines if line.name != "SCAN"}


def forgive_random_numbers(nmap: dict, pynmap: dict) -> None:
    """SP, GCD i ISR zależą też od chwili wysłania sond, więc wystarczy, że są blisko siebie."""
    for address in nmap.keys() & pynmap.keys():
        theirs, ours = (report[address]["odcisk"].get("SEQ") for report in (nmap, pynmap))
        if theirs and ours:
            if address == TARGET:            # Linux zwiększa ten licznik o losową liczbę
                theirs.pop("II", None), ours.pop("II", None)
            expected = TestLine(generalised([("SEQ", theirs)])[0])
            ours.update((test, theirs[test]) for test, expression in expected.tests
                        if satisfies(ours.get(test, ""), expression))


def _route(trace: ET.Element | None, is_ipv6: bool) -> dict:
    if trace is None:
        return {}
    # W IPv6 nie budujemy pakietów sami, więc pytać możemy inaczej. Droga ma być ta sama.
    question = {} if is_ipv6 else {"pytanie": (trace.get("proto"), trace.get("port"))}
    return question | {hop.get("ttl"): hop.get("ipaddr") for hop in trace}


def _service(port: ET.Element) -> dict:
    service = port.find("service")
    if service is None:
        return {"state": port.find("state").get("state")}
    # "servicefp" to odcisk do wysłania na nmap.org, którego świadomie nie robimy
    found = {name: value for name, value in service.attrib.items() if name != "servicefp"}
    return found | {"state": port.find("state").get("state"),
                    "cpe": " ".join(cpe.text for cpe in service.findall("cpe"))}


@functools.cache
def nmap_version() -> tuple[int, ...]:
    return tuple(map(int, re.search(r"version (\d+)\.(\d+)", sh("nmap", "--version").stdout).groups()))


def _script(script: ET.Element) -> dict:
    """Tekst i dane skryptu, bez tego, co świadomie robimy inaczej."""
    def data(element: ET.Element) -> list:
        found = [(child.get("key"), child.text if child.tag == "elem" else data(child))
                 for child in element if not known_difference(child)]
        # kolejność ma znaczenie tylko w listach, a klucze nmap układa alfabetycznie
        return found if element.find("*[@key]") is None else sorted(found, key=lambda item: item[0])

    def known_difference(element: ET.Element) -> bool:
        # z rozszerzeń certyfikatu pokazujemy tylko nazwy, dla których go wydano
        name = element.findtext("elem[@key='name']", "")
        return name.startswith("X509v3") and "Alternative" not in name

    found = {"tekst": script.get("output").replace("\r", "").rstrip(), "dane": data(script)}
    if script.get("id") == "ssh-hostkey":                    # skrót SHA-256 dodajemy od siebie
        found["dane"] = [(None, [item for item in key if item[0] != "sha256"]) for _, key in found["dane"]]
    return found


def forget_extra_data(nmap: dict, pynmap: dict) -> None:
    """Część skryptów nmapa zwraca sam tekst, a nasze także dane. To nie jest niezgodność."""
    for port, scripts in nmap.items():
        for name, found in scripts.items():
            if not found["dane"] and name in pynmap.get(port, {}):
                pynmap[port][name]["dane"] = []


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
        programs = [["nmap"], [sys.executable, "-m", "pynmap"]]
        if self.what == "services":            # obaj dostają tę samą bazę wzorców
            programs[0] += ["--datadir", str(directory / "nmap")]
            programs[1] += ["--versiondb", str(NMAP_DATA / "nmap-service-probes")]
        elif self.what == "systems":
            programs[0] += ["--datadir", str(directory / "systems")]
            programs[1] += ["--osdb", str(directory / "systems/nmap-os-db")]
        for program in programs:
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
                return [f"{program[0]}: {problem}"], *[*times, 0.0][:2]
            reports.append(trace_lines(done.stdout + done.stderr) if self.what == "trace"
                           else systems(path, done.stdout) if self.what == "systems"
                           else read_report(path, self.what))
        if self.what == "scripts":
            forget_extra_data(*reports)
        elif self.what == "systems":
            forgive_random_numbers(*reports)
        problems = differences(*reports)
        if problems:      # np. "Skipping 198.18.99.2 (...)", czego w XML-u nie widać
            problems += [f"pynmap: {line}" for line in (done.stdout + done.stderr).splitlines()
                         if line.startswith(("Skipping", "Skan przerwany", "Uwaga", "pynmap:"))]
        problems += invalid_xml(path)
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

FAKE_SERVICES = fake_services()
LAST_SERVICE_PORT = max(port for protocol, port, *_rest in FAKE_SERVICES if protocol == "tcp")
UDP_SERVICES = ",".join(
    str(port) for protocol, port, *_rest in FAKE_SERVICES if protocol == "udp")
# 6 s czekania na baner to większość czasu, więc pytamy o wiele portów naraz
VERSIONS = "-sV -T5 --min-parallelism 100"

# Wszystkie skrypty, które mają i nmap, i my
SCRIPTS = ("http-title,http-methods,http-robots.txt,http-auth,http-cookie-flags,http-generator,"
           "http-headers,ssl-cert,tls-alpn,ssh-hostkey,ftp-anon,smtp-commands,redis-info,vnc-info,"
           "mqtt-subscribe,smb2-security-mode,smb2-time,modbus-discover,banner")
UDP_SCRIPTS = ("snmp-sysdescr,snmp-info,snmp-interfaces,dns-recursion,nbstat,dns-service-discovery,"
               "upnp-info")
TLS_PORTS = "21,25,80,143,443,636,990,993,995"      # FTP i poczta dopiero na prośbę, a 80 wcale
# Te cztery od nmapa 7.98 układają wynik inaczej, a my naśladujemy nowszą wersję
NEWER_FORMAT = {"ssl-cert", "smb2-security-mode", "dns-service-discovery", "upnp-info"}
SCRIPT_PORTS = "21,22,25,80,143,443,445,502,1883,5900,6379,8000,8008,8080"
SCRIPT_ARGS = "mqtt-subscribe.listen-msgs=1,banner.timeout=2s"

# Stada z impostor_host.py. Każdy scenariusz ma własne i na osobnym kablu, bo nmap, który
# słyszy pakiety innego nmapa, gubi rytm i ponawia sondy.
HERD = [impostor_host.targets(net) for net in impostor_host.HERDS]
ONE_TRY = "-O -vv --max-os-tries 1"

SCENARIOS = [
    Scenario("syn", f"-sS {WIDE}"),
    Scenario("connect", f"-sT {WIDE}"),
    Scenario("syn -Pn", f"-sS -Pn --disable-arp-ping -T5 -p 20-90,1095-1110 {TARGET}"),
    Scenario("bez surowych pakietów", f"--unprivileged -T4 -p 22,80,85,100,2000 {SUBNET}/29"),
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
    Scenario("wykrywanie mimo błędów z drogi", f"-sn -v -PE {impostor_host.targets(impostor_host.NOISY)} "
             f"198.19.{impostor_host.NOISY}.77", "hosts"),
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
    # Kilkaset usług naraz: każda próbka odpowiedzi na osobnym porcie
    Scenario("usługi", f"-sS {VERSIONS} -p {FIRST_SERVICE_PORT}-{LAST_SERVICE_PORT} "
                       f"{SERVICE_HOST}", "services"),
    Scenario("usługi, tylko sondy portu",
             f"-sS {VERSIONS} --version-intensity 0 -p {SILENT_PORT}-{LAST_SERVICE_PORT} "
             f"{SERVICE_HOST}", "services"),
    # Ponad sto pytań na port, więc co czwarty. Bez tego z TLS, bo OpenSSL na
    # każde pytanie czeka na resztę wiadomości.
    Scenario("usługi, wszystkie sondy", f"-sT {VERSIONS} --version-all -p " + ",".join(
        map(str, range(FIRST_SERVICE_PORT + 1, LAST_SERVICE_PORT + 1, 4))) + f" {SERVICE_HOST}",
        "services"),
    Scenario("usługi udp", f"-sU {VERSIONS} --version-intensity 1 -p {UDP_SERVICES} "
                           f"{SERVICE_HOST}", "services"),
    Scenario("skrypty", f"-sS -T4 -p {SCRIPT_PORTS} --script {SCRIPTS} --script-args {SCRIPT_ARGS} "
                        f"{SCRIPT_HOST}", "scripts"),
    Scenario("skrypty udp", f"-sU -sS -T4 -p U:53,137,161,1900,5353,T:445 --script {UDP_SCRIPTS} "
                            f"{SCRIPT_HOST}", "scripts"),
    Scenario("pulpit zdalny", f"-sS -T4 -p 80,3389-3391 --script +rdp-ntlm-info {SCRIPT_HOST}", "scripts"),
    Scenario("szyfry", f"-sS -T4 -p {TLS_PORTS} --script ssl-enum-ciphers {SCRIPT_HOST}", "scripts"),
    Scenario("ślad pakietów", f"-sS -T4 -p 22,81,100,200-206 --packet-trace {TARGET}", "trace"),
    Scenario("ślad połączeń", f"-sT -T4 -Pn -p 22,81,201 --packet-trace {TARGET}", "trace"),
    # Najlepszy jest zamknięty port, potem otwarty, a gdy żaden nie odpowiedział, to ping
    Scenario("trasa", "-sS -p 80,81 --traceroute 198.18.83.2", "route"),
    Scenario("trasa, port otwarty", "-sS -p 80 --traceroute 198.18.83.2", "route"),
    Scenario("trasa po pingu", "-sn --traceroute 198.18.83.2", "route"),
    Scenario("trasa connect", "-sT -p 80,81 --traceroute 198.18.83.2", "route"),
    Scenario("trasa ack", "-sA -p 80 --traceroute 198.18.83.2", "route"),
    Scenario("trasa udp", "-sU -p 53,54 --traceroute 198.18.83.2", "route"),
    Scenario("trasa udp otwarty", "-sU -p 53 --traceroute 198.18.83.2", "route"),
    Scenario("trasy wspólne", "-sS -p 80 --traceroute 198.18.83.2-4 198.18.85.2-3", "route"),
    Scenario("trasa donikąd", "-sn -Pn --traceroute 198.18.83.4-5", "route"),
    Scenario("trasy do routerów", f"-sn --traceroute 198.18.80-82.1-2 {TARGET} 127.0.0.1",
             "route"),
    Scenario("systemy", f"{ONE_TRY} -p 22,81 {HERD[0]}", "systems"),
    Scenario("systemy bez portu zamkniętego", f"{ONE_TRY} -p 22 {HERD[1]}", "systems"),
    Scenario("systemy bez portu otwartego", f"{ONE_TRY} -p 81 {HERD[2]}", "systems"),
    Scenario("systemy, zgadywanie", f"-O --osscan-guess -p 22,81 {HERD[3]}", "systems"),
    Scenario("systemy, tylko pewne", f"-O --osscan-limit -p 22 {HERD[4]}", "systems"),
    Scenario("systemy connect", f"-sT {ONE_TRY} -p 22,81 {HERD[5]}", "systems"),
    Scenario("systemy spoza bazy", f"-O --osscan-guess --max-os-tries 3 -p 22,81 {HERD[6]}", "systems"),
    Scenario("prawdziwy system", f"{ONE_TRY} -p 22,50 {TARGET}", "systems"),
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
if HAS_IPV6:
    SCENARIOS.append(Scenario(
        "trasa ipv6", "-6 -sn -Pn --traceroute fd00:83::2 fd00:83::3 fd00:85::2", "route"))


def main() -> int:
    if os.geteuid() != 0:
        print("nmap_diff: wymaga roota (przestrzenie nazw i surowe sockety)", file=sys.stderr)
        return 2
    missing = [tool for tool in ("nmap", "nft", "ip", "openssl") if not shutil.which(tool)]
    if missing:
        print(f"nmap_diff: brakuje: {', '.join(missing)}", file=sys.stderr)
        return 2

    # przerwany z zewnątrz też ma posprzątać sieć
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    wanted = sys.argv[1] if len(sys.argv) > 1 else ""
    scenarios = [s for s in SCENARIOS if wanted in s.name]
    failed = 0
    with tempfile.TemporaryDirectory() as tmp, lab(Path(tmp)), \
            concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        nmap_without_scripts(Path(tmp))
        os_database(Path(tmp))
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
