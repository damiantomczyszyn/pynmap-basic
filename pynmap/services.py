"""
Nazwy usług i lista "top ports" — odpowiednik nmap-services + gettoppts().

UWAGA LICENCYJNA
----------------
Plik nmap-services (z częstotliwościami występowania portów) jest częścią
nmapa i objęty jego licencją — NIE jest tu kopiowany. Mamy zamiast tego:

1. własną, wbudowaną listę dobrze znanych portów (przypisania IANA +
   typowe porty aplikacyjne), uporządkowaną wg praktycznej częstotliwości;
2. opcjonalne wczytanie prawdziwego nmap-services z systemu, jeśli nmap
   jest zainstalowany — wtedy --top-ports działa 1:1 jak w nmapie.

Format nmap-services:  nazwa<TAB>port/proto<TAB>częstotliwość<TAB># komentarz
"""

from __future__ import annotations

import os
from collections import defaultdict
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from functools import lru_cache

from .constants import Protocol

# Kolejność ma znaczenie: --top-ports N bierze N pierwszych.
# To autorska lista (nie dane nmapa) oparta o typowe ekspozycje usług.
_BUILTIN_TOP_TCP: tuple[tuple[int, str], ...] = (
    (80, "http"), (443, "https"), (22, "ssh"), (21, "ftp"), (25, "smtp"),
    (3389, "ms-wbt-server"), (110, "pop3"), (445, "microsoft-ds"),
    (139, "netbios-ssn"), (143, "imap"), (53, "domain"), (135, "msrpc"),
    (3306, "mysql"), (8080, "http-proxy"), (23, "telnet"), (993, "imaps"),
    (995, "pop3s"), (5432, "postgresql"), (1723, "pptp"), (111, "rpcbind"),
    (5900, "vnc"), (587, "submission"), (8443, "https-alt"), (8888, "sun-answerbook"),
    (1433, "ms-sql-s"), (6379, "redis"), (27017, "mongod"), (9200, "elasticsearch"),
    (161, "snmp"), (389, "ldap"), (636, "ldapaps"), (88, "kerberos-sec"),
    (464, "kpasswd5"), (3268, "globalcatLDAP"), (3269, "globalcatLDAPssl"),
    (5985, "wsman"), (5986, "wsmans"), (1521, "oracle"), (2049, "nfs"),
    (2375, "docker"), (2376, "docker-s"), (6443, "kubernetes-api"),
    (10250, "kubelet"), (2379, "etcd-client"), (2380, "etcd-server"),
    (5601, "kibana"), (15672, "rabbitmq-mgmt"), (5672, "amqp"),
    (9092, "kafka"), (11211, "memcached"), (1883, "mqtt"), (8123, "home-assistant"), (6053, "esphome"),
    (1880, "node-red"), (8883, "mqtts"),
    (502, "modbus"), (102, "iso-tsap"), (20000, "dnp3"), (44818, "EtherNetIP-2"),
    (47808, "bacnet"), (548, "afp"), (631, "ipp"), (9100, "jetdirect"),
    (515, "printer"), (69, "tftp"), (123, "ntp"), (137, "netbios-ns"),
    (138, "netbios-dgm"), (514, "shell"), (513, "login"), (512, "exec"),
    (79, "finger"), (119, "nntp"), (563, "snews"), (194, "irc"),
    (6667, "irc"), (5060, "sip"), (5061, "sips"), (1720, "h323q931"),
    (3478, "stun"), (1194, "openvpn"), (500, "isakmp"), (4500, "ipsec-nat-t"),
    (1701, "l2tp"), (51820, "wireguard"), (179, "bgp"), (520, "route"),
    (2000, "cisco-sccp"), (4786, "smart-install"), (8291, "mikrotik-winbox"),
    (8728, "mikrotik-api"), (7547, "cwmp"), (37777, "dahua-dvr"),
    (554, "rtsp"), (8554, "rtsp-alt"), (1900, "upnp"), (5353, "mdns"),
    (32400, "plex"), (8096, "jellyfin"), (9000, "cslistener"),
    (3000, "ppp"), (5000, "upnp-http"), (8000, "http-alt"), (8081, "blackice-icecap"),
    (8008, "http"), (8009, "ajp13"), (7001, "weblogic"), (4848, "appserv-http"),
    (9090, "zeus-admin"), (10000, "snet-sensor-mgmt"), (20547, "proxmox-spice"),
    (8006, "proxmox-web"), (9443, "portainer"), (1234, "hotline"),
    (4444, "krb524"), (4445, "upnotifyp"), (31337, "Elite"), (12345, "netbus"),
    (5555, "freeciv"), (7777, "cbt"), (6666, "irc"), (1337, "waste"),
    (49152, "msrpc-dyn"), (49153, "msrpc-dyn"), (49154, "msrpc-dyn"),
    (49155, "msrpc-dyn"), (49156, "msrpc-dyn"), (49157, "msrpc-dyn"),
    (1025, "NFS-or-IIS"), (1026, "LSA-or-nterm"), (1027, "IIS"),
    (1028, "unknown"), (1029, "ms-lsa"), (1110, "nfsd-status"),
    (2121, "ccproxy-ftp"), (2717, "pn-requester"), (3986, "mapper-ws_ethd"),
    (5101, "admdog"), (5190, "aol"), (5357, "wsdapi"), (5800, "vnc-http"),
    (5801, "vnc-http-1"), (6000, "X11"), (6001, "X11:1"), (6002, "X11:2"),
    (6646, "unknown"), (7070, "realserver"), (8031, "unknown"),
    (8180, "unknown"), (8192, "sophos"), (8200, "trivnet1"),
    (8300, "tmi"), (8400, "cvd"), (8500, "fmtp"), (8649, "unknown"),
    (8651, "unknown"), (8652, "unknown"), (9001, "tor-orport"),
    (9030, "tor-dirport"), (9050, "tor-socks"), (9051, "tor-control"),
    (9535, "man"), (9999, "abyss"), (16992, "amt-soap-http"),
    (16993, "amt-soap-https"), (17988, "unknown"), (30000, "ndmps"),
    (32768, "filenet-tms"), (49999, "unknown"), (55555, "unknown"),
    (1099, "rmiregistry"), (4369, "epmd"), (5984, "couchdb"),
    (7474, "neo4j"), (8086, "influxdb"), (9042, "cassandra"),
    (9160, "cassandra-thrift"), (11214, "memcached-ssl"), (26257, "cockroachdb"),
    # inteligentny dom, dźwięk i automatyka
    (6052, "esphome-dashboard"), (8581, "homebridge"), (51826, "homekit"), (1984, "go2rtc"),
    (8971, "frigate"), (10200, "wyoming"), (10300, "wyoming"), (10400, "wyoming"),
    (1400, "sonos"), (1705, "snapcast"), (6600, "mpd"), (55443, "yeelight"), (6668, "tuya"),
    (5540, "matter"), (3493, "nut"), (10050, "zabbix-agent"), (4840, "opcua"),
    (5038, "asterisk"), (2947, "gpsd"),
)


# To samo dla UDP. Tu "typowa ekspozycja" to w dużej mierze sieć domowa: DNS,
# wykrywanie urządzeń i Internet rzeczy.
_BUILTIN_TOP_UDP: tuple[tuple[int, str], ...] = (
    (53, "domain"), (123, "ntp"), (161, "snmp"), (1900, "upnp"), (5353, "mdns"),
    (137, "netbios-ns"), (138, "netbios-dgm"), (67, "dhcps"), (68, "dhcpc"),
    (69, "tftp"), (500, "isakmp"), (4500, "ipsec-nat-t"), (1194, "openvpn"),
    (5060, "sip"), (443, "https"), (5683, "coap"), (3478, "stun"), (514, "syslog"),
    (111, "rpcbind"), (3702, "ws-discovery"), (5355, "llmnr"), (162, "snmptrap"),
    (520, "route"), (1434, "ms-sql-m"), (51820, "wireguard"), (631, "ipp"),
    (88, "kerberos-sec"), (389, "ldap"), (464, "kpasswd5"), (3389, "ms-wbt-server"),
    (2049, "nfs"), (623, "asf-rmcp"), (1701, "l2tp"), (1812, "radius"),
    (1813, "radacct"), (1645, "radius"), (1646, "radacct"), (5351, "nat-pmp"),
    (177, "xdmcp"), (427, "svrloc"), (5684, "coaps"), (47808, "bacnet"),
    (3671, "knxnetip"), (6454, "art-net"), (5568, "sacn"), (9999, "tplink-kasa"),
    (20002, "tplink-tapo"), (38899, "wiz"), (56700, "lifx"), (10001, "ubnt-discover"),
    (48899, "hf-assist"), (6666, "tuya"), (6667, "tuya"), (37020, "hikvision-sadp"),
    (44818, "EtherNetIP-2"), (2222, "EtherNetIP-1"), (34964, "profinet-cm"),
    (1883, "mqtt-sn"), (5540, "matter"), (80, "http"), (135, "msrpc"),
    (139, "netbios-ssn"), (445, "microsoft-ds"), (546, "dhcpv6-client"),
    (547, "dhcpv6-server"), (554, "rtsp"), (853, "domain-s"), (11211, "memcache"),
    (19132, "minecraft-be"), (27015, "source-engine"), (25565, "minecraft"),
    (64738, "mumble"), (9987, "teamspeak"), (32410, "plex-gdm"), (32412, "plex-gdm"),
    (32414, "plex-gdm"), (21027, "syncthing"), (22000, "syncthing"),
    (41641, "tailscale"), (6881, "bittorrent"), (4789, "vxlan"), (3544, "teredo"),
    (3283, "apple-remote"), (3784, "bfd"), (5004, "rtp"), (5005, "rtcp"),
    (1604, "citrix-ica"), (5093, "sentinel-lm"), (5632, "pcanywhere"),
    (17185, "wdbrpc"), (33434, "traceroute"), (49152, "unknown"), (7, "echo"),
    (9, "discard"), (13, "daytime"), (17, "qotd"), (19, "chargen"), (37, "time"),
    (49, "tacacs"), (1024, "unknown"), (1025, "unknown"), (1026, "unknown"),
)

_BUILTIN = {Protocol.TCP: _BUILTIN_TOP_TCP, Protocol.UDP: _BUILTIN_TOP_UDP}

# Porty, które najczęściej odpowiadają. Skan zaczyna od nich, patrz order_ports().
POPULAR_PORTS = {
    protocol: frozenset(port for port, _name in table[:25])
    for protocol, table in _BUILTIN.items()
}


class _Table:
    """Usługi jednego protokołu."""

    def __init__(self) -> None:
        self.names: dict[int, str] = {}
        # Jedna nazwa bywa przypisana do kilku portów: http to 80 i 8008
        self.ports: dict[str, list[int]] = defaultdict(list)
        self.ranked: list[int] = []         # od najczęściej otwartych

    def add(self, port: int, name: str) -> None:
        if name == "unknown":            # port znany tylko ze statystyk popularności
            return
        self.names.setdefault(port, name)
        self.ports[name.lower()].append(port)


@lru_cache(maxsize=1)
def _builtin_tables() -> dict[Protocol, _Table]:
    tables = {}
    for protocol, entries in _BUILTIN.items():
        table = tables[protocol] = _Table()
        for port, name in entries:
            table.add(port, name)
        table.ranked = [port for port, _name in entries]
    return tables


# Gdzie nmap trzyma swoje pliki danych na Linuksie, macOS i Windowsie
_NMAP_DATA_DIRS = (
    "/usr/share/nmap",
    "/usr/local/share/nmap",
    "/opt/homebrew/share/nmap",
    "/opt/local/share/nmap",
    r"C:\Program Files (x86)\Nmap",
    r"C:\Program Files\Nmap",
)


def find_nmap_file(name: str) -> str | None:
    """Ścieżka do pliku danych nmapa zainstalowanego w systemie albo None."""
    for directory in _NMAP_DATA_DIRS:
        path = os.path.join(directory, name)
        if os.path.isfile(path):
            return path
    return None


def find_nmap_services() -> str | None:
    """Zwraca ścieżkę do systemowego nmap-services albo None."""
    env = os.environ.get("PYNMAP_SERVICES")
    if env and os.path.isfile(env):
        return env
    return find_nmap_file("nmap-services")


@lru_cache(maxsize=4)
def _load_nmap_services(path: str) -> dict[Protocol, _Table]:
    """Czyta wpisy TCP i UDP z nmap-services. Format kolumn jest stabilny od lat."""
    tables = {protocol: _Table() for protocol in Protocol}
    frequencies: dict[Protocol, list[tuple[float, int]]] = {p: [] for p in Protocol}

    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip() or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) < 2:
                fields = line.split()
                if len(fields) < 2:
                    continue
            port_text, _, protocol_text = fields[1].strip().partition("/")
            try:
                protocol, port = Protocol(protocol_text.strip().lower()), int(port_text)
            except ValueError:
                continue                     # np. sctp albo śmieci w pliku
            # Plik wskazuje użytkownik (--services / PYNMAP_SERVICES), więc to
            # wejście jak każde inne. Bez tego porty 0 albo 99999 trafiały
            # prosto do silnika i connect_ex() wywracał skan OverflowError-em.
            if not 1 <= port <= 65535:
                continue
            try:
                frequency = float(fields[2])
            except (IndexError, ValueError):
                frequency = 0.0
            tables[protocol].add(port, fields[0].strip())
            frequencies[protocol].append((-frequency, port))

    for protocol, entries in frequencies.items():
        tables[protocol].ranked = [port for _frequency, port in sorted(entries)]
    return tables


# Tyle znaków mieści w tych polach nmap; dłuższe napisy porzuca, my je skracamy
_LIMITS = {"name": 78, "product": 78, "version": 78, "extrainfo": 254, "hostname": 78,
           "ostype": 30, "devicetype": 30, "cpe": 78}
TRAILING = " \t\r\n\v\f,"           # tego na końcu pola nie chcemy


def field_text(field: str, text: str) -> str | None:
    """Treść pola ServiceInfo albo None, gdy nic z niej nie zostało."""
    text, limit = text.rstrip(TRAILING), _LIMITS[field]
    return (text if len(text) <= limit else text[:limit - 3] + "...") or None


def printable(text: str) -> str:
    """Tekst z obcego serwera trafia na terminal, więc bez znaków sterujących."""
    return "".join(ch if ch.isprintable() and ch != "\ufffd" else "." for ch in text)


def cpe_escape(text: str) -> str:
    """Znaki specjalne CPE (specyfikacja 2.2, sekcja 5.4) i podkreślenia zamiast spacji."""
    return "".join(
        f"%{ord(ch):02X}" if ch in ":/?#[]@!$&'()*+,;=%<>\"" else "_" if ch.isspace() else ch
        for ch in text.lower()
    )


@dataclass(frozen=True)
class ServiceInfo:
    """Co wiadomo o usłudze na porcie — odpowiednik serviceDeductions."""

    name: str | None = None              # None = nie rozpoznana
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    hostname: str | None = None
    ostype: str | None = None
    devicetype: str | None = None
    cpe: tuple[str, ...] = ()
    tls: bool = False                    # usługa rozmawia wewnątrz TLS
    confidence: int = 10                 # 10 = rozpoznana, 8 = tcpwrapped, 3 = tylko numer portu
    # odpowiedź, której żaden wzorzec nie rozpoznał: (nazwa sondy, treść)
    unknown_reply: tuple[str, bytes] | None = None

    def updated(self, told: ServiceInfo) -> ServiceInfo:
        """To samo po uzupełnieniu przez skrypt. Jego słowo ma pierwszeństwo, a CPE się dopisuje."""
        fields = {name: value for name in ("name", "product", "version", "extrainfo")
                  if (value := getattr(told, name))}
        cpe = self.cpe + tuple(one for one in told.cpe if one not in self.cpe)
        return replace(self, **fields, cpe=cpe, tls=self.tls or told.tls, confidence=10, unknown_reply=None)

    def with_app(self, app: ServiceInfo) -> ServiceInfo:
        """To samo, gdy skrypt ustalił, jaki program stoi za stroną WWW."""
        if self.product and self.product.split()[0] != app.product.split()[0]:
            self, app = self.hosting(app), replace(app, product=None, version=None, extrainfo=None)
        elif self.product and not app.version:          # -sV wie co najmniej tyle samo
            app = replace(app, product=None, extrainfo=None)
        return self.updated(app)

    def hosting(self, app: ServiceInfo) -> ServiceInfo:
        """Serwer WWW i program, który za nim stoi: `nginx 1.24.0 (Frigate NVR)`."""
        about, program = self.extrainfo or "", f"{app.product} {app.version or ''}".strip()
        if app.product in about:                        # już wymieniony, najwyżej bez wersji
            about = about if program in about else about.replace(app.product, program)
        else:
            about = f"{about}; {program}" if about else program
        return replace(self, extrainfo=about)

    @property
    def details(self) -> int:
        """Ile wiadomo poza samą nazwą usługi."""
        return sum(bool(value) for value in (
            self.product, self.version, self.extrainfo, self.hostname, self.ostype,
            self.devicetype,
        ))

    @property
    def recognised(self) -> bool:
        """Czy usługa się przedstawiła, a nie tylko siedzi na znanym porcie."""
        return self.confidence > 5

    def full_version(self, limit: int = 159) -> str:
        """Kolumna VERSION: "produkt wersja (informacje)", skrócona jak w nmapie."""
        text = ""
        for value, before, after in (
            (self.product, "", ""), (self.version, "", ""), (self.extrainfo, "(", ")")
        ):
            left = limit - len(text)
            if not value or left < 8:
                continue
            text += (" " if text else "") + before
            room = limit - len(text) - len(after)
            text += (value if len(value) <= room else value[:room - 3] + "...") + after
        return text


class ServiceDBError(ValueError):
    """Nie udało się wczytać bazy usług wskazanej jawnie przez użytkownika."""


class ServiceDB:
    """
    Baza usług. Preferuje systemowy nmap-services, w razie braku używa
    wbudowanej listy.

    Rozróżnienie jest istotne: plik WYSZUKANY w systemie może się nie udać
    i wtedy cicho wracamy do listy wbudowanej, ale plik podany JAWNIE przez
    --services (albo PYNMAP_SERVICES) musi być błędem. Inaczej literówka
    w ścieżce dawała --top-ports N liczone z innej bazy niż zamówiona,
    bez słowa ostrzeżenia.
    """

    def __init__(self, services_path: str | None = None, prefer_system: bool = True):
        self.source = "builtin"
        self._tables = _builtin_tables()

        explicit = services_path is not None
        path = services_path or (find_nmap_services() if prefer_system else None)
        if path is None:
            return
        try:
            tables = _load_nmap_services(path)
        except OSError as exc:
            if explicit:
                raise ServiceDBError(
                    f"nie udało się odczytać bazy usług '{path}': {exc.strerror or exc}"
                ) from exc
            return
        if any(table.ranked for table in tables.values()):
            self._tables = tables
            self.source = path
        elif explicit:
            raise ServiceDBError(f"baza usług '{path}' nie zawiera ani jednego poprawnego wpisu")

    def lookup(self, port: int, protocol: Protocol = Protocol.TCP) -> str | None:
        return self._tables[protocol].names.get(port)

    def service_name(self, port: int, protocol: Protocol = Protocol.TCP) -> str:
        return self.lookup(port, protocol) or "unknown"

    def ports_for_name(self, name: str, protocol: Protocol = Protocol.TCP) -> list[int]:
        """Porty usługi o tej nazwie; `*` i `?` działają jak w powłoce ("http*")."""
        name = name.strip().lower()
        ports = self._tables[protocol].ports
        if "*" in name or "?" in name:
            return sorted(
                port for known, found in ports.items() if fnmatchcase(known, name)
                for port in found
            )
        return ports.get(name, [])

    def top_ports(self, count: int, protocol: Protocol = Protocol.TCP) -> list[int]:
        """
        Odpowiednik gettoppts() / --top-ports.

        Zwraca posortowane rosnąco numery portów (nmap też je potem
        porządkuje, a losowanie kolejności robi osobno).
        """
        if count <= 0:
            raise ValueError("--top-ports wymaga liczby > 0")
        return sorted(set(self._tables[protocol].ranked[:count]))

    def available_top_ports(self, protocol: Protocol = Protocol.TCP) -> int:
        return len(self._tables[protocol].ranked)
