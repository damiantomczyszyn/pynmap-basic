#!/usr/bin/env python3
"""
Host dla scenariuszy ze skryptami w nmap_diff.py: na każdym porcie mała rozmowa.

Rozmawia na tyle poprawnie, żeby zadowolić i nmapa, i nas. Wszystko jest stałe, także
zegary, dzięki czemu wyniki obu programów da się porównać znak w znak.

    python3 ci/script_host.py certyfikat.pem 198.18.95.2
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from modbus_server import DESCRIBE, METER, WHO, Line, refusal  # noqa: E402
from ntlm_server import COMPUTER, DNS_COMPUTER, DOMAIN, challenge, in_credssp  # noqa: E402
from snmp_server import Device, addresses, integer, interfaces, octets  # noqa: E402
from tls_server import SSL3, TLS10, TLS11, TLS12, TLS13, TlsServer, dhe_key, ecdhe_key  # noqa: E402

from pynmap.dnsmessage import PTR, SRV, TXT, A  # noqa: E402

CERTIFICATE, ADDRESS = sys.argv[1:3]
FTP_DATA_PORT = 2121


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

PAGE = b"""<html><head><title>Kamera na ganku</title>
<meta name="generator" content="Kreator 1.0"></head></html>"""
ROBOTS = "User-agent: *\n" + "".join(f"Disallow: /katalog/{n}\n" for n in range(20))
DEVICE = b"""<root><device><deviceType>router</deviceType><friendlyName>Brama</friendlyName>
<manufacturer>Fabryka</manufacturer><modelDescription>Router domowy</modelDescription>
<modelName>R1</modelName><modelNumber>1.2</modelNumber><UDN>uuid:1f-2a</UDN>
<deviceList><device><deviceType>wan</deviceType><friendlyName>Internet</friendlyName>
<UDN>uuid:3c-4d</UDN></device></deviceList></device></root>"""
COOKIES = [("Set-Cookie", "PHPSESSID=abc; path=/"), ("Set-Cookie", "motyw=ciemny")]
SITES = {
    80: {"/": ("200 OK", COOKIES, PAGE), "/robots.txt": ("200 OK", [], ROBOTS.encode()),
         "/opis.xml": ("200 OK", [("Server", "gniazdko/1.0")], DEVICE)},
    443: {"/": ("200 OK", COOKIES, b"<html><body>bez tytulu</body></html>")},
    8000: {"/": ("302 Found", [("Location", "/panel")], b""),
           "/panel": ("200 OK", [], b"<title>Panel</title>")},
    8008: {"/": ("301 Moved Permanently", [("Location", "https://inny.example/")], b"")},
    8080: {"/": ("401 Unauthorized", [("WWW-Authenticate", 'Basic realm="Router R1"'), (
        "WWW-Authenticate", 'Digest realm="Router R1"')], b"")},     # kolejność reszty w nmapie jest losowa
}


def website(port: int):
    async def talk(reader, writer):
        request = await reader.readexactly(1)
        if not request.isupper():                            # nmap próbuje też TLS
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        request += await reader.readuntil(b"\r\n\r\n")
        method, path = request.decode("latin-1").split(" ")[:2]
        status, headers, body = SITES[port].get(path, ("404 Not Found", [], b"nie ma"))
        if method == "OPTIONS":
            status, headers, body = "200 OK", [("Allow", "GET,HEAD,POST,OPTIONS,PUT,TRACE")], b""
        elif method not in ("GET", "HEAD", "POST"):
            status, headers, body = "501 Not Implemented", [], b""
        lines = [f"HTTP/1.1 {status}", *(f"{name}: {value}" for name, value in headers),
                 "Content-Type: text/html", f"Content-Length: {len(body)}", "Connection: close"]
        writer.write("\r\n".join(lines).encode() + b"\r\n\r\n" + (b"" if method == "HEAD" else body))

    return talk


# ---------------------------------------------------------------------------
# Protokoły tekstowe
# ---------------------------------------------------------------------------


def text_protocol(greeting: str, answers: dict[str, str]):
    """Na wiersz z danym słowem odpowiada wartością. "TLS" na jej początku: potem szyfrujemy."""
    async def talk(reader, writer):
        writer.write(greeting.encode())
        while line := (await reader.readline()).decode("latin-1").split():
            text = " ".join(line).upper() + " "
            answer = next((reply for word, reply in answers.items() if f"{word} " in text), "500 ?\r\n")
            writer.write(answer.removeprefix("TLS ").replace("NUMER", line[0]).encode())
            if answer.startswith("TLS "):
                await writer.drain()
                await writer.start_tls(TLS)

    return talk


FTP = text_protocol("220 (vsFTPd 3.0.5)\r\n", {
    "USER": "331 Please specify the password.\r\n", "PASS": "230 Login successful.\r\n",
    "AUTH TLS": "TLS 234 Proceed with negotiation.\r\n", "LIST": "150 Here comes the listing.\r\n",
    "PASV": "227 Entering Passive Mode ({},{},{}).\r\n".format(
        ADDRESS.replace(".", ","), *divmod(FTP_DATA_PORT, 256))})
SMTP = text_protocol("220 poczta.lan ESMTP Postfix\r\n", {
    "EHLO": "250-poczta.lan\r\n250-SIZE 10240000\r\n250-STARTTLS\r\n250 8BITMIME\r\n",
    "HELP": "214 2.0.0 Commands: HELO EHLO MAIL\r\n", "STARTTLS": "TLS 220 2.0.0 Ready\r\n"})
IMAP = text_protocol("* OK Dovecot ready.\r\n", {
    "CAPABILITY": "* CAPABILITY IMAP4rev1 STARTTLS\r\nNUMER OK done\r\n",
    "STARTTLS": "TLS NUMER OK Begin TLS\r\n"})


async def ftp_listing(_reader, writer):
    writer.write(b"drwxr-xr-x    2 0        0            4096 Jan 01 12:00 pub\r\n"
                 b"drwxrwxrwx    2 0        0            4096 Jan 01 12:00 wrzutnia\r\n")


async def redis(reader, writer):
    def bulk(text):
        return b"$%d\r\n%b\r\n" % (len(text), text)

    info = (b"# Server\r\nredis_version:8.0.5\r\nos:Linux 6.1 x86_64\r\narch_bits:64\r\nprocess_id:77\r\n"
            b"used_cpu_sys:0.5\r\nused_cpu_user:1.5\r\nconnected_clients:1\r\nconnected_slaves:0\r\n"
            b"used_memory_human:1.50M\r\nrole:master\r\n")
    answers = {
        b"INFO": bulk(info), b"CONFIG": b"*2\r\n" + bulk(b"bind") + bulk(b"127.0.0.1 -::1"),
        b"PUBSUB": b"*1\r\n" + bulk(b"wiadomosci"),
        b"CLIENT": bulk(b"id=1 addr=192.0.2.7:5000 name=\nid=2 addr=192.0.2.8:5001 name=\n"),
        b"CLUSTER": b"-ERR This instance has cluster support disabled\r\n"}
    while request := await reader.read(1000):
        writer.write(next((text for word, text in answers.items() if word in request), b"-ERR\r\n"))


# ---------------------------------------------------------------------------
# Protokoły binarne
# ---------------------------------------------------------------------------


def string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


SSH_KEYS = {
    "ssh-rsa": string(b"ssh-rsa") + string(b"\1\0\1") + string(b"\0" + b"\xa5" * 256),
    "ecdsa-sha2-nistp256": string(b"ecdsa-sha2-nistp256") + string(b"nistp256") + string(b"\4" * 65),
    "ssh-ed25519": string(b"ssh-ed25519") + string(b"\7" * 32),
}


async def ssh(reader, writer):
    """Wymiana kluczy do chwili pokazania klucza serwera. Podpisu nikt tu nie sprawdza."""
    def packet(payload):
        padding = 16 - (len(payload) + 5) % 8
        return struct.pack(">IB", len(payload) + padding + 1, padding) + payload + bytes(padding)

    async def payload():
        size, = struct.unpack(">I", await reader.readexactly(4))
        data = await reader.readexactly(size)
        return data[1:size - data[0]]

    writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
    if not (await reader.readline()).startswith(b"SSH-2"):
        writer.write(b"Protocol major versions differ.\n")
        return
    lists = ["diffie-hellman-group14-sha256", ",".join(SSH_KEYS), "aes128-ctr,aes128-cbc",
             "aes128-ctr,aes128-cbc", "hmac-sha1", "hmac-sha1", "none", "none", "", ""]
    writer.write(packet(b"\x14" + bytes(16) + b"".join(string(one.encode()) for one in lists) + bytes(5)))
    offer = await payload()
    skip = 17 + 4 + struct.unpack_from(">I", offer, 17)[0]
    wanted = offer[skip + 4:skip + 4 + struct.unpack_from(">I", offer, skip)[0]].decode().split(",")
    await payload()
    key = next((SSH_KEYS[name] for name in wanted if name in SSH_KEYS), b"")
    writer.write(packet(b"\x1f" + string(key) + string(b"\x02" * 256) + string(b"podpis")))
    await reader.read()


async def smb(reader, writer):
    """Odpowiedź na uzgodnienie wersji: najwyższa z proponowanych, stały zegar."""
    while size := struct.unpack(">I", await reader.readexactly(4))[0]:
        request = await reader.readexactly(size)
        if request[:4] != b"\xfeSMB":                        # stary protokół: niech próbuje SMB 2
            return
        count, = struct.unpack_from("<H", request, 66)
        dialect = max(struct.unpack_from(f"<{count}H", request, 100))
        body = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, dialect, 0, b"serwer".ljust(16, b"\0"), 7,
                           1 << 20, 1 << 20, 1 << 20, 0x01DD943D88AD823C, 0x01DD900000000000, 128, 0, 0)
        answer = request[:12] + struct.pack("<HHII", 0, 1, 1, 0) + request[24:64] + body + b"\0"
        writer.write(struct.pack(">I", len(answer)) + answer)


async def vnc(reader, writer):
    writer.write(b"RFB 003.008\n")
    await reader.readexactly(12)
    writer.write(b"\x02\x02\x01")                            # hasło VNC albo nic
    await reader.read()


async def mqtt(reader, writer):
    def publish(topic, value):
        return bytes([0x30, 2 + len(topic) + len(value)]) + struct.pack(">H", len(topic)) + topic + value

    async def packet():
        _kind, size = await reader.readexactly(2)
        return await reader.readexactly(size)

    await packet()
    writer.write(b"\x20\x02\0\0")
    wanted = await packet()
    number, topics = wanted[:2], wanted.count(b"#")
    writer.write(bytes([0x90, 2 + topics]) + number + bytes(topics))
    writer.write(publish(b"dom/salon/temp", b"21.5"))
    await reader.read()


# Pulpit zdalny: typowy Windows w domenie, komputer bez domeny i bardzo stary serwer
DESKTOPS = {
    3389: challenge(),
    3390: challenge("BIURO", {DOMAIN: "BIURO", COMPUTER: "BIURO", DNS_COMPUTER: "Biuro"}, (6, 1, 7601)),
    3391: challenge("STARY", {}, None),
}


def desktop(port: int):
    """Zgoda na TLS z logowaniem NLA, a w środku TLS przedstawienie się przez NTLM."""
    async def talk(reader, writer):
        _version, size = struct.unpack(">HH", await reader.readexactly(4))
        await reader.readexactly(size - 4)
        writer.write(bytes.fromhex("030000130ed00000123400020f080002000000"))
        await writer.drain()
        await writer.start_tls(TLS)
        await reader.read(1000)
        writer.write(in_credssp(DESKTOPS[port]))
        await reader.read()

    return talk


# Serwery TLS z szyframi, których nowy OpenSSL już nie zna. Numery z rejestru IANA.
RC4, DES3, AES, AES_GCM, CAMELLIA, IDEA = 0x0005, 0x000A, 0x002F, 0x009C, 0x0041, 0x0007
DHE_AES, DHE_DES, DHE_EXPORT, ANON_AES, NULL_SHA = 0x0033, 0x0015, 0x0014, 0x0034, 0x0002
ECDHE_RC4, ECDHE_AES, ECDHE_GCM, ECDHE_CHACHA = 0xC011, 0xC013, 0xC02F, 0xCCA8
PSK_AES, ECDHE_CCM, ECDHE_ARIA = 0x008C, 0xC0AC, 0xC060
OLD_TLS = {
    636: {"versions": {SSL3: [RC4, DES3, AES], TLS10: [AES, CAMELLIA, IDEA, NULL_SHA], TLS12: [AES]}},
    990: {"versions": {TLS10: [DHE_AES, DHE_DES, DHE_EXPORT, ANON_AES], TLS11: [AES, DHE_AES]},
           "key": dhe_key(1024), "compressors": (1, 0)},
    993: {"versions": {TLS12: [PSK_AES, ECDHE_ARIA, ECDHE_GCM, ECDHE_RC4, ECDHE_AES, ECDHE_CCM],
                        TLS13: [0x1303, 0x1301, 0x1302, 0x1304]}},
    995: {"versions": {TLS12: [ECDHE_GCM, ECDHE_CHACHA, AES_GCM], TLS13: [0x1301, 0x1302]},
           "own_order": False, "key": ecdhe_key(0x1D), "no_version": b""},
}


def old_tls(port: int):
    """Początek rozmowy i nic więcej: ssl-enum-ciphers niczego nie szyfruje."""
    der = ssl.PEM_cert_to_DER_cert(Path(CERTIFICATE).read_text().partition("-----BEGIN PRIVATE")[0])
    return in_sockets(lambda: TlsServer(**OLD_TLS[port], certificate=der))


def in_sockets(server):
    """Rozmówca z testów, tym razem na prawdziwym połączeniu: server() daje talk(powiedz, posłuchaj)."""
    async def talk(reader, writer):
        async def say(data):
            writer.write(data)
            await writer.drain()

        await server()(say, lambda: reader.read(10_000))

    return talk


def modbus():
    """Licznik energii, a pod drugim numerem urządzenie, które nie chce się przedstawić."""
    return Line({1: METER, 2: {WHO: refusal(WHO, 1), DESCRIBE: refusal(DESCRIBE, 1)}})


# ---------------------------------------------------------------------------
# UDP: funkcja z pytania w odpowiedź
# ---------------------------------------------------------------------------

SNMP = Device(
    {"1.3.6.1.2.1.1.1.0": octets("Router domowy R1, wersja 1.2"), "1.3.6.1.2.1.1.3.0": integer(98_765_432, 0x43),
     **interfaces({
         1: {"name": "lo", "type": 24, "speed": 10_000_000, "mac": b"", "status": 1,
             "received": 4_110_000, "sent": 4_110_000},
         2: {"name": "eth0", "type": 6, "speed": 1_000_000_000, "mac": bytes.fromhex("000c2901e274"), "status": 1,
             "received": 3_999_999_999, "sent": 258_080},
         11: {"name": "wlan0", "type": 71, "speed": 54_000_000, "mac": bytes.fromhex("02ab00000001"), "status": 2,
              "received": 0, "sent": 0}}),
     **addresses({"127.0.0.1": (1, "255.0.0.0"), ADDRESS: (2, "255.255.255.0")}),
     "1.3.6.1.6.3.10.2.1.1.0": octets("dalsza część drzewa")},
    engine=(bytes.fromhex("800000090300d48c001122"), 6, 1_234_567))


def dns(data: bytes) -> bytes:
    """Rekurencja włączona, a adres zawsze ten sam."""
    return data[:2] + struct.pack(">5H", 0x8180, 1, 1, 0, 0) + data[12:].split(b"\0")[0] + (
        b"\0\0\1\0\1\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc0\0\2\1")


def nbstat(data: bytes) -> bytes:
    names = [(b"BIURO", 0x00, 0x0400), (b"BIURO", 0x20, 0x0400), (b"DOM", 0x00, 0x8400), (b"ANNA", 0x03, 0x0400)]
    body = bytes([len(names)]) + b"".join(
        name.ljust(15) + struct.pack(">BH", kind, flags) for name, kind, flags in names)
    body += bytes.fromhex("0050f2a1b2c3") + bytes(40)
    return data[:2] + struct.pack(">5H", 0x8400, 0, 1, 0, 0) + b"\x20CK" + b"A" * 30 + (
        b"\0" + struct.pack(">HHIH", 0x21, 1, 0, len(body)) + body)


def ssdp(_data: bytes) -> bytes:
    return (f"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=100\r\nLOCATION: http://{ADDRESS}:80/opis.xml\r\n"
            "SERVER: Linux/6.1 UPnP/1.0 gniazdko/1.0\r\nUSN: uuid:1f-2a::upnp:rootdevice\r\n"
            "ST: upnp:rootdevice\r\n\r\n").encode()


def mdns(data: bytes) -> bytes:
    """Dwie usługi: Home Assistant i ESPHome."""
    def name(text):
        return b"".join(bytes([len(part)]) + part.encode() for part in text.split(".")) + b"\0"

    def record(owner, kind, value):
        return name(owner) + struct.pack(">HHIH", kind, 1, 60, len(value)) + value

    services = {
        "_home-assistant._tcp.local": ("Dom", 8123, ["location_name=Dom", "version=2026.12.3"]),
        "_esphomelib._tcp.local": ("kuchnia", 6053, ["version=2026.12.2", "platform=ESP32"]),
    }
    known = next((one for one in services if name(one) in data), None)
    if known is None:
        records = [record("_services._dns-sd._udp.local", PTR, name(one)) for one in services]
        return data[:2] + struct.pack(">5H", 0x8400, 0, len(records), 0, 0) + b"".join(records)
    instance, port, texts = services[known]
    full = f"{instance}.{known}"
    records = [
        record(known, PTR, name(full)),
        record(full, SRV, struct.pack(">HHH", 0, 0, port) + name(f"{instance}.local")),
        record(full, TXT, b"".join(bytes([len(text)]) + text.encode() for text in texts)),
        record(f"{instance}.local", A, bytes(map(int, ADDRESS.split(".")))),
    ]
    question = name(known) + struct.pack(">HH", PTR, 1)          # nmap bierze stąd nazwę usługi
    return data[:2] + struct.pack(">5H", 0x8400, 1, 1, 0, 3) + question + b"".join(records)


# ---------------------------------------------------------------------------

TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
TLS.load_cert_chain(CERTIFICATE)
TLS.set_ciphers("ALL:@SECLEVEL=0")                           # tls-alpn z nmapa zna tylko stare szyfry
TLS.set_ecdh_curve("prime256v1")                             # a nmap 7.94 nie zna postkwantowych krzywych
TLS.set_alpn_protocols(["h2", "http/1.1"])

TCP = {21: FTP, FTP_DATA_PORT: ftp_listing, 22: ssh, 25: SMTP, 143: IMAP, 445: smb,
       502: in_sockets(modbus), 1883: mqtt,
       5900: vnc, 6379: redis, **{port: website(port) for port in SITES},
       **{port: old_tls(port) for port in OLD_TLS}, **{port: desktop(port) for port in DESKTOPS}}
UDP = {53: dns, 137: nbstat, 161: SNMP.answer, 1900: ssdp, 5353: mdns}


def quietly(talk):
    """Klient, który rozłącza się w pół słowa, to tutaj codzienność."""
    async def handle(reader, writer):
        with contextlib.suppress(OSError, EOFError, asyncio.LimitOverrunError, struct.error):
            await talk(reader, writer)
        with contextlib.suppress(OSError):
            await writer.drain()
        writer.close()

    return handle


class Datagrams(asyncio.DatagramProtocol):
    def __init__(self, answer):
        self.answer = answer

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        with contextlib.suppress(Exception):                 # np. pusta sonda ze skanu portów
            self.transport.sendto(self.answer(data), peer)


async def main() -> None:
    loop = asyncio.get_running_loop()
    for port, talk in TCP.items():
        await asyncio.start_server(quietly(talk), "0.0.0.0", port, ssl=TLS if port == 443 else None)
    for port, answer in UDP.items():
        await loop.create_datagram_endpoint(
            lambda answer=answer: Datagrams(answer), local_addr=("0.0.0.0", port))
    print("gotowe", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
