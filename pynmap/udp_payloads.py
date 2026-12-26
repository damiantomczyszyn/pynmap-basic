"""
Co wysłać na port UDP, żeby usługa odpowiedziała.

Przy TCP wystarczy zapukać: jądro odpowie za usługę. W UDP odpowiada dopiero
sama usługa i zwykle tylko na poprawne pytanie w swoim protokole. Pusty datagram
na port 161 dostanie ciszę i port wyjdzie jako `open|filtered`, a zapytanie SNMP
dostanie odpowiedź i port będzie `open`.

Zasady doboru:
  * tylko pytania informacyjne ("kim jesteś?"), nic, co zmienia stan urządzenia,
  * napisane od zera na podstawie specyfikacji podanych przy każdym wpisie;
    nmap trzyma swoje w pliku nmap-service-probes, objętym jego licencją,
  * każde pytanie sprawdzone: na działającym serwerze, bajt po bajcie
    z biblioteką do danego urządzenia albo analizatorem Wiresharka
    (tests/test_udp_payloads.py mówi, które jak).

Kilka wpisów dla jednego portu wysyłamy naraz, jak nmap.
"""

from __future__ import annotations

import struct

# Rozpoznawalne w podsłuchu, ale poza tym bez znaczenia
_ID16 = 0x7079                       # "py"
_ID32 = b"pynm"
_ID64 = b"pynmap-b"


# ---------------------------------------------------------------------------
# Cegiełki
# ---------------------------------------------------------------------------


def _dns(name: str, qtype: int, qclass: int, ident: int, flags: int) -> bytes:
    """Zapytanie DNS (RFC 1035): nagłówek i jedno pytanie."""
    labels = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".") if label
    )
    return (
        struct.pack("!6H", ident, flags, 1, 0, 0, 0)
        + labels + b"\0" + struct.pack("!2H", qtype, qclass)
    )


def _ber(tag: int, *content: bytes) -> bytes:
    """Element BER/DER: znacznik, długość, treść (X.690). Używają go SNMP, LDAP i Kerberos."""
    body = b"".join(content)
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def _ber_int(value: int, tag: int = 0x02) -> bytes:
    return _ber(tag, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def _http(*lines: str) -> bytes:
    """Wiersze zakończone CRLF i pusty wiersz na końcu (SSDP, SIP)."""
    return "\r\n".join([*lines, "", ""]).encode("ascii")


def _rpc_null_call(program: int, version: int) -> bytes:
    """ONC RPC (RFC 5531): wywołanie procedury 0, która nic nie robi."""
    return _ID32 + struct.pack("!9I", 0, 2, program, version, 0, 0, 0, 0, 0)


# ---------------------------------------------------------------------------
# Sieć i infrastruktura
# ---------------------------------------------------------------------------

_CHAOS, _INTERNET, _TXT, _NS, _PTR = 3, 1, 16, 2, 12

# RFC 1035. Pierwsze pytanie zdradza wersję serwera, drugie rozumie każdy
# pośrednik DNS w domowym routerze.
DNS = (
    _dns("version.bind", _TXT, _CHAOS, _ID16, 0x0100),
    _dns("", _NS, _INTERNET, _ID16, 0x0100),
)

# RFC 6762: lista usług w sieci. Bit 0x8000 w klasie prosi o odpowiedź wprost
# do nas, a nie do wszystkich.
MDNS = _dns("_services._dns-sd._udp.local", _PTR, 0x8000 | _INTERNET, 0, 0)

# RFC 5905: wersja 4, tryb 3 (klient), reszta zer
NTP = b"\x23" + b"\0" * 47

# RFC 1002: "node status" dla nazwy "*", zakodowanej po pół bajtu na literę
NETBIOS_NS = (
    struct.pack("!6H", _ID16, 0, 1, 0, 0, 0)
    + b"\x20CK" + b"A" * 30 + b"\0" + struct.pack("!2H", 0x21, _INTERNET)
)

_SNMP_REQUEST_ID = _ber_int(_ID16)
_SYS_DESCR = _ber(0x06, bytes([0x2B, 6, 1, 2, 1, 1, 1, 0]))     # 1.3.6.1.2.1.1.1.0

SNMP = (
    # RFC 1157: odczyt sysDescr.0 ze społecznością "public"
    _ber(
        0x30, _ber_int(0), _ber(0x04, b"public"),
        _ber(0xA0, _SNMP_REQUEST_ID, _ber_int(0), _ber_int(0),
             _ber(0x30, _ber(0x30, _SYS_DESCR, _ber(0x05)))),
    ),
    # RFC 3414, sekcja 4: pytanie o identyfikator silnika SNMPv3. Odpowiada na
    # nie każdy agent v3, bez znajomości użytkownika i hasła.
    _ber(
        0x30, _ber_int(3),
        _ber(0x30, _SNMP_REQUEST_ID, _ber_int(65507), _ber(0x04, b"\x04"), _ber_int(3)),
        _ber(0x04, _ber(0x30, _ber(0x04), _ber_int(0), _ber_int(0),
                        _ber(0x04), _ber(0x04), _ber(0x04))),
        _ber(0x30, _ber(0x04), _ber(0x04),
             _ber(0xA0, _SNMP_REQUEST_ID, _ber_int(0), _ber_int(0), _ber(0x30))),
    ),
)

RPCBIND = _rpc_null_call(100000, 2)
NFS = _rpc_null_call(100003, 3)

# RFC 2608: zapytanie o agentów usług w domyślnym zakresie
_SLP_BODY = b"".join(
    struct.pack("!H", len(field)) + field
    for field in (b"", b"service:service-agent", b"default", b"", b"")
)
SLP = (
    struct.pack("!BB", 2, 1) + (16 + len(_SLP_BODY)).to_bytes(3, "big")
    + b"\0" * 5 + struct.pack("!HH", _ID16, 2) + b"en" + _SLP_BODY
)

# RFC 2453: prośba o całą tablicę tras (rodzina 0, metryka 16)
RIP = struct.pack("!BBHHHIIII", 1, 2, 0, 0, 0, 0, 0, 0, 16)

# RFC 6886: "jaki masz adres zewnętrzny?"
NAT_PMP = b"\0\0"

# RFC 8489: Binding Request
STUN = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + _ID64 + _ID32

# X Display Manager Control Protocol 1.1: Query bez listy metod uwierzytelniania
XDMCP = struct.pack("!HHHB", 1, 2, 1, 0)

# ASF 2.0, sekcja 3.2.4: Presence Ping. Odpowiadają na niego kontrolery BMC.
IPMI = b"\x06\x00\xff\x06" + struct.pack("!I", 4542) + b"\x80\x00\x00\x00"

# ---------------------------------------------------------------------------
# Tożsamość i VPN
# ---------------------------------------------------------------------------

# RFC 4511 przez UDP (CLDAP): odczyt rootDSE, czyli "przedstaw się"
CLDAP = _ber(
    0x30, _ber_int(1),
    _ber(0x63, _ber(0x04), _ber(0x0A, b"\0"), _ber(0x0A, b"\0"), _ber_int(0), _ber_int(0),
         _ber(0x01, b"\0"), _ber(0x87, b"objectClass"), _ber(0x30)),
)


def _kerberos_as_req(realm: bytes) -> bytes:
    """RFC 4120: AS-REQ dla nieistniejącej domeny; odpowiedzią jest KRB-ERROR."""
    name = _ber(0x30, _ber(0xA0, _ber_int(2)),
                _ber(0xA1, _ber(0x30, _ber(0x1B, b"krbtgt"), _ber(0x1B, realm))))
    body = _ber(
        0x30,
        _ber(0xA0, _ber(0x03, b"\0" * 5)),
        _ber(0xA2, _ber(0x1B, realm)),
        _ber(0xA3, name),
        _ber(0xA5, _ber(0x18, b"19700101000000Z")),
        _ber(0xA7, _ber_int(_ID16)),
        _ber(0xA8, _ber(0x30, _ber_int(18), _ber_int(17), _ber_int(23))),
    )
    return _ber(0x6A, _ber(0x30, _ber(0xA1, _ber_int(5)), _ber(0xA2, _ber_int(10)),
                           _ber(0xA4, body)))


KERBEROS = _kerberos_as_req(b"PYNMAP")


def _ike_main_mode() -> bytes:
    """RFC 2409: pierwsza wiadomość IKEv1. Odmowa też jest odpowiedzią."""
    def transform(number: int, more: int, *attributes: tuple[int, int]) -> bytes:
        body = b"".join(struct.pack("!HH", 0x8000 | kind, value) for kind, value in attributes)
        return struct.pack("!BBHBBH", more, 0, 8 + len(body), number, 1, 0) + body

    # szyfr, długość klucza, skrót, uwierzytelnienie PSK, grupa DH, czas życia 8 h
    life = ((11, 1), (12, 28800))
    transforms = (
        transform(1, 3, (1, 7), (14, 256), (2, 4), (3, 1), (4, 14), *life)
        + transform(2, 3, (1, 7), (14, 128), (2, 2), (3, 1), (4, 2), *life)
        + transform(3, 0, (1, 5), (2, 2), (3, 1), (4, 2), *life)
    )
    proposal = struct.pack("!BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, 3) + transforms
    association = struct.pack("!BBHII", 0, 0, 12 + len(proposal), 1, 1) + proposal
    return (
        _ID64 + b"\0" * 8 + struct.pack("!BBBBII", 1, 0x10, 2, 0, 0, 28 + len(association))
        + association
    )


IKE = _ike_main_mode()
IKE_NAT_T = b"\0" * 4 + IKE          # RFC 3948: zera odróżniają IKE od ESP

# Protokół OpenVPN: P_CONTROL_HARD_RESET_CLIENT_V2. Serwer z tls-auth milczy.
OPENVPN = b"\x38" + _ID64 + b"\0" + b"\0" * 4


def _l2tp_sccrq() -> bytes:
    """RFC 2661: Start-Control-Connection-Request."""
    avps = b"".join(
        struct.pack("!HHH", 0x8000 | (6 + len(value)), 0, kind) + value
        for kind, value in (
            (0, b"\0\x01"), (2, b"\x01\0"), (3, b"\0\0\0\x03"), (7, b"pynmap"),
            (9, struct.pack("!H", _ID16)),
        )
    )
    return struct.pack("!HHHHHH", 0xC802, 12 + len(avps), 0, 0, 0, 0) + avps


L2TP = _l2tp_sccrq()

# RFC 9000, sekcja 6: nieznana wersja, więc serwer musi odpisać listą swoich.
# Datagram poniżej 1200 bajtów zostałby zignorowany.
QUIC = (b"\xc0\x1a\x1a\x1a\x1a\x08" + _ID64 + b"\x08" + _ID64).ljust(1200, b"\0")


def _dtls_client_hello() -> bytes:
    """RFC 6347: ClientHello bez ciasteczka; odpowiedzią jest HelloVerifyRequest."""
    suites = struct.pack("!6H", 0xC02B, 0xC02F, 0xC0AE, 0xC0A8, 0xC009, 0x00AE)
    extensions = b"".join(
        struct.pack("!HH", kind, len(value)) + value
        for kind, value in (
            (10, b"\0\x04\0\x17\0\x1d"),               # krzywe: P-256, X25519
            (11, b"\x01\0"),                           # punkty nieskompresowane
            (13, b"\0\x06\x04\x03\x04\x01\x08\x04"),   # podpisy: ECDSA, RSA, RSA-PSS
        )
    )
    body = (
        b"\xfe\xfd" + _ID64 * 4 + b"\0" + b"\0"
        + struct.pack("!H", len(suites)) + suites + b"\x01\0"
        + struct.pack("!H", len(extensions)) + extensions
    )
    size = len(body).to_bytes(3, "big")
    handshake = b"\x01" + size + b"\0\0" + b"\0\0\0" + size + body
    return b"\x16\xfe\xff" + b"\0" * 8 + struct.pack("!H", len(handshake)) + handshake


DTLS = _dtls_client_hello()

# ---------------------------------------------------------------------------
# Aplikacje
# ---------------------------------------------------------------------------

# UPnP Device Architecture 1.1, sekcja 1.3.2. Pytamy o urządzenie główne, a nie
# o wszystko, bo na "ssdp:all" jedno urządzenie odsyła kilkadziesiąt odpowiedzi.
SSDP = _http(
    "M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1900", 'MAN: "ssdp:discover"',
    "MX: 1", "ST: upnp:rootdevice",
)

# RFC 3261: OPTIONS, czyli "co potrafisz?". rport każe odpisać na nasz port.
SIP = _http(
    "OPTIONS sip:pynmap SIP/2.0", "Via: SIP/2.0/UDP pynmap;branch=z9hG4bKpynmap;rport",
    "Max-Forwards: 70", "From: <sip:pynmap@pynmap>;tag=pynmap", "To: <sip:pynmap>",
    "Call-ID: pynmap", "CSeq: 1 OPTIONS", "Contact: <sip:pynmap@pynmap>",
    "Accept: application/sdp", "Content-Length: 0",
)

# WS-Discovery 1.0 (kwiecień 2005): tej wersji używają Windows i kamery ONVIF
WS_DISCOVERY = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"'
    ' xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
    ' xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Header>'
    "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
    "<a:MessageID>urn:uuid:70796e6d-6170-4d62-a173-696370796e6d</a:MessageID>"
    "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>"
    "</s:Header><s:Body><d:Probe/></s:Body></s:Envelope>"
).encode("ascii")

# Opis protokołu memcached (doc/protocol.txt): 8 bajtów ramki i polecenie
MEMCACHED = struct.pack("!4H", _ID16, 0, 1, 0) + b"version\r\n"

# MC-SQLR, 2.2.3: CLNT_UCAST_EX, lista instancji SQL Servera
MS_SQL_BROWSER = b"\x03"

# MS-RDPEUDP, 2.2.1.1 i 2.2.2.5: SYN dopełniony do 1232 bajtów
RDP_UDP = struct.pack("!IHHIHH", 0xFFFFFFFF, 64, 0x0001, _ID16, 1232, 1232).ljust(1232, b"\0")

# Zdalne zarządzanie Apple: pytanie o nazwę i stan komputera
APPLE_REMOTE_DESKTOP = b"\x00\x14\x00\x01\x03"

# Serwery gier: A2S_INFO (Valve), Unconnected Ping (RakNet, Minecraft Bedrock),
# Query handshake (Minecraft Java), ping Mumble, wyszukiwanie serwera Plex
SOURCE_ENGINE = b"\xff\xff\xff\xffTSource Engine Query\0"
MINECRAFT_BEDROCK = (
    b"\x01" + b"\0" * 8
    + bytes.fromhex("00ffff00fefefefefdfdfdfd12345678") + _ID64
)
MINECRAFT_JAVA = b"\xfe\xfd\x09" + b"\0\0\0\x01"
MUMBLE = b"\0" * 4 + _ID64
PLEX = b"M-SEARCH * HTTP/1.0"

# ---------------------------------------------------------------------------
# Inteligentny dom, IoT i automatyka
# ---------------------------------------------------------------------------

# RFC 7252 i 6690: CON GET /.well-known/core, czyli lista zasobów urządzenia
COAP = b"\x40\x01" + struct.pack("!H", _ID16) + b"\xbb.well-known\x04core"

# KNXnet/IP: DESCRIPTION_REQUEST; adres zerowy znaczy "odpisz nadawcy"
KNX = bytes.fromhex("0610 0203 000e 0801 00000000 0000")

# BACnet/IP (ASHRAE 135, załącznik J): ReadProperty, numer urządzenia "dowolne"
BACNET = bytes.fromhex("810a0011 0104 0005010c 0c023fffff 194b")

# CIP, tom 2, sekcja 2-4.2: ListIdentity
ETHERNET_IP = b"\x63\0" + b"\0" * 22


def _tplink(request: bytes) -> bytes:
    """Lokalny protokół TP-Link Kasa: XOR z poprzednim bajtem, start od 171."""
    out, key = bytearray(), 171
    for byte in request:
        key ^= byte
        out.append(key)
    return bytes(out)


TPLINK_KASA = _tplink(b'{"system":{"get_sysinfo":{}}}')
TPLINK_TAPO = bytes.fromhex("020000010000000000000000463cb5d3")
WIZ = b'{"method":"getPilot","params":{}}'

# LIFX LAN Protocol: GetService (typ 2), pole "tagged", bez adresata
LIFX = (
    struct.pack("<HH", 36, 0x3400) + _ID32 + b"\0" * 14 + b"\0\0" + b"\0" * 8
    + struct.pack("<HH", 2, 0)
)

# Xiaomi miIO: powitanie; urządzenie odsyła swój numer i czas pracy
XIAOMI = b"\x21\x31\x00\x20" + b"\xff" * 28

YEELIGHT = _http(
    "M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1982", 'MAN: "ssdp:discover"',
    "ST: wifi_bulb",
)
UBIQUITI = b"\x01\0\0\0"
# Moduły Wi-Fi Hi-Flying: falowniki, sterowniki LED, liczniki energii
HI_FLYING = (b"HF-A11ASSISTHREAD", b"WIFIKIT-214028-READ")


PAYLOADS: dict[int, tuple[bytes, ...]] = {
    53: DNS,
    88: (KERBEROS,),
    111: (RPCBIND,),
    123: (NTP,),
    137: (NETBIOS_NS,),
    161: SNMP,
    177: (XDMCP,),
    389: (CLDAP,),
    427: (SLP,),
    443: (QUIC,),
    500: (IKE,),
    520: (RIP,),
    623: (IPMI,),
    853: (QUIC,),
    1194: (OPENVPN,),
    1434: (MS_SQL_BROWSER,),
    1701: (L2TP,),
    1900: (SSDP,),
    1982: (YEELIGHT,),
    2049: (NFS,),
    3283: (APPLE_REMOTE_DESKTOP,),
    3389: (RDP_UDP,),
    3478: (STUN,),
    3671: (KNX,),
    3702: (WS_DISCOVERY,),
    4500: (IKE_NAT_T,),
    5060: (SIP,),
    5351: (NAT_PMP,),
    5353: (MDNS,),
    5683: (COAP,),
    5684: (DTLS,),
    8443: (QUIC,),
    9999: (TPLINK_KASA,),
    10001: (UBIQUITI,),
    11211: (MEMCACHED,),
    19132: (MINECRAFT_BEDROCK,),
    20002: (TPLINK_TAPO,),
    25565: (MINECRAFT_JAVA,),
    27015: (SOURCE_ENGINE,),
    32410: (PLEX,),
    32412: (PLEX,),
    32414: (PLEX,),
    38899: (WIZ,),
    44818: (ETHERNET_IP,),
    47808: (BACNET,),
    48899: HI_FLYING,
    54321: (XIAOMI,),
    56700: (LIFX,),
    64738: (MUMBLE,),
}

_EMPTY = (b"",)


def payloads_for(port: int) -> tuple[bytes, ...]:
    """Datagramy do wysłania na port; dla nieznanych portów jeden pusty."""
    return PAYLOADS.get(port, _EMPTY)
