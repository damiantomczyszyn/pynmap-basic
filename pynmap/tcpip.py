"""
Budowanie i parsowanie nagłówków IPv4, TCP, UDP i ICMP — odpowiednik tcpip.cc
oraz libnetutil (build_tcp_raw(), readip_pcap(), ip_checksum()).

W nmapie to kilka tysięcy linii C z własnymi strukturami i rzutowaniem
wskaźników; w Pythonie wystarczy moduł `struct`. Różnica w objętości kodu
to jeden z głównych punktów porównania w docs/c-vs-python.md.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
from dataclasses import dataclass

from .constants import Reason, TcpFlags

IPPROTO_TCP = socket.IPPROTO_TCP
IPPROTO_UDP = socket.IPPROTO_UDP
IPPROTO_ICMP = socket.IPPROTO_ICMP

IP_HEADER_LEN = 20
TCP_HEADER_LEN = 20
UDP_HEADER_LEN = 8
ICMP_HEADER_LEN = 8


# ---------------------------------------------------------------------------
# Suma kontrolna (RFC 1071) — odpowiednik ip_checksum() z libnetutil
# ---------------------------------------------------------------------------


def checksum(data: bytes) -> int:
    """
    Standardowa suma kontrolna internetowa: suma 16-bitowych słów z
    zawijaniem przeniesień i dopełnieniem do jedynki.
    """
    if len(data) % 2:
        data += b"\x00"

    total = 0
    for (word,) in struct.iter_unpack("!H", data):
        total += word

    # zwijanie przeniesień
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


# ---------------------------------------------------------------------------
# Budowanie pakietów
# ---------------------------------------------------------------------------


def build_ip_header(
    src_ip: str,
    dst_ip: str,
    payload_len: int,
    proto: int = IPPROTO_TCP,
    ttl: int = 64,
    ip_id: int | None = None,
    tos: int = 0,
    df: bool = False,
) -> bytes:
    """
    Składa 20-bajtowy nagłówek IPv4.

    Jądro przy IP_HDRINCL samo policzy sumę kontrolną IP i uzupełni adres
    źródłowy, jeśli zostawimy zera — ale liczymy ją sami, żeby kod był
    przenośny i żeby pokazać pełny obraz (nmap też liczy ją własnoręcznie).
    """
    version_ihl = (4 << 4) | (IP_HEADER_LEN // 4)
    total_length = IP_HEADER_LEN + payload_len
    if ip_id is None:
        ip_id = int.from_bytes(os.urandom(2), "big")
    frag_off = 0x4000 if df else 0  # bit DF

    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_length,
        ip_id,
        frag_off,
        ttl,
        proto,
        0,  # suma kontrolna - najpierw zero
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )

    csum = checksum(header)
    return header[:10] + struct.pack("!H", csum) + header[12:]


def build_tcp_header(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int = 0,
    flags: TcpFlags | int = TcpFlags.SYN,
    window: int = 1024,
    options: bytes = b"",
    urgent: int = 0,
    reserved: int = 0,
) -> bytes:
    """
    Składa nagłówek TCP wraz z sumą kontrolną liczoną po pseudo-nagłówku.

    Pseudo-nagłówek (src, dst, 0, proto, dł. TCP) nie jest wysyłany —
    wchodzi tylko do sumy kontrolnej. To klasyczna pułapka przy pisaniu
    raw socketów od zera.
    """
    if len(options) % 4:
        # dopełnienie opcji do wielokrotności 4 bajtów (NOP = 0x01, EOL = 0x00)
        options = options + b"\x00" * (4 - len(options) % 4)

    data_offset = (TCP_HEADER_LEN + len(options)) // 4
    offset_reserved = (data_offset << 4) | reserved

    header = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        offset_reserved,
        int(flags),
        window,
        0,  # suma kontrolna
        urgent,
    )

    segment = header + options
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        IPPROTO_TCP,
        len(segment),
    )
    csum = checksum(pseudo + segment)

    return header[:16] + struct.pack("!H", csum) + header[18:] + options


def build_mss_option(mss: int = 1460) -> bytes:
    """Opcja TCP MSS (kind=2, len=4). nmap dodaje ją do sond SYN."""
    return struct.pack("!BBH", 2, 4, mss)


def build_tcp_probe(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    flags: TcpFlags | int,
    ack: int = 0,
    window: int = 1024,
    mss: int | None = None,
    ttl: int = 64,
    ip_id: int | None = None,
    options: bytes = b"",
    urgent: int = 0,
    reserved: int = 0,
    df: bool = False,
) -> bytes:
    """Gotowa sonda TCP z dowolnymi flagami: nagłówek IP + TCP."""
    tcp = build_tcp_header(
        src_ip=src_ip,
        dst_ip=dst_ip,
        sport=sport,
        dport=dport,
        seq=seq,
        ack=ack,
        flags=flags,
        window=window,
        options=build_mss_option(mss) if mss else options,
        urgent=urgent,
        reserved=reserved,
    )
    return build_ip_header(
        src_ip, dst_ip, len(tcp), IPPROTO_TCP, ttl=ttl, ip_id=ip_id, df=df) + tcp


def build_udp_probe(
    src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes = b"", ttl: int = 64,
    ip_id: int | None = None,
) -> bytes:
    """Gotowa sonda UDP: nagłówek IP + UDP + treść."""
    length = UDP_HEADER_LEN + len(payload)
    pseudo = struct.pack(
        "!4s4sBBH", socket.inet_aton(src_ip), socket.inet_aton(dst_ip), 0, IPPROTO_UDP, length
    )
    # Zero znaczy w UDP "sumy nie policzono", więc policzone zero zapisuje się jako 0xFFFF
    csum = checksum(pseudo + struct.pack("!4H", sport, dport, length, 0) + payload) or 0xFFFF
    datagram = struct.pack("!4H", sport, dport, length, csum) + payload
    return build_ip_header(src_ip, dst_ip, length, IPPROTO_UDP, ttl=ttl, ip_id=ip_id) + datagram


def build_icmp_message(
    icmp_type: int, ident: int, seq: int = 0, code: int = 0, data: bytes = b""
) -> bytes:
    """
    Zapytanie ICMP bez nagłówka IP: 8 = echo ("ping"), 13 = timestamp.

    Timestamp niesie trzy pola czasu po 4 bajty; zera są poprawne, a zegar
    celu i tak nas nie interesuje, tylko to, czy odpowie.
    """
    body = b"\x00" * 12 if icmp_type == 13 else data
    csum = checksum(struct.pack("!BBHHH", icmp_type, code, 0, ident, seq) + body)
    return struct.pack("!BBHHH", icmp_type, code, csum, ident, seq) + body


def build_icmp_query(
    src_ip: str, dst_ip: str, icmp_type: int, ident: int, ttl: int = 64, seq: int = 0,
    code: int = 0, data: bytes = b"", tos: int = 0, df: bool = False,
) -> bytes:
    """Gotowe zapytanie ICMP: nagłówek IP + build_icmp_message()."""
    icmp = build_icmp_message(icmp_type, ident, seq, code, data)
    return build_ip_header(
        src_ip, dst_ip, len(icmp), IPPROTO_ICMP, ttl=ttl, tos=tos, df=df) + icmp


def build_syn_probe(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    window: int = 1024,
    mss: int | None = 1460,
    ttl: int = 64,
    ip_id: int | None = None,
) -> bytes:
    """Gotowa sonda SYN: nagłówek IP + TCP SYN z opcją MSS."""
    return build_tcp_probe(
        src_ip, dst_ip, sport, dport, seq, TcpFlags.SYN,
        window=window, mss=mss, ttl=ttl, ip_id=ip_id,
    )


# ---------------------------------------------------------------------------
# Parsowanie pakietów
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IPHeader:
    version: int
    ihl: int
    tos: int
    total_length: int
    ip_id: int
    flags: int
    frag_offset: int
    ttl: int
    proto: int
    checksum: int
    src: str
    dst: str

    @property
    def header_len(self) -> int:
        return self.ihl * 4


@dataclass(frozen=True)
class TCPHeader:
    sport: int
    dport: int
    seq: int
    ack: int
    data_offset: int
    flags: TcpFlags
    window: int
    checksum: int
    urgent: int

    @property
    def header_len(self) -> int:
        return self.data_offset * 4


@dataclass(frozen=True)
class ICMPHeader:
    type: int
    code: int
    checksum: int
    rest: bytes


def parse_ip_header(data: bytes) -> IPHeader | None:
    if len(data) < IP_HEADER_LEN:
        return None

    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = version_ihl & 0x0F
    if version != 4 or ihl < 5:
        return None

    (
        _vihl, tos, total_length, ip_id, flags_frag, ttl, proto, csum, src, dst
    ) = struct.unpack("!BBHHHBBH4s4s", data[:IP_HEADER_LEN])

    return IPHeader(
        version=version,
        ihl=ihl,
        tos=tos,
        total_length=total_length,
        ip_id=ip_id,
        flags=flags_frag >> 13,
        frag_offset=flags_frag & 0x1FFF,
        ttl=ttl,
        proto=proto,
        checksum=csum,
        src=socket.inet_ntoa(src),
        dst=socket.inet_ntoa(dst),
    )


def parse_tcp_header(data: bytes) -> TCPHeader | None:
    if len(data) < TCP_HEADER_LEN:
        return None

    (
        sport, dport, seq, ack, offset_reserved, flags, window, csum, urgent
    ) = struct.unpack("!HHIIBBHHH", data[:TCP_HEADER_LEN])

    return TCPHeader(
        sport=sport,
        dport=dport,
        seq=seq,
        ack=ack,
        data_offset=offset_reserved >> 4,
        flags=TcpFlags(flags),
        window=window,
        checksum=csum,
        urgent=urgent,
    )


def parse_icmp_header(data: bytes) -> ICMPHeader | None:
    if len(data) < ICMP_HEADER_LEN:
        return None
    icmp_type, code, csum = struct.unpack("!BBH", data[:4])
    return ICMPHeader(type=icmp_type, code=code, checksum=csum, rest=data[4:ICMP_HEADER_LEN])


@dataclass(frozen=True)
class IcmpQuote:
    """
    Początek pakietu cytowany w błędzie ICMP.

    Standard gwarantuje nagłówek IP i 8 bajtów za nim. Dla TCP to porty
    i numer sekwencyjny, dla ICMP typ i identyfikator — akurat tyle, ile
    trzeba, żeby rozpoznać własną sondę.
    """

    ip: IPHeader
    payload: bytes

    @property
    def ports(self) -> tuple[int, int]:
        """(źródłowy, docelowy) dla TCP i UDP."""
        return struct.unpack("!HH", self.payload[:4])

    @property
    def seq(self) -> int:
        """Numer sekwencyjny dla TCP."""
        return struct.unpack("!I", self.payload[4:8])[0]

    @property
    def icmp_ident(self) -> int:
        """Identyfikator dla zapytań ICMP."""
        return struct.unpack("!H", self.payload[4:6])[0]

    @property
    def icmp_seq(self) -> int:
        """Numer zapytania ICMP."""
        return struct.unpack("!H", self.payload[6:8])[0]


def parse_icmp_quote(payload: bytes) -> IcmpQuote | None:
    """Czyta cytat z błędu ICMP (typ 3 albo 11); None, gdy jest niepełny."""
    ip = parse_ip_header(payload)
    if ip is None:
        return None
    quoted = payload[ip.header_len:ip.header_len + 8]
    return IcmpQuote(ip, quoted) if len(quoted) == 8 else None


# ---------------------------------------------------------------------------
# ARP (RFC 826): całe ramki ethernetowe
# ---------------------------------------------------------------------------

_ARP_FRAME = b"\x08\x06"
_ARP_REQUEST, _ARP_REPLY = 1, 2
_ARP_HEADER = struct.Struct("!HHBBH6s4s6s4s")


def build_arp_request(source_mac: bytes, source_ip: str, target_ip: str) -> bytes:
    """Ramka ethernetowa z pytaniem "kto ma target_ip?" do wszystkich."""
    return (
        b"\xff" * 6 + source_mac + _ARP_FRAME
        + _ARP_HEADER.pack(
            1, 0x0800, 6, 4, _ARP_REQUEST,
            source_mac, socket.inet_aton(source_ip),
            b"\x00" * 6, socket.inet_aton(target_ip),
        )
    )


def parse_arp_reply(frame: bytes) -> tuple[str, str] | None:
    """(adres IP, adres MAC) nadawcy odpowiedzi albo None."""
    if len(frame) < 14 + _ARP_HEADER.size or frame[12:14] != _ARP_FRAME:
        return None
    hardware, protocol, hw_len, proto_len, operation, mac, ip, _tmac, _tip = (
        _ARP_HEADER.unpack_from(frame, 14)
    )
    if (hardware, protocol, hw_len, proto_len, operation) != (1, 0x0800, 6, 4, _ARP_REPLY):
        return None
    return socket.inet_ntoa(ip), mac.hex(":").upper()


# ---------------------------------------------------------------------------
# Pomocnicze
# ---------------------------------------------------------------------------


def get_source_address(dst_ip: str) -> str | None:
    """
    Adres źródłowy, z którego jądro wyśle pakiet do celu; None, gdy brak trasy.

    Trik z connect() na UDP: nie wysyła żadnego pakietu, ale każe jądru
    wybrać trasę i przypisać lokalny adres. nmap robi to "porządnie",
    czytając tablicę routingu. My robimy to tylko na Windowsie, bo tam
    connect() bywa mylący, patrz winsock.best_route().
    """
    if sys.platform == "win32" and ":" not in dst_ip:
        # nie na górze pliku, bo strona w przeglądarce dostaje tylko kilka modułów
        from .winsock import source_address

        return source_address(dst_ip)
    family = socket.AF_INET6 if ":" in dst_ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            # bez tego jądro odmawia dla adresu rozgłoszeniowego, a każde /24
            # kończy się takim (EACCES to nie "brak trasy")
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            probe.connect((dst_ip, 9))
            return probe.getsockname()[0]
    except OSError:
        return None                      # także wtedy, gdy jądro nie zna IPv6


def random_seq() -> int:
    """Losowy ISN. nmap używa własnego generatora z get_random_u32()."""
    return int.from_bytes(os.urandom(4), "big")


# Kody ICMP "destination unreachable" (typ 3), które nmap rozpoznaje jako
# odpowiedź na sondę TCP. Każdy z nich znaczy: port jest filtrowany.
_UNREACH_REASONS: dict[int, Reason] = {
    0: Reason.NETUNREACH,
    1: Reason.HOSTUNREACH,
    2: Reason.PROTOUNREACH,
    3: Reason.PORTUNREACH,
    9: Reason.NETPROHIBITED,
    10: Reason.HOSTPROHIBITED,
    13: Reason.ADMINPROHIBITED,
}


def icmp_error_reason(icmp_type: int, code: int) -> Reason | None:
    """Powód z komunikatu ICMP albo None, gdy to nie jest błąd dotyczący sondy."""
    if icmp_type == 3:
        return _UNREACH_REASONS.get(code)
    if icmp_type == 11:
        return Reason.TIMEEXCEEDED
    return None


# ICMPv6 "destination unreachable" (typ 1, RFC 4443)
_UNREACH6_REASONS: dict[int, Reason] = {
    0: Reason.NOROUTE,
    1: Reason.ADMINPROHIBITED,
    2: Reason.BEYONDSCOPE,
    3: Reason.HOSTUNREACH,
    4: Reason.PORTUNREACH,
    5: Reason.ADMINPROHIBITED,
    6: Reason.REJECTROUTE,
}


def icmpv6_error_reason(icmp_type: int, code: int) -> Reason | None:
    """Jak icmp_error_reason(), dla ICMPv6 (tam numery typów są inne)."""
    if icmp_type == 1:
        return _UNREACH6_REASONS.get(code)
    if icmp_type == 3:
        return Reason.TIMEEXCEEDED
    return None
