"""
Treść sond UDP.

Błąd w jednym bajcie nie wywraca skanu, tylko po cichu zamienia `open`
w `open|filtered`, więc każde pytanie zostało sprawdzone poza tym plikiem:

  działający serwer   53 dnsmasq 2.92, 88 MIT krb5kdc, 111 rpcbind, 123 chrony
                      4.8, 137 Samba nmbd, 161 net-snmp (v1 i v3), 443 aioquic,
                      500 i 4500 strongSwan, 1194 OpenVPN, 1701 xl2tpd, 1900
                      i 5351 miniupnpd 2.3.9, 3478 coturn, 3671 knxd, 5060
                      Kamailio, 5353 avahi, 5683 i 5684 libcoap, 11211
                      memcached, 44818 cpppo, 47808 bacpypes3, 64738 Mumble
  biblioteka          9999 i 20002 python-kasa, 38899 pywizlight, 56700 aiolifx,
                      54321 python-miio, 1982 yeelight, 27015 python-a2s,
                      32414 PlexAPI
  Wireshark 4.6       budowa wszystkich, dla których ma analizator, w tym
                      177, 389, 427, 520, 623, 2049 i 3389

Te testy pilnują, żeby sprawdzone bajty się nie zmieniły, a pola długości
zgadzały się z treścią.
"""

import struct

import pytest

from pynmap import udp_payloads as payloads
from pynmap.services import ServiceDB
from pynmap.udp_payloads import PAYLOADS, payloads_for

ALL = [(port, index, data) for port, found in PAYLOADS.items() for index, data in enumerate(found)]


@pytest.mark.parametrize("name, reference", [
    # wartości odczytane z bibliotek wymienionych w nagłówku
    ("TPLINK_KASA", "d0f281f88bff9af7d5ef94b6d1b4c09fec95e68fe187e8caf08bf68bf6"),
    ("TPLINK_TAPO", "020000010000000000000000463cb5d3"),
    ("WIZ", b'{"method":"getPilot","params":{}}'.hex()),
    ("LIFX", "2400003470796e6d" + "00" * 24 + "02000000"),
    ("XIAOMI", "21310020" + "ff" * 28),
    ("SOURCE_ENGINE", "ffffffff54" + b"Source Engine Query\0".hex()),
    ("PLEX", b"M-SEARCH * HTTP/1.0".hex()),
    ("KNX", "06100203000e0801000000000000"),
    ("NTP", "23" + "00" * 47),
    ("NAT_PMP", "0000"),
    ("COAP", "40017079bb" + b".well-known".hex() + "04" + b"core".hex()),
    ("BACNET", "810a001101040005010c0c023fffff194b"),
    ("ETHERNET_IP", "6300" + "00" * 22),
    ("STUN", "000100002112a442" + b"pynmap-bpynm".hex()),
])
def test_verified_bytes_stay_the_same(name, reference):
    assert getattr(payloads, name).hex() == reference


@pytest.mark.parametrize("port, index, data", ALL)
def test_every_question_fits_in_one_packet(port, index, data):
    """1472 bajty to najwięcej, co przejdzie przez Ethernet bez fragmentacji."""
    assert 1 <= port <= 65535
    assert 0 < len(data) <= 1472


def _walk_ber(data):
    """Sprawdza, że każdy element BER kończy się tam, gdzie mówi jego długość."""
    position = 0
    while position < len(data):
        tag, size = data[position], data[position + 1]
        position += 2
        if size & 0x80:
            count = size & 0x7F
            size = int.from_bytes(data[position:position + count], "big")
            position += count
        content = data[position:position + size]
        assert len(content) == size, "element dłuższy niż dane"
        if tag & 0x20:                          # element złożony
            _walk_ber(content)
        position += size
    return position


@pytest.mark.parametrize("data", [*payloads.SNMP, payloads.CLDAP, payloads.KERBEROS])
def test_ber_lengths_add_up(data):
    assert _walk_ber(data) == len(data)


@pytest.mark.parametrize("data, offset, form, extra", [
    # pole długości: gdzie leży, jak zapisane, ile bajtów przed nim nie liczy
    (payloads.IKE, 24, "!I", 0), (payloads.IKE_NAT_T, 28, "!I", 4),
    (payloads.L2TP, 2, "!H", 0), (payloads.BACNET, 2, "!H", 0), (payloads.KNX, 4, "!H", 0),
    (payloads.LIFX, 0, "<H", 0), (payloads.DTLS, 11, "!H", 13), (payloads.XIAOMI, 2, "!H", 0),
])
def test_length_fields_match_the_content(data, offset, form, extra):
    assert struct.unpack_from(form, data, offset)[0] == len(data) - extra


def test_slp_length_is_three_bytes_long():
    assert int.from_bytes(payloads.SLP[2:5], "big") == len(payloads.SLP)


@pytest.mark.parametrize("data, minimum", [(payloads.QUIC, 1200), (payloads.RDP_UDP, 1232)])
def test_padding_required_by_the_protocol(data, minimum):
    """Krótszy datagram serwer ma obowiązek zignorować."""
    assert len(data) == minimum


@pytest.mark.parametrize("data", [payloads.SSDP, payloads.YEELIGHT, payloads.SIP])
def test_text_protocols_end_with_an_empty_line(data):
    assert data.endswith(b"\r\n\r\n")
    assert b"\n" not in data.replace(b"\r\n", b"")


def test_unknown_port_gets_an_empty_datagram():
    """Tak samo robi nmap; niejedna prosta usługa odpowiada na cokolwiek."""
    assert payloads_for(60000) == (b"",)
    assert len(payloads_for(53)) == 2


def test_ports_with_questions_are_known_to_the_service_database():
    """Skoro umiemy zapytać, to domyślny skan bez nmapa powinien tam zajrzeć."""
    from pynmap.constants import Protocol

    known = ServiceDB(prefer_system=False)
    missing = [port for port in PAYLOADS if known.lookup(port, Protocol.UDP) is None]
    assert missing == [1982, 8443, 54321]
