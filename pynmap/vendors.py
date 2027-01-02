"""
Producent urządzenia: z adresu MAC karty sieciowej albo z numeru, który podaje SNMP.

Jak przy nmap-services: pełnych baz nie ma w repozytorium (pliki nmapa są na jego
licencji), ale jeśli któraś jest w systemie, korzystamy z niej.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache

from .services import find_nmap_file

# wyrażenie dające prefiks i nazwę
_NMAP_FORMAT = re.compile(r"^([0-9A-Fa-f]{6,9})\s+(\S.*)$")
_IEEE_FORMAT = re.compile(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(\S.*)$")
_IEEE_FILE = "/usr/share/ieee-data/oui.txt"

_ENTERPRISE_FORMAT = re.compile(r"^(\d+)\s+(\S.*)$")

# Numery z rejestru IANA, na które najłatwiej trafić w domu, w biurze i w szafie z serwerami
_COMMON_ENTERPRISES = """
    2 IBM; 9 ciscoSystems; 11 Hewlett-Packard; 42 Sun Microsystems; 43 3Com; 63 Apple Computer, Inc.;
    111 Oracle; 116 Hitachi, Ltd.; 119 NEC Corporation; 161 Motorola; 171 D-Link Systems, Inc.;
    193 Ericsson AB; 207 Allied Telesis, Inc.; 211 Fujitsu Limited; 232 Compaq;
    236 Samsung Electronics Co., LTD.; 253 Xerox; 311 Microsoft; 318 American Power Conversion Corp.;
    343 Intel Corporation; 367 RICOH Co. Ltd.; 368 Axis Communications AB; 476 Vertiv; 534 Eaton Corporation;
    641 Lexmark International; 674 Dell Inc.; 789 Network Appliance Corporation; 850 Tripp Lite;
    890 ZyXEL Communications Corp.; 1248 SEIKO EPSON CORPORATION; 1347 KYOCERA Corporation;
    1588 Brocade Communications Systems, Inc.; 1602 CANON Inc.; 1916 Extreme Networks;
    2001 Oki Data Corporation; 2011 HUAWEI Technology Co.,Ltd; 2021 U.C. Davis;
    2435 Brother Industries, Ltd.; 2604 Sophos Plc; 2620 Check Point Software Technologies Ltd;
    2636 Juniper Networks, Inc.; 3375 F5 Labs, Inc.; 3808 Cyber Power System Inc.; 3833 Schneider Electric;
    3955 Linksys; 4329 Siemens AG; 4413 Broadcom Limited; 4526 Netgear; 4881 Ruijie Networks Co., Ltd.;
    6027 Force10 Networks, Inc.; 6486 Alcatel-Lucent Enterprise; 6527 Nokia; 6574 Synology Inc.;
    6876 VMware Inc.; 6889 Avaya Communication; 8072 net-snmp; 8691 Moxa Technologies Co., Ltd.;
    8741 SonicWALL, Inc.; 10002 Frogfoot Networks; 11863 TP-Link Corporation Limited.; 12356 Fortinet, Inc.;
    13742 Raritan Computer, Inc.; 14823 Aruba, a Hewlett Packard Enterprise company; 14988 MikroTik;
    17163 Riverbed Technology, Inc.; 17713 Cambium Networks Limited; 18334 KONICA MINOLTA HOLDINGS, INC.;
    19046 Lenovo Enterprise Business Group; 21317 ATEN INTERNATIONAL CO., LTD.; 24681 QNAP SYSTEMS, INC;
    25053 Ruckus Wireless, Inc.; 25461 PALO ALTO NETWORKS; 25506 H3C; 29671 Meraki Networks, Inc.;
    30065 Arista Networks, Inc.; 30155 OpenBSD Project; 39165 Hikvision Digital Technology Co., Ltd.;
    41112 Ubiquiti Networks, Inc.; 47196 Hewlett Packard Enterprise; 48690 Teltonika; 50536 iXsystems
"""


def parse_prefixes(lines: Iterable[str], pattern: re.Pattern = _NMAP_FORMAT) -> dict[str, str]:
    prefixes = {}
    for line in lines:
        match = pattern.match(line.strip())
        if match:
            prefixes[match[1].upper()] = match[2].strip()
    return prefixes


def _from_file(path: str | None, pattern: re.Pattern) -> dict[str, str]:
    """Baza z tego pliku, pusta gdy go nie ma."""
    try:
        with open(path or "", encoding="utf-8", errors="replace") as handle:
            return parse_prefixes(handle, pattern)
    except OSError:
        return {}


@lru_cache(maxsize=1)
def _system_prefixes() -> dict[str, str]:
    return (_from_file(find_nmap_file("nmap-mac-prefixes"), _NMAP_FORMAT)
            or _from_file(_IEEE_FILE, _IEEE_FORMAT))


@lru_cache(maxsize=1)
def _enterprises() -> dict[str, str]:
    return (_from_file(find_nmap_file("nselib/data/enterprise_numbers.txt"), _ENTERPRISE_FORMAT)
            or dict(entry.strip().split(maxsplit=1) for entry in _COMMON_ENTERPRISES.split(";")))


def mac_vendor(mac: str, prefixes: dict[str, str] | None = None) -> str | None:
    """
    Producent dla adresu "AA:BB:CC:DD:EE:FF" albo None.

    IEEE sprzedaje też bloki mniejsze niż 24 bity, więc wygrywa najdłuższy
    pasujący prefiks.
    """
    table = _system_prefixes() if prefixes is None else prefixes
    digits = mac.replace(":", "").upper()
    for length in (9, 7, 6):
        if digits[:length] in table:
            return table[digits[:length]]
    return None


def enterprise(number: int) -> str | None:
    """Producent, któremu IANA przydzieliła ten numer, a gdy go nie znamy, sam numer. Zero = żaden."""
    return _enterprises().get(str(number), str(number)) if number else None


def pretty_mac(mac: object) -> str | None:
    """"a4cf12fe8b90" -> "A4:CF:12:FE:8B:90". Jedne urządzenia podają go tak, inne z dwukropkami."""
    digits = str(mac or "").replace(":", "")
    return ":".join(digits[n:n + 2] for n in range(0, len(digits), 2)).upper() or None
