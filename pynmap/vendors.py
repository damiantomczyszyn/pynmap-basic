"""
Producent karty sieciowej na podstawie adresu MAC.

Jak przy nmap-services: bazy nie ma w repozytorium (plik nmapa jest na jego
licencji), ale jeśli któraś jest w systemie, korzystamy z niej.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache

# (ścieżka, wyrażenie dające prefiks i nazwę)
_NMAP_FORMAT = re.compile(r"^([0-9A-Fa-f]{6,9})\s+(\S.*)$")
_IEEE_FORMAT = re.compile(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(\S.*)$")
_SOURCES = (
    ("/usr/share/nmap/nmap-mac-prefixes", _NMAP_FORMAT),
    ("/usr/local/share/nmap/nmap-mac-prefixes", _NMAP_FORMAT),
    ("/opt/homebrew/share/nmap/nmap-mac-prefixes", _NMAP_FORMAT),
    ("/usr/share/ieee-data/oui.txt", _IEEE_FORMAT),
)


def parse_prefixes(lines: Iterable[str], pattern: re.Pattern = _NMAP_FORMAT) -> dict[str, str]:
    prefixes = {}
    for line in lines:
        match = pattern.match(line.strip())
        if match:
            prefixes[match[1].upper()] = match[2].strip()
    return prefixes


@lru_cache(maxsize=1)
def _system_prefixes() -> dict[str, str]:
    for path, pattern in _SOURCES:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                return parse_prefixes(handle, pattern)
        except OSError:
            continue
    return {}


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


def pretty_mac(digits: str) -> str:
    """"a4cf12fe8b90" -> "A4:CF:12:FE:8B:90". Tak bez dwukropków zapisują go urządzenia."""
    return ":".join(digits[n:n + 2] for n in range(0, len(digits), 2)).upper()
