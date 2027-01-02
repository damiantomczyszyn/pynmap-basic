"""
Początek logowania NTLM: klient mówi „dzień dobry”, a serwer się przedstawia.

    NEGOTIATE  ->                 co potrafi klient
               <-  CHALLENGE      liczba losowa, a przy niej nazwa, domena, wersja i zegar

Hasło byłoby potrzebne dopiero w trzeciej wiadomości, więc tyle dowie się każdy. Tak samo
witają się pulpit zdalny, IIS, Exchange i SQL Server. Układ pól opisuje [MS-NLMP].
"""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

from .links import NoAnswer

_SIGNATURE = b"NTLMSSP\0"
_NEGOTIATE, _CHALLENGE = 1, 2

# Co umie każdy współczesny klient. Bez podpisywania i szyfrowania pulpit zdalny odmawia.
_UNICODE, _REQUEST_TARGET, _SIGN, _SEAL, _NTLM = 0x1, 0x4, 0x10, 0x20, 0x200
_ALWAYS_SIGN, _EXTENDED_SECURITY, _VERSION = 0x8000, 0x80000, 0x2000000
_KEY_128, _KEY_EXCHANGE, _KEY_56 = 0x20000000, 0x40000000, 0x80000000
_FLAGS = (_UNICODE | _REQUEST_TARGET | _SIGN | _SEAL | _NTLM | _ALWAYS_SIGN | _EXTENDED_SECURITY
          | _VERSION | _KEY_128 | _KEY_EXCHANGE | _KEY_56)

# Nazwa i domena klienta puste, a wersja to Windows 10; 15 to odmiana NTLM, jedyna w użyciu
HELLO = struct.pack("<8sII8x8xBBH3xB", _SIGNATURE, _NEGOTIATE, _FLAGS, 10, 0, 0, 15)

# Numery pól w CHALLENGE i ich nazwy w skryptach nmapa
_NAMES = {2: "NetBIOS_Domain_Name", 1: "NetBIOS_Computer_Name", 4: "DNS_Domain_Name",
          3: "DNS_Computer_Name", 5: "DNS_Tree_Name"}
_TIME = 7

_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)          # od tego roku liczy Windows


def windows_time(ticks: int) -> datetime | None:
    """Czas Windowsa: ile razy minęło 100 ns. Zero = nie podano."""
    try:
        return _EPOCH + timedelta(microseconds=ticks // 10) if ticks else None
    except OverflowError:
        return None


def introduction(answer: bytes) -> dict[str, str | None]:
    """Co serwer powiedział o sobie. Zwykle NTLM jest owinięty w inny protokół, więc go szukamy."""
    message = answer[max(answer.find(_SIGNATURE), 0):]
    if len(message) < 48 or not message.startswith(_SIGNATURE + bytes([_CHALLENGE, 0, 0, 0])):
        raise NoAnswer("to nie NTLM")
    target_size, target_start = struct.unpack_from("<H2xI", message, 12)
    flags, = struct.unpack_from("<I", message, 20)
    pairs_size, pairs_start = struct.unpack_from("<H2xI", message, 40)
    target = message[target_start:target_start + target_size]
    pairs = _pairs(message[pairs_start:pairs_start + pairs_size])
    time = windows_time(int.from_bytes(pairs.get(_TIME, b""), "little"))
    found = {"Target_Name": target.decode("utf-16-le" if flags & _UNICODE else "latin-1", "replace")}
    for number, name in _NAMES.items():
        found[name] = pairs.get(number, b"").decode("utf-16-le", "replace")
    if min(target_start, pairs_start) >= 56 <= len(message):        # Windows 2000 wersji nie podaje
        found["Product_Version"] = "{}.{}.{}".format(*struct.unpack_from("<BBH", message, 48))
    found["System_Time"] = time and time.isoformat(timespec="seconds")
    return {name: value or None for name, value in found.items()}


def _pairs(data: bytes) -> dict[int, bytes]:
    """Numer, długość i wartość, aż do numeru zero."""
    found = {}
    while len(data) >= 4:
        number, size = struct.unpack_from("<HH", data)
        if number == 0:
            break
        found[number], data = data[4:4 + size], data[4 + size:]
    return found
