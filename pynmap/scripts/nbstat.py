"""
Nazwa komputera, grupa robocza i adres MAC z NetBIOS-u (Windows, Samba, drukarki, NAS).

Działa też przez router, a wtedy adresu MAC nie da się poznać inaczej. Pełną listę
nazw pokazuje z -v albo wybrany z nazwy.
"""

import struct

from pynmap.scripting import NoAnswer
from pynmap.vendors import mac_vendor

CATEGORIES = ("default", "discovery", "safe")

# "*" zapisane po dwie litery na bajt i pytanie o wszystkie nazwy (typ 0x21)
QUERY = struct.pack(">6H", 0x7079, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\0\0\x21\0\x01"
ACTIVE, PERMANENT, CONFLICT, DEREGISTERING, GROUP = 0x0400, 0x0200, 0x0800, 0x1000, 0x8000


def hostrule(host):
    return any(host.port(number, protocol) for number, protocol in (
        (137, "udp"), (135, "tcp"), (139, "tcp"), (445, "tcp")))


async def action(host, port, net):
    names, mac = read(await net.ask(QUERY, 137, "udp"))
    unique = {kind: name for name, kind, flags in names if not flags & GROUP}
    computer = unique.get(0x20) or unique.get(0x00) or "<unknown>"
    # nazwa typu 03 inna niż komputer to zalogowany użytkownik
    user = next((name for name, kind, _flags in names if kind == 0x03 and name != computer), None)
    vendor = (mac and mac_vendor(mac)) or "unknown"
    text = (f"NetBIOS name: {computer}, NetBIOS user: {user or '<unknown>'}, "
            f"NetBIOS MAC: {(mac or '<unknown>').lower()} ({vendor})")
    if net.verbose:
        text += "\nNames:\n" + "\n".join(
            f"  {f'{name}<{kind:02x}>':<20} Flags: {describe(flags)}" for name, kind, flags in names)
    data = {"server_name": computer, "user": user, "mac": mac,
            "names": [{"name": name, "suffix": kind, "flags": describe(flags)}
                      for name, kind, flags in names]}
    return data, text


def read(answer):
    if len(answer) < 57 or answer[:2] != QUERY[:2]:
        raise NoAnswer("to nie odpowiedź NBSTAT")
    count, position = answer[56], 57
    names = []
    for _ in range(count):
        entry = answer[position:position + 18]
        if len(entry) < 18:
            break
        name, kind, flags = struct.unpack(">15sBH", entry)
        names.append((name.decode("latin-1").rstrip(" \0"), kind, flags))
        position += 18
    if not names:
        raise NoAnswer("pusta lista nazw")
    mac = answer[position:position + 6]
    known = len(mac) == 6 and any(mac)                       # Samba wpisuje same zera
    return names, ":".join(f"{byte:02X}" for byte in mac) if known else None


def describe(flags):
    return ("<group>" if flags & GROUP else "<unique>") + "".join(
        text for bit, text in ((DEREGISTERING, "<deregistering>"), (CONFLICT, "<conflict>"),
                               (ACTIVE, "<active>"), (PERMANENT, "<permanent>")) if flags & bit)
