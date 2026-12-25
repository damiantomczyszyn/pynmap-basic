"""
Początek rozmowy SMB 2/3: uzgodnienie wersji. Wspólne dla skryptów smb2-*.

Już w tej jednej odpowiedzi, przed logowaniem, serwer podaje swoją wersję, zegar
i to, czy wymaga podpisów.
"""

from __future__ import annotations

import os
import struct
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from .links import NoAnswer
from .scripting import Host, Net

PORTS = (445, 139)
_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)          # od tego roku liczy Windows


class Negotiated(NamedTuple):
    dialect: str                       # np. "3:1:1"
    security_mode: int                 # bity: 1 = podpisywanie włączone, 2 = wymagane
    system_time: datetime | None
    boot_time: datetime | None


def smb_port(host: Host) -> int | None:
    return next((number for number in PORTS if host.port(number)), None)


async def negotiate(net: Net, port: int) -> Negotiated:
    # SMB 3.1.1 wymaga jeszcze listy skrótów (SHA-512) z losową solą
    salt = os.urandom(32)
    context = struct.pack("<HHIHHH", 1, 6 + len(salt), 0, 1, len(salt), 1) + salt
    dialects = struct.pack(f"<{len(_DIALECTS)}H", *_DIALECTS)
    body_size = 36 + len(dialects)
    offset = (64 + body_size + 7) // 8 * 8                  # konteksty od wielokrotności ośmiu
    body = struct.pack("<HHHHI16sIHH", 36, len(_DIALECTS), 1, 0, 0, os.urandom(16), offset, 1, 0)
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b"")
    message = (header + body + dialects).ljust(offset, b"\0") + context
    async with net.connect(port, "tcp") as connection:
        if port == 139:                                     # najpierw sesja NetBIOS
            names = b"".join(b"\x20" + _netbios_name(name, kind) + b"\0"
                             for name, kind in ((b"*SMBSERVER", 0x20), (b"PYNMAP", 0x00)))
            await connection.send(b"\x81\0" + struct.pack(">H", len(names)) + names)
            if (await connection.read_exactly(4))[0] != 0x82:
                raise NoAnswer("odmowa sesji NetBIOS")
        await connection.send(struct.pack(">I", len(message)) + message)
        size = struct.unpack(">I", await connection.read_exactly(4))[0] & 0xFFFFFF
        answer = await connection.read_exactly(min(size, 65536))
    if len(answer) < 64 + 64 or answer[:4] != b"\xfeSMB":
        raise NoAnswer("to nie SMB 2")
    _size, mode, dialect = struct.unpack_from("<HHH", answer, 64)
    system_time, boot_time = struct.unpack_from("<QQ", answer, 64 + 40)
    return Negotiated(":".join(f"{dialect:03x}"), mode, _time(system_time), _time(boot_time))


def _netbios_name(name: bytes, kind: int) -> bytes:
    """Każdy znak jako dwie litery od A do P, po cztery bity."""
    padded = name.ljust(15) + bytes([kind])
    return bytes(half + 0x41 for byte in padded for half in (byte >> 4, byte & 15))


def _time(ticks: int) -> datetime | None:
    """Czas Windowsa: ile razy minęło 100 ns. Zero = nie podano."""
    try:
        return _EPOCH + timedelta(microseconds=ticks // 10) if ticks else None
    except OverflowError:
        return None
