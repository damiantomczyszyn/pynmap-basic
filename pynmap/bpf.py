"""
Filtry w jądrze dla surowych socketów (Linux).

Surowy socket TCP dostaje kopię KAŻDEGO segmentu, który przychodzi na
maszynę. Na hoście z ruchem produkcyjnym Python oglądałby je wszystkie, żeby
odrzucić prawie wszystkie, a przepełniony bufor gubiłby odpowiedzi na sondy.
Program BPF odsiewa je w jądrze. nmap robi to samo przez libpcap.

Filtr tylko przyspiesza. Gdy nie da się go założyć, skaner działa dalej,
bo i tak sprawdza każdy pakiet.
"""

from __future__ import annotations

import ctypes
import socket
import struct

_SO_ATTACH_FILTER = 26
_SOL_RAW = 255
_ICMP_FILTER = 1

# Instrukcja BPF: kod, skok gdy prawda, skok gdy fałsz, argument
_INSTRUCTION = struct.Struct("HBBI")


def destination_port_program(low: int, high: int) -> bytes:
    """Przepuszcza segmenty TCP, których port docelowy mieści się w low..high."""
    return b"".join(
        _INSTRUCTION.pack(*instruction)
        for instruction in (
            (0xB1, 0, 0, 0),        # X = długość nagłówka IP
            (0x48, 0, 0, 2),        # A = 2 bajty spod X + 2, czyli port docelowy
            (0x35, 0, 2, low),      # A >= low? jeśli nie, na koniec
            (0x25, 1, 0, high),     # A > high? jeśli tak, na koniec
            (0x06, 0, 0, 0xFFFF),   # przepuść cały pakiet
            (0x06, 0, 0, 0),        # odrzuć
        )
    )


def accept_only_ports(sock: socket.socket, low: int, high: int) -> bool:
    """Zakłada filtr na surowy socket TCP. Zwraca False, gdy się nie udało."""
    program = destination_port_program(low, high)
    buffer = ctypes.create_string_buffer(program, len(program))
    # struct sock_fprog { unsigned short len; struct sock_filter *filter; }
    fprog = struct.pack("HP", len(program) // _INSTRUCTION.size, ctypes.addressof(buffer))
    try:
        sock.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, fprog)
    except OSError:
        return False
    return True


def accept_only_icmp_types(sock: socket.socket, types: tuple[int, ...]) -> bool:
    """Surowe sockety ICMP mają własny filtr: maskę typów do odrzucenia."""
    rejected = 0xFFFFFFFF
    for icmp_type in types:
        rejected &= ~(1 << icmp_type)
    try:
        sock.setsockopt(_SOL_RAW, _ICMP_FILTER, struct.pack("I", rejected))
    except OSError:
        return False
    return True
