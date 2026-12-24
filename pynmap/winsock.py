"""
Funkcje Winsock, których moduł `socket` nie udostępnia.

Importowalne na każdym systemie, ale działają tylko na Windowsie.
"""

from __future__ import annotations

import socket
import struct
import sys

# mstcpip.h: ustawia RTT i liczbę ponowień SYN dla jednego gniazda
_SIO_TCP_INITIAL_RTO = 0x98000011
_KEEP_DEFAULT_RTT = 0xFFFF
_NO_SYN_RETRANSMISSIONS = 0xFE


def disable_syn_retransmissions(sock: socket.socket) -> bool:
    """
    Każe Windowsowi nie ponawiać SYN dla tego gniazda.

    Windows, inaczej niż Linux, ponawia SYN także po odmowie (RST), więc
    connect() do zamkniętego portu zgłasza błąd dopiero po 2 sekundach
    (zmierzone: 2005-2030 ms, po wyłączeniu ponowień 0,1-0,2 ms). Skaner
    tyle nie czeka, więc KAŻDY zamknięty port wychodził jako `filtered`.
    Ponowieniami i tak zajmuje się silnik skanu.

    Zwraca False, gdy system tego nie obsługuje (przed Windows 10 1709,
    czyli buildem 16299; ten sam próg ma biblioteka standardowa Go).
    Skan działa wtedy dalej, tylko z gorszym rozróżnieniem stanów.
    """
    if sys.platform != "win32":
        return False

    import ctypes

    # struct TCP_INITIAL_RTO_PARAMETERS { USHORT Rtt; UCHAR MaxSynRetransmissions; }
    parameters = struct.pack("HBx", _KEEP_DEFAULT_RTT, _NO_SYN_RETRANSMISSIONS)
    returned = ctypes.c_ulong(0)
    status = ctypes.windll.ws2_32.WSAIoctl(
        ctypes.c_size_t(sock.fileno()),
        ctypes.c_ulong(_SIO_TCP_INITIAL_RTO),
        parameters,
        ctypes.c_ulong(len(parameters)),
        None,
        ctypes.c_ulong(0),
        ctypes.byref(returned),
        None,
        None,
    )
    return status == 0
