"""Warunki dla testów, które wysyłają surowe pakiety na pętli lokalnej."""

import sys

import pytest

from pynmap.targets import Target
from pynmap.wire import path_problem, raw_scan_available

LINUX = sys.platform.startswith("linux")
_AVAILABLE = raw_scan_available() and not path_problem(Target("127.0.0.1"))

raw_packets = pytest.mark.skipif(
    not _AVAILABLE, reason="wymaga surowych pakietów: na Linuksie roota, na Windowsie Npcapa")
linux_raw_packets = pytest.mark.skipif(
    not (LINUX and _AVAILABLE), reason="wymaga Linuksa z CAP_NET_RAW (uruchom jako root)")
