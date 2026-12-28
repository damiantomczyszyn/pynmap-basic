"""
pynmap-basic — skaner sieci wzorowany na nmapie, napisany od nowa w Pythonie.

Który moduł odpowiada którym plikom nmapa, mówią README.md („Jak to działa”)
i docs/nmap-architecture.md. Stąd można go używać jako biblioteki:

    from pynmap import ScanOptions, Target, connect_scan
    report, = connect_scan([Target("192.168.1.1")], ScanOptions(ports=[22, 80]))
"""

from .constants import PortState, Reason, ScanType, TcpFlags
from .engine import HostReport, ScanOptions, ScanReport
from .output import VERSION
from .ports import PortList, parse_port_spec
from .scan_connect import connect_scan
from .scan_raw import raw_scan, syn_scan
from .services import ServiceDB
from .targets import Target, expand_specs
from .wire import RawSocketError

__version__ = VERSION

__all__ = [
    "HostReport",
    "PortList",
    "PortState",
    "RawSocketError",
    "Reason",
    "ScanOptions",
    "ScanReport",
    "ScanType",
    "ServiceDB",
    "Target",
    "TcpFlags",
    "__version__",
    "connect_scan",
    "expand_specs",
    "parse_port_spec",
    "raw_scan",
    "syn_scan",
]
