#!/usr/bin/env python3
"""
Skrypty kontra ten Windows: pulpit zdalny i udostępnianie plików.

Serwery z tests/ mówią to, co sami im kazaliśmy. Tu odpowiada prawdziwy Windows, a jego
nazwę, wersję i zegar znamy, więc wiadomo, co powinno wyjść. Skan nie opuszcza pętli lokalnej.

    python ci/windows_scripts.py

Pulpit zdalny musi być włączony: fDenyTSConnections = 0 i usługa TermService.
"""

from __future__ import annotations

import platform
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = "rdp-ntlm-info,ssl-cert,ssl-enum-ciphers,smb2-time,smb2-security-mode"


def scan() -> dict[str, ET.Element]:
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder, "wynik.xml")
        subprocess.run([sys.executable, "-m", "pynmap", "-sT", "-n", "-Pn", "-T4", "-p", "445,3389",
                        "--script", SCRIPTS, "-oX", str(report), "127.0.0.1"], cwd=ROOT, check=True)
        return {script.get("id", ""): script for script in ET.parse(report).getroot().iter("script")}


def value(script: ET.Element | None, *path: str) -> str:
    """Tekst elementu o podanych kluczach, pusty gdy go nie ma."""
    for key in path:
        children = () if script is None else script
        script = next((child for child in children if child.get("key") == key), None)
    return "" if script is None else script.text or ""


def is_now(text: str) -> bool:
    if not text:
        return False
    told = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
    return abs((datetime.now(timezone.utc) - told).total_seconds()) < 60


def main() -> int:
    sys.stdout.reconfigure(errors="replace", line_buffering=True)       # konsola Windowsa nie zna polskich liter
    found = scan()
    name = platform.node().upper()
    desktop, certificate = found.get("rdp-ntlm-info"), found.get("ssl-cert")
    tls_1_2 = [cipher for version in found.get("ssl-enum-ciphers", ()) if version.get("key") == "TLSv1.2"
               for cipher in version.iter("elem") if cipher.get("key") == "strength"]
    checks = {
        "nazwa z pulpitu zdalnego": value(desktop, "NetBIOS_Computer_Name").upper() == name[:15],
        "wersja z pulpitu zdalnego": value(desktop, "Product_Version") == platform.version(),
        "zegar z pulpitu zdalnego": is_now(value(desktop, "System_Time")),
        "certyfikat pulpitu zdalnego": value(certificate, "subject", "commonName").upper() == name,
        "szyfry TLS 1.2 z ocenami": bool(tls_1_2),
        "zegar z udostępniania plików": is_now(value(found.get("smb2-time"), "date")),
        "podpisywanie plików": "smb2-security-mode" in found,
    }
    print(f"\nTen komputer: {name}, Windows {platform.version()}")
    for check, passed in checks.items():
        print("  OK " if passed else "  ŹLE", check)
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
