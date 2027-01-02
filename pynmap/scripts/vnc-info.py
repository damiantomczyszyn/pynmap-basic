"""
Wersja protokołu VNC i dozwolone sposoby logowania.

„None” oznacza, że pulpit widzi każdy, kto się połączy.
"""

import re

from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(range(5900, 5904), "vnc")

TYPES = {
    1: "None", 2: "VNC Authentication", 5: "RA2", 6: "RA2ne", 16: "Tight", 17: "Ultra", 18: "TLS",
    19: "VeNCrypt", 20: "SASL", 21: "MD5 hash", 22: "xvp", 30: "Mac OS X security type",
    33: "Mac OS X security type", 35: "Mac OS X security type", 129: "TightVNC Unix login",
}


async def action(host, port, net):
    async with net.connect() as connection:
        greeting = await connection.read_exactly(12)
        version = re.fullmatch(rb"RFB (\d{3})\.(\d{3})\n", greeting)
        if not version:
            raise NoAnswer("to nie VNC")
        major, minor = map(int, version.groups())
        # serwer z wersją 3.7 i nowszą podaje listę, a starszy sam wybiera jeden sposób
        modern = (major, minor) >= (3, 7)
        await connection.send("RFB 003.008\n" if (major, minor) >= (3, 8) else greeting)
        if modern:
            count = (await connection.read_exactly(1))[0]
            types = list(await connection.read_exactly(count))
        else:
            types = [int.from_bytes(await connection.read_exactly(4), "big")]
        if types in ([], [0]):                               # odmowa z wyjaśnieniem
            size = int.from_bytes(await connection.read_exactly(4), "big")
            reason = (await connection.read_exactly(min(size, 1000))).decode("latin-1")
            return f"ERROR: {reason}"

    names = [(number, TYPES.get(number, "Unknown security type")) for number in types]
    warning = "Server does not require authentication" if 1 in types else None
    data = {"Protocol version": f"{major}.{minor}",
            "Security types": [{"type": number, "name": name} for number, name in names],
            "WARNING": warning}
    lines = [f"  Protocol version: {major}.{minor}", "  Security types: ",
             *(f"    {name} ({number})" for number, name in names)]
    if warning:
        lines.append(f"  WARNING: {warning}")
    return data, "\n" + "\n".join(lines)
