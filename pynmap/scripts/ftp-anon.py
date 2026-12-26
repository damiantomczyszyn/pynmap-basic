"""
Czy serwer FTP wpuszcza każdego i co wtedy pokazuje.

Loguje się jako „anonymous” i wypisuje główny katalog. Argument: ftp-anon.maxlist
(ile wierszy pokazać, domyślnie 20, -1 = wszystkie).
"""

import re

from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("auth", "default", "safe")

portrule = port_or_service((21, 990), ("ftp", "ftps"))

PASSIVE = re.compile(rb"(\d+),(\d+)\D*$")
WRITEABLE = re.compile(r"[d-].{7}w")


async def action(host, port, net):
    limit = int(net.arg("maxlist", -1 if net.verbose else 20))
    async with net.connect() as control:
        if (await reply(control))[0] != 220:
            return None
        await control.send("USER anonymous\r\n")
        code, _text = await reply(control)
        if code == 331:                                     # prosi jeszcze o hasło
            await control.send("PASS guest@example.com\r\n")
            code, _text = await reply(control)
        if code != 230:
            return None
        lines = [f"Anonymous FTP login allowed (FTP code {code})"]
        if limit:
            lines += await listing(control, net, limit)
    return "\n".join(lines)


async def reply(control):
    """(kod, ostatni wiersz). W odpowiedzi z kilku wierszy tylko ostatni ma spację po kodzie."""
    while True:
        line = await control.read_line()
        if line[:3].isdigit() and line[3:4] != b"-":
            return int(line[:3]), line


async def listing(control, net, limit):
    await control.send("PASV\r\n")
    code, text = await reply(control)
    found = PASSIVE.search(text)
    if code != 227 or not found:
        return ["Can't get directory listing: PASV failed"]
    # Adres podany przez serwer pomijamy: kazałby nam się łączyć, z kim zechce
    async with net.connect(int(found[1]) * 256 + int(found[2]), "tcp", False) as files:
        await control.send("LIST\r\n")
        received = b""
        try:
            while len(received) < 1024 * 1024 and (data := await files.receive()):
                received += data
                if limit > 0 and received.count(b"\n") > limit:
                    break
        except NoAnswer:
            pass
    lines = received.decode("utf-8", "replace").splitlines()
    shown = lines[:limit] if limit > 0 else lines
    shown = [f"{line} [NSE: writeable]" if WRITEABLE.match(line) else line for line in shown]
    if len(shown) < len(lines):
        shown.append(f"Only {len(shown)} shown. Use --script-args ftp-anon.maxlist=-1 to see all.")
    return shown
