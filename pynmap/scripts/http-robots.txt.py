"""
Ścieżki, których właściciel strony nie chce widzieć w wyszukiwarkach.

Plik /robots.txt miał ukrywać je przed robotami, a jest dla ludzi spisem ciekawych
miejsc: /admin, /backup. Bez -vv pokazuje najwyżej 15.
"""

import re

from pynmap.scripting import http

CATEGORIES = ("default", "discovery", "safe")

portrule = http


async def action(host, port, net):
    page = await net.http_get("/robots.txt")
    if page.status != 200:
        return None
    paths = [path.strip() for path in re.findall(r"^[ \t]*disallow:([^#\r\n]*)", page.text, re.I | re.M)]
    paths = list(dict.fromkeys(path for path in paths if path))
    if not paths:
        return None
    shown = paths if net.verbose >= 3 else paths[:40 if net.verbose == 2 else 15]
    summary = f"{len(paths)} disallowed {'entry' if len(paths) == 1 else 'entries'} "
    if len(shown) < len(paths):
        summary += f"({len(shown)} shown)"
    return f"{summary}\n{layout(shown)}"


def layout(paths, width=50):
    """Po kilka ścieżek w wierszu, łamanych w tych samych miejscach co w nmapie."""
    words, used = [], 0
    for path in paths:
        if used and used + len(path) > width:
            words.append("\n" + path)
            used = 0
        else:
            words.append(path)
            used += len(path)
    return " ".join(words)
