"""
Tytuł strony WWW.

Argumenty: http-title.path (domyślnie /).
"""

import html
import re

from pynmap.scripting import http

CATEGORIES = ("default", "discovery", "safe")

portrule = http

# Długości ograniczone, bo na stronie z milionem niedomkniętych znaczników szukanie trwałoby wieczność
_TITLE = re.compile(r"<title[^>]{0,200}>([^<]{0,5000})</title>", re.I)


async def action(host, port, net):
    page = await net.http_get(net.arg("path", "/"))
    where = page.redirects[-1] if page.redirects else None
    if 300 <= page.status < 400 and where:
        return {"redirect_url": where}, f"Did not follow redirect to {where}"

    found = _TITLE.search(page.text)
    title = html.unescape(found[1]) if found else None
    shown = " ".join((title or "").split())
    if len(shown) > 65:
        shown = shown[:62] + "..."
    if not shown:
        kind = page.header("Content-Type")
        shown = f"Site doesn't have a title{f' ({kind})' if kind else ''}."
    if where:
        shown += f"\nRequested resource was {where}"
    return {"title": title, "redirect_url": where}, shown
