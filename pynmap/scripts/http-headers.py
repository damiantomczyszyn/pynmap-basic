"""
Wszystkie nagłówki odpowiedzi serwera WWW.

Argument: http-headers.path (domyślnie /).
"""

from pynmap.scripting import http

CATEGORIES = ("discovery", "safe")

portrule = http


async def action(host, port, net):
    path, method = net.arg("path", "/"), "HEAD"
    page = await net.http_request("HEAD", path)
    if page.status != 200:                               # nie każdy umie HEAD
        page, method = await net.http_request("GET", path), "GET"
    lines = [f"  {name}: {value}" for name, value in page.headers]
    return dict(page.headers), "\n" + "\n".join([*lines, "  ", f"  (Request type: {method})\n"])
