"""
Wszystkie nagłówki odpowiedzi serwera WWW, a po przekierowaniu strony, do której prowadzi.

Argument: http-headers.path (domyślnie /).
"""

from pynmap.scripting import http

CATEGORIES = ("discovery", "safe")

portrule = http


async def action(host, port, net):
    whole = await net.http_get(net.arg("path", "/"))
    page, method = await net.http_request("HEAD", whole.path), "HEAD"
    if page.status != 200:                               # nie każdy umie HEAD
        page, method = whole, "GET"
    lines = [f"  {name}: {value}" for name, value in page.headers]
    return dict(page.headers), "\n" + "\n".join([*lines, "  ", f"  (Request type: {method})\n"])
