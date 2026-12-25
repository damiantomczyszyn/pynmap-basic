"""
Program, który zbudował stronę: WordPress, Joomla, Hugo (znacznik meta generator).

Argument: http-generator.path (domyślnie /).
"""

import re
from html import unescape

from pynmap.scripting import http

CATEGORIES = ("default", "discovery", "safe")

portrule = http

META = re.compile(r"<meta\s([^>]{0,500})>", re.I)
GENERATOR = re.compile(r"\bname\s*=\s*[\"']?generator\b", re.I)
CONTENT = re.compile(r"\bcontent\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.I)


async def action(host, port, net):
    page = await net.http_get(net.arg("path", "/"))
    for tag in META.findall(page.text):
        content = CONTENT.search(tag) if GENERATOR.search(tag) else None
        if content:
            return unescape(content[1] or content[2] or "")
    return None
