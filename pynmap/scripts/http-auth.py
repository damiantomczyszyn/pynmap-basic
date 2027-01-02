"""
Jak strona każe się zalogować (nagłówek WWW-Authenticate).

`realm` zdradza zwykle model urządzenia, a „Basic” bez HTTPS oznacza hasło wysyłane
otwartym tekstem. Argument: http-auth.path (domyślnie /).
"""

import re

from pynmap.scripting import http

CATEGORIES = ("auth", "default", "safe")

portrule = http

PARAMETER = re.compile(r'(?<![\w-])([\w-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^\s,"]+))')


async def action(host, port, net):
    page = await net.http_get(net.arg("path", "/"), redirects=0)
    if page.status != 401:
        return None
    challenges = [challenge(value) for value in page.all_headers("WWW-Authenticate")]
    if not challenges:
        return f"\n{page.status_line}\n  Server returned status 401 but no WWW-Authenticate header."
    lines = [" ".join([scheme["scheme"], *(f"{k}={v}" for k, v in scheme["params"].items())])
             for scheme in challenges]
    return challenges, "\n".join(["", page.status_line, *(f"  {line}" for line in lines)])


def challenge(value):
    scheme, _, rest = value.partition(" ")
    return {"scheme": scheme,
            "params": {name: quoted or plain for name, quoted, plain in PARAMETER.findall(rest)}}
