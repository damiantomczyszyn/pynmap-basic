"""
Metody HTTP, które przyjmuje serwer, i te z nich, które bywają niebezpieczne.

Pyta serwer przez OPTIONS, a GET i HEAD sprawdza wprost. Innych metod nie wysyła, bo
na obcym urządzeniu POST albo PUT mógłby coś zmienić. Wszystkie obsługiwane metody
pokazuje z -v albo wybrany z nazwy. Argument: http-methods.path (domyślnie /).
"""

from pynmap.scripting import http

CATEGORIES = ("default", "safe")

portrule = http

SAFE = ("GET", "HEAD", "POST", "OPTIONS")
UNSUPPORTED = (405, 501)


async def action(host, port, net):
    path = net.arg("path", "/")
    options = await net.http_request("OPTIONS", path)
    announced = [options.header("Allow") or "", options.header("Public") or ""]
    methods = [name.strip().upper() for name in ",".join(announced).split(",") if name.strip()]
    answers = {"GET": await net.http_get(path, redirects=0),
               "HEAD": await net.http_request("HEAD", path), "OPTIONS": options}
    for method, answer in answers.items():
        if answer.status not in UNSUPPORTED and (method != "OPTIONS" or answer.status < 400):
            methods.append(method)
    methods = list(dict.fromkeys(methods))

    data = {
        "Supported Methods": methods if net.verbose else None,
        "Potentially risky methods": [name for name in methods if name not in SAFE] or None,
        "Path tested": path if path != "/" else None,
    }
    lines = [f"  {name}: {' '.join(value) if isinstance(value, list) else value}"
             for name, value in data.items() if value]
    return (data, "\n" + "\n".join(lines)) if lines else None
