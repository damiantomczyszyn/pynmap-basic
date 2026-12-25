"""
Ciasteczka sesji bez zabezpieczeń.

Bez „HttpOnly” ukradnie je dowolny skrypt na stronie, a bez „Secure” polecą też
otwartym tekstem. Argumenty: http-cookie-flags.path i http-cookie-flags.cookie
(nazwa ciasteczka, gdy sesja nazywa się nietypowo).
"""

import re

from pynmap.scripting import http

CATEGORIES = ("default", "safe", "vuln")

portrule = http

SESSION = re.compile(r"phpsessid|cfid|cftoken|voxsqsess|cakephp|fedauth|aspxauth|session"
                     r"|.*session[^a-z]*id.*|connect\.sid|sid", re.I)


async def action(host, port, net):
    path = net.arg("path", "/")
    page = await net.http_get(path)
    problems = {}
    for header in page.all_headers("Set-Cookie"):
        first, *attributes = [part.strip() for part in header.split(";")]
        name = first.partition("=")[0]
        flags = {attribute.lower() for attribute in attributes}
        wanted = net.arg("cookie")
        if name != wanted if wanted else not SESSION.fullmatch(name):
            continue
        found = []
        if net.https() and "secure" not in flags:
            found.append("secure flag not set and HTTPS in use")
        if "httponly" not in flags:
            found.append("httponly flag not set")
        if found:
            problems[name] = found
    return {path: problems} if problems else None
