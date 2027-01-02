"""
Czy serwer DNS szuka odpowiedzi na dowolne pytanie, także od obcych.

W domu tak ma być. Taki serwer dostępny z internetu służy do ataków, w których
krótkie pytanie z podrobionym adresem zamienia się w długą odpowiedź dla ofiary.
"""

from pynmap.dnsmessage import RECURSION_AVAILABLE, REFUSED, A, parse, question
from pynmap.scripting import port_or_service

CATEGORIES = ("default", "safe")

portrule = port_or_service(53, "domain", "udp")


async def action(host, port, net):
    answer = parse(await net.ask(question("www.wikipedia.org", A)))
    if answer.flags & RECURSION_AVAILABLE and answer.error != REFUSED:
        return "Recursion appears to be enabled"
    return None
