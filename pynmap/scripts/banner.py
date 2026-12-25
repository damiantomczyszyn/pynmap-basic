"""
Pierwsze słowa usługi, która przedstawia się sama.

Łączy się i słucha, nic nie wysyłając. Argumenty: banner.timeout (sekundy, domyślnie 5).
"""

CATEGORIES = ("discovery", "safe")


def portrule(host, port):
    return port.protocol == "tcp"


async def action(host, port, net):
    async with net.connect() as connection:
        connection.timeout_s = float(net.arg("timeout", 5))
        words = await connection.receive()
    return words.decode("latin-1").strip()
