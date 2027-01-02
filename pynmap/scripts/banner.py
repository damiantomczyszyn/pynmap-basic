"""
Pierwsze słowa usługi, która przedstawia się sama.

Łączy się i słucha, nic nie wysyłając. Długie powitanie skraca; z -v pokazuje więcej.
Argument: banner.timeout (domyślnie 5s).
"""

CATEGORIES = ("discovery", "safe")

FIRST_LINE, NEXT_LINE = 63, 71             # tyle znaków zostaje w oknie szerokim na 75


def portrule(host, port):
    return port.protocol == "tcp"


async def action(host, port, net):
    async with net.connect() as connection:
        connection.timeout_s = net.seconds("timeout", 5)
        words = await connection.receive()
    text = visible(words[:2000].strip())
    limit = FIRST_LINE + net.verbose * NEXT_LINE
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    starts = [0, *range(FIRST_LINE, len(text), NEXT_LINE)]
    return "\n".join(text[start:end] for start, end in zip(starts, [*starts[1:], None], strict=True))


def visible(data):
    """Tekst, a wszystko, czego nie da się wydrukować, jako \\x0D."""
    return "".join(
        ch if ch.isprintable()
        else "".join(f"\\x{byte:02X}" for byte in ch.encode("utf-8", "surrogateescape"))
        for ch in data.decode("utf-8", "surrogateescape"))
