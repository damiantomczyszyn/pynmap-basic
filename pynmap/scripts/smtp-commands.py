"""
Co umie serwer poczty: rozszerzenia z odpowiedzi na EHLO i lista z HELP.

VRFY i EXPN pozwalają zgadywać konta, a brak STARTTLS oznacza pocztę otwartym
tekstem. Argument: smtp-commands.domain (nazwa podawana w EHLO).
"""

from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service((25, 465, 587), ("smtp", "smtps", "submission"))


async def action(host, port, net):
    async with net.connect() as connection:
        await reply(connection)
        await connection.send(f"EHLO {net.arg('domain', 'pynmap')}\r\n")
        code, extensions = await reply(connection)
        if code != 250:
            return None
        try:
            await connection.send("HELP\r\n")
            code, help_lines = await reply(connection)
        except NoAnswer:                                    # nie każdy lubi HELP
            code = 0
    text = ", ".join(extensions)
    if code in (211, 214):
        text += "\n " + " ".join(help_lines)
    return text


async def reply(connection):
    """(kod, treść kolejnych wierszy)"""
    lines = []
    while len(lines) < 100:
        line = await connection.read_line()
        if not line[:3].isdigit():
            break
        lines.append(line[4:].decode("utf-8", "replace").strip())
        if line[3:4] != b"-":
            return int(line[:3]), lines
    raise NoAnswer("to nie SMTP")
