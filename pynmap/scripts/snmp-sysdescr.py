"""
Opis urządzenia i czas pracy z SNMP v1.

Kto zna słowo „public”, ten zwykle czyta też tablice routingu i listę procesów, więc
odpowiedź na nie sama w sobie jest ważna. Argument: snmp-sysdescr.community.
"""

from pynmap import asn1
from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(161, "snmp", "udp")

DESCRIPTION, UPTIME = "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"
GET, RESPONSE = 0xA0, 0xA2


async def action(host, port, net):
    answer = await net.ask(question(net.arg("community", "public"), DESCRIPTION, UPTIME))
    try:
        values = read(answer)
    except (ValueError, IndexError):                      # nie ten kształt wiadomości
        raise NoAnswer("to nie SNMP") from None
    text = values[0].content.decode("utf-8", "replace")
    if len(values) > 1:
        ticks = int.from_bytes(values[1].content, "big")
        text += f"\n  System uptime: {duration(ticks)} ({ticks} timeticks)"
    return text


def question(community, *names):
    asked = [asn1.encode(asn1.SEQUENCE, asn1.encode_oid(name), asn1.encode(asn1.NULL))
             for name in names]
    zero = asn1.encode_integer(0)
    request = asn1.encode(GET, asn1.encode_integer(1), zero, zero,
                          asn1.encode(asn1.SEQUENCE, *asked))
    return asn1.encode(asn1.SEQUENCE, zero, asn1.encode(asn1.OCTET_STRING, community.encode()), request)


def read(answer):
    _version, _community, response = asn1.parse(answer).children()
    if response.tag != RESPONSE:
        raise ValueError("to nie odpowiedź")
    _number, error, _index, variables = response.children()
    if error.integer:
        raise ValueError("odmowa")
    return [variable.children()[1] for variable in variables.children()]


def duration(ticks):
    """Setne części sekundy zapisane jak w nmapie: 1d02h03m04.50s."""
    minutes, hundredths = divmod(ticks, 6000)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d{hours:02}h{minutes:02}m{hundredths / 100:05.2f}s"
    if hours:
        return f"{hours}h{minutes:02}m{hundredths / 100:05.2f}s"
    return f"{minutes}m{hundredths / 100:05.2f}s" if minutes else f"{hundredths / 100:.2f}s"
