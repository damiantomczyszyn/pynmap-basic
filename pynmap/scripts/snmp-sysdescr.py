"""
Opis urządzenia i czas pracy z SNMP v1.

Kto zna słowo „public”, ten zwykle czyta też tablice routingu i listę procesów, więc
odpowiedź na nie sama w sobie jest ważna. Argument: snmp-sysdescr.community.
"""

from pynmap import snmp
from pynmap.scripting import port_or_service

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(161, "snmp", "udp")

DESCRIPTION, UPTIME = "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"


async def action(host, port, net):
    async with snmp.agent(net) as agent:
        description, uptime = await agent.get(DESCRIPTION, UPTIME)
    lines = [description.content.decode("utf-8", "replace")] if description else []
    if uptime:
        ticks = snmp.number(uptime)
        lines.append(f"  System uptime: {snmp.duration(ticks, 100)} ({ticks} timeticks)")
    return "\n".join(lines)
