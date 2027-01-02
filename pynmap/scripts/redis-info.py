"""
Redis: wersja, system, pamięć, rola i adresy klientów.

Jeśli serwer odpowiada bez hasła, każdy w sieci może też czytać i zmieniać dane.
Argument: redis-info.password.
"""

import re

from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("discovery", "safe")

portrule = port_or_service(6379, "redis")

# nazwa w odpowiedzi na INFO -> nazwa w wyniku
FIELDS = {
    "redis_version": "Version", "os": "Operating System", "arch_bits": "Architecture",
    "process_id": "Process ID", "used_cpu_sys": "Used CPU (sys)", "used_cpu_user": "Used CPU (user)",
    "connected_clients": "Connected clients", "connected_slaves": "Connected slaves",
    "used_memory_human": "Used memory", "role": "Role",
}


async def action(host, port, net):
    async with net.connect() as connection:
        password = net.arg("password")
        try:
            if password:
                await ask(connection, str, "AUTH", password)
            info = await ask(connection, str, "INFO")
        except RedisError as exc:
            return "Authentication required" if "NOAUTH" in str(exc) else str(exc)
        values = dict(line.split(":", 1) for line in info.splitlines() if ":" in line)
        valkey = values.get("valkey_version")       # obok podaje wersję Redisa, z którą jest zgodny
        net.identify("redis", "Valkey key-value store" if valkey else None,
                     valkey or values.get("redis_version"),
                     extrainfo=f"{values['arch_bits']} bits" if "arch_bits" in values else None,
                     cpe="cpe:/a:lfprojects:valkey" if valkey else "cpe:/a:redis:redis")
        result = {name: values.get(key) for key, name in FIELDS.items()}
        result["Architecture"] = f"{values.get('arch_bits', '?')} bits"
        for name, read, kind, *command in EXTRAS:
            try:
                result[name] = read(await ask(connection, kind, *command)) or None
            except RedisError:                              # część poleceń bywa zabroniona
                pass
    return result


class RedisError(Exception):
    """Odmowa serwera."""


async def ask(connection, kind, *command):
    """Odpowiedź, która ma być napisem (str) albo listą napisów (list)."""
    words = "".join(f"${len(word.encode())}\r\n{word}\r\n" for word in command)
    await connection.send(f"*{len(command)}\r\n{words}")
    found = await answer(connection)
    if not isinstance(found, kind):
        raise NoAnswer("to nie Redis")
    return found


async def answer(connection, inside=False):
    line = (await connection.read_line()).decode("utf-8", "replace")
    kind, rest = line[:1], line[1:]
    if kind == "-":
        raise RedisError(rest)
    if kind in "+:":
        return rest
    if kind not in ("$", "*") or not re.fullmatch(r"-1|\d{1,6}", rest) or (kind == "*" and inside):
        raise NoAnswer("to nie Redis")
    if kind == "$":
        text = await connection.read_exactly(int(rest) + 2) if rest != "-1" else b""
        return text[:-2].decode("utf-8", "replace")
    return [await answer(connection, inside=True) for _ in range(min(int(rest), 1000))]


def bind_addresses(answer):
    return [address or "0.0.0.0" for address in answer[1].split(" ")] if len(answer) > 1 else None


def clients(text):
    """Każdy adres raz; w IPv6 jest w nawiasach."""
    return sorted(set(re.findall(r"\baddr=\[?([0-9a-fA-F:.]+)\]?:\d+", text)))


def nodes(text):
    return [f"{node[1].partition('@')[0]} ({node[2]})"
            for node in (line.split() for line in text.splitlines()) if len(node) > 2]


# nazwa w wyniku, jak odczytać, rodzaj odpowiedzi, polecenie
EXTRAS = [
    ("Bind addresses", bind_addresses, list, "CONFIG", "GET", "bind"),
    ("Active channels", list, list, "PUBSUB", "CHANNELS"),
    ("Client connections", clients, str, "CLIENT", "LIST"),
    ("Cluster nodes", nodes, str, "CLUSTER", "NODES"),
]
