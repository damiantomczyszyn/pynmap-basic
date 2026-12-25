"""
Odciski kluczy, którymi przedstawia się serwer SSH.

Te same, które pokazuje klient przy pierwszym połączeniu, więc można sprawdzić, czy
nikt nie stoi po drodze. Domyślnie w zapisie MD5, jak w nmapie; argument
ssh-hostkey.format=sha256 daje zapis współczesnego OpenSSH, a full cały klucz.

Klucz przychodzi, zanim zacznie się szyfrowanie. Wystarczy wymienić się liczbami
z algorytmu Diffiego-Hellmana, nie trzeba niczego z nich liczyć.
"""

import base64
import hashlib
import os
import struct

from pynmap.scripting import NoAnswer, port_or_service

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(22, "ssh")

# rodzaj klucza -> nazwy algorytmów, które go używają
KEY_TYPES = {
    "DSA": ["ssh-dss"],
    "RSA": ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"],
    "ECDSA": ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"],
    "ED25519": ["ssh-ed25519"],
}
CURVES = {"ssh-ed25519": 256, "ecdsa-sha2-nistp256": 256, "ecdsa-sha2-nistp384": 384,
          "ecdsa-sha2-nistp521": 521}
# Punkt bazowy krzywej P-256: poprawny klucz publiczny, który każdy zna
P256_BASE = bytes.fromhex(
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")


def number(size):
    """Losowa liczba z tylu bajtów, zapisana tak, żeby była dodatnia."""
    return lambda: b"\0\xff" + os.urandom(size - 2)


# wymiana kluczy -> to, co wysyłamy jako swoją połowę. Liczby muszą być mniejsze od modułu grupy
EXCHANGES = {
    "curve25519-sha256": lambda: os.urandom(32),
    "curve25519-sha256@libssh.org": lambda: os.urandom(32),
    "ecdh-sha2-nistp256": lambda: P256_BASE,
    "diffie-hellman-group14-sha256": number(256),
    "diffie-hellman-group16-sha512": number(512),
    "diffie-hellman-group18-sha512": number(1024),
    # odporne na komputery kwantowe: klucz z samych zer też jest poprawny
    "mlkem768x25519-sha256": lambda: bytes(1152) + os.urandom(64),
    "sntrup761x25519-sha512": lambda: bytes(1158) + os.urandom(32),
    "sntrup761x25519-sha512@openssh.com": lambda: bytes(1158) + os.urandom(32),
    # w tych dwóch grupę wybiera serwer
    "diffie-hellman-group-exchange-sha256": number(256),
    "diffie-hellman-group-exchange-sha1": number(256),
    "diffie-hellman-group14-sha1": number(256),
    "diffie-hellman-group1-sha1": number(128),
}
CIPHERS = "aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-cbc,3des-cbc"
MACS = "hmac-sha2-256,hmac-sha2-512,hmac-sha1,hmac-md5"

KEXINIT, EXCHANGE_INIT, EXCHANGE_REPLY = 20, 30, 31
GROUP_REQUEST, GROUP, GROUP_INIT, GROUP_REPLY = 34, 31, 32, 33


async def action(host, port, net):
    offered = await exchange(net, [name for names in KEY_TYPES.values() for name in names])
    keys = []
    for kind, names in KEY_TYPES.items():
        name = next((name for name in names if name in offered.supported), None)
        if name:
            key = offered.key if offered.used == name else (await exchange(net, [name])).key
            if key:
                keys.append((kind, key))
    if not keys:
        return None

    style = net.arg("format", net.arg("ssh_hostkey", "md5"))
    lines = [f"  {bits(key)} {fingerprint(key, style)} ({kind})" for kind, key in keys]
    data = [
        {"type": key_name(key), "bits": bits(key),
         "fingerprint": hashlib.md5(key, usedforsecurity=False).hexdigest(),
         "sha256": fingerprint(key, "sha256"),
         "key": f"{key_name(key)} {base64.b64encode(key).decode()}"}
        for _kind, key in keys
    ]
    return data, "\n" + "\n".join(lines)


class Offer:
    """Co odpowiedział serwer: obsługiwane klucze, wybrany algorytm i sam klucz."""

    def __init__(self, supported, used, key):
        self.supported, self.used, self.key = supported, used, key


async def exchange(net, key_algorithms):
    """Nowe połączenie doprowadzone do chwili, w której serwer pokazuje swój klucz."""
    async with net.connect() as connection:
        await connection.send("SSH-2.0-pynmap\r\n")
        while not (await connection.read_line()).startswith(b"SSH-"):
            pass                                             # przed wersją wolno coś powiedzieć
        await send(connection, proposal(key_algorithms))
        lists = Reader(await receive(connection, KEXINIT), skip=16)
        exchanges, supported = lists.names(), lists.names()
        method = next((name for name in EXCHANGES if name in exchanges), None)
        used = next((name for name in key_algorithms if name in supported), None)
        if method is None or used is None:
            return Offer(supported, None, None)
        ask, reply = EXCHANGE_INIT, EXCHANGE_REPLY
        if "group-exchange" in method:                       # najpierw prośba o grupę: 2048 bitów
            await send(connection, bytes([GROUP_REQUEST]) + struct.pack(">3I", 2048, 2048, 8192))
            await receive(connection, GROUP)
            ask, reply = GROUP_INIT, GROUP_REPLY
        await send(connection, bytes([ask]) + string(EXCHANGES[method]()))
        return Offer(supported, used, Reader(await receive(connection, reply)).string())


def proposal(key_algorithms):
    lists = [",".join(EXCHANGES), ",".join(key_algorithms), CIPHERS, CIPHERS, MACS, MACS,
             "none", "none", "", ""]
    return bytes([KEXINIT]) + os.urandom(16) + b"".join(string(names.encode()) for names in lists) + (
        b"\0" * 5)


def string(data):
    return len(data).to_bytes(4, "big") + data


async def send(connection, payload):
    padding = 8 - (len(payload) + 5) % 8
    padding += 8 if padding < 4 else 0
    await connection.send((len(payload) + padding + 1).to_bytes(4, "big") + bytes([padding]) + payload
                          + bytes(padding))


async def receive(connection, wanted):
    """Treść następnej wiadomości tego rodzaju, bez numeru."""
    while True:
        size = int.from_bytes(await connection.read_exactly(4), "big")
        if not 2 <= size <= 262144:
            raise NoAnswer("to nie jest pakiet SSH")
        packet = await connection.read_exactly(size)
        payload = packet[1:size - packet[0]]
        if payload[:1] == bytes([wanted]):
            return payload[1:]
        if payload[:1] == b"\x01":                           # rozłączenie z podaniem powodu
            raise NoAnswer("serwer zakończył rozmowę")


class Reader:
    """Napisy z wiadomości SSH: cztery bajty długości i treść."""

    def __init__(self, data, skip=0):
        self.data = data[skip:]

    def string(self):
        size = int.from_bytes(self.data[:4], "big")
        if len(self.data) < 4 + size:
            raise NoAnswer("urwana wiadomość SSH")
        value, self.data = self.data[4:4 + size], self.data[4 + size:]
        return value

    def names(self):
        return self.string().decode("latin-1").split(",")


def key_name(key):
    return Reader(key).string().decode("latin-1")


def bits(key):
    """Długość klucza, taka jak podaje ssh-keygen."""
    reader = Reader(key)
    name = reader.string().decode("latin-1")
    if name in CURVES:
        return CURVES[name]
    if name == "ssh-rsa":
        reader.string()                                      # wykładnik
    return int.from_bytes(reader.string(), "big").bit_length()


def fingerprint(key, style):
    if style == "full":
        return f"{key_name(key)} {base64.b64encode(key).decode()}"
    if style == "sha256":
        return "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=")
    digest = hashlib.md5(key, usedforsecurity=False).hexdigest()
    return ":".join(digest[n:n + 2] for n in range(0, 32, 2))
