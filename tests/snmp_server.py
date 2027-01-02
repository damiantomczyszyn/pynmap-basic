"""Urządzenie z SNMP: drzewo wartości w słowniku, a na życzenie zachowania, których w sieci nie brakuje."""

from pynmap import asn1

GET, GET_NEXT, RESPONSE, REPORT = 0xA0, 0xA1, 0xA2, 0xA8
TOO_BIG, NO_SUCH_NAME, GEN_ERR = 1, 2, 5


def integer(value, tag=asn1.INTEGER):
    return asn1.encode(tag, asn1.encode_integer(value)[2:])


def counter(value):
    return integer(value, 0x41)


def gauge(value):
    return integer(value, 0x42)


def octets(value):
    return asn1.encode(asn1.OCTET_STRING, value.encode() if isinstance(value, str) else value)


def ip_address(value):
    return asn1.encode(0x40, bytes(map(int, value.split("."))))


_CARD = {"name": (2, octets), "type": (3, integer), "speed": (5, gauge), "mac": (6, octets),
         "status": (8, integer), "received": (10, counter), "sent": (16, counter)}


def interfaces(cards):
    """ifTable z RFC 2863: numer karty -> jej pola, a `megabits` trafia do ifXTable."""
    tree = {}
    for index, card in cards.items():
        tree[f"1.3.6.1.2.1.2.2.1.1.{index}"] = integer(index)
        for field, value in card.items():
            if field == "megabits":
                tree[f"1.3.6.1.2.1.31.1.1.1.15.{index}"] = gauge(value)
            else:
                column, encode = _CARD[field]
                tree[f"1.3.6.1.2.1.2.2.1.{column}.{index}"] = encode(value)
    return tree


def addresses(rows):
    """ipAddrTable: adres -> (numer karty, maska albo None)."""
    tree = {}
    for address, (index, mask) in rows.items():
        tree[f"1.3.6.1.2.1.4.20.1.1.{address}"] = ip_address(address)
        tree[f"1.3.6.1.2.1.4.20.1.2.{address}"] = integer(index)
        if mask:
            tree[f"1.3.6.1.2.1.4.20.1.3.{address}"] = ip_address(mask)
    return tree


def _key(name):
    return tuple(map(int, name.split(".")))


class Device:
    """
    `limit` to liczba pytań, po której urządzenie milknie, a `capacity` to liczba wartości,
    które mieszczą się w jednej odpowiedzi. `engine` to (numer silnika, restarty, sekundy).
    """

    def __init__(self, tree, community="public", engine=None, limit=None, capacity=100):
        self.tree = dict(sorted(tree.items(), key=lambda item: _key(item[0])))
        self.community, self.engine, self.limit, self.capacity = community, engine, limit, capacity
        self.asked = []                                       # (rodzaj pytania, numery)

    def answer(self, datagram):
        version, *rest = asn1.parse(datagram).children()
        if version.integer == 3:
            return self.introduction(rest[0].children()[0].integer) if self.engine else None
        community, request = rest
        number, _error, _index, variables = request.children()
        names = [one.children()[0].oid for one in variables.children()]
        self.asked.append((request.tag, names))
        if community.content != self.community.encode() or (
                self.limit is not None and len(self.asked) > self.limit):
            return None
        found = [self.find(request.tag, name) for name in names]
        error, index = ((TOO_BIG, 0) if len(names) > self.capacity
                        else (NO_SUCH_NAME, found.index(None) + 1) if None in found else (0, 0))
        pairs = [one.raw for one in variables.children()] if error else [
            asn1.encode(asn1.SEQUENCE, asn1.encode_oid(name), self.tree[name]) for name in found]
        return asn1.encode(asn1.SEQUENCE, version.raw, community.raw, asn1.encode(
            RESPONSE, number.raw, asn1.encode_integer(error), asn1.encode_integer(index),
            asn1.encode(asn1.SEQUENCE, *pairs)))

    def find(self, kind, name):
        """Numer wartości, o którą chodzi, albo None."""
        if kind == GET:
            return name if name in self.tree else None
        return next((known for known in self.tree if _key(known) > _key(name)), None)

    def introduction(self, message_id=1):
        """Odpowiedź na pytanie od nikogo do nikogo (RFC 3414, rozdział 4)."""
        engine, boots, seconds = self.engine
        empty, zero = octets(b""), integer(0)
        header = asn1.encode(asn1.SEQUENCE, integer(message_id), integer(65507), octets(b"\0"), integer(3))
        security = asn1.encode(asn1.SEQUENCE, octets(engine), integer(boots), integer(seconds), empty, empty, empty)
        unknown_engines = asn1.encode(asn1.SEQUENCE, asn1.encode_oid("1.3.6.1.6.3.15.1.1.4.0"), counter(1))
        report = asn1.encode(REPORT, zero, zero, zero, asn1.encode(asn1.SEQUENCE, unknown_engines))
        return asn1.encode(asn1.SEQUENCE, integer(3), header, octets(security),
                           asn1.encode(asn1.SEQUENCE, octets(engine), empty, report))

    async def __call__(self, say, listen):
        while True:
            answer = self.answer(await listen())
            if answer:
                await say(answer)
