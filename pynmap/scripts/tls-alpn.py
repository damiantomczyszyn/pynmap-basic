"""
Protokoły, które serwer proponuje wewnątrz TLS: h2, http/1.1, mqtt.

Podczas uzgadniania szyfrowania klient podaje listę, a serwer wybiera jeden (ALPN).
Pytamy ponownie, już bez wybranego, aż nic nie zostanie.
"""

from pynmap.scripting import NoAnswer
from pynmap.starttls import can_encrypt, encrypted_connection

CATEGORIES = ("default", "discovery", "safe")

portrule = can_encrypt

PROTOCOLS = [
    "h2", "http/1.1", "http/1.0", "http/0.9", "spdy/3", "spdy/2", "spdy/1", "mqtt", "imap", "pop3",
    "ftp", "smb", "irc", "nntp", "xmpp-client", "xmpp-server", "coap", "dot", "acme-tls/1",
    "stun.turn", "webrtc", "managesieve", "ntske/1", "postgresql", "grpc-exp",
]


async def action(host, port, net):
    left, chosen = list(PROTOCOLS), []
    while left:
        try:
            async with encrypted_connection(net, left) as connection:
                protocol = connection.alpn
        except (NoAnswer, OSError):                      # „żaden mi nie pasuje” to też odpowiedź
            break
        if protocol not in left:
            break
        chosen.append(protocol)
        left.remove(protocol)
    return chosen
