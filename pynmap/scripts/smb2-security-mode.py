"""
Czy serwer plików (SMB 2 i 3) podpisuje wiadomości.

„Enabled but not required” to częste ustawienie Windowsa i słaby punkt sieci: ktoś
po drodze może przejąć logowanie i użyć go na innym komputerze (NTLM relay).
"""

from pynmap.smb import negotiate, smb_port

CATEGORIES = ("default", "discovery", "safe")

ENABLED, REQUIRED = 1, 2


def hostrule(host):
    return smb_port(host) is not None


async def action(host, port, net):
    answer = await negotiate(net, smb_port(host))
    message = {
        ENABLED | REQUIRED: "Message signing enabled and required",
        ENABLED: "Message signing enabled but not required",
        REQUIRED: "Message signing is disabled!",
    }.get(answer.security_mode & 3, "Message signing is disabled and not required!")
    return {answer.dialect: [message]}
