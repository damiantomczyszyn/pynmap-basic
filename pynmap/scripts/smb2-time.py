"""
Zegar serwera plików (SMB 2 i 3) i chwila jego uruchomienia, jeśli ją podaje.

Komputer w domenie z zegarem spóźnionym o ponad 5 minut nie zaloguje się przez Kerberosa.
"""

from pynmap.smb import negotiate, smb_port

CATEGORIES = ("default", "discovery", "safe")


def hostrule(host):
    return smb_port(host) is not None


async def action(host, port, net):
    answer = await negotiate(net, smb_port(host))
    return {"date": moment(answer.system_time), "start_date": moment(answer.boot_time) or "N/A"}


def moment(time):
    return time and time.strftime("%Y-%m-%dT%H:%M:%S")
