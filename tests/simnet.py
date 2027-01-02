"""
Symulowana sieć z wirtualnym zegarem — do testów silnika (engine.UltraScan).

Zegar przesuwa się tylko wtedy, gdy silnik śpi albo wysyła sondę, więc
skan trwający w sieci 20 sekund liczy się tu w milisekundy, a jego czas
i liczbę sond można sprawdzić co do sztuki.

    net = SimNet(lambda sonda: closed(0.01))        # wszystko odpowiada RST
    raport = net.scan(["192.0.2.1"], ports=[80], timing=TIMING_TEMPLATES[4])

Cel opisuje funkcja, która dla wysłanej sondy zwraca Reply albo None (cisza).
"""

from __future__ import annotations

import heapq
import itertools
import random
from dataclasses import dataclass

import pynmap.engine as engine
from pynmap.constants import PortState, Reason, ScanType
from pynmap.engine import Launch, Probe, ScanOptions, UltraScan
from pynmap.scan_udp import UdpScanner
from pynmap.targets import Target

# tyle trwa samo wysłanie jednej sondy
SEND_COST_S = 0.00001

# Obrót pętli, który niczego nie wysłał, nie odebrał ani nie przesunął zegara.
# Kilka pod rząd jest normalne; więcej znaczy, że silnik kręci się w miejscu.
# Bez tego limitu taki błąd zawieszałby testy zamiast je oblewać.
MAX_IDLE_POLLS = 50


@dataclass
class Reply:
    delay: float
    state: PortState
    reason: Reason


@dataclass
class Sent:
    """Sonda widziana oczami celu."""

    ip: str
    port: int
    tryno: int
    at: float
    ping: bool


def closed(delay: float = 0.001) -> Reply:
    return Reply(delay, PortState.CLOSED, Reason.RESETPEER)


def opened(delay: float = 0.001) -> Reply:
    return Reply(delay, PortState.OPEN, Reason.SYNACK)


def icmp_error(delay: float = 0.001) -> Reply:
    return Reply(delay, PortState.FILTERED, Reason.ADMINPROHIBITED)


class UdpHost:
    """
    Cel skanu UDP: otwarte porty odpowiadają, zamknięte wysyłają błąd ICMP,
    o ile pozwala limit, a reszta milczy.

    limit: None          bez limitu
           (6, 1)        wiadro z żetonami: zapas 6, przybywa 1 na sekundę (Linux)
           200           najwyżej tyle błędów w każdej sekundzie zegara (BSD, macOS)
    """

    def __init__(self, closed=(), opened=(), limit=None, rtt=0.002, jitter=0.0, loss=0.0, seed=1):
        self.closed, self.opened = set(closed), set(opened)
        self.limit, self.rtt, self.jitter, self.loss = limit, rtt, jitter, loss
        self.random = random.Random(seed)
        self.tokens, self.last = limit[0] if isinstance(limit, tuple) else 0, 0.0

    def __call__(self, probe: Sent) -> Reply | None:
        # tyle sonda leci do celu; powrót trwa zawsze tyle samo
        there = self.rtt / 2 + self.random.uniform(0, self.jitter)
        if self.random.random() < self.loss:
            return None
        if probe.port in self.opened:
            state, reason = PortState.OPEN, Reason.UDPRESPONSE
        elif probe.port in self.closed and self._may_answer(probe.at + there):
            state, reason = PortState.CLOSED, Reason.PORTUNREACH
        else:
            return None
        return Reply(there + self.rtt / 2, state, reason)

    def _may_answer(self, now: float) -> bool:
        if self.limit is None:
            return True
        if isinstance(self.limit, tuple):
            burst, per_second = self.limit
            self.tokens = min(burst, self.tokens + max(0.0, now - self.last) * per_second)
            self.last = max(self.last, now)
        elif int(now) != int(self.last):
            self.tokens, self.last = self.limit, now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


class SimNet:
    def __init__(self, behaviour, start: float = 1000.0, late_replies: bool = True):
        self.behaviour = behaviour
        self.start = self.now = start
        self.late_replies = late_replies
        self.sent: list[Sent] = []
        self.polls = 0
        self.max_in_flight = 0
        self.scanner: SimScanner | None = None

    @property
    def elapsed(self) -> float:
        return self.now - self.start

    def clock(self) -> float:
        return self.now

    def tries(self, port: int, ip: str | None = None) -> int:
        """Ile sond poszło do portu (bez pingów czasowych)."""
        return sum(
            1 for s in self.sent
            if s.port == port and not s.ping and ip in (None, s.ip)
        )

    def scanner_for(self, **options) -> SimScanner:
        options.setdefault("randomize_ports", False)
        opts = ScanOptions(**options)
        kind = SimUdpScanner if opts.scan_type is ScanType.UDP else SimScanner
        self.scanner = kind(opts, self)
        return self.scanner

    def scan(self, ips: list[str], **options):
        """Pełny skan w wirtualnym czasie; zwraca listę raportów."""
        return self.run(self.scanner_for(**options), ips)

    def run(self, scanner: SimScanner, ips: list[str]):
        """Jak scan(), ale dla skanera przygotowanego wcześniej przez test."""
        real_clock, engine.clock = engine.clock, self.clock
        try:
            hosts = [scanner._make_host(Target(ip=ip)) for ip in ips]
            return scanner._run(hosts)
        finally:
            engine.clock = real_clock


class SimScanner(UltraScan):
    def __init__(self, opts: ScanOptions, net: SimNet):
        real_clock, engine.clock = engine.clock, net.clock
        try:
            super().__init__(opts)
        finally:
            engine.clock = real_clock
        self.net = net
        self.late_replies = net.late_replies
        # (chwila dotarcia, numer, host, sonda, odpowiedź)
        self._wire: list = []
        self._seq = itertools.count()
        self._idle_polls = 0
        self._last_state = None

    def _launch(self, host, port, tryno, ping=False):
        net = self.net
        net.now += SEND_COST_S
        probe = Probe(port=port, tryno=tryno, sent_at=net.now, ping=ping)
        host.register_sent(probe, net.now)
        net.max_in_flight = max(net.max_in_flight, self.group.in_flight)
        seen = Sent(host.target.ip, port, tryno, net.now, ping)
        net.sent.append(seen)
        reply = net.behaviour(seen)
        if reply is not None:
            heapq.heappush(
                self._wire, (net.now + reply.delay, next(self._seq), host, probe, reply)
            )
        return Launch.SENT

    def _poll(self, timeout):
        net = self.net
        net.polls += 1
        state = (net.now, len(net.sent), len(self._wire))
        self._idle_polls = self._idle_polls + 1 if state == self._last_state else 0
        self._last_state = state
        if self._idle_polls > MAX_IDLE_POLLS:
            raise AssertionError(f"pętla kręci się w miejscu (t={net.elapsed:.3f} s)")
        deadline = net.now + timeout
        if not self._wire or self._wire[0][0] > deadline:
            net.now = deadline
            return
        net.now = max(net.now, self._wire[0][0])
        while self._wire and self._wire[0][0] <= net.now:
            _at, _n, host, probe, reply = heapq.heappop(self._wire)
            # po timeoucie connect() nie ma już gniazda, a surowy socket
            # rozpoznaje wszystko, co silnik jeszcze pamięta
            if probe in host.find_probes(probe.port):
                self._answer(host, probe, reply.state, reply.reason, net.now)

    def _ping_score(self, port, state):
        return 30 if state is PortState.OPEN else 60


class SimUdpScanner(SimScanner):
    """Te same reguły co w UdpScanner, tylko bez gniazd."""

    send_order = UdpScanner.send_order
    _ping_score = UdpScanner._ping_score

    def __init__(self, opts: ScanOptions, net: SimNet):
        super().__init__(opts, net)
        self.default_state = (
            PortState.CLOSED_FILTERED if opts.defeat_icmp_ratelimit else UdpScanner.default_state
        )
