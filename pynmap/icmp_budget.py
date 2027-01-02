"""
Kiedy milczenie portu UDP coś znaczy.

Zamknięty port UDP zdradza się błędem ICMP, a systemy te błędy limitują. Linux
działa jak wiadro z żetonami: najwyżej 6 błędów w zapasie dla jednego odbiorcy,
potem jeden na sekundę. Skaner, który pyta szybciej, dostaje od zamkniętych
portów ciszę, czyli to samo co od otwartych, które nie zrozumiały pytania.

nmap wydłuża wtedy przerwy między sondami i ponawia do 10 razy (6 z -T4), ale
nie wie, które próby miały szansę na odpowiedź. Na 60 zamkniętych portach
domyślnego Linuksa nmap 7.94 z -T4 podaje 33 jako `open|filtered`. Z -T3 trafia
wszystkie, ale wystarczy domieszka portów milczących i myli mniej więcej 3
zamknięte na 10.

Tu ponawiamy falami i pamiętamy okresy suszy, czyli od pytania, które zużyło
żeton, do chwili, gdy cel na pewno ma następny:

  1. wysyłamy falę pytań i czekamy, aż każde doczeka się odpowiedzi albo
     timeoutu,
  2. port zapytany poza suszą, a mimo to milczący, naprawdę milczy. Cisza
     w czasie suszy się nie liczy: cel mógł nie mieć z czego odpowiedzieć,
     więc port dostanie to samo pytanie jeszcze raz,
  3. następna fala rusza po suszy.

Fala rośnie dwukrotnie, dopóki żadne pytanie się nie marnuje, a potem ma tyle
sond, ile odpowiedzi przyszło poprzednio. Dzięki temu ta sama reguła radzi sobie
z Linuksem (jeden błąd na sekundę), z BSD i macOS (około 200) i z brakiem
limitu. Porty milczące nie zużywają żetonów, więc sprawdzenie ich choćby setek
trwa ułamek sekundy; czas skanu zależy tylko od liczby portów zamkniętych.
"""

from __future__ import annotations

# Zapas na ziarno zegara po stronie celu (jądra liczą czas co 1-10 ms)
_MARGIN = 1.02

# Po tylu błędach ICMP na ponowione pytania wiemy, że wolne tempo to nie przypadek
_ENOUGH_TO_JUDGE = 5

_NEVER = float("inf")


class IcmpBudget:
    """Fale ponowień jednego hosta i to, co wiemy o jego limicie ICMP."""

    def __init__(
        self,
        refill_s: float = 1.0,
        first_wave: int = 10,
        smallest_wave: int = 1,
        largest_wave: int = 300,
    ):
        self.refill_s = refill_s * _MARGIN
        self.first_wave = first_wave
        self.smallest_wave = smallest_wave
        self.largest_wave = largest_wave
        # cel odpowiada mniej więcej raz na sekundę
        self.slow = False
        # okresy suszy (początek, koniec) według chwili końca; mogą się nakładać
        self._dry: list[tuple[float, float]] = []

        self._wave = 0                 # rozmiar bieżącej fali, 0 przed pierwszą
        self._to_send = 0              # ile sond może ona jeszcze wysłać
        self._answers = 0              # ile żetonów zużyła
        self._wasted = False           # czy któreś jej pytanie trafiło na suszę

        self._repeating_since = 0.0
        self._refused = 0              # ponowione pytania zakończone błędem ICMP...
        self._silent = 0               # ...i te, których milczenie się liczyło

    @property
    def answered(self) -> bool:
        """Czy cel przysłał już jakikolwiek błąd ICMP."""
        return bool(self._dry)

    def silence_counts(self, sent_at: float) -> bool:
        """Czy cel miał z czego odpowiedzieć na sondę wysłaną o tej porze."""
        return not any(start <= sent_at < end for start, end in self._dry)

    def next_send_at(self, now: float, in_flight: int) -> float:
        """Kiedy wolno wysłać następne ponowienie."""
        if self._to_send > 0:
            return now
        if in_flight:
            return _NEVER              # poprzednia fala jeszcze trwa
        return max(now, self._dry[-1][1]) if self._dry else now

    def time_left(self, now: float, ports_left: int) -> float:
        """Ile sekund potrwa reszta portów, jeśli tempo się nie zmieni."""
        return ports_left * (now - self._repeating_since) / max(1, self._refused + self._silent)

    # -- co się wydarzyło ---------------------------------------------------

    def sent(self, now: float) -> None:
        """Poszło ponowienie. Jeśli poprzednia fala się skończyła, zaczyna nową."""
        if self._to_send == 0:
            self._start_wave(now)
        self._to_send -= 1

    def error_received(self, sent_at: float, now: float) -> None:
        """
        Sonda wysłana o tej porze wywołała błąd ICMP, czyli zużyła żeton.

        Błąd wyszedł od celu, zanim do nas dotarł, więc licząc sekundę od teraz
        nie musimy wiedzieć, ile trwała droga.
        """
        self._dry.append((sent_at, now + self.refill_s))
        self._answers += 1
        self._refused += self._wave > 0

    def timed_out(self, sent_at: float) -> bool:
        """
        Ponowienie nie doczekało się odpowiedzi. Zwraca, czy ta cisza się liczy.

        Zamyka też bieżącą falę: port zapytany teraz trafiłby na tę samą suszę
        co ten.
        """
        self._to_send = 0
        counts = self.silence_counts(sent_at)
        self._silent += counts
        self._wasted |= not counts
        return counts

    def _start_wave(self, now: float) -> None:
        if not self._wave:
            # pierwszy przebieg pokazał, ile błędów naraz cel potrafi wysłać
            self._repeating_since = now
            size = max(self.first_wave, self._answers)
        elif self._wasted:
            size = max(self.smallest_wave, self._answers)
            self.slow |= self._answers <= 2 and self._refused >= _ENOUGH_TO_JUDGE
        else:
            size = self._wave * 2
        self._wave = min(size, self.largest_wave)
        self._to_send, self._answers, self._wasted = self._wave, 0, False
        del self._dry[:-1]             # w locie nie ma już żadnej starszej sondy
