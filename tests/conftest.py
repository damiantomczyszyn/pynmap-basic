"""
Konfiguracja pytest.

web/bridge.py nie jest częścią pakietu pynmap (ładuje go przeglądarka przez
Pyodide), więc dokładamy katalog web/ do sys.path tutaj. Dzięki temu testy
mogą importować `bridge` normalnie, na górze pliku, bez sys.path.insert
w środku modułu.
"""

import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

for path in (ROOT, ROOT / "web"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from pynmap.winsock import disable_syn_retransmissions  # noqa: E402

# ---------------------------------------------------------------------------
# Prawdziwe porty na localhost
# ---------------------------------------------------------------------------


@pytest.fixture
def listener():
    """Port, na którym ktoś słucha i przyjmuje połączenia."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    srv.settimeout(0.1)
    stop = threading.Event()

    def accept_loop():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:   # także TimeoutError
                continue
            conn.close()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    yield srv.getsockname()[1]
    stop.set()
    thread.join(timeout=1.0)
    srv.close()


@pytest.fixture
def closed_port():
    """Port, na którym nikt nie słucha (bindujemy i zwalniamy)."""
    with socket.socket() as tmp:
        tmp.bind(("127.0.0.1", 0))
        return tmp.getsockname()[1]


@pytest.fixture
def silent_port():
    """
    Port, który nie odpowiada na SYN — jak za regułą DROP, ale bez firewalla.

    Gdy kolejka accept() jest pełna, Linux gubi kolejne SYN-y po cichu.
    """
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(0)
    address = srv.getsockname()
    clients = [socket.socket() for _ in range(3)]
    try:
        for client in clients[:-1]:
            client.settimeout(0.05)
            try:
                client.connect(address)
            except OSError:
                pass
        clients[-1].settimeout(0.2)
        # Windows ponad limit odmawia, ale z domyślnym ponawianiem SYN widać
        # to dopiero po 2 s, więc wyglądałby na cichy.
        disable_syn_retransmissions(clients[-1])
        try:
            clients[-1].connect(address)
        except TimeoutError:
            pass
        except OSError:
            pytest.skip("ten system odrzuca połączenia ponad limit zamiast je gubić")
        else:
            pytest.skip("ten system przyjmuje połączenia ponad limit")
        yield address[1]
    finally:
        for client in clients:
            client.close()
        srv.close()
