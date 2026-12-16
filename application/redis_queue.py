"""Prosta kolejka na listach Redisa."""
from __future__ import annotations

import json
import time


class SimpleQueue:
    """Kolejka komend w formacie JSON."""
    def __init__(self, client, name: str, prefix: str = ""):
        """Ustawia klienta i nazwę listy."""
        self.r = client
        self.name = f"{prefix}:{name}" if prefix else name

    def enqueue(self, command, *args):
        """Dodaje komendę na koniec kolejki."""
        payload = json.dumps({"cmd": command, "args": list(args), "ts": time.time()},
                             default=str)
        self.r.rpush(self.name, payload)
        return payload

    def dequeue(self, timeout: int = 1):
        """Pobiera komendę z kolejki, czekając najwyżej timeout sekund."""
        item = self.r.blpop(self.name, timeout=timeout)
        if not item:
            return None
        try:
            return json.loads(item[1])
        except json.JSONDecodeError:
            return None

    def size(self) -> int:
        """Zwraca długość kolejki."""
        return int(self.r.llen(self.name))

    def peek(self, start: int = 0, end: int = 20):
        """Zwraca elementy bez usuwania ich z kolejki."""
        return [json.loads(x) for x in self.r.lrange(self.name, start, end)]

    def clear(self):
        """Usuwa kolejkę."""
        self.r.delete(self.name)