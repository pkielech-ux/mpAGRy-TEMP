"""Klient Redisa odporny na stan LOADING, restarty i zerwane połączenia.

Wszystkie moduły współdzielą jeden obiekt RedisProxy, więc ponowne połączenie
obejmuje je jednocześnie. Pipeline jest zapamiętywany i po błędzie
odtwarzany od początku.

Parametry w data/config.json, sekcja "redis":
  retries         3     liczba prób przy błędach połączenia i timeoutu
  retry_backoff   0.4   odstęp między próbami [s], rośnie liniowo
  loading_retries 10    liczba prób, gdy Redis jest w stanie LOADING
  loading_wait    2.0   odstęp między próbami w stanie LOADING [s]
  restart_cmd     null  komenda restartu, używana tylko przy braku odpowiedzi
"""
from __future__ import annotations

import time
from typing import Any, Callable

import redis


# Błędy, po których warto ponowić operację.
RETRYABLE = (
    redis.exceptions.ConnectionError,
    redis.exceptions.TimeoutError,
    redis.exceptions.BusyLoadingError,
    OSError,                       # obejmuje Errno 9 (Bad file descriptor)
)

# Komendy blokujące mają własny timeout, więc nie są ponawiane.
BLOCKING = ("blpop", "brpop", "blmove", "brpoplpush", "blmpop")


def make_client(cfg: dict, logger=None):
    """Tworzy połączenie z Redisem i sprawdza je komendą PING."""
    cfg = cfg or {}
    client = redis.Redis(
        host=cfg.get("host", "127.0.0.1"),
        port=int(cfg.get("port", 6379)),
        db=int(cfg.get("db", 0)),
        password=cfg.get("password") or None,
        socket_timeout=float(cfg.get("socket_timeout", 5)),
        socket_connect_timeout=float(cfg.get("socket_connect_timeout", 5)),
        socket_keepalive=True,
        health_check_interval=int(cfg.get("health_check_interval", 30)),
        retry_on_timeout=True,
        decode_responses=True,
    )
    client.ping()
    return client


class _PipelineProxy:
    """Pipeline, który można odtworzyć po błędzie przejściowym."""

    def __init__(self, owner: "RedisProxy"):
        """Zapamiętuje proxy i tworzy pustą listę operacji."""
        self._owner = owner
        self._ops: list[tuple[str, tuple, dict]] = []

    def __getattr__(self, name: str):
        """Zwraca funkcję dopisującą operację do listy."""
        if name.startswith("_"):
            raise AttributeError(name)

        def register(*args, **kwargs):
            """Dopisuje operację i zwraca pipeline."""
            self._ops.append((name, args, kwargs))
            return self

        return register

    def _run(self, client):
        """Buduje pipeline z zapamiętanych operacji i go wykonuje."""
        pipe = client.pipeline()
        for name, args, kwargs in self._ops:
            getattr(pipe, name)(*args, **kwargs)
        return pipe.execute()

    def execute(self, *args, **kwargs):
        """Wykonuje pipeline z ponawianiem."""
        return self._owner._with_retry(lambda client: self._run(client), "pipeline")

    def reset(self):
        """Usuwa zapamiętane operacje."""
        self._ops = []


class RedisProxy:
    """Zastępuje redis.Redis, odtwarza połączenie i ponawia operacje."""

    def __init__(self, factory: Callable[[], Any], logger=None,
                 retries: int = 3, retry_backoff: float = 0.4,
                 loading_retries: int = 10, loading_wait: float = 2.0):
        """Zapamiętuje fabrykę klienta i parametry ponawiania."""
        self._factory = factory
        self._logger = logger
        self._client = None
        self.retries = max(1, int(retries))
        self.retry_backoff = max(0.0, float(retry_backoff))
        self.loading_retries = max(1, int(loading_retries))
        self.loading_wait = max(0.05, float(loading_wait))

    def _log(self, level: str, text: str) -> None:
        """Zapisuje komunikat w logu."""
        if self._logger is not None:
            self._logger.display(level, text, "REDIS")

    def _drop(self) -> None:
        """Zamyka i porzuca bieżące połączenie."""
        client, self._client = self._client, None
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    def _connect(self):
        """Tworzy nowe połączenie w miejsce bieżącego."""
        self._drop()
        try:
            self._client = self._factory()
            return self._client
        except Exception as exc:
            self._client = None
            self._log("err", "brak połączenia: %s" % exc)
            raise

    def ensure(self):
        """Zwraca klienta, łącząc się w razie potrzeby."""
        if self._client is None:
            self._connect()
        return self._client

    def close(self):
        """Zamyka połączenie."""
        self._drop()

    def raw(self):
        """Zwraca bezpośredni klient Redisa."""
        return self.ensure()

    def _with_retry(self, func: Callable[[Any], Any], label: str):
        """Wykonuje operację i ponawia ją po błędzie przejściowym."""
        attempt = 0
        while True:
            attempt += 1
            try:
                return func(self.ensure())
            except RETRYABLE as exc:
                loading = isinstance(exc, redis.exceptions.BusyLoadingError)
                limit = self.loading_retries if loading else self.retries
                if attempt >= limit:
                    self._log("err", "%s: %s (po %d próbach)" % (label, exc, attempt))
                    raise
                wait = self.loading_wait if loading else self.retry_backoff * attempt
                self._log("e3", "%s: %s - ponawiam (%d/%d) za %.1fs"
                          % (label, exc, attempt, limit, wait))
                time.sleep(wait)
                # w stanie LOADING serwer działa, więc połączenie zostaje
                if not loading:
                    self._drop()

    def __getattr__(self, name: str):
        """Udostępnia komendy klienta z ponawianiem."""
        if name.startswith("_"):
            raise AttributeError(name)

        if name in ("pipeline", "transaction"):
            def make_pipeline(*args, **kwargs):
                """Zwraca odtwarzalny pipeline."""
                return _PipelineProxy(self)
            return make_pipeline

        value = getattr(self.ensure(), name)
        if not callable(value):
            return value

        if name in BLOCKING:
            def blocking(*args, **kwargs):
                """Wykonuje komendę blokującą bez ponawiania."""
                return getattr(self.ensure(), name)(*args, **kwargs)
            return blocking

        def wrapper(*args, **kwargs):
            """Wykonuje komendę z ponawianiem."""
            return self._with_retry(lambda client: getattr(client, name)(*args, **kwargs),
                                    name)

        return wrapper

    def __repr__(self) -> str:
        """Zwraca stan proxy."""
        return "<RedisProxy %s>" % ("connected" if self._client is not None else "lazy")


class RedisGuard:
    """Sprawdza dostępność Redisa i udostępnia wspólne połączenie.

    client() zwraca jeden RedisProxy dla całego procesu.
    """

    def __init__(self, config: dict, logger=None):
        """Odczytuje sekcję "redis" konfiguracji."""
        self.cfg = (config or {}).get("redis", {}) or {}
        self.logger = logger
        self.failures = 0
        self._proxy: RedisProxy | None = None

    def _log(self, level: str, text: str) -> None:
        """Zapisuje komunikat w logu."""
        if self.logger is not None:
            self.logger.display(level, text, "REDIS MAIN")

    def client(self) -> RedisProxy:
        """Zwraca wspólne proxy, tworząc je przy pierwszym wywołaniu."""
        if self._proxy is None:
            self._proxy = RedisProxy(
                lambda: make_client(self.cfg, self.logger),
                self.logger,
                retries=int(self.cfg.get("retries", 3)),
                retry_backoff=float(self.cfg.get("retry_backoff", 0.4)),
                loading_retries=int(self.cfg.get("loading_retries", 10)),
                loading_wait=float(self.cfg.get("loading_wait", 2.0)),
            )
        return self._proxy

    def reconnect(self):
        """Zamyka połączenie i tworzy nowe."""
        proxy = self.client()
        proxy._connect()
        return proxy

    def is_available(self) -> bool:
        """Sprawdza, czy serwer odpowiada; stan LOADING też oznacza dostępność."""
        try:
            self.client()._with_retry(lambda client: client.ping(), "ping")
            return True
        except redis.exceptions.BusyLoadingError:
            return True
        except RETRYABLE:
            return False
        except Exception:
            return False

    def check(self, sleep_time: float = 2.0) -> bool:
        """Czeka na dostępność Redisa, w razie braku odpowiedzi uruchamiając restart_cmd."""
        while not self.is_available():
            self.failures += 1
            self._log("err", "brak połączenia z Redisem (#%d)" % self.failures)
            if self.failures > 2 and self.cfg.get("restart_cmd"):
                self._log("1", str(self.cfg["restart_cmd"]))
                try:
                    import subprocess
                    subprocess.call(self.cfg["restart_cmd"], shell=True)
                except Exception as exc:
                    self._log("err", "restart: %s" % exc)
                self.failures = 0
                time.sleep(5)
            try:
                self.reconnect()
                return True
            except Exception:
                time.sleep(sleep_time)
        self.failures = 0
        return True

    def health(self) -> dict:
        """Zwraca stan Redisa."""
        return {"available": self.is_available(),
                "failures": self.failures,
                "loading_retries": self.cfg.get("loading_retries", 10)}