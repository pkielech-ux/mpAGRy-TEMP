"""Cache w Redisie: sesje PPPoE, stan procesu, log akcji."""
from __future__ import annotations

import json
import threading
import time
from uuid import uuid4
from datetime import datetime

from .formats import mac_text


class _Base:
    """Wspólna baza klas przechowujących dane w Redisie pod wspólnym prefiksem."""
    def __init__(self, client, prefix="mpagr"):
        """Zapamiętuje klienta Redis i prefiks kluczy."""
        self.r = client
        self.prefix = prefix

    def key(self, *parts) -> str:
        """Buduje nazwę klucza z prefiksem, rozdzielaną dwukropkami."""
        return ":".join((self.prefix,) + tuple(str(p) for p in parts))


class StateStore(_Base):
    """Przechowuje stan procesu: wartości proste, JSON i hashe."""
    def get(self, key, default=None):
        """Zwraca wartość klucza albo default."""
        value = self.r.get(self.key(key))
        return default if value is None else value

    def set(self, key, value, ttl=None):
        """Zapisuje wartość, opcjonalnie z TTL w sekundach."""
        name = self.key(key)
        self.r.set(name, value, ex=ttl) if ttl else self.r.set(name, value)
        return value

    def delete(self, key):
        """Usuwa klucz."""
        return self.r.delete(self.key(key))

    def incr(self, key, amount=1, ttl=None):
        """Zwiększa licznik; TTL ustawiany jest przy pierwszym zwiększeniu."""
        name = self.key(key)
        value = self.r.incrby(name, amount)
        if ttl and value == amount:
            self.r.expire(name, ttl)
        return value

    def get_json(self, key, default=None):
        """Zwraca zdekodowany JSON spod klucza albo default."""
        raw = self.get(key)
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return default

    def set_json(self, key, value, ttl=None):
        """Zapisuje wartość jako JSON."""
        return self.set(key, json.dumps(value, default=str), ttl)

    # hashe (np. "mem")
    def hset(self, name, key, value, ttl=None):
        """Zapisuje pole hasha jako JSON; TTL dotyczy całego hasha."""
        full = self.key(name)
        self.r.hset(full, key, json.dumps(value, default=str))
        if ttl:
            self.r.expire(full, ttl)
        return value

    def hget(self, name, key, default=None):
        """Zwraca pole hasha zdekodowane z JSON, a gdy to niemożliwe, wartość surową."""
        raw = self.r.hget(self.key(name), key)
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return raw

    def hall(self, name):
        """Zwraca cały hash ze zdekodowanymi wartościami."""
        raw = self.r.hgetall(self.key(name)) or {}
        result = {}
        for key, value in raw.items():
            try:
                result[key] = json.loads(value)
            except (TypeError, json.JSONDecodeError):
                result[key] = value
        return result


# Klucze RAW potrzebne po odczycie z cache (interfejs nadrzędny i identyfikator sesji).
LIGHT_RAW_KEYS = (
    "inbound-if", "inbound_if", "access-interface", "access_interface",
    "User access interface", "interface", "access-user-basic-info", "basic",
    "_session_id",
)


def _with_mac(session):
    """Ujednolica MAC także w sesjach zapisanych przez starszą wersję."""
    if isinstance(session, dict) and session.get("mac"):
        session["mac"] = mac_text(session["mac"])
    return session


def light_session(session):
    """Zwraca sesję bez RAW poza kluczami z LIGHT_RAW_KEYS."""
    session = _with_mac(session)
    raw = session.get("raw")
    if not isinstance(raw, dict):
        return session
    return {**session, "raw": {key: raw[key] for key in LIGHT_RAW_KEYS if key in raw}}


class SessionCache(_Base):
    """Aktualne sesje PPPoE z routerów: hash ip -> json.

    snapshot() trzyma w pamięci procesu sesje bez RAW, żeby widoki i akcje nie
    parsowały przy każdym zapytaniu dziesiątek tysięcy rekordów z Redisa.
    Ważność kopii wyznacza licznik wersji w Redisie.
    """

    def __init__(self, client, prefix="mpagr"):
        """Zapamiętuje klienta Redis; kopia w pamięci powstaje przy pierwszym użyciu."""
        super().__init__(client, prefix)
        self._memo = None           # (wersja, {ip: sesja})
        self._memo_lock = threading.Lock()

    def _version(self):
        """Zwraca licznik wersji danych."""
        return int(self.r.get(self.key("cache", "sessions_ver")) or 0)

    def _bump(self):
        """Zwiększa licznik wersji danych i zwraca nową wartość."""
        return int(self.r.incr(self.key("cache", "sessions_ver")))

    def snapshot(self) -> dict:
        """Zwraca sesje bez pełnego RAW; wynik jest wspólny i tylko do odczytu."""
        version = self._version()
        memo = self._memo
        if memo is not None and memo[0] == version:
            return memo[1]
        with self._memo_lock:
            memo = self._memo
            if memo is not None and memo[0] == version:
                return memo[1]
            data = {ip: light_session(item) for ip, item in self.all().items()}
            self._memo = (version, data)
            return data

    def put_many(self, clients: dict, meta: dict | None = None,
                 include_raw: bool = True):
        """Zapisuje aktualny odczyt sesji i usuwa sesje, których w nim nie ma."""
        key = self.key("cache", "sessions")
        current_ips = set(clients or {})

        # Usuwane są tylko sesje nieobecne w aktualnym odczycie.
        try:
            previous_ips = set(self.r.hkeys(key) or [])
            stale_ips = sorted(previous_ips - current_ips)
        except Exception:
            stale_ips = []

        serialized = [
            (
                ip,
                json.dumps(
                    client.to_dict(include_raw=include_raw),
                    default=str,
                ),
            )
            for ip, client in (clients or {}).items()
        ]

        # Zapis w porcjach, aby jeden duży pipeline nie blokował Redisa.
        chunk_size = 1000
        for offset in range(0, len(serialized), chunk_size):
            chunk = serialized[offset:offset + chunk_size]
            if chunk:
                self.r.hset(key, mapping=dict(chunk))

        if stale_ips:
            for offset in range(0, len(stale_ips), chunk_size):
                self.r.hdel(
                    key,
                    *stale_ips[offset:offset + chunk_size],
                )

        self.r.set(self.key("cache", "sessions_ts"), time.time())

        if meta:
            self.r.set(
                self.key("cache", "sessions_meta"),
                json.dumps(meta, default=str),
            )

        # Kopia w pamięci powstaje od razu z zapisanych danych, więc pierwsze
        # zapytanie po odczycie nie czeka na parsowanie z Redisa.
        fresh = {ip: light_session(json.loads(value)) for ip, value in serialized}
        with self._memo_lock:
            self._memo = (self._bump(), fresh)

        return len(current_ips)

    def remove(self, ip):
        """Usuwa sesję o podanym IP."""
        removed = self.r.hdel(self.key("cache", "sessions"), str(ip))
        if removed:
            with self._memo_lock:
                version = self._bump()
                memo = self._memo
                if memo is not None and memo[0] == version - 1:
                    data = dict(memo[1])
                    data.pop(str(ip), None)
                    self._memo = (version, data)
        return removed

    def all(self) -> dict:
        """Zwraca wszystkie sesje jako mapę IP na słownik."""
        raw = self.r.hgetall(self.key("cache", "sessions")) or {}
        result = {}
        for ip, value in raw.items():
            try:
                result[ip] = _with_mac(json.loads(value))
            except (TypeError, json.JSONDecodeError):
                continue
        return result

    def get(self, ip):
        """Zwraca sesję o podanym IP albo None."""
        raw = self.r.hget(self.key("cache", "sessions"), str(ip))
        if raw is None:
            return None
        try:
            return _with_mac(json.loads(raw))
        except (TypeError, json.JSONDecodeError):
            return None

    def by_login(self, login):
        """Zwraca sesje podanego loginu."""
        login = str(login).lower()
        return [s for s in self.snapshot().values()
                if str(s.get("username", "")).lower() == login]

    def count(self) -> int:
        """Zwraca liczbę sesji w cache."""
        return int(self.r.hlen(self.key("cache", "sessions")))

    def updated_at(self):
        """Zwraca czas ostatniego zapisu (epoch) albo None."""
        value = self.r.get(self.key("cache", "sessions_ts"))
        return float(value) if value else None

    def age(self):
        """Zwraca wiek danych w sekundach albo None."""
        ts = self.updated_at()
        return None if ts is None else round(time.time() - ts, 1)

    def meta(self) -> dict:
        """Zwraca metadane ostatniego zapisu."""
        raw = self.r.get(self.key("cache", "sessions_meta"))
        try:
            return json.loads(raw) if raw else {}
        except (TypeError, json.JSONDecodeError):
            return {}

    def clear(self):
        """Czyści cache sesji."""
        self.r.delete(self.key("cache", "sessions"))
        self._bump()


class ActionLog(_Base):
    """Ostatnie akcje (COA/Disconnect) — lista + szczegóły po id."""

    def add(self, record: dict, limit: int = 500):
        """Dopisuje akcję na początek listy i przycina listę do limit pozycji."""
        record = dict(record)
        record.setdefault("ts", time.time())
        record.setdefault("id", f"act{int(record['ts'])}-{uuid4().hex[:6]}")
        self.r.lpush(self.key("actions"), json.dumps(record, default=str))
        self.r.ltrim(self.key("actions"), 0, limit - 1)
        return record

    def last(self, limit: int = 50):
        """Zwraca ostatnie akcje, od najnowszej."""
        items = self.r.lrange(self.key("actions"), 0, int(limit) - 1) or []
        out = []
        for item in items:
            try:
                out.append(json.loads(item))
            except (TypeError, json.JSONDecodeError):
                continue
        return out

    def get(self, action_id):
        """Zwraca akcję o podanym id spośród 500 ostatnich albo None."""
        for item in self.last(500):
            if str(item.get("id")) == str(action_id):
                return item
        return None

class HistoryStore(_Base):
    """Odczyt historii sesji z SQL.

    Zapis do tabeli session_history wykonuje application/history.py; bieżące sesje
    są w SessionCache.
    """

    def __init__(self, client, prefix="mpagr", config=None, db=None, **legacy):
        """Wczytuje ustawienia historii i zapamiętuje dostęp do bazy."""
        super().__init__(client, prefix)
        self.config = dict(config or {})
        self.backend = str(
            self.config.get("backend", "sql")
        ).strip().lower()
        self.enabled = bool(self.config.get("enabled", True))
        self.max_samples = int(
            self.config.get("max_samples")
            or legacy.get("max_samples", 5000)
        )
        self.db = db
        # Ta sama baza i tabela, do której zapisuje application/history.py.
        self.database = str(self.config.get("database") or "agry")
        table = str(self.config.get("table") or "session_history")
        self.table = table if table.replace("_", "").isalnum() else "session_history"

    def sample(self, clients, force=False) -> int:
        """Nie zapisuje niczego i zwraca 0; metoda zachowana dla zgodności interfejsu."""
        return 0

    def series(self, login, since=None, limit=None, bucket=0) -> list:
        """Zwraca serię czasową loginu z tabeli historii (history_db).

        Kolumna pppoe_ip jest zwracana jako ip, ip6_dp jako ip6dp, a ts jako znacznik
        czasu (float).
        """
        if not self.enabled or not login or self.db is None:
            return []

        limit = max(1, min(int(limit or self.max_samples), 50000))
        since_ts = float(since or 0)
        since_dt = datetime.fromtimestamp(since_ts).strftime(
            "%Y-%m-%d %H:%M:%S"
        ) if since_ts else "1970-01-01 00:00:00"

        bucket = int(bucket or 0)
        if bucket > 60:
            # Jeden wiersz na przedział czasu i zestaw wartości.
            sql = (
                "SELECT MIN(ts) AS ts, pppoe_ip, ip6, ip6_dp, band, state, router, "
                "MAX(uptime) AS uptime, MAX(rx_bytes) AS rx_bytes, "
                "MAX(tx_bytes) AS tx_bytes "
                "FROM " + self.table + " "
                "WHERE login = %s AND ts >= %s "
                "GROUP BY FLOOR(UNIX_TIMESTAMP(ts) / " + str(bucket) + "), "
                "pppoe_ip, ip6, ip6_dp, band, state, router "
                "ORDER BY ts ASC LIMIT %s"
            )
        else:
            sql = (
                "SELECT ts, pppoe_ip, ip6, ip6_dp, band, state, router, uptime, "
                "rx_bytes, tx_bytes "
                "FROM " + self.table + " "
                "WHERE login = %s AND ts >= %s "
                "ORDER BY ts ASC LIMIT %s"
            )

        try:
            rows = self.db.conn(self.database).query_dict(
                sql,
                (str(login).strip().lower(), since_dt, limit),
            ) or []
        except Exception as exc:
            logger = getattr(self.db, "logger", None)
            if logger is not None:
                logger.display(
                    "e3",
                    "history.series %s: %s" % (login, exc),
                    "HISTORY",
                )
            return []

        output = []
        for row in rows:
            ts = row.get("ts")
            if isinstance(ts, datetime):
                timestamp = ts.timestamp()
            else:
                try:
                    timestamp = datetime.fromisoformat(str(ts)).timestamp()
                except (TypeError, ValueError):
                    continue

            state = row.get("state")
            band = row.get("band")
            started = (
                None
                if state in (None, "") and band in (None, "")
                else (
                    str(state).lower() in ("active", "up", "established", "online")
                    and str(band or "") != "64/64"
                )
            )

            output.append({
                "ts": timestamp,
                "ip": row.get("pppoe_ip"),
                "ip6": row.get("ip6"),
                "ip6dp": row.get("ip6_dp"),
                "band": band,
                "state": state,
                "router": row.get("router"),
                "uptime": row.get("uptime"),
                "started": started,
                "rx_bytes": int(row.get("rx_bytes") or 0),
                "tx_bytes": int(row.get("tx_bytes") or 0),
            })

        return output