"""Cykl PPPoE: kontrola spójności sesji na routerach agregacyjnych.

 cl_actual: sesje z routerów (gNMI, SSH, telnet do accel-ppp),
 cl_isas: oczekiwany stan z baz (sqlq_pppoe_*),
 diff: wynik comparatora (CoA, Disconnect lub pominięcie).
"""
from __future__ import annotations

import os
import socket
import subprocess
import threading
import time
from datetime import timedelta
from ipaddress import IPv4Address, IPv6Network
from time import strptime

from .client import ClientPPPoE
from .logger import Logger

SOURCE_METHODS = {
    "isas": "sqlq_pppoe_isas",
    "mms": "sqlq_pppoe_mms",
    "wwnet": "sqlq_pppoe_wwnet",
    "test": "sqlq_pppoe_test",
    "deny": "sqlq_pppoe_deny",
}


class PPP:
    """Cyklicznie porównuje sesje PPPoE z bazą i zleca akcje."""
    def __init__(
        self,
        config,
        logger=None,
        routers=None,
        db=None,
        cache=None,
        comparator=None,
        executor=None,
        state=None,
        history=None,
    ):
        """Przyjmuje zależności i wczytuje ustawienia z sekcji pppoe konfiguracji."""
        self.config = config or {}
        self.logger = logger or Logger()
        self.verbose = bool(self.config.get("verbose", False))
        self.routers = routers
        self.db = db
        self.cache = cache
        self.comparator = comparator
        self.executor = executor
        self.history = history
        self.state = state

        cfg = self.config.get("pppoe", {}) or {}
        self.source = cfg.get("source", "router")
        self.sources = list(cfg.get("sources", list(SOURCE_METHODS)))
        self.min_uptime = int(cfg.get("min_uptime", 300))
        self.accel = cfg.get("accel", {}) or {}

        interval = cfg.get("watch_interval") or max(
            10,
            int(self.config.get("sleep_time", 90)) / 4,
        )
        self.watch_interval = int(interval)
        self.last_poll = 0.0
        self.last_error = None
        self.last_summary = None
        self.cache_raw = bool(cfg.get("cache_raw", True))

        diag = cfg.get("diagnostics", {}) or {}
        self.offline_log = str(
            diag.get("offline_log", "debug")
        ).lower()

        self._stop = threading.Event()
        self._prev = {}

    def initialize(self):
        """Zapisuje w logu start wątku PPPoE."""
        self.logger.display(
            "1v",
            "inicjalizacja wątku PPPoE",
            "PPPoE",
        )

    @staticmethod
    def ip6_network(ip6net):
        """Normalizuje prefiks IPv6 funkcją norm_prefix."""
        from .client import norm_prefix
        return norm_prefix(ip6net)

    @staticmethod
    def date_string_to_seconds(data):
        """Przelicza czas w formacie "HH:MM:SS" lub "DD.HH:MM:SS" na sekundy."""
        parts = str(data).split(".")
        try:
            days, hours = parts[0], parts[1]
        except (IndexError, ValueError):
            days, hours = 0, parts[0]

        parsed = strptime(hours, "%H:%M:%S")
        return (
            int(timedelta(
                hours=parsed.tm_hour,
                minutes=parsed.tm_min,
                seconds=parsed.tm_sec,
            ).total_seconds())
            + int(days) * 86400
        )

    @staticmethod
    def is_open(ip, port, timeout=5):
        """Sprawdza, czy port TCP przyjmuje połączenia."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            opened = sock.connect_ex((ip, int(port))) == 0
            if opened:
                sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            opened = False
        finally:
            sock.close()
        return opened

    def read_sessions(self, force=False):
        """Zwraca sesje z routerów i listę routerów, z których odczyt się nie powiódł."""
        if self.routers is None:
            return {}, ["routers"]
        return self.routers.collect(
            ClientPPPoE,
            self.ip6_network,
            force=force,
        )

    def desired_sessions(self):
        """Zwraca oczekiwane sesje z baz i listę źródeł, które zawiodły.

        Przy tym samym IP w kilku źródłach obowiązuje źródło późniejsze na liście.
        """
        cache = self.db.prepare_cache()
        clients = {}
        failed = []
        counts = {}

        for source in self.sources:
            method_name = SOURCE_METHODS.get(source)
            if method_name is None:
                self.logger.display(
                    "e1",
                    "nieznane źródło: %s" % source,
                    "PPPoE DB",
                )
                continue

            try:
                rows = getattr(self.db, method_name)()
            except Exception as exc:
                self.logger.display(
                    "err",
                    "%s: %s" % (source, exc),
                    "PPPoE DB",
                )
                failed.append(source)
                continue

            if rows is None:
                failed.append(source)
                continue

            part = self.db.complement_pppoe(
                rows,
                source=source,
                cache=cache,
            ) or {}
            counts[source] = len(part)

            for ip, client in part.items():
                if (
                    ip in clients
                    and clients[ip].username != client.username
                ):
                    self.logger.display(
                        "e1",
                        "konflikt loginów dla %s: %s i %s (użyto wpisu ze źródła %s)"
                        % (
                            ip,
                            clients[ip].username,
                            client.username,
                            source,
                        ),
                        "PPPoE DB",
                    )
                clients[ip] = client

        self.logger.display(
            "2v",
            "źródła: %s" % counts,
            "PPPoE DB",
        )
        return clients, failed

    def poll_once(self, force=False):
        """Wykonuje jeden cykl: odczyt, porównanie, akcje, zapis do cache i historii."""
        started = time.time()
        if self.db is None or self.comparator is None:
            return {
                "status": "error",
                "error": "PPP nie jest skonfigurowany",
            }

        if self.executor is not None:
            resetter = getattr(
                self.executor,
                "reset_counters",
                None,
            )
            if callable(resetter):
                try:
                    resetter()
                except Exception as exc:
                    self.logger.display(
                        "e3",
                        "reset_counters: %s" % exc,
                        "PPPoE Watch",
                    )

        actual, failed_routers = self.read_sessions(force=force)
        if not actual and failed_routers:
            self.last_error = (
                "brak sesji; błąd odczytu z routerów: %s" % failed_routers
            )
            self.logger.display(
                "err",
                self.last_error,
                "PPPoE Watch",
            )
            return {
                "status": "error",
                "error": self.last_error,
            }

        desired, failed_sources = self.desired_sessions()

        try:
            self.db.enrich(actual, desired)
        except Exception as exc:
            self.logger.log(
                "exception",
                "enrich: %s" % exc,
                "PPPoE Watch",
            )

        # Najpierw normalizacja liczników, potem różnice w czasie.
        self._apply_realtime(actual)

        if self.cache is not None:
            self.cache.put_many(
                actual,
                include_raw=self.cache_raw,
                meta={
                    "routers": {
                        router["name"]: router["alive"]
                        for router in (
                            self.routers.status()
                            if self.routers else []
                        )
                    },
                    "failed_routers": failed_routers,
                    "failed_sources": failed_sources,
                    "actual": len(actual),
                    "expected": len(desired),
                    "duration_ms": int(
                        (time.time() - started) * 1000
                    ),
                },
            )

        if self.history is not None:
            try:
                self.history.sample(actual)
            except Exception as exc:
                self.logger.log(
                    "exception",
                    "history: %s" % exc,
                    "PPPoE Watch",
                )

        try:
            from .history import record as history_record
            history_record(actual, self.config, self.logger)
        except Exception as exc:
            self.logger.log(
                "exception",
                "history_db: %s" % exc,
                "PPPoE Watch",
            )

        allow_missing = not failed_routers and not failed_sources
        if not allow_missing:
            self.logger.display(
                "e1",
                "niepełne dane (routers=%s, db=%s): sesje bez odpowiednika w bazie nie będą rozłączane"
                % (failed_routers, failed_sources),
                "PPPoE Watch",
            )

        diff = self.comparator.compare(
            actual,
            desired,
            allow_missing=allow_missing,
            sources_ok=not failed_sources,
        )

        if diff.blocked_reason:
            self.logger.display(
                "e1", "akcje wstrzymane: %s" % diff.blocked_reason, "PPPoE Watch")

        results = []
        if self.executor is not None and diff.actions:
            try:
                results = self.executor.execute_all(diff.actions) or []
            except Exception as exc:
                self.logger.log(
                    "exception",
                    "execute_all: %s" % exc,
                    "PPPoE Watch",
                )
                results = [
                    {
                        "status": "error",
                        "error": "%s: %s" % (
                            type(exc).__name__,
                            exc,
                        ),
                    }
                    for _action in diff.actions
                ]

        if self.state is not None:
            self.state.set_json(
                "last_diff",
                diff.to_dict(),
                ttl=86400,
            )
            self.state.set("last_poll", time.time())

        self.last_poll = time.time()
        self.last_error = None
        self.last_summary = diff.summary()

        self.logger.display(
            "p2",
            "actual=%s expected=%s | %s"
            % (
                len(actual),
                len(desired),
                diff.summary(),
            ),
            "PPPoE Watch",
        )

        for index, action in enumerate(diff.actions):
            result = (
                results[index]
                if index < len(results)
                and isinstance(results[index], dict)
                else {
                    "status": "error",
                    "error": "brak wyniku akcji",
                }
            )
            status = result.get("status", "error")

            if status == "reported" or result.get("pending"):
                continue

            level = (
                "p2"
                if status == "ok"
                else ("e3" if status == "skipped" else "e2")
            )
            self.logger.display(
                level,
                "AKCJA %s@%s ip=%s router=%s, status: %s, powód: %s"
                % (
                    action.kind,
                    action.username,
                    action.ip,
                    action.router or "-",
                    status,
                    action.reason or "-",
                ),
                "PPPoE Watch",
            )

            if result.get("error") and status != "skipped":
                self.logger.display(
                    "e2",
                    " błąd: %s" % result["error"],
                    "PPPoE Watch",
                )

        if self.verbose and diff.ignored:
            counts = {}
            for item in diff.ignored:
                key = item.get("reason") or "brak reguły"
                counts[key] = counts.get(key, 0) + 1

            self.logger.display(
                "2v",
                "bez akcji (%s sesji): %s"
                % (
                    len(diff.ignored),
                    ", ".join(
                        "%s=%s" % (key, value)
                        for key, value in sorted(counts.items())
                    ),
                ),
                "PPPoE Watch",
            )

        if self.verbose and diff.missing:
            self.logger.display(
                "2v",
                "klienci z bazy bez aktywnej sesji: %s" % len(diff.missing),
                "PPPoE Watch",
            )

        if diff.reported_orphans:
            self.logger.display(
                "2v" if self.verbose else "e3",
                "sesje bez odpowiednika w bazie (tylko raport): %s"
                % len(diff.reported_orphans),
                "PPPoE Watch",
            )

        counters = {}
        if self.executor is not None:
            counters = dict(
                getattr(self.executor, "counters", {}) or {}
            )

        return {
            "status": "ok",
            "summary": diff.summary(),
            "actions": results,
            "actual": len(actual),
            "expected": len(desired),
            "failed_routers": failed_routers,
            "failed_sources": failed_sources,
            "offline": len(diff.missing),
            "orphaned": len(diff.orphaned),
            "orphan_policy": diff.orphan_policy,
            "ignored": len(diff.ignored),
            "counters": counters,
            "duration_ms": int(
                (time.time() - started) * 1000
            ),
        }

    def _apply_realtime(self, clients):
        """Wylicza prędkości z różnicy liczników względem poprzedniego odczytu."""
        now = time.time()

        for ip, client in clients.items():
            sample_time = float(
                getattr(client, "collected_at", None) or now
            )

            prev = self._prev.get(ip)
            if prev:
                client.apply_deltas(
                    prev[1:],
                    sample_time - prev[0],
                )

            self._prev[ip] = (
                sample_time,
                client.rx_bytes,
                client.tx_bytes,
            )

        for ip in [key for key in self._prev if key not in clients]:
            self._prev.pop(ip, None)


    def pppoe_watch(self):
        """Uruchamia pętlę cykli do czasu wywołania stop()."""
        self.initialize()
        self.logger.display(
            "1v",
            "uruchomiono PPPoE Watch",
            "PPPoE Watch",
        )
        self.logger.display(
            "iv",
            "interwał cyklu: %s s" % self.watch_interval,
            "PPPoE Watch",
        )
        time.sleep(min(self.watch_interval, 5))

        while not self._stop.is_set():
            from .mem import Mem

            load = os.getloadavg()
            if Mem.blocked():
                self.logger.display(
                    "e1",
                    "system zablokowany (mem.blocked), cykl pominięty",
                    "PPPoE Watch",
                )
            elif load[1] > 12.0:
                self.logger.display(
                    "iv",
                    "zbyt wysokie obciążenie (%s), cykl pominięty" % load[1],
                    "PPPoE Watch",
                )
            else:
                try:
                    self.poll_once()
                except Exception as exc:
                    self.last_error = str(exc)
                    self.logger.log(
                        "exception",
                        "poll_once: %s" % exc,
                        "PPPoE Watch",
                    )

            self._stop.wait(self.watch_interval)

    def stop(self):
        """Zatrzymuje pętlę pppoe_watch()."""
        self._stop.set()