"""Składa aplikację MPAGR: konfigurację, Redis, cache, routery, bazę, RADIUS, zadania i API."""
from __future__ import annotations

import os
import threading
import time

from .actions import ActionExecutor
from .formats import full_mac, ipoe_login, mac_hex
from .api import create_app
from .client import ClientPPPoE
from .compare import Action, Comparator
from .config import ConfigLoader
from .db import DB
from .auth import AuthManager
from .diagnostics import Diagnostics
from .jobs import JobManager
from .logger import Logger
from .mem import Mem
from .paths import CACHE, ensure_dirs
from .pppoe import PPP
from .radius import RadiusControl
from .redis_server import RedisGuard
from .router import RouterPool
from .cache import ActionLog, HistoryStore, SessionCache, StateStore
import time

VERSION = "2.0.0"


class MPAGR:
    """Główny obiekt aplikacji."""
    def __init__(self, config_path=None):
        """Tworzy i łączy komponenty aplikacji."""
        ensure_dirs()
        self.loader = ConfigLoader(config_path)
        self.cfg = self.loader.getConfig()
        self.logger = Logger(self.cfg)
        self.auth = AuthManager(self.cfg, self.logger)

        self.logger.display("p0", f"MPAGR {VERSION} start (pid {os.getpid()})", "MAIN")

        self.redis_guard = RedisGuard(self.cfg, self.logger)
        self.r = self.redis_guard.client()
        prefix = self.cfg.get("redis", {}).get("prefix", "mpagr")
        self.state = StateStore(self.r, prefix)
        self.cache = SessionCache(self.r, prefix)
        self.action_log = ActionLog(self.r, prefix)
        self.logger.attach_redis(self.r, f"{prefix}:log")
        # Telemetria gNMI (dial-in przez gnmic) korzysta z jednego, wspólnego magazynu.
        from . import gnmi_dialin
        self.telemetry_store = gnmi_dialin.STORE
        self.gnmi = gnmi_dialin.GnmiDialinManager(
            self.cfg, self.logger, self.telemetry_store)

        Mem.bind(self.cfg, self.state)

        self.db = DB(self.cfg, self.logger)
        self.routers = RouterPool(
            self.cfg, self.logger, telemetry_store=self.telemetry_store)
        self.comparator = Comparator(self.cfg, self.logger)

        hist_cfg = ((self.cfg.get("pppoe") or {}).get("history") or {})

        store_cfg = self.cfg.get("history_db") or {}
        hist_cfg = {**hist_cfg, "database": store_cfg.get("database"),
                    "table": store_cfg.get("table")}

        self.history = HistoryStore(
            self.r,
            prefix=prefix,
            config=hist_cfg,
            db=self.db,
        )
        self.radius = RadiusControl(self.cfg, self.logger, self.db, state=self.state,
                                    nas_resolver=self._nas_for_router)

        self.executor = ActionExecutor(
            config=self.cfg,
            logger=self.logger,
            radius=self.radius,
            state=self.state,
            action_log=self.action_log,
            routers=self.routers,
            cache=self.cache,
        )

        self.routers.tracker = self.executor.drop_disconnected

        self.ppp = PPP(self.cfg, self.logger, self.routers, self.db, self.cache,
                       self.comparator, self.executor, self.state, history=self.history)

        self.jobs = JobManager(self.r, self.logger, prefix=prefix)
        self.jobs.register("coa", self._job_coa)
        self.jobs.register("disconnect", self._job_disconnect)
        self.jobs.register("poll", self._job_poll)
        self.jobs.register("refresh", self._job_refresh)


        self.diag = Diagnostics(self, self.logger)
        self.jobs.register("terminate", self._job_terminate)
        self.jobs.register("bulk_terminate", self._job_bulk_terminate)

        self._threads = {}
        self._lock_fh = None
        self._api_server = None

    def acquire_lock(self, name="mpagr") -> bool:
        """Zakłada blokadę pliku chroniącą przed drugim procesem."""
        import fcntl
        path = CACHE / f"{name}.lock"
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_fh = open(path, "w")
        try:
            fcntl.flock(self._lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.logger.display("err", f"inny proces MPAGR już działa ({path})", "MAIN")
            return False
        self._lock_fh.write(str(os.getpid()))
        self._lock_fh.flush()
        self.state.set(f"{name}:pid", os.getpid(), ttl=int(self.cfg.get("sleep_time", 90)) * 4)
        return True

    def release_lock(self):
        """Zwalnia blokadę pliku."""
        try:
            if self._lock_fh:
                self._lock_fh.close()
        except Exception:
            pass
        self._lock_fh = None

    def check_redis_server(self):
        """Czeka na dostępność Redisa."""
        return self.redis_guard.check()

    def resolve_client(self, payload: dict):
        """Wyszukuje w cache sesję po ip albo loginie."""
        ip = payload.get("ip")
        login = payload.get("login") or payload.get("username")
        if ip:
            return self.cache.get(ip)
        if login:
            found = self.cache.by_login(ipoe_login(login))
            digits = None if found else full_mac(login)
            if digits:
                # MAC zamiast loginu: tylko gdy wskazuje dokładnie jedną sesję.
                found = [s for s in self.cache.snapshot().values()
                         if mac_hex(s.get("mac")) == digits]
                if len(found) > 1:
                    raise ValueError("%d sesji z tym MAC, podaj login albo ip" % len(found))
            if len(found) > 1:
                self.logger.display("e1", f"{login}: {len(found)} sesji, użyto pierwszej", "JOBS")
            return found[0] if found else None
        return None

    def _nas_for_router(self, router_name):
        """Zwraca adres docelowy CoA/DM z config.json (inny niż adres SSH router.host)."""
        router = self.routers.get(router_name)
        if router is not None:
            nas = getattr(router, "radius_nas", None)
            if nas not in (None, ""):
                return str(nas).strip()
        return None

    def _job_coa(self, payload):
        """Wykonuje zadanie CoA."""
        client = self.resolve_client(payload)
        if client is None:
            raise ValueError("nie znaleziono sesji (cache) dla podanego ip/login")
        down = payload.get("down")
        up = payload.get("up")
        if down is None or up is None:
            try:
                band_down, band_up = (int(x) for x in str(client.get("band")).split("/")[:2])
            except (TypeError, ValueError):
                raise ValueError("brak prędkości w cache (np. sesja IPoE), podaj down i up")
            down = band_down if down is None else down
            up = band_up if up is None else up
        action = Action(
            "coa",
            client.get("username"),
            client.get("pppoe_ip"),
            client.get("router"),
            "api",
            down=int(down),
            up=int(up),
            session_id=client.get("session_id"),
        )
        return self.executor.execute(action, force=True)

    def _job_disconnect(self, payload):
        """Wykonuje zadanie rozłączenia sesji."""
        client = self.resolve_client(payload)
        if client is None:
            raise ValueError("nie znaleziono sesji (cache) dla podanego ip/login")
        action = Action(
            "disconnect",
            client.get("username"),
            client.get("pppoe_ip"),
            client.get("router"),
            payload.get("reason") or "api",
            session_id=client.get("session_id"),
        )
        return self.executor.execute(action, force=True)


    def _job_poll(self, payload):
        """Wykonuje jeden cykl odczytu sesji."""
        return self.ppp.poll_once()

    def _job_refresh(self, payload):
        """Odświeża cache sesji z routerów."""
        only = payload.get("routers")
        actual, failed = self.routers.collect(ClientPPPoE, self.ppp.ip6_network, only=only)
        self.cache.put_many(actual, meta={"failed_routers": failed, "refresh": True})
        return {"status": "ok", "sessions": len(actual), "failed_routers": failed}

    def _job_terminate(self, payload):
        """Wykonuje zadanie terminate przez Diagnostics."""
        return self.diag.terminate(
            payload.get("field", "login"),
            payload.get("match"),
            payload.get("router"),
            method=payload.get("method", "auto"),
            force=bool(payload.get("force")),
            dry_run=payload.get("dry_run"),
            reason=payload.get("reason") or "api",
        )

    def _job_bulk_terminate(self, payload):
        """Rozłącza kolejno loginy z jednego zadania zbiorczego."""
        logins = [
            str(value).strip()
            for value in (payload.get("logins") or [])
            if str(value).strip()
        ]
        if not logins:
            raise ValueError("brak loginów do rozłączenia")

        job_id = str(payload.get("_job_id") or "").strip()
        counts = {"done": 0, "failed": 0}

        def report(status, current=None):
            """Zapisuje bieżące liczniki zadania."""
            done = min(counts["done"], len(logins))
            failed = min(counts["failed"], done)
            self._bulk_progress(
                job_id, status=status, total=len(logins), done=done,
                ok=done - failed, failed=failed, current=current,
                current_index=done)

        def progress(login, record):
            """Liczy wynik jednej sesji."""
            counts["done"] += 1
            if str(record.get("status") or "") not in ("ok", "reported"):
                counts["failed"] += 1
            report("running", current=login)

        report("running", current=logins[0])
        try:
            rows = self.diag.terminate_many(
                logins,
                router=payload.get("router"),
                method=payload.get("method", "auto"),
                dry_run=payload.get("dry_run"),
                reason=payload.get("reason") or "bulk-web",
                progress=progress,
            )
        except Exception as exc:
            self.logger.log("exception", "bulk %s: %s" % (job_id, exc), "JOBS")
            rows = [{"login": login, "username": login, "ip": "", "status": "error",
                     "error": "%s: %s" % (type(exc).__name__, exc)}
                    for login in logins]

        failed_logins = {
            str(row.get("login") or row.get("username") or "").lower()
            for row in rows
            if str(row.get("status") or "") not in ("ok", "reported")
        }
        failed = len(failed_logins)
        ok_count = max(0, len(logins) - failed)
        status = "error" if ok_count == 0 else (
            "done_with_errors" if failed else "ok")

        self._bulk_progress(
            job_id,
            status="done" if not failed else status,
            total=len(logins),
            done=len(logins),
            ok=ok_count,
            failed=failed,
            current=None,
            current_index=len(logins),
        )

        return {
            "status": status,
            "count": len(logins),
            "ok": ok_count,
            "failed": failed,
            "method": payload.get("method", "auto"),
            "results": rows,
        }

    def _bulk_progress(self, job_id, status, total, done,
                       current=None, current_index=0,
                       results=None, ok=None, failed=None):
        """Zapisuje postęp zadania zbiorczego w osobnym hashu Redisa."""
        if not job_id:
            return

        if ok is None or failed is None:
            failed_count = 0
            for item in results or []:
                rows = ((item.get("result") or {}).get("results") or [])
                if rows:
                    failed_count += sum(
                        1 for row in rows
                        if str(row.get("status") or "") not in ("ok", "reported")
                    )
                elif str((item.get("result") or {}).get("status") or "") == "error":
                    failed_count += 1
            ok_count = max(0, int(done) - failed_count)
        else:
            ok_count = int(ok)
            failed_count = int(failed)

        record = {
            "id": str(job_id),
            "status": str(status),
            "bulk_total": int(total),
            "bulk_done": int(done),
            "bulk_ok": int(ok_count),
            "bulk_failed": int(failed_count),
            "bulk_remaining": max(0, int(total) - int(done)),
            "bulk_current": current or "",
            "bulk_current_index": int(current_index or 0),
            "updated": time.time(),
        }

        try:
            key = "mpagr:bulk:%s" % job_id
            self.r.hset(key, mapping=record)
            self.r.expire(key, 86400)
        except Exception as exc:
            self.logger.display(
                "e3", "bulk progress %s: %s" % (job_id, exc), "JOBS"
            )

    def diag_refresh(self, router=None):
        """Synchronicznie odświeża cache na potrzeby shella."""
        only = [router] if router else None
        actual, failed = self.routers.collect(
            ClientPPPoE, self.ppp.ip6_network, only=only, force=True
        )
        self.cache.put_many(
            actual,
            include_raw=self.ppp.cache_raw,
            meta={"refresh": True, "failed_routers": failed},
        )

        return {"title": "refresh", "count": len(actual), "kv": [
            {"title": "refresh", "items": [["sesje", len(actual)],
                                           ["routery bez odpowiedzi", failed or "-"]]}],
                "tables": []}
    def status(self):
        """Zwraca stan aplikacji i komponentów."""
        return {
            "version": VERSION,
            "pid": os.getpid(),
            "uptime": Mem.uptime(),
            "verbose": self.cfg.get("verbose"),
            "telemetry": {"store": self.telemetry_store.status(),
                        "gnmi": self.gnmi.status()},
            "sleep_time": self.cfg.get("sleep_time"),
            "redis": {"available": self.redis_guard.is_available(),
                      "queue_jobs": self.jobs.size()},
            "cache": {"sessions": self.cache.count(), "age": self.cache.age(),
                      "meta": self.cache.meta()},
            "routers": self.routers.status(),
            "db": self.db.health(),
            "radius": self.radius.health(),
            "pppoe": {"last_poll": self.ppp.last_poll, "last_error": self.ppp.last_error,
                      "last_summary": self.ppp.last_summary,
                      "sources": self.ppp.sources, "interval": self.ppp.watch_interval},
            "threads": {name: th.is_alive() for name, th in self._threads.items()},
            "blocked": Mem.blocked(),
        }

    def start_api(self):
        """Uruchamia API w osobnym wątku."""
        import uvicorn
        cfg = self.cfg.get("api", {}) or {}
        app = create_app(self)
        listens_on_network = str(cfg.get("host", "127.0.0.1")) not in ("127.0.0.1", "localhost", "::1")
        tls = (cfg.get("tls") or {})
        problems = list(self.auth.problems(listens_on_network))
        if listens_on_network and not tls.get("enabled"):
            problems.append("API nasłuchuje poza localhost bez TLS (api.tls.enabled=false)")
        if ((self.cfg.get("metrics") or {}).get("enabled", True)
                and (self.cfg.get("metrics") or {}).get("open", False)):
            problems.append("metrics.open=true: /metrics (loginy klientów) bez uwierzytelnienia")
        for problem in problems:
            self.logger.display("e1", problem, "AUTH")
        scheme = "https" if tls.get("enabled") else "http"
        config = uvicorn.Config(
            app, host=cfg.get("host", "127.0.0.1"), port=int(cfg.get("port", 8088)),
            log_level="warning",
            # Adres klienta z X-Forwarded-For tylko od wymienionych serwerów proxy (np. nginx).
            proxy_headers=True,
            forwarded_allow_ips=",".join(cfg.get("trusted_proxies") or ["127.0.0.1"]),
            ssl_certfile=tls.get("certfile") if tls.get("enabled") else None,
            ssl_keyfile=tls.get("keyfile") if tls.get("enabled") else None,
        )
        self._api_server = uvicorn.Server(config)
        thread = threading.Thread(target=self._api_server.run, name="API", daemon=True)
        thread.start()
        self._threads["API"] = thread
        self.logger.display("1v", f"API {scheme}://{cfg.get('host')}:{cfg.get('port')} "
                                  f"(web: /ui, docs: /docs)", "API")
        return thread

    def spawn(self, name, target):
        """Uruchamia i zapamiętuje wątek w tle."""
        thread = threading.Thread(target=target, name=name, daemon=True)
        thread.start()
        self._threads[name] = thread
        self.logger.display("1v", f"wątek {name} uruchomiony", "MAIN")
        return thread

    def run(self, with_api=None):
        """Uruchamia wątki i pętlę główną; zwraca kod wyjścia."""
        if not self.acquire_lock():
            return 1

        with_api = self.cfg.get("api", {}).get("enable", True) if with_api is None else with_api
        if with_api:
            self.start_api()

        self.spawn("PPPoE_WATCH", self.ppp.pppoe_watch)
        self.spawn("JOBS", self.jobs.worker)
        self.gnmi.start()
        # Jednorazowy odczyt w tle; wątek kończy się po wczytaniu opisów.
        threading.Thread(target=self.routers.load_interface_descriptions,
                         name="IFACE_DESCR", daemon=True).start()

        sleep_time = int(self.cfg.get("sleep_time", 90))
        self.logger.display("p1", f"start pętli głównej (sleep_time={sleep_time}s)", "MAIN")

        try:
            while True:
                self.check_redis_server()
                Mem.refresh()
                try:
                    self.db.keepalive()
                except Exception:
                    pass
                self.state.set(f"{self.cfg.get('redis', {}).get('prefix', 'mpagr')}:pid",
                               os.getpid(), ttl=sleep_time * 4)

                if Mem.blocked():
                    self.logger.display("e1", "system LOCKED (mem.blocked), czekam", "MAIN")
                elif not self._threads["PPPoE_WATCH"].is_alive():
                    self.logger.display("err", "wątek PPPoE_WATCH nie działa, ponowne uruchomienie", "MAIN")
                    self.ppp = self.ppp
                    self.spawn("PPPoE_WATCH", self.ppp.pppoe_watch)

                self.logger.display("p1", f"status: sessions={self.cache.count()} "
                                          f"age={self.cache.age()}s queue={self.jobs.size()} "
                                          f"last={self.ppp.last_summary}", "MAIN")
                self.logger.display("2v", f"mem={Mem.multi}", "MAIN")
                time.sleep(sleep_time)
        except KeyboardInterrupt:
            self.logger.display("p2", "stop (KeyboardInterrupt)", "MAIN")
        finally:
            self.shutdown()
        return 0

    def shutdown(self):
        """Zatrzymuje wątki i zamyka połączenia."""
        try:
            self.gnmi.stop()
        except Exception:
            pass
        self.ppp.stop()
        self.jobs.stop()
        self.routers.close()
        self.db.close()
        self.release_lock()
        self.logger.display("p2", "aplikacja zatrzymana", "MAIN")