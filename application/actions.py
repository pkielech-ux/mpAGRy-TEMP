"""Wykonywanie akcji na sesjach: CoA, Disconnect i terminate.

  * accel (kind=accel): terminate przez Telnet, jedno logowanie na router,
  * huawei (kind=huawei): RADIUS CoA/DM (Acct-Session-Id z cache, a gdy go brak
    z radacct) lub cut przez SSH,
  * sesja oznaczona jako nieistniejąca (NAK 503/201) jest pomijana do upływu TTL,
  * tryb monitor i dry_run: akcje nie są wykonywane.
"""
from __future__ import annotations

import contextlib
import time

from .client import extract_session_id
from .compare import Action
from .logger import Logger

MONITOR = "monitor"
DEAD_TTL = 900
DONE_TTL = 3600                 # limit życia wpisu, gdy router przestanie odpowiadać
DEAD_CODES = (42, 45)          # Disconnect-NAK / CoA-NAK
DEAD_MARKERS = ("session context not found", "residual session context removed",
                "(503)", "(201)", "brak kontekstu")


class ActionExecutor:
    """Wykonuje akcje z porównania i pilnuje powtórzeń, limitów i cooldown."""
    def __init__(self, config, logger=None, radius=None, state=None,
                 action_log=None, routers=None, cache=None):
        """Przyjmuje zależności i wczytuje ustawienia akcji z konfiguracji."""
        self.config = config or {}
        self.logger = logger or Logger()
        self.radius = radius
        self.state = state
        self.action_log = action_log
        self.routers = routers
        self.cache = cache
        cfg = (config or {}).get("pppoe", {}) or {}
        self.cooldown = int(cfg.get("action_cooldown", 600))
        self.dry_run = bool((config or {}).get("dry_run", False))
        self.max_per_loop = int((cfg.get("queues", {}) or {}).get("max_per_loop", 100))
        self.default_method = str((cfg.get("disconnect") or {}).get("method")
                                  or "auto").lower()
        self.dead_ttl = int(cfg.get("dead_session_ttl", DEAD_TTL))
        # Przerwa między kolejnymi rozłączeniami w jednej serii.
        self.pause = max(0, int((cfg.get("disconnect") or {}).get("pause_ms", 100))) / 1000.0
        self.counters = {}
        self._dead = {}

    def reset_counters(self):
        """Zeruje liczniki cyklu i usuwa przeterminowane wpisy o nieistniejących sesjach."""
        self.counters = {}
        now = time.time()
        for key in [k for k, ts in self._dead.items()
                    if now - ts > self.dead_ttl]:
            self._dead.pop(key, None)

    def bump(self, name, amount=1):
        """Zwiększa licznik o podanej nazwie."""
        self.counters[name] = self.counters.get(name, 0) + amount

    def _router(self, name):
        """Zwraca obiekt routera o podanej nazwie albo None."""
        if self.routers is None or not name:
            return None
        getter = getattr(self.routers, "get", None)
        return getter(name) if callable(getter) else None

    def _session(self, action):
        """Zwraca sesję z cache po IP, a w razie braku po loginie."""
        if self.cache is None:
            return {}
        try:
            if getattr(action, "ip", None):
                found = self.cache.get(action.ip)
                if found:
                    return found
            if getattr(action, "username", None):
                by_login = self.cache.by_login(action.username)
                if by_login:
                    return by_login[0]
        except Exception:
            pass
        return {}

    @staticmethod
    def _session_id(session, action=None):
        """Zwraca identyfikator sesji z cache lub z akcji."""
        if isinstance(session, dict):
            for key in ("session_id", "acct_session_id", "acctsessionid"):
                value = session.get(key)
                if value:
                    return str(value).strip()
            raw = session.get("raw") or {}
            if isinstance(raw, dict) and raw.get("_session_id"):
                return str(raw["_session_id"]).strip()
        if action is not None and getattr(action, "session_id", None):
            return str(action.session_id).strip()
        return None

    def _dead_key(self, username, session_id=None):
        """Buduje klucz wpisu o nieistniejącej sesji."""
        return "dead:%s:%s" % (str(username or "").lower(), str(session_id or "-"))

    def _is_dead(self, username, session_id=None):
        """Sprawdza, czy sesja jest oznaczona jako nieistniejąca."""
        key = self._dead_key(username, session_id)
        ts = self._dead.get(key)
        if ts is None and self.state is not None:
            try:
                return bool(self.state.get(key))
            except Exception:
                return False
        if ts is not None and time.time() - ts > self.dead_ttl:
            self._dead.pop(key, None)
            return False
        return ts is not None

    def _mark_dead(self, username, session_id=None, code=None):
        """Oznacza sesję jako nieistniejącą na czas dead_ttl."""
        key = self._dead_key(username, session_id)
        self._dead[key] = time.time()
        self.bump("dead")
        if self.state is not None:
            try:
                self.state.set(key, int(code or 1), ttl=self.dead_ttl)
            except Exception:
                pass
        self.logger.display("e3", "%s: sesja oznaczona jako nieistniejąca (%s)"
                            % (username, code or "-"), "ACTION")

    def _cooldown_key(self, action):
        """Buduje klucz cooldown dla rodzaju akcji i IP."""
        return "cooldown:%s:%s" % (action.kind, action.ip)

    def _cooled(self, action):
        """Sprawdza, czy akcja jest w okresie cooldown."""
        if self.state is None or not self.cooldown:
            return False
        try:
            return bool(self.state.get(self._cooldown_key(action)))
        except Exception:
            return False

    def _mark_cooldown(self, action):
        """Rozpoczyna okres cooldown dla akcji."""
        if self.state is None or not self.cooldown:
            return
        try:
            self.state.set(self._cooldown_key(action), int(time.time()),
                           ttl=self.cooldown)
        except Exception:
            pass

    def _done(self, ip, username, router):
        """Zwraca wpis o wykonanej akcji, której dane z routera jeszcze nie uwzględniają."""
        if self.state is None or router is None:
            return None
        try:
            rec = self.state.get_json("done:%s" % ip)
        except Exception:
            return None
        if not rec or rec.get("user") != str(username or "").lower():
            return None
        if (getattr(router, "data_ts", None) or 0) > rec.get("ts", 0):
            return None
        return rec

    def _waiting(self, action, router):
        """Sprawdza, czy taka sama akcja czeka na potwierdzenie w nowym odczycie."""
        rec = self._done(action.ip, action.username, router)
        if not rec:
            return False
        return bool(rec.get("gone")) or (
            rec.get("kind") == action.kind
            and rec.get("down") == action.down and rec.get("up") == action.up)

    def _mark_done(self, action, gone):
        """Zapisuje wykonanie akcji; dla rozłączonej sesji usuwa ją też z cache."""
        if self.state is None:
            return
        try:
            self.state.set_json("done:%s" % action.ip, {
                "ts": time.time(), "user": str(action.username or "").lower(),
                "kind": action.kind, "down": action.down, "up": action.up,
                "gone": gone}, ttl=DONE_TTL)
            if gone and self.cache is not None:
                self.cache.remove(action.ip)
        except Exception as exc:
            self.logger.display("e3", "mark_done: %s" % exc, "ACTION")

    def drop_disconnected(self, clients):
        """Usuwa z odczytu sesje rozłączone po czasie pobrania danych."""
        out = {}
        for ip, client in clients.items():
            rec = self._done(ip, client.username, self._router(client.router))
            if not (rec and rec.get("gone")):
                out[ip] = client
        return out

    def _resolve_method(self, action, router, method):
        """Zwraca metodę wykonania: telnet, radius lub ssh."""
        if router is not None and getattr(router, "kind", "") == "accel":
            return "telnet"
        requested = str(method or self.default_method or "auto").lower()
        if action.kind == "coa":
            return "radius"
        if requested in ("auto", ""):
            return "radius"
        if requested in ("ssh", "router", "cut"):
            return "ssh"
        return "radius"

    def execute(self, action, force=False, method=None):
        """Wykonuje pojedynczą akcję i zwraca jej wynik."""
        started = time.time()
        result = self.execute_all([action], force=force, method=method)
        record = result[0] if result else action.to_dict()
        record.setdefault("duration_ms", int((time.time() - started) * 1000))
        return record

    def execute_all(self, actions, force=False, method=None, limit=None,
                    progress=None):
        """Wykonuje akcje pogrupowane po routerach; wyniki są w kolejności wejściowej.

        limit zastępuje max_per_loop (zlecenia ręczne), a progress(rekord) jest
        wywoływane po każdej wykonanej akcji.
        """
        actions = list(actions or [])
        if not actions:
            return []

        results = [None] * len(actions)
        seen, groups, order = {}, {}, []

        for index, action in enumerate(actions):
            session = self._session(action)
            action_router = getattr(action, "router", None)
            cached_router = (session.get("router") or session.get("router_name"))
            router_name = action_router
            router = self._router(router_name) if router_name else None
            if router is None and cached_router:
                router_name = cached_router
                router = self._router(router_name)
            if router is not None:
                action.router = router.name
                router_name = router.name

            router_key = str(router_name or "-").strip().lower()
            dedupe = (str(action.kind or "").lower(), router_key,
                      str(action.ip or "").strip().lower(),
                      str(action.username or "").strip().lower(),
                      action.down, action.up)
            if dedupe in seen:
                results[index] = {**action.to_dict(), "status": "skipped",
                                  "reason": "duplikat w tym samym cyklu",
                                  "method": self._resolve_method(action, router, method),
                                  "router": router_name, "duration_ms": 0}
                self.bump("duplicate")
                continue
            seen[dedupe] = index

            if router_key not in groups:
                groups[router_key] = {"router": router, "router_name": router_name,
                                      "items": []}
                order.append(router_key)
            groups[router_key]["items"].append((index, action))

        max_actions = self.max_per_loop if limit is None else int(limit)
        remaining = []
        for router_key in order:
            group = groups[router_key]
            items = group["items"]
            if len(remaining) + len(items) > max_actions:
                allowed = max(0, max_actions - len(remaining))
                for index, action in items[allowed:]:
                    results[index] = {**action.to_dict(), "status": "skipped",
                                      "reason": "przekroczony limit max_per_loop",
                                      "method": self._resolve_method(
                                          action, group["router"], method),
                                      "router": group["router_name"],
                                      "duration_ms": 0}
                    self.bump("trimmed")
                items = items[:allowed]
                if items:
                    self.logger.display("e1", "liczbę akcji ograniczono do limitu max_per_loop=%s"
                                        % max_actions, "ACTION")
            remaining.extend((index, action, group["router"], group["router_name"])
                             for index, action in items)

        executable, exec_order = {}, []
        for index, action, router, router_name in remaining:
            key = str(router_name or "-").strip().lower()
            if key not in executable:
                executable[key] = {"router": router, "router_name": router_name,
                                   "items": []}
                exec_order.append(key)
            executable[key]["items"].append((index, action))

        for key in exec_order:
            group = executable[key]
            group_items = group["items"]
            try:
                group_results = list(self._run_group(
                    group["router"], [a for _, a in group_items],
                    force=force, method=method, progress=progress) or [])
            except Exception as exc:
                self.logger.log("exception", "execute_all %s: %s"
                                % (group["router_name"] or "-", exc), "ACTION")
                group_results = [{**a.to_dict(), "status": "error",
                                  "method": self._resolve_method(a, group["router"], method),
                                  "router": group["router_name"],
                                  "error": "%s: %s" % (type(exc).__name__, exc)}
                                 for _, a in group_items]

            for position, (index, action) in enumerate(group_items):
                record = (dict(group_results[position])
                          if position < len(group_results)
                          and isinstance(group_results[position], dict)
                          else {**action.to_dict(), "status": "error",
                                "error": "brak wyniku dla akcji"})
                record.setdefault("kind", action.kind)
                record.setdefault("username", action.username)
                record.setdefault("login", action.username)
                record.setdefault("ip", action.ip)
                record.setdefault("router", group["router_name"])
                record.setdefault("method",
                                  self._resolve_method(action, group["router"], method))
                results[index] = record

        for index, record in enumerate(results):
            if record is None:
                results[index] = {**actions[index].to_dict(), "status": "error",
                                  "error": "brak wyniku wykonania akcji",
                                  "duration_ms": 0}
        return results

    def _run_group(self, router, actions, force=False, method=None, progress=None):
        """Wykonuje akcje dla jednego routera i zwraca ich rekordy."""
        if not actions:
            return []

        records = []
        resolved = self._resolve_method(actions[0], router, method)
        router_name = getattr(router, "name", None) or actions[0].router
        router_kind = str(getattr(router, "kind", "") or "").lower()
        monitor = (router is not None
                   and str(getattr(router, "mode", "") or "").lower() == MONITOR)

        if monitor or self.dry_run:
            for action in actions:
                record = action.to_dict()
                record.update({"router": router_name, "method": resolved,
                               "status": "reported" if monitor else "skipped",
                               "reason": ("monitor: raport bez wykonania" if monitor
                                          else "dry_run"),
                               "duration_ms": 0})
                if router_kind == "accel":
                    record["would"] = "terminate przez Telnet (%s)" % (
                        self._session(action).get("uplink_iface") or "-")
                elif action.kind == "coa":
                    record["would"] = "CoA przez RADIUS"
                elif resolved == "ssh":
                    record["would"] = "cut access-user przez SSH"
                else:
                    record["would"] = "Disconnect-Request przez RADIUS"

                if monitor:
                    self.bump("reported")
                    self.logger.display("2v", "MONITOR %s %s@%s: %s"
                                        % (router_name or "-", action.username,
                                           action.ip, record["would"]), "ACTION")
                else:
                    self.logger.display("e1", "DRY-RUN %s %s@%s: %s"
                                        % (action.kind, action.username, action.ip,
                                           record["would"]), "ACTION")
                    self._store(record)
                records.append(record)
            return records

        if router_kind == "accel":
            eligible, sessions = [], []
            for action in actions:
                session = self._session(action)
                sid = self._session_id(session, action)
                if self._is_dead(action.username, sid):
                    record = action.to_dict()
                    record.update({"router": router_name, "method": "telnet",
                                   "status": "skipped",
                                   "reason": "sesja oznaczona jako nieistniejąca",
                                   "duration_ms": 0})
                    self.bump("dead_skip")
                    records.append(record)
                    continue
                if not force and self._waiting(action, router):
                    record = action.to_dict()
                    record.update({"router": router_name, "method": "telnet",
                                   "status": "skipped", "pending": True,
                                   "reason": "wykonane, oczekuje na nowy odczyt",
                                   "duration_ms": 0})
                    self.bump("pending")
                    records.append(record)
                    continue
                if not force and self._cooled(action):
                    record = action.to_dict()
                    record.update({"router": router_name, "method": "telnet",
                                   "status": "skipped", "reason": "cooldown",
                                   "duration_ms": 0})
                    self.bump("cooldown")
                    records.append(record)
                    continue
                eligible.append(action)
                sessions.append({"username": action.username or session.get("username") or "",
                                 "iface": session.get("iface") or "",
                                 "uplink_iface": session.get("uplink_iface") or "",
                                 "pppoe_ip": action.ip})
            if not sessions:
                return records

            router.pause = self.pause
            size = max(1, int(getattr(router, "max_batch", 0) or len(sessions)))
            bulk = []
            for start_at in range(0, len(sessions), size):
                chunk = sessions[start_at:start_at + size]
                try:
                    done = list(router.terminate_batch(
                        chunk, reason=actions[0].reason) or [])
                except Exception as exc:
                    error = "%s: %s" % (type(exc).__name__, exc)
                    done = [{"username": s["username"], "login": s["username"],
                             "ip": s["pppoe_ip"], "router": router_name,
                             "method": "telnet", "status": "error", "error": error}
                            for s in chunk]
                missing = len(chunk) - len(done)
                done += [{"status": "error", "error": "brak wyniku terminate_batch"}
                         ] * max(0, missing)
                bulk.extend(done[:len(chunk)])

            for index, action in enumerate(eligible):
                result = (bulk[index] if index < len(bulk) and isinstance(bulk[index], dict)
                          else {"status": "error", "error": "brak wyniku terminate_batch"})
                record = action.to_dict()
                record.update(result)
                record.setdefault("username", action.username)
                record.setdefault("login", action.username)
                record.setdefault("ip", action.ip)
                record.setdefault("router", router_name)
                record["kind"] = "terminate"
                record["method"] = "telnet"
                record.setdefault("duration_ms", 0)
                if record.get("status") == "ok":
                    self._mark_cooldown(action)
                    self._mark_done(action, gone=True)
                    self.bump("ok")
                else:
                    self.bump("error")
                if record.get("status") != "reported":
                    self._store(record)
                records.append(record)
            if progress:
                for record in records:
                    progress(record)
            return records

        # SSH: jedna sesja i jedno wejście do widoku AAA dla całej serii.
        batch = (router.cut_batch()
                 if resolved == "ssh" and len(actions) > 1
                 and hasattr(router, "cut_batch") else None)
        with batch if batch is not None else contextlib.nullcontext() as cut:
            self._run_each(router, router_name, resolved, actions, force,
                           cut, records, progress)
        return records

    def _run_each(self, router, router_name, resolved, actions, force, cut,
                  records, progress):
        """Wysyła kolejno akcje RADIUS lub SSH z krótką przerwą między nimi."""
        sent = False

        def keep(record):
            """Dopisuje rekord i zgłasza postęp."""
            records.append(record)
            if progress:
                progress(record)

        for action in actions:
            started = time.time()
            record = action.to_dict()
            record.update({"router": router_name, "method": resolved})
            session = self._session(action)
            session_id = self._session_id(session, action)

            if not force and self._waiting(action, router):
                record.update({"status": "skipped", "pending": True,
                               "reason": "wykonane, oczekuje na nowy odczyt",
                               "duration_ms": 0})
                self.bump("pending")
                keep(record)
                continue

            if self._is_dead(action.username, session_id):
                record.update({"status": "skipped",
                               "reason": "sesja nieistniejąca: wcześniejsza odpowiedź NAK (503/201)",
                               "duration_ms": 0})
                self.bump("dead_skip")
                self.logger.display("1v", "%s %s@%s: pominięto, sesja nie istnieje"
                                    % (action.kind, action.username, action.ip), "ACTION")
                keep(record)
                continue

            if not force and self._cooled(action):
                record.update({"status": "skipped", "reason": "cooldown",
                               "duration_ms": int((time.time() - started) * 1000)})
                self.bump("cooldown")
                keep(record)
                continue

            if sent and self.pause:
                time.sleep(self.pause)
            sent = True

            try:
                if resolved == "ssh":
                    if router is None:
                        raise RuntimeError("brak routera do SSH cut")
                    out = (cut or router.cut_access_user)(action.username) or {}
                    record.update({"status": out.get("status", "error"),
                                   "cut": out.get("cut"),
                                   "output": out.get("output"),
                                   "error": out.get("error")})
                else:
                    if self.radius is None:
                        raise RuntimeError("brak klienta RADIUS")
                    if action.kind == "coa":
                        out = self.radius.coa(action.username, action.down, action.up,
                                              router=router_name or action.router,
                                              ip=action.ip, session_id=session_id)
                    else:
                        out = self.radius.disconnect(action.username,
                                                     router=router_name or action.router,
                                                     ip=action.ip, session_id=session_id)
                    if not isinstance(out, dict):
                        raise RuntimeError("RadiusControl zwrócił nieprawidłowy wynik")
                    record.update(out)
                    code = out.get("code")
                    text = str(out.get("error") or "").lower()
                    if out.get("status") != "ok" and (
                            code in DEAD_CODES
                            or any(marker in text for marker in DEAD_MARKERS)):
                        self._mark_dead(action.username, session_id, code)
                        self._mark_done(action, gone=True)
                        record["status"] = "skipped"
                        record["reason"] = ("sesja nieistniejąca: NAK %s"
                                            % (code or "503/201"))
            except Exception as exc:
                record.update({"status": "error",
                               "error": "%s: %s" % (type(exc).__name__, exc)})

            record.setdefault("username", action.username)
            record.setdefault("login", action.username)
            record.setdefault("ip", action.ip)
            record.setdefault("router", router_name)
            record.setdefault("kind", action.kind)
            record["method"] = resolved
            record["duration_ms"] = int((time.time() - started) * 1000)

            status = record.get("status")
            if status == "ok":
                self._mark_cooldown(action)
                self._mark_done(action, gone=action.kind != "coa")
                self.bump("ok")
            elif status == "skipped":
                self.bump("skipped")
            else:
                self.bump("error")

            level = "p2" if status == "ok" else ("e3" if status == "skipped" else "e2")
            self.logger.display(level, "%s %s@%s router=%s via %s: %s%s"
                                % (action.kind, action.username, action.ip,
                                   router_name or "-", resolved, status,
                                   " [%s]" % record["error"] if record.get("error") else ""),
                                "ACTION")
            self._store(record)
            keep(record)

    def _store(self, record):
        """Dopisuje rekord do ActionLog."""
        record["method"] = record.get("method") or self.default_method
        record["login"] = record.get("login") or record.get("username") or ""
        if self.action_log is not None:
            try:
                self.action_log.add(record)
            except Exception:
                pass