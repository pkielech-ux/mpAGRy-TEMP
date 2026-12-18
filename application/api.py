"""API HTTP i konsola web MPAGR: klucze API, sesje cookie, TACACS, logi i rozłączanie zbiorcze."""
from __future__ import annotations

import io
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Optional
import json

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from urllib.parse import urlsplit

from .blocks import BlockError, DenyList
from .logins import LoginReports
from .auth import AuthManager
from .mem import Mem
from .paths import resolve
from .web import create_web_router
from .viewer import create_viewer_router
from .metrics import metrics_enabled, metrics_open, render_metrics

from redis.exceptions import RedisError
from .grafana_proxy import create_grafana_router



# Modele
class LoginRequest(BaseModel):
    """Dane logowania do konsoli web."""
    user: str
    password: str


class CoaRequest(BaseModel):
    """Parametry zmiany prędkości (CoA)."""
    login: Optional[str] = Field(None, max_length=128)
    ip: Optional[str] = Field(None, max_length=64)
    down: Optional[int] = Field(None, ge=1, le=100_000_000)
    up: Optional[int] = Field(None, ge=1, le=100_000_000)
    wait: bool = False


class BlockRequest(BaseModel):
    """Nowa blokada PPPoE; bez adresu IP wybierany jest pierwszy wolny."""
    login: str
    host: str
    ip: Optional[str] = None
    disconnect: bool = True


class DisconnectRequest(BaseModel):
    """Parametry rozłączenia klienta."""
    login: Optional[str] = None
    ip: Optional[str] = None
    reason: Optional[str] = "api"
    wait: bool = False


class RefreshRequest(BaseModel):
    """Lista routerów do odświeżenia."""
    routers: Optional[list[str]] = None
    wait: bool = False


class TerminateRequest(BaseModel):
    """Parametry rozłączenia sesji pasujących do kryterium."""
    field: str = Field("login", max_length=32)
    match: str = Field(..., max_length=200)
    router: Optional[str] = None
    method: str = "auto"
    force: bool = False
    dry_run: Optional[bool] = None
    queue: bool = False


class BulkTerminateRequest(BaseModel):
    """Lista loginów do rozłączenia zbiorczego."""
    logins: list[str] = Field(default_factory=list)
    method: str = "auto"
    router: Optional[str] = None
    dry_run: Optional[bool] = None

def _log_files(limit_files=10):
    """Zwraca pliki logów od najnowszego."""
    cfg_dir = resolve("log")
    files = []
    try:
        for path in sorted(Path(cfg_dir).glob("mpagr.log*"), key=lambda p: p.stat().st_mtime,
                           reverse=True)[:limit_files]:
            files.append(path)
    except OSError:
        pass
    return files


def _parse_time(value):
    """Zamienia datę tekstową lub liczbę na znacznik czasu; None, gdy się nie da."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    try:
        return float(text)
    except ValueError:
        return None


def _read_logs(start=None, end=None, limit=200000, pattern=None):
    """Czyta linie logów z zadanego zakresu czasu, opcjonalnie filtrowane tekstem."""
    lines = []
    start = _parse_time(start)
    end = _parse_time(end)
    for path in _log_files():
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if start or end:
                        try:
                            stamp = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S").timestamp()
                        except ValueError:
                            stamp = None
                        if stamp is not None:
                            if start and stamp < start:
                                continue
                            if end and stamp > end:
                                continue
                    if pattern and pattern.lower() not in line.lower():
                        continue
                    lines.append(line.rstrip("\n"))
                    if len(lines) >= limit:
                        return lines
        except OSError:
            continue
    return lines


# Aplikacja
def create_app(app_ctx) -> FastAPI:
    """Buduje aplikację FastAPI z API i konsolą web."""
    # Swagger i schemat są dodane niżej, za logowaniem.
    api = FastAPI(title="MPAGR API", version=app_ctx.status()["version"],
                  description="Sesje PPPoE, diagnostyka i konsola web (MULTIPLAY)",
                  docs_url=None, redoc_url=None, openapi_url=None)
    logger = app_ctx.logger
    cache = app_ctx.cache
    diag = app_ctx.diag
    logins = LoginReports(app_ctx.cfg, logger, routers=getattr(app_ctx, "routers", None),
                          cache=getattr(app_ctx, "cache", None))
    deny = DenyList(app_ctx.cfg, logger, cache=getattr(app_ctx, "cache", None), diag=diag)
    auth = getattr(app_ctx, "auth", None) or AuthManager(app_ctx.cfg, logger)
    app_ctx.auth = auth
    cfg = app_ctx.cfg or {}
    api_cfg = cfg.get("api", {}) or {}

    # Kompresja gzip; duże listy sesji zmniejszają się z około 28 MB do 2 MB.
    try:
        from starlette.middleware.gzip import GZipMiddleware
        api.add_middleware(GZipMiddleware, minimum_size=2048)
    except Exception as _exc:
        logger.display("e3", "nie włączono kompresji gzip: %s" % _exc, "API")
    

    @api.middleware("http")
    async def security_headers(request: Request, call_next):
        """Nagłówki ograniczające osadzanie strony i zgadywanie typu treści; JSON bez cache."""
        response = await call_next(request)
        for name, value in (("X-Content-Type-Options", "nosniff"),
                            ("Referrer-Policy", "same-origin"),
                            ("X-Frame-Options", "SAMEORIGIN")):
            if name not in response.headers:
                response.headers[name] = value
        if (response.headers.get("content-type", "").startswith("application/json")
                and "cache-control" not in response.headers):
            response.headers["Cache-Control"] = "no-store"
        return response

    def client_ip(request: Request) -> str:
        """Adres klienta (za zaufanym proxy: z X-Forwarded-For)."""
        return request.client.host if request.client else "-"

    def same_origin(request: Request):
        """Żądania zmieniające dane z ciasteczkiem muszą pochodzić z tej samej strony."""
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return
        origin = request.headers.get("origin")
        if request.headers.get("sec-fetch-site") == "same-origin" or origin is None:
            return
        if urlsplit(origin).netloc.lower() != (request.headers.get("host") or "").lower():
            raise HTTPException(status_code=403, detail="żądanie z innej strony (Origin)")

    # Uwierzytelnianie
    def principal_of(request: Request, x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
                     authorization: Optional[str] = Header(None)) -> Optional:
        """Ustala tożsamość z klucza API lub ciasteczka sesji; None, gdy uwierzytelnianie jest wyłączone."""
        key = x_api_key
        if not key and authorization and authorization.lower().startswith("bearer "):
            key = authorization[7:].strip()
        if key:
            remote = client_ip(request)
            if auth.key_throttle.blocked("", remote):
                raise HTTPException(status_code=429, detail="za dużo błędnych kluczy API, spróbuj za kilka minut")
            found = auth.identify_api_key(key)
            if found is None:
                auth.key_throttle.add("", remote)
                raise HTTPException(status_code=401, detail="nieprawidłowy klucz API")
            return found
        token = request.cookies.get(auth.sessions.cookie)
        if token:
            found = auth.sessions.verify(token)
            if found is not None:
                same_origin(request)
                return found
        if not auth.enabled:
            return None
        raise HTTPException(status_code=401, detail="wymagane logowanie lub klucz API")

    def require(scope):
        """Buduje zależność sprawdzającą uprawnienie."""
        def dependency(principal=Depends(principal_of)):
            """Odrzuca żądanie bez wymaganego uprawnienia."""
            if principal is not None and not principal.allows(scope):
                raise HTTPException(status_code=403,
                                    detail="brak uprawnień (%s) dla %s" % (scope, principal.label()))
            return principal
        return dependency

    read = Depends(require("read"))
    write = Depends(require("terminate"))
    logs_access = Depends(require("logs"))

    def page_read(request: Request):
        """Strony dla przeglądarki: bez logowania przekierowanie do konsoli."""
        try:
            principal = principal_of(request, request.headers.get("x-api-key"),
                                     request.headers.get("authorization"))
        except HTTPException as exc:
            if exc.status_code == 401:
                raise HTTPException(status_code=307, headers={"Location": "/ui"})
            raise
        if principal is not None and not principal.allows("read"):
            raise HTTPException(status_code=403, detail="brak uprawnień (read)")
        return principal

    def audit(principal, command, args="", status="ok"):
        """Zapisuje w dzienniku, kto zlecił zmianę."""
        if principal is not None:
            auth.account_command(principal, command, args, status=status)

    @api.get("/openapi.json", include_in_schema=False, dependencies=[Depends(page_read)])
    def openapi_schema():
        """Schemat API, tylko dla zalogowanych."""
        return api.openapi()

    @api.get("/docs", include_in_schema=False, dependencies=[Depends(page_read)])
    def swagger_page():
        """Interaktywny opis API, tylko dla zalogowanych."""
        from fastapi.openapi.docs import get_swagger_ui_html
        return get_swagger_ui_html(openapi_url="/openapi.json", title="MPAGR API")

    def may_refresh(principal):
        """Odświeżanie cache: lokalny administrator albo klucz API."""
        return (principal is None or principal.method in ("api-key", "disabled")
                or principal.is_local_admin())

    def require_refresh(principal=Depends(principal_of)):
        """Odrzuca ręczne odświeżanie od kont innych niż lokalny administrator."""
        if not may_refresh(principal):
            raise HTTPException(
                status_code=403,
                detail="odświeżanie cache jest dostępne tylko dla lokalnego konta admin")

    refresh_only = Depends(require_refresh)

    # Logowanie web
    @api.post("/ui/login")
    def ui_login(body: LoginRequest, request: Request, response: Response):
        """Loguje użytkownika i ustawia ciasteczko sesji."""
        remote = request.client.host if request.client else ""
        name = body.user.strip().lower()[:254]
        if auth.login_throttle.blocked(name, remote):
            logger.display("e1", "logowanie web wstrzymane po wielu błędach: %s z %s" % (name, remote), "AUTH")
            raise HTTPException(status_code=429,
                                detail="za dużo nieudanych prób, spróbuj za kilka minut")
        principal = auth.authenticate(body.user, body.password, rem_addr=remote, port="web")
        if principal is None:
            auth.login_throttle.add(name, remote)
            raise HTTPException(status_code=401, detail="nieprawidłowy login lub hasło")
        auth.login_throttle.clear(name)
        token = auth.sessions.create(principal)
        response.set_cookie(auth.sessions.cookie, token, httponly=True, samesite="strict",
                            secure=auth.cookie_secure(request), max_age=auth.sessions.ttl,
                            path="/")
        auth.account_login(principal, "start", rem_addr=remote)
        logger.display("p1", "logowanie web: %s (%s) z %s" % (principal.label(),
                                                         principal.method, remote), "AUTH")
        return {"status": "ok", "principal": principal.to_dict()}

    @api.post("/ui/logout")
    def ui_logout(response: Response, principal=Depends(principal_of)):
        """Wylogowuje użytkownika."""
        response.delete_cookie(auth.sessions.cookie, path="/")
        if principal is not None:
            auth.account_login(principal, "stop")
        return {"status": "ok"}

    @api.get("/me", dependencies=[read])
    def me(principal=Depends(principal_of)):
        """Zwraca dane zalogowanego użytkownika i stan uwierzytelniania."""
        def can(scope):
            return principal is None or principal.allows(scope)
        return {"principal": principal.to_dict() if principal else None,
                "auth": auth.health(full=can("admin")),
                "can_refresh": may_refresh(principal),
                "can_terminate": can("terminate"), "can_coa": can("coa"),
                "can_logs": can("logs"), "can_admin": can("admin"),
                "ui": diag.ui_settings()}

    @api.get("/ui/status", dependencies=[read])
    def ui_status():
        """Zwraca skrócony stan dla paska konsoli web (bez zapytań do baz danych)."""
        try:
            jobs = app_ctx.jobs.size()
        except Exception:
            jobs = 0
        return {"sessions": cache.count(), "cache_age": cache.age(), "jobs": jobs,
                "blocked": Mem.blocked(),
                "ppp": getattr(app_ctx.ppp, "last_summary", None)}

    # Stan
    @api.get("/health")
    def health(principal=Depends(require("read"))):
        """Zwraca stan usługi."""
        data = app_ctx.status()
        data["auth"] = auth.health(full=principal is None or principal.allows("admin"))
        return data

    @api.get("/auth/access", dependencies=[Depends(require("admin"))])
    def auth_access():
        """Zwraca role, zakresy, klucze API (bez sekretów) i mapę grup."""
        return auth.access_overview()

    @api.get("/routers", dependencies=[read])
    def routers():
        """Zwraca stan routerów."""
        return app_ctx.routers.status()

    @api.get("/config/routers", dependencies=[read])
    def config_routers():
        """Zwraca routery z konfiguracji i z pamięci sesji wraz z liczbą sesji."""
        counts = {}
        for item in cache.snapshot().values():
            if item.get("router"):
                counts[item["router"]] = counts.get(item["router"], 0) + 1
        routers = [{**r, "sessions": counts.pop(r["name"], 0)} for r in diag.routers()]
        # Router usunięty z konfiguracji może jeszcze mieć sesje w pamięci.
        routers += [{"name": name, "host": "", "sessions": count}
                    for name, count in sorted(counts.items())]
        return {"routers": routers}

    @api.get("/diag/interfaces", dependencies=[read])
    def diag_interfaces(router: Optional[str] = None):
        """Zwraca interfejsy z opisami i liczbą sesji, opcjonalnie dla jednego routera."""
        return {"interfaces": diag.interfaces(router)}

    # Sesje
    @api.get("/sessions", dependencies=[read])
    def sessions(router: Optional[str] = None, login: Optional[str] = None,
                 ip: Optional[str] = None, include_raw: bool = False,
                 limit: int = Query(100, ge=1, le=5000),
                 access_type: Optional[str] = Query(None, alias="type")):
        """Zwraca sesje z pamięci podręcznej, opcjonalnie dla adresu IP, loginu lub routera."""
        if ip:
            session = cache.get(ip)
            if session and not include_raw:
                session = {**session, "raw": {}}
            return {"count": 1 if session else 0, "sessions": [session] if session else []}
        if login:
            found = [{**s, "raw": {}} for s in cache.by_login(login)
                     if (not router or str(s.get("router")) == router)
                     and (access_type not in ("pppoe", "ipoe")
                          or ("ipoe" if s.get("access_type") == "ipoe" else "pppoe") == access_type)]
            return {"count": len(found), "sessions": found[:limit]}
        items = list((cache.all() if include_raw else cache.snapshot()).values())
        if router:
            items = [s for s in items if str(s.get("router")) == router]
        if access_type in ("pppoe", "ipoe"):
            items = [s for s in items
                     if ("ipoe" if s.get("access_type") == "ipoe" else "pppoe") == access_type]
        items.sort(key=lambda s: s.get("pppoe_ip") or "")
        if not include_raw:
            items = [{**s, "raw": {}} for s in items]
        return {"count": len(items), "age": cache.age(), "meta": cache.meta(),
                "sessions": items[:limit]}

    @api.get("/sessions/{ip}", dependencies=[read])
    def session(ip: str, include_raw: bool = True):
        """Zwraca sesję o podanym adresie IP."""
        result = cache.get(ip)
        if result is None:
            raise HTTPException(status_code=404, detail="brak sesji w cache")
        if not include_raw:
            result = {**result, "raw": {}}
        return result

    @api.get("/diff", dependencies=[read])
    def last_diff():
        """Zwraca wynik ostatniego porównania sesji."""
        data = app_ctx.state.get_json("last_diff")
        if data is None:
            raise HTTPException(status_code=404, detail="brak wyniku porównania")
        return data

    @api.get("/actions", dependencies=[read])
    def actions(limit: int = Query(50, ge=1, le=500)):
        """Zwraca ostatnie akcje."""
        found = app_ctx.action_log.last(limit)
        return {"count": len(found), "actions": found}

    @api.get("/actions/{action_id}", dependencies=[read])
    def action_detail(action_id: str):
        """Zwraca szczegóły akcji."""
        return diag.action(action_id)

    @api.get("/diag/action/{action_id}", dependencies=[read])
    def diag_action(action_id: str):
        """Zwraca szczegóły akcji."""
        return diag.action(action_id)

    # Diagnostyka
    @api.get("/diag/stats", dependencies=[read])
    def diag_stats():
        """Zwraca statystyki sesji."""
        return diag.stats()

    @api.get("/diag/sessions", dependencies=[read])
    def diag_sessions(
        field: str = "login",
        match: str = "",
        router: Optional[str] = None,
        limit: int = Query(500, ge=1, le=5000),
        sort: str = "uptime",
        direction: str = "desc",
        include_raw: bool = True,
        page: int = Query(1, ge=1),
        access_type: str = Query("all", alias="type"),
    ):
        """Wyszukuje sesje według pola i frazy."""
        if 0 < len(match.strip()) < 2:
            raise HTTPException(
                status_code=422,
                detail="fraza za krótka (minimum 2 znaki; puste pole oznacza wszystkie)",
            )
        try:
            return diag.show(
                field,
                match,
                router,
                limit=limit,
                sort=sort,
                direction=direction,
                include_raw=include_raw,
                page=page,
                access_type=access_type,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))

    @api.get("/diag/client/{ident}", dependencies=[read])
    def diag_client(ident: str, days: Optional[int] = Query(None, ge=1, le=365), include_raw: bool = False,
                    history: Optional[int] = Query(None, ge=1, le=500)):
        """Zwraca diagnostykę klienta."""
        return diag.client(ident, days=days, include_raw=include_raw, history=history)

    @api.get("/diag/history/{ident}", dependencies=[read])
    def diag_history(ident: str, limit: int = Query(25, ge=1, le=500)):
        """Zwraca historię klienta."""
        return diag.history(ident, limit=limit)

    @api.get("/diag/timeline/{ident}", dependencies=[read])
    def diag_timeline(ident: str, days: Optional[int] = Query(None, ge=1, le=365)):
        """Zwraca oś czasu klienta."""
        return diag.timeline(ident, days=days)

    @api.get("/diag/history_mysql/{ident}", dependencies=[read])
    def diag_history_mysql(ident: str, hours: int = Query(24, ge=1, le=720),
                           limit: int = Query(5000, ge=1, le=20000)):
        """Zwraca pomiary klienta z bazy historii."""
        from . import history as hist
        store = hist.attach(app_ctx.cfg, app_ctx.logger)
        if store is None:
            raise HTTPException(status_code=503, detail="baza historii (history_db) jest nieaktywna")
        since = time.time() - hours * 3600
        rows = store.series(ident, since_ts=since, limit=limit)
        return {"ident": ident, "hours": hours, "count": len(rows),
                "health": store.health(), "rows": rows}

    # Rozłączanie
    @api.post("/diag/terminate", dependencies=[write])
    def diag_terminate(body: TerminateRequest, principal=Depends(principal_of)):
        """Rozłącza sesje pasujące do kryterium, od razu albo przez kolejkę."""
        if body.field == "router" and not bool(
                (app_ctx.cfg.get("safety") or {}).get("allow_router_cut", False)
        ):
            raise HTTPException(
                status_code=403,
                detail="masowe rozłączenie całego routera jest wyłączone",
            )

        match = body.match.strip()
        if len(match) < 3:
            raise HTTPException(status_code=422, detail="kryterium musi mieć co najmniej 3 znaki")
        broad = body.field.strip().lower() in ("", "all", "*", "any")
        if body.force and broad and principal is not None and not principal.allows("admin"):
            raise HTTPException(status_code=403,
                                detail="rozłączanie po wszystkich polach z force wymaga roli admin")
        args = "%s=%s %s%s" % (body.field, match, body.method, " force" if body.force else "")
        payload = {"field": body.field, "match": match, "router": body.router,
                   "method": body.method, "force": body.force,
                   "dry_run": body.dry_run, "reason": "api"}
        if body.queue:
            job = app_ctx.jobs.submit("terminate", payload)
            audit(principal, "terminate", args + " (kolejka)", "queued")
            return _job_response(job)
        try:
            result = diag.terminate(body.field, match, body.router, method=body.method,
                                    force=body.force, dry_run=body.dry_run, reason="api")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        audit(principal, "terminate", "%s (%s sesji)" % (args, result.get("count", "?")),
              result.get("status", "?"))
        return result
    @api.post("/diag/terminate/bulk", dependencies=[write])
    def diag_terminate_bulk(body: BulkTerminateRequest,
                            principal=Depends(principal_of)):
        """Zleca rozłączenie listy loginów (maksymalnie 500)."""
        logins = [
            str(value).strip()
            for value in (body.logins or [])
            if str(value).strip()
        ]
        logins = list(dict.fromkeys(logins))

        if not logins:
            raise HTTPException(status_code=422, detail="nie podano loginów")
        if len(logins) > 500:
            raise HTTPException(
                status_code=422,
                detail="maksymalnie 500 sesji na raz",
            )

        job = app_ctx.jobs.submit("bulk_terminate", {
            "logins": logins,
            "method": body.method or "auto",
            "router": body.router,
            "dry_run": body.dry_run,
            "reason": "bulk-web",
            "_bulk": {},
        })

        if not job:
            raise HTTPException(
                status_code=500,
                detail="nie udało się utworzyć zadania zbiorczego",
            )

        progress = {
            "job_id": job.get("id"),
            "current": logins[0],
            "current_index": 0,
        }

        payload = job.get("payload") or {}
        payload["_bulk"] = progress

        if principal is not None:
            auth.account_command(
                principal,
                "terminate-bulk",
                "%s sesji" % len(logins),
            )

        return {
            "status": "queued",
            "count": len(logins),
            "job_id": job.get("id"),
            "jobs": [job.get("id")],
            "poll": "/jobs/%s" % job.get("id"),
        }

    # NAT444
    @api.post("/diag/refresh", dependencies=[refresh_only])
    def diag_refresh(router: Optional[str] = None, principal=Depends(require("terminate"))):
        """Wymusza odświeżenie sesji ze wszystkich routerów albo z jednego."""
        audit(principal, "refresh", router or "wszystkie routery")
        try:
            result = app_ctx.diag_refresh(router)
            diag.invalidate_stats()
            return result
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    @api.get("/nat444", dependencies=[read])
    def nat444(ip: Optional[str] = None, days: Optional[int] = Query(None, ge=1, le=365),
               limit: int = Query(200, ge=1, le=1000), active_only: bool = False,
               login: Optional[str] = None):
        """Zwraca przypisania NAT444 klienta po adresie IP albo loginie."""
        if not (ip or login):
            raise HTTPException(status_code=422, detail="podaj ip albo login")
        return diag.nat444(ip, days=days, limit=limit, active_only=active_only,
                           login=login)

    @api.get("/nat444/find", dependencies=[read])
    def nat444_find_api(
        public_ip: str,
        port: int,
        when: Optional[str] = None,
        limit: int = Query(500, ge=1, le=2000),
    ):
        """Wyszukuje klienta po publicznym IP i porcie (funkcja nat444_find)."""
        try:
            return diag.nat444_find(
                public_ip, port, when=when, limit=limit
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))


    @api.get("/nat444/lookup", dependencies=[read])
    def nat444_lookup_api(
        public_ip: str,
        port: int,
        when: Optional[str] = None,
        limit: int = Query(500, ge=1, le=2000),
    ):
        """Wyszukuje klienta po publicznym IP i porcie (procedura nat444_lookup)."""
        try:
            return diag.nat444_lookup(
                public_ip, port, when=when, limit=limit
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))


    @api.get("/nat444/session/{session_id}", dependencies=[read])
    def nat444_session_api(session_id: str, limit: int = Query(500, ge=1, le=2000)):
        """Zwraca przypisania portów dla sesji."""
        return app_ctx.db.nat444_session(session_id, limit=limit)


    # Logowania z bazy RADIUS
    def login_report(method, **kwargs):
        """Wywołuje odczyt logowań; błąd bazy zwraca jako 503."""
        try:
            return getattr(logins, method)(**kwargs)
        except Exception as exc:
            logger.display("err", "logowania: %s" % exc, "DB")
            raise HTTPException(status_code=503, detail="baza RADIUS jest niedostępna")

    @api.get("/radius/events", dependencies=[read])
    def radius_events(limit: int = Query(100, ge=1, le=500),
                      status: str = Query("all", pattern="^(all|ok|rejected|ended)$"),
                      q: str = Query("", max_length=100), every: bool = False):
        """Zwraca najnowsze logowania ze stanem i danymi sesji."""
        return login_report("events", limit=limit, status=status, q=q, every=every)

    @api.get("/radius/top", dependencies=[read])
    def radius_top(reply: str = Query("rejected", pattern="^(rejected|accepted)$"),
                   days: int = Query(1, ge=1, le=90), limit: int = Query(10, ge=1, le=500)):
        """Zwraca loginy z największą liczbą błędnych albo udanych logowań."""
        result = login_report("top", reply=reply, days=days, limit=limit)
        try:
            blocked = deny.logins()
        except Exception as exc:
            logger.display("err", "blokady: %s" % exc, "DB")
            return result
        return dict(result, rows=[dict(row, blocked=row["login"].lower() in blocked)
                                  for row in result["rows"]])

    # Blokady PPPoE (radius.deny_pppoe)
    def deny_call(method, *args, **kwargs):
        """Wywołuje operację na blokadach i zamienia błędy na kody HTTP."""
        try:
            return getattr(deny, method)(*args, **kwargs)
        except BlockError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc))
        except Exception as exc:
            logger.display("err", "blokady: %s" % exc, "DB")
            raise HTTPException(status_code=503, detail="baza RADIUS jest niedostępna")

    def account_deny(principal, command, result):
        """Zapisuje w dzienniku, kto zmienił blokadę."""
        if principal is not None:
            auth.account_command(principal, command, result["login"],
                                 status=(result["disconnect"] or {}).get("status", "ok"))

    @api.get("/radius/deny", dependencies=[read])
    def radius_deny(q: str = Query("", max_length=64)):
        """Zwraca blokady ze stanem sesji klienta."""
        return deny_call("list", q)

    @api.get("/radius/deny/next-ip", dependencies=[read])
    def radius_deny_next_ip():
        """Zwraca pierwszy wolny adres z puli blokad."""
        return deny_call("next_ip")

    @api.post("/radius/deny")
    def radius_deny_add(body: BlockRequest, principal=Depends(require("terminate"))):
        """Dodaje blokadę loginu."""
        result = deny_call("add", body.login, body.host, ip=body.ip, disconnect=body.disconnect)
        account_deny(principal, "deny-add", result)
        return result

    @api.delete("/radius/deny")
    def radius_deny_remove(login: str = Query(..., max_length=64), disconnect: bool = True,
                           principal=Depends(require("terminate"))):
        """Usuwa blokadę loginu."""
        result = deny_call("remove", login, disconnect=disconnect)
        account_deny(principal, "deny-remove", result)
        return result


    # Logi
    @api.get("/log", dependencies=[logs_access])
    def log(limit: int = Query(200, ge=1, le=5000)):
        """Zwraca ostatnie linie logu."""
        return {"lines": logger.recent(limit)}

    @api.get("/logs/meta", dependencies=[logs_access])
    def logs_meta():
        """Zwraca listę plików logów."""
        files = []
        for path in _log_files(20):
            try:
                stat = path.stat()
            except OSError:
                continue
            files.append({"name": path.name, "size": stat.st_size,
                          "modified": time.strftime("%Y-%m-%d %H:%M:%S",
                                                    time.localtime(stat.st_mtime))})
        return {"files": files, "dir": str(resolve("log"))}

    @api.get("/logs/search", dependencies=[logs_access])
    def logs_search(start: Optional[str] = None, end: Optional[str] = None,
                    pattern: Optional[str] = None,
                    limit: int = Query(20000, ge=1, le=200000)):
        """Wyszukuje wpisy w logach."""
        lines = _read_logs(start, end, limit=limit, pattern=pattern)
        return {"count": len(lines), "lines": lines, "truncated": len(lines) >= limit}

    @api.get("/logs/download", dependencies=[logs_access])
    def logs_download(start: Optional[str] = None, end: Optional[str] = None,
                      pattern: Optional[str] = None, fmt: str = "log",
                      limit: int = Query(200000, ge=1, le=1000000)):
        """Zwraca wynik wyszukiwania logów jako plik."""
        lines = _read_logs(start, end, limit=limit, pattern=pattern)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        ext = "txt" if str(fmt).lower() in ("txt", "text") else "log"
        name = "mpagr-%s.%s" % (stamp, ext)
        header = ["# MPAGR log: %s .. %s (%d linii)%s"
                  % (start or "-", end or "-", len(lines),
                     "" if not pattern else " filtr=%s" % pattern)]
        payload = ("\n".join(header + lines) + "\n").encode("utf-8")
        return StreamingResponse(io.BytesIO(payload), media_type="text/plain",
                                 headers={"Content-Disposition":
                                          'attachment; filename="%s"' % name})

    # Zadania
    @api.post("/coa")
    def coa(body: CoaRequest, principal=Depends(require("coa"))):
        """Zleca zmianę prędkości (CoA) dla loginu lub adresu IP."""
        if not body.login and not body.ip:
            raise HTTPException(status_code=422, detail="podaj login albo ip")
        job = app_ctx.jobs.submit("coa", body.model_dump(), wait=body.wait)
        audit(principal, "coa", "%s %s/%s" % (body.login or body.ip, body.down, body.up),
              (job or {}).get("status", "?"))
        return _job_response(job)

    @api.post("/disconnect")
    def disconnect(body: DisconnectRequest, principal=Depends(require("terminate"))):
        """Zleca rozłączenie klienta."""
        if not body.login and not body.ip:
            raise HTTPException(status_code=422, detail="podaj login albo ip")
        job = app_ctx.jobs.submit("disconnect", body.model_dump(), wait=body.wait)
        audit(principal, "disconnect", body.login or body.ip, (job or {}).get("status", "?"))
        return _job_response(job)

    @api.post("/poll", dependencies=[refresh_only])
    def poll(wait: bool = True, principal=Depends(require("terminate"))):
        """Zleca odczyt sesji z routerów."""
        audit(principal, "poll")
        return _job_response(app_ctx.jobs.submit("poll", {}, wait=wait))

    @api.post("/refresh", dependencies=[refresh_only])
    def refresh(body: RefreshRequest, principal=Depends(require("terminate"))):
        """Zleca odświeżenie wybranych routerów."""
        audit(principal, "refresh", ",".join(body.routers or []) or "wszystkie routery")
        return _job_response(app_ctx.jobs.submit("refresh", body.model_dump(),
                                                 wait=body.wait))

    @api.get("/jobs", dependencies=[read])
    def jobs(limit: int = Query(25, ge=1, le=200)):
        """Zwraca ostatnie zadania."""
        return {"jobs": app_ctx.jobs.recent(limit)}

    @api.get("/jobs/{job_id}", dependencies=[read])
    def job(job_id: str):
        """Zwraca stan zadania, dla rozłączania zbiorczego także postęp."""
        found = app_ctx.jobs.get(job_id)
        if found is None:
            raise HTTPException(status_code=404, detail="nieznany job_id")

        if found.get("kind") == "bulk_terminate":
            try:
                prefix = app_ctx.cfg.get("redis", {}).get("prefix", "mpagr")
                progress = app_ctx.r.hgetall("%s:bulk:%s" % (prefix, job_id)) or {}
            except Exception:
                progress = {}

            # Postęp zapisuje worker w Redisie; rekord zadania się nie zmienia.
            found.update(progress)

            # Gdy brak zapisu postępu, liczby pochodzą z wyniku końcowego.
            result = found.get("result") or {}
            if result:
                found.setdefault("count", result.get("count"))
                found.setdefault("ok", result.get("ok"))
                found.setdefault("failed", result.get("failed"))

            if found.get("status") in ("done", "done_with_errors", "error"):
                result = found.get("result") or {}
                found["bulk_total"] = int(
                    progress.get("bulk_total")
                    or found.get("bulk_total")
                    or result.get("count")
                    or 0
                )
                found["bulk_done"] = int(
                    progress.get("bulk_done")
                    or found.get("bulk_done")
                    or result.get("count")
                    or 0
                )
                found["bulk_ok"] = int(
                    progress.get("bulk_ok")
                    if "bulk_ok" in progress
                    else result.get("ok", 0)
                )
                found["bulk_failed"] = int(
                    progress.get("bulk_failed")
                    if "bulk_failed" in progress
                    else result.get("failed", 0)
                )
                found["bulk_remaining"] = max(
                    0,
                    found["bulk_total"] - found["bulk_done"],
                )

        return found


    # Grafana
    @api.get("/grafana/config", dependencies=[read])
    def grafana_config():
        """Zwraca ustawienia Grafany używane przez konsolę."""
        g = cfg.get("grafana") or {}
        return {"enabled": bool(g.get("enabled", False)),
                "url": g.get("url"),
                "dashboard_uid": g.get("dashboard_uid"),
                "dashboard_slug": g.get("dashboard_slug"),
                "datasource_uid": g.get("datasource_uid"),
                "org_id": g.get("org_id", 1),
                "ranges": g.get("ranges") or ["1h", "6h", "12h", "1d", "2d", "7d"],
                "default_range": g.get("default_range") or "1d",
                "refresh": g.get("refresh") or "30s",
                "panels": g.get("panels") or []}

    @api.get("/grafana/panels", dependencies=[read])
    def grafana_panels():
        """Zwraca panele dostępne na skonfigurowanym dashboardzie Grafany."""
        import urllib.request
        g = cfg.get("grafana") or {}
        base = (g.get("url") or "").rstrip("/")
        token = g.get("api_key") or ""
        uid = g.get("dashboard_uid") or ""
        if not (base and token and uid):
            raise HTTPException(status_code=500,
                                detail="brak grafana.url/api_key/dashboard_uid")
        req = urllib.request.Request(
            "%s/api/dashboards/uid/%s" % (base, uid),
            headers={"Authorization": "Bearer " + token,
                     "Accept": "application/json"})
        try:
            payload = json.loads(urllib.request.urlopen(req, timeout=6).read())
        except Exception as exc:
            raise HTTPException(status_code=502,
                                detail="grafana: %s: %s"
                                % (type(exc).__name__, exc))
        panels = []

        def walk(items):
            """Zbiera panele, także z wierszy."""
            for item in (items or []):
                if item.get("type") == "row":
                    walk(item.get("panels"))
                    continue
                if item.get("type") in ("timeseries", "graph", "stat", "table"):
                    panels.append({"id": str(item.get("id")),
                                   "title": item.get("title"),
                                   "type": item.get("type")})
        walk((payload.get("dashboard") or {}).get("panels"))
        return {"dashboard": (payload.get("dashboard") or {}).get("title"),
                "uid": uid, "count": len(panels), "panels": panels}

    @api.get("/grafana/embed/{login}", dependencies=[read])
    def grafana_embed(login: str, range: str = "1d"):
        """Zwraca adresy paneli Grafany dla loginu."""
        import time as _t
        from urllib.parse import quote

        g = cfg.get("grafana") or {}
        if not g.get("enabled"):
            raise HTTPException(status_code=404, detail="Grafana jest wyłączona")
        if not g.get("url") or not g.get("dashboard_uid"):
            raise HTTPException(status_code=500,
                                detail="brak grafana.url/dashboard_uid w konfiguracji")

        base = str(g["url"]).rstrip("/")
        uid = str(g["dashboard_uid"])
        slug = str(g.get("dashboard_slug") or uid)
        ds = str(g.get("datasource_uid") or "")
        org = int(g.get("org_id") or 1)
        refresh = str(g.get("refresh") or "30s")

        ranges_map = {"1h": 3600, "6h": 6 * 3600, "12h": 12 * 3600,
                      "1d": 86400, "2d": 2 * 86400, "7d": 7 * 86400}
        picked = str(range).lower()
        if picked not in ranges_map:
            picked = str(g.get("default_range") or "1d")
            if picked not in ranges_map:
                picked = "1d"
        seconds = ranges_map[picked]

        to_ms = int(_t.time() * 1000)
        from_ms = to_ms - seconds * 1000
        user_login = str(login).strip()

        panels = []
        for panel in (g.get("panels") or []):
            pid = str(panel.get("id") or "")
            if not pid:
                continue
            iframe = ("%s/d-solo/%s/%s?orgId=%d&from=%d&to=%d&timezone=browser"
                      "&refresh=%s&var-DS=%s&var-login=%s&panelId=%s"
                      % (base, uid, slug, org, from_ms, to_ms, refresh,
                         quote(ds, safe=""), quote(user_login, safe=""),
                         quote(pid, safe="")))
            panels.append({"id": pid,
                           "title": panel.get("title") or ("panel %s" % pid),
                           "width": int(panel.get("width") or 460),
                           "height": int(panel.get("height") or 210),
                           "iframe": iframe})
        return {"enabled": True, "url": base, "range": picked,
                "login": user_login, "from_ms": from_ms, "to_ms": to_ms,
                "ranges": list(ranges_map.keys()), "panels": panels}

    # Zmienne sterujące
    @api.get("/mem", dependencies=[read])
    def mem():
        """Zwraca zmienne sterujące, blokadę i czas działania."""
        return {"mem": Mem.multi, "blocked": Mem.blocked(), "uptime": Mem.uptime()}

    @api.post("/mem/{key}", dependencies=[Depends(require("admin"))])
    def mem_set(key: str, value: str, principal=Depends(principal_of)):
        """Ustawia zmienną sterującą."""
        Mem.set(key, value)
        logger.display("p1", "zmienna mem %s=%s ustawiona przez: %s"
                       % (key, value, principal.label() if principal else "?"), "API")
        return {"key": key, "value": Mem.get(key), "blocked": Mem.blocked()}

    @api.exception_handler(RedisError)
    async def redis_error_handler(request: Request, exc: RedisError):
        """Zwraca 503, gdy Redis jest niedostępny."""
        logger.log("exception", "Redis %s: %s" % (request.url.path, exc), "API")
        return JSONResponse(
            status_code=503,
            content={
                "error": "Redis chwilowo niedostępny lub ładuje dane",
                "path": request.url.path,
                "retry": True,
            },
        )
    from .docs_web import create_docs_router
    api.include_router(create_docs_router(app_ctx), dependencies=[Depends(page_read)])

    # Metryki
    @api.get("/metrics", include_in_schema=False)
    def metrics_endpoint(request: Request):
        """Zwraca metryki Prometheus."""
        if not metrics_enabled(cfg):
            raise HTTPException(status_code=404, detail="metryki są wyłączone")
        if not metrics_open(cfg):
            principal = principal_of(request, request.headers.get("x-api-key"),
                                     request.headers.get("authorization"))
            if principal is not None and not principal.allows("read"):
                raise HTTPException(status_code=403, detail="brak uprawnień do metryk")
        return Response(content=render_metrics(app_ctx, cfg),
                        media_type="text/plain; version=0.0.4; charset=utf-8")

    api.include_router(create_web_router(app_ctx))
    api.include_router(create_viewer_router(app_ctx.cfg or {}, logger, logins,
                                            secure=auth.cookie_secure, diag=diag))
    api.include_router(create_grafana_router(app_ctx, read))

    return api

def _slim_nat444(payload):
    """Zwraca wynik NAT444 bez pól prezentacyjnych, dla skryptów."""
    return {"public_ip": payload.get("public_ip"), "port": payload.get("port"),
            "when": payload.get("when"), "session_id": payload.get("session_id"),
            "session": payload.get("session_id"),
            "found": payload.get("found"), "count": payload.get("count"),
            "source": payload.get("source"), "rows": payload.get("rows"),
            "notes": payload.get("notes"), "error": payload.get("error")}

def _job_response(job: dict):
    """Buduje odpowiedź API dla zleconego zadania."""
    if job is None:
        raise HTTPException(status_code=500, detail="nie udało się utworzyć zadania")
    payload = {"job_id": job.get("id"), "kind": job.get("kind"), "status": job.get("status")}
    if job.get("status") in ("done", "error"):
        payload["result"] = job.get("result") or job.get("error")
    else:
        payload["poll"] = "/jobs/%s" % job.get("id")
        payload["info"] = "zadanie w kolejce; wynik jest dostępny pod job_id"
    return payload