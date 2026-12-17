"""Proxy do Grafany pod adresem konsoli MPAGR.

Przeglądarka łączy się tylko z MPAGR (/grafana/...), a MPAGR łączy się do
Grafany po stronie serwera. Weryfikację certyfikatu ustawia grafana.tls_verify.
"""
from __future__ import annotations

import base64
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailers", "transfer-encoding", "upgrade", "content-length",
       "content-encoding", "set-cookie", "host"}


def _config(ctx):
    """Zwraca sekcję grafana z konfiguracji."""
    return ((getattr(ctx, "cfg", {}) or {}).get("grafana") or {})


# POST-y, których Grafana potrzebuje do samego wyświetlania paneli.
READ_ONLY_POSTS = re.compile(
    r"api/ds/query|api/frontend-metrics|"
    r"api/datasources/(?:proxy/)?(?:uid/)?[\w-]+/(?:resources/)?api/v1/"
    r"(?:query|query_range|series|labels|metadata)"
)


# Ścieżki Grafany z danymi kont, kluczy i ustawień; dla innych niż admin zamknięte,
# bo proxy łączy się z Grafaną kontem usługi.
ADMIN_ONLY = re.compile(
    r"api/(?:admin|auth|users|serviceaccounts|access-control|teams|orgs|snapshots|"
    r"cloudmigration|v1/provisioning|ruler|alertmanager|"
    r"org/(?:users|invites)|user/(?:auth-tokens|revoke-auth-token|password)|"
    r"plugins/[^/]+/settings)(?:/|$)", re.I)


def admin_only(path):
    """Czy ścieżka wymaga roli admin."""
    return bool(ADMIN_ONLY.match(re.sub(r"/+", "/", path).strip("/")))


def is_read_only(method, path):
    """Czy żądanie tylko czyta dane z Grafany."""
    if method in ("GET", "HEAD", "OPTIONS"):
        return True
    return method == "POST" and bool(READ_ONLY_POSTS.fullmatch(path.strip("/")))


def create_grafana_router(ctx, read_dependency):
    """Buduje router przekazujący żądania do Grafany."""
    cfg = _config(ctx)
    public = str(cfg.get("public_path") or "/grafana").rstrip("/")
    upstream = str(cfg.get("upstream") or "").rstrip("/")
    subpath = str(cfg.get("upstream_subpath", public)).rstrip("/")
    timeout = float(cfg.get("timeout", 15))
    verify = bool(cfg.get("tls_verify", False))
    ca_file = cfg.get("ca_file") or None
    auth_cfg = cfg.get("auth") or {}
    mode = str(auth_cfg.get("mode") or "none").lower()

    if verify:
        context = (ssl.create_default_context(cafile=ca_file) if ca_file
                   else ssl.create_default_context())
    else:
        context = ssl._create_unverified_context()

    router = APIRouter(prefix=public)

    def _auth_header():
        """Zwraca nagłówek Authorization wymagany przez Grafanę albo None."""
        if mode == "basic" and auth_cfg.get("username"):
            raw = ("%s:%s" % (auth_cfg["username"], auth_cfg.get("password") or "")).encode()
            return "Basic " + base64.b64encode(raw).decode()
        if mode in ("bearer", "token") and auth_cfg.get("token"):
            return "Bearer " + str(auth_cfg["token"])
        return None

    async def _fetch(method, url, headers, body):
        """Wysyła żądanie do Grafany w puli wątków."""
        def _run():
            """Wykonuje żądanie HTTP i zwraca status, nagłówki i treść."""
            request = urllib.request.Request(url, data=body, method=method, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=timeout, context=context) as resp:
                    return resp.status, dict(resp.headers), resp.read()
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers or {}), exc.read() or b""
            except Exception as exc:  # noqa: BLE001
                return 599, {"Content-Type": "text/plain; charset=utf-8"}, str(exc).encode()

        return await run_in_threadpool(_run)

    async def _proxy(request: Request, path: str, principal=None):
        """Przekazuje żądanie do Grafany i zwraca jej odpowiedź."""
        if not cfg.get("enabled", False) or not upstream:
            return JSONResponse({"error": "proxy Grafany jest wyłączone"}, status_code=503)
        if ".." in path:
            return JSONResponse({"error": "niedozwolona ścieżka"}, status_code=400)

        if (principal is not None and not is_read_only(request.method, path)
                and not principal.allows("admin")):
            return JSONResponse({"error": "operacja zapisu wymaga uprawnienia admin"},
                                status_code=403)
        if principal is not None and admin_only(path) and not principal.allows("admin"):
            return JSONResponse({"error": "ta część Grafany wymaga uprawnienia admin"},
                                status_code=403)

        url = upstream + subpath + ("/" + urllib.parse.quote(path, safe="/@:,=+$;~!*'()") if path else "/")
        if request.url.query:
            url += "?" + request.url.query

        headers = {}
        for key, value in request.headers.items():
            lowered = key.lower()
            if lowered in HOP or lowered in ("cookie", "authorization", "accept-encoding",
                                             "x-api-key"):
                continue
            headers[key] = value
        headers["Accept-Encoding"] = "identity"
        auth = _auth_header()
        if auth:
            headers["Authorization"] = auth

        body = None
        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()

        status, up_headers, payload = await _fetch(request.method, url, headers, body)

        out = {}
        for key, value in up_headers.items():
            lowered = key.lower()
            if lowered in HOP:
                continue
            if lowered == "location" and value.startswith(upstream):
                value = public + value[len(upstream):]
            out[key] = value
        if "Content-Type" not in out and "content-type" not in out:
            out["Content-Type"] = "application/octet-stream"
        return Response(content=payload, status_code=status, headers=out)

    @router.api_route("/", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
                      include_in_schema=False)
    async def _root(request: Request, principal=read_dependency):
        """Obsługuje żądanie do głównej ścieżki Grafany."""
        return await _proxy(request, "", principal)

    @router.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
                      include_in_schema=False)
    async def _any(request: Request, path: str, principal=read_dependency):
        """Obsługuje żądanie do dowolnej ścieżki Grafany."""
        return await _proxy(request, path, principal)

    return router