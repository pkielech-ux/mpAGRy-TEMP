"""Podstrona /logowania: podgląd logowań bez dostępu do reszty MPAGR.

Ma własne logowanie (LDAP), własne sesje i ciasteczko oraz osobny dziennik dostępów.
Udostępnia wyłącznie odczyt listy logowań, zestawień z bazy RADIUS i szybkiej diagnostyki
klienta z pamięci MPAGR (bez danych abonenta i bez akcji).
"""
from __future__ import annotations

import logging
import secrets
import ssl
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .paths import resolve
from .web import PAGE

COOKIE = "mpagr_view"
BASE = "/logowania"
_FAIL_WINDOW, _FAIL_USER, _FAIL_IP = 300, 5, 20
_IN_CHAIN = ":1.2.840.113556.1.4.1941:"   # członkostwo w grupie także przez grupy zagnieżdżone


class ViewLogin(BaseModel):
    """Dane logowania do podglądu."""
    user: str
    password: str


class LdapError(Exception):
    """Katalog nie odpowiada albo jest źle skonfigurowany."""


class LdapDirectory:
    """Sprawdza login i hasło w LDAP (Active Directory)."""

    def __init__(self, cfg, connect=None):
        """Zapamiętuje konfigurację; connect(dn, hasło) można podmienić w testach."""
        self.cfg = cfg or {}
        self.connect = connect or self._connect

    def _connect(self, user, password):
        """Zwraca niezalogowane jeszcze połączenie LDAP."""
        import ldap3

        url = str(self.cfg.get("url") or "")
        timeout = int(self.cfg.get("timeout", 5))
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=self.cfg.get("ca_file") or None)
        server = ldap3.Server(url, connect_timeout=timeout, get_info=ldap3.NONE, tls=tls)
        conn = ldap3.Connection(server, user=user, password=password, receive_timeout=timeout,
                                auto_referrals=False, read_only=True)
        if self.cfg.get("start_tls") and not url.lower().startswith("ldaps:"):
            conn.open()
            if not conn.start_tls():
                raise LdapError("StartTLS odrzucone")
        return conn

    def _filter(self, name):
        """Filtr wyszukujący konto, z ograniczeniem do wymaganych grup."""
        from ldap3.utils.conv import escape_filter_chars as escape

        parts = [str(self.cfg.get("user_filter") or ""),
                 "(%s=%s)" % (self.cfg.get("user_attribute") or "sAMAccountName", escape(name))]
        groups = self.cfg.get("require_groups") or []
        if groups:
            rule = _IN_CHAIN if self.cfg.get("nested_groups", True) else ""
            parts.append("(|%s)" % "".join(
                "(memberOf%s=%s)" % (rule, escape(str(group))) for group in groups))
        return "(&%s)" % "".join(parts)

    def authenticate(self, name, password):
        """Zwraca (dn, None) po udanym logowaniu albo (None, powód odmowy)."""
        name = str(name or "").strip()
        # Puste hasło w LDAP to anonimowe powiązanie, które zawsze się udaje.
        if not name or not password or len(name) > 64:
            return None, "brak loginu lub hasła"
        for key in ("url", "base_dn", "bind_dn", "bind_password"):
            if not self.cfg.get(key):
                raise LdapError("brak ustawienia viewer.ldap.%s" % key)
        try:
            service = self.connect(self.cfg["bind_dn"], self.cfg["bind_password"])
            try:
                if not service.bind():
                    raise LdapError("konto do przeszukiwania katalogu zostało odrzucone")
                service.search(self.cfg["base_dn"], self._filter(name), attributes=[])
                found = [e["dn"] for e in service.response or []
                         if e.get("type") == "searchResEntry"]
            finally:
                service.unbind()
            if len(found) != 1:
                return None, "brak takiego konta albo brak wymaganej grupy"
            user = self.connect(found[0], password)
            try:
                return (found[0], None) if user.bind() else (None, "błędne hasło")
            finally:
                user.unbind()
        except LdapError:
            raise
        except ImportError:
            raise LdapError("brak biblioteki ldap3 (pip install ldap3)")
        except Exception as exc:
            raise LdapError("%s: %s" % (type(exc).__name__, exc))


class AccessLog:
    """Osobny plik z logowaniami i odczytami na podstronie."""

    def __init__(self, path):
        """Otwiera plik z rotacją; bez prawa zapisu wpisy trafiają tylko do głównego logu."""
        self.path = Path(path)
        self.log = logging.getLogger("mpagr_access")
        self.log.setLevel(logging.INFO)
        self.log.propagate = False
        for handler in list(self.log.handlers):
            self.log.removeHandler(handler)
            handler.close()
        self.error = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(self.path, maxBytes=10 * 1024 * 1024,
                                          backupCount=20, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(asctime)s %(message)s",
                                                   datefmt="%Y-%m-%d %H:%M:%S"))
            self.log.addHandler(handler)
        except OSError as exc:
            self.error = str(exc)

    def write(self, ip, user, what):
        """Zapisuje jeden wpis; znaki sterujące nie mogą udawać nowych linii."""
        clean = "".join(c if c.isprintable() else "?" for c in "%s ip=%s user=%s" % (what, ip, user))
        self.log.info(clean)


class Sessions:
    """Sesje podglądu w pamięci procesu; restart wylogowuje."""

    def __init__(self, ttl):
        self.ttl = ttl
        self._items = {}
        self._lock = threading.Lock()

    def create(self, user):
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._items = {k: v for k, v in self._items.items() if v[1] > now}
            self._items[token] = (user, now + self.ttl)
        return token

    def user(self, token):
        item = self._items.get(token or "")
        return item[0] if item and item[1] > time.time() else None

    def drop(self, token):
        with self._lock:
            self._items.pop(token or "", None)


class Failures:
    """Ogranicza zgadywanie haseł i chroni konta w katalogu przed zablokowaniem."""

    def __init__(self):
        self._items = {}
        self._lock = threading.Lock()

    def blocked(self, user, ip):
        since = time.time() - _FAIL_WINDOW
        with self._lock:
            return any(len([t for t in self._items.get(key, []) if t > since]) >= limit
                       for key, limit in (("u:" + user, _FAIL_USER), ("i:" + ip, _FAIL_IP)))

    def add(self, user, ip):
        now = time.time()
        with self._lock:
            for key in ("u:" + user, "i:" + ip):
                self._items[key] = [t for t in self._items.get(key, [])
                                    if t > now - _FAIL_WINDOW] + [now]
            if len(self._items) > 5000:
                self._items = {k: v for k, v in self._items.items() if v[-1] > now - _FAIL_WINDOW}

    def clear(self, user):
        with self._lock:
            self._items.pop("u:" + user, None)


def _between(start, end):
    """Fragment strony głównej, dzięki któremu podgląd i konsola mają ten sam kod."""
    begin = PAGE.index(start)
    return PAGE[begin:PAGE.index(end, begin)]


def page():
    """Składa stronę podglądu ze stylów i kodu widoku Logowania."""
    style = _between("<style>", "</style>") + "</style>"
    helpers = "".join(_between(start, "\n") + "\n" for start in
                      ("const $=", "const esc=", "const loader="))
    # Karta klienta i jej pomocnicze funkcje pochodzą z głównego panelu, więc zmiana w jednym
    # miejscu zmienia oba widoki.
    card = (_between("function fmtBytes", "function shortLogin")
            + _between("/* Prędkości w kbit/s", "\nfunction chartBands")
            + _between("const card=(title,body)", "/* Sesje jako karty"))
    return (_SHELL.replace("/*STYLE*/", style)
            .replace("/*HELPERS*/", helpers + card
                     + _between("function options(", "function routerOptions")
                     + _between("function fmtSpan", "/* Ręczne blokady PPPoE"))
            .replace("/*VIEW*/", _between("  logins: async el=>{", "  access: async el=>{")))


_SHELL = r"""<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MPAGR - podgląd logowań</title>
/*STYLE*/</head><body>
<header><b>MPAGR</b>
  <nav id="nav"><button data-t="logins" class="on">Logowania</button>
    <button data-t="client">Diagnostyka</button></nav>
  <span style="margin-left:auto;display:flex;gap:8px;align-items:center">
    <span class="status" id="who"></span><button class="ghost" id="logout">wyloguj</button></span>
</header>
<main id="view"></main>
<div id="login"><div class="card"><h2>MPAGR — podgląd logowań</h2>
<form id="login-form"><input id="lu" placeholder="użytkownik" autocomplete="username" maxlength="64">
<input id="lp" type="password" placeholder="hasło" autocomplete="current-password">
<button class="go" style="width:100%">zaloguj</button>
<div id="lerr" class="err" style="margin-top:8px"></div></form>
<div class="dim" style="margin-top:8px;font-size:11px">konto domenowe; dostępy są zapisywane w dzienniku</div>
</div></div>
<script>
window._viewOnly=true;
let CURRENT_VIEW='logins';
/*HELPERS*/
/* Szybka diagnostyka klienta: te same karty co w głównym panelu, bez akcji i bez danych abonenta. */
async function runQuick(ev){
  if(ev&&ev.preventDefault) ev.preventDefault();
  const ident=$('#id').value.trim(), out=$('#out');
  if(!ident) return false;
  out.innerHTML=loader('ładowanie…');
  try{
    const d=await api('/client/'+encodeURIComponent(ident));
    const login=(d.cards[0]&&d.cards[0].login)||d.ident;
    out.innerHTML=freshHtml(d.cache_age);
    if(!d.found) out.insertAdjacentHTML('beforeend','<div class="chead offline"><span class="chip warn">● offline</span>'+
      `<span class="login">${esc(d.ident)}</span><span class="meta">brak aktywnej sesji w pamięci MPAGR</span></div>`);
    d.cards.forEach(c=>out.insertAdjacentHTML('beforeend',clientCardHtml(c)));
    out.insertAdjacentHTML('beforeend','<div class="acts"><button type="button" class="ghost" id="tologins">Logowania tego klienta</button></div>');
    $('#tologins').onclick=()=>{
      window._lg=Object.assign(window._lg||{},{tab:'events',status:'all',q:login});
      switchView('logins');
    };
  }catch(e){ out.innerHTML=`<pre class="err">${esc(e.message)}</pre>`; }
  return false;
}
const views={
/*VIEW*/  client: async el=>{
    el.innerHTML=`<form id="fcli"><input id="id" placeholder="IP, login lub MAC" size="34" maxlength="100" required>
      <button class="go">pokaż</button></form><div id="out"></div>`;
    $('#fcli').onsubmit=runQuick;
  }};
function switchView(name){
  CURRENT_VIEW=name||'logins';
  clearInterval(window._lgTimer);
  document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('on',x.dataset.t===CURRENT_VIEW));
  const el=$('#view'); el.innerHTML='';
  Promise.resolve().then(()=>views[CURRENT_VIEW](el)).catch(err=>{ el.innerHTML=`<pre class="err">${esc(err.message)}</pre>`; });
}
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>switchView(b.dataset.t));
function showLogin(){
  clearInterval(window._lgTimer); window._lg=null; $('#view').innerHTML=''; $('#who').textContent='';
  $('#login').style.display='flex';
}
async function api(path,opts){
  const r=await fetch('/logowania'+path,opts);
  let d={}; try{ d=await r.json(); }catch(e){}
  if(r.status===401&&path!=='/login'){ showLogin(); throw new Error('wymagane logowanie'); }
  if(!r.ok) throw new Error(typeof d.detail==='string'?d.detail:'HTTP '+r.status);
  return d;
}
async function boot(){
  try{
    const me=await api('/me');
    $('#who').textContent=me.user; $('#login').style.display='none'; switchView();
  }catch(e){ showLogin(); }
}
$('#login-form').onsubmit=async ev=>{
  ev.preventDefault(); $('#lerr').textContent='';
  const btn=$('#login-form button'); btn.disabled=true;
  try{
    await api('/login',{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({user:$('#lu').value,password:$('#lp').value})});
    $('#lp').value=''; await boot();
  }catch(e){ $('#lerr').textContent=e.message; }
  btn.disabled=false;
};
$('#logout').onclick=async()=>{ try{ await api('/logout',{method:'POST'}); }catch(e){} showLogin(); };
boot();
</script></body></html>
"""


def create_viewer_router(config, logger, reports, secure=False, directory=None, diag=None):
    """Buduje router podglądu; przy viewer.enabled=false jest pusty."""
    router = APIRouter()
    cfg = config.get("viewer", {}) or {}
    if not cfg.get("enabled"):
        return router

    directory = directory or LdapDirectory(cfg.get("ldap"))
    sessions = Sessions(max(5, int(cfg.get("session_minutes", 480))) * 60)
    failures = Failures()
    log_dir = resolve((config.get("log", {}) or {}).get("dir", "log"))
    access = AccessLog(log_dir / str(cfg.get("access_log") or "dostepy-logowania.log"))
    if access.error:
        logger.display("err", "dziennik dostępów: %s" % access.error, "VIEW")
    html = page()

    def note(request, user, what, important=False):
        ip = request.client.host if request.client else "-"
        access.write(ip, user, what)
        if important or access.error:
            logger.display("p1", "%s: %s z %s" % (what, user, ip), "VIEW")

    def signed_in(request):
        user = sessions.user(request.cookies.get(COOKIE))
        if user is None:
            raise HTTPException(status_code=401, detail="wymagane logowanie")
        return user

    def read(method, **kwargs):
        try:
            return getattr(reports, method)(**kwargs)
        except Exception as exc:
            logger.display("err", "logowania: %s" % exc, "VIEW")
            raise HTTPException(status_code=503, detail="baza RADIUS jest niedostępna")

    @router.get(BASE, response_class=HTMLResponse, include_in_schema=False)
    def view_page():
        return HTMLResponse(html, headers={"Cache-Control": "no-store"})

    @router.post(BASE + "/login", include_in_schema=False)
    def view_login(body: ViewLogin, request: Request, response: Response):
        name = body.user.strip()[:64]
        key, ip = name.lower(), request.client.host if request.client else "-"
        if failures.blocked(key, ip):
            note(request, name, "logowanie wstrzymane po wielu błędach", True)
            raise HTTPException(status_code=429,
                                detail="za dużo nieudanych prób, spróbuj za kilka minut")
        try:
            dn, reason = directory.authenticate(name, body.password)
        except LdapError as exc:
            logger.display("err", "LDAP: %s" % exc, "VIEW")
            note(request, name, "logowanie niemożliwe (LDAP)")
            raise HTTPException(status_code=503, detail="serwer logowania jest niedostępny")
        if dn is None:
            failures.add(key, ip)
            note(request, name, "odmowa logowania (%s)" % reason, True)
            raise HTTPException(status_code=401, detail="brak dostępu: sprawdź login i hasło")
        failures.clear(key)
        response.set_cookie(COOKIE, sessions.create(name), httponly=True, samesite="strict",
                            secure=secure(request) if callable(secure) else secure,
                            max_age=sessions.ttl, path=BASE)
        note(request, name, "zalogowano", True)
        return {"status": "ok"}

    @router.post(BASE + "/logout", include_in_schema=False)
    def view_logout(request: Request, response: Response):
        user = sessions.user(request.cookies.get(COOKIE))
        sessions.drop(request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE, path=BASE)
        if user:
            note(request, user, "wylogowano", True)
        return {"status": "ok"}

    @router.get(BASE + "/me", include_in_schema=False)
    def view_me(request: Request):
        return {"user": signed_in(request)}

    @router.get(BASE + "/radius/events", include_in_schema=False)
    def view_events(request: Request, limit: int = Query(100, ge=1, le=500),
                    status: str = Query("all", pattern="^(all|ok|rejected|ended)$"),
                    q: str = Query("", max_length=100), every: bool = False):
        user = signed_in(request)
        result = read("events", limit=limit, status=status, q=q, every=every)
        note(request, user, "lista stan=%s szukane=%r wpisów=%d" % (status, q, len(result["rows"])))
        return result

    @router.get(BASE + "/client/{ident}", include_in_schema=False)
    def view_client(ident: str, request: Request):
        """Skrót diagnostyczny z pamięci MPAGR; bez danych abonenta i bez akcji."""
        user = signed_in(request)
        ident = ident.strip()
        if not ident or len(ident) > 100:
            raise HTTPException(status_code=422, detail="podaj IP, login lub MAC (do 100 znaków)")
        if diag is None:
            raise HTTPException(status_code=503, detail="diagnostyka jest niedostępna")
        try:
            result = diag.quick(ident)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        except Exception as exc:
            logger.display("err", "diagnostyka: %s" % exc, "VIEW")
            raise HTTPException(status_code=503, detail="diagnostyka jest niedostępna")
        for card in result["cards"]:
            card["customer"] = None
            card["client_id"] = None
        note(request, user, "diagnostyka szukane=%r znaleziono=%d" % (ident, len(result["cards"])))
        return result

    @router.get(BASE + "/radius/top", include_in_schema=False)
    def view_top(request: Request, reply: str = Query("rejected", pattern="^(rejected|accepted)$"),
                 days: int = Query(1, ge=1, le=90), limit: int = Query(10, ge=1, le=500)):
        user = signed_in(request)
        result = read("top", reply=reply, days=days, limit=limit)
        note(request, user, "zestawienie %s dni=%d top=%d" % (reply, days, limit))
        return result

    return router
