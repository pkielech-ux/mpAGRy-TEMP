"""Próby logowania z bazy RADIUS: lista zdarzeń i zestawienia top.

Źródła: radpostauth (próby), radacct (sesje) i widok pppoe_login_counters
(liczniki dzienne). Haseł z radpostauth moduł nie odczytuje.
"""
import re
import threading
import time
from datetime import datetime, timedelta

from .db import DBConn
from .formats import cause_text, looks_like_mac, mac_hex, mac_text, mac_variants

ACCEPT, REJECT = "Access-Accept", "Access-Reject"
ACCT_WINDOW = 45          # sekundy od logowania do startu sesji w radacct
ACCT_SKEW = 2             # authdate ma ułamki sekund, acctstarttime nie
SCAN_BATCH = 2000
SCAN_BATCHES = 5
TOP_TTL = 60

_IP_RE = re.compile(r"^\d{1,3}(\.\d{0,3}){1,3}$")


def decode_port(value):
    """Zamienia nasportid zakodowany przez FreeRADIUS (=3D, =3B) na czytelny opis."""
    text = str(value or "")
    while "=3D" in text:
        text = re.sub(r"=([0-9A-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
    fields = dict(part.split("=", 1) for part in text.split(";") if "=" in part)
    if not {"slot", "subslot", "port"} <= set(fields):
        return text
    result = "%s/%s/%s" % (fields["slot"], fields["subslot"], fields["port"])
    vlans = [fields[k] for k in ("vlanid2", "vlanid") if fields.get(k) not in (None, "", "0")]
    return result + (" vlan " + ".".join(vlans) if vlans else "")


def _stamp(value):
    """Data jako tekst bez ułamków sekund."""
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else None


def _like(text):
    """Wzorzec LIKE z dosłownie traktowanymi znakami specjalnymi."""
    return str(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class LoginReports:
    """Odczyt logowań na osobnym połączeniu, żeby nie blokować CoA i Disconnect."""

    def __init__(self, config, logger, routers=None, cache=None, conn=None):
        """Zapamiętuje konfigurację; połączenie powstaje przy pierwszym zapytaniu."""
        cfg = config.get("radius", {}) or {}
        self.counters = str(cfg.get("login_counters", "pppoe_login_counters"))
        if not re.fullmatch(r"[\w.]+", self.counters):
            raise ValueError("radius.login_counters: niedozwolona nazwa")
        self.search_days = int(cfg.get("login_search_days", 30))
        self.routers = routers
        self.cache = cache
        self.conn = conn or DBConn("radius", (config.get("mysql", {}) or {}).get("radius"), logger)
        self._memo = {}
        self._lock = threading.Lock()

    def _nas_names(self):
        """Mapa adres NAS -> nazwa routera z konfiguracji."""
        status = getattr(self.routers, "status", None)
        names = {}
        for item in (status() if callable(status) else []):
            router = self.routers.get(item.get("name"))
            for address in (getattr(router, "radius_nas", None), getattr(router, "host", None)):
                if address:
                    names.setdefault(str(address), item.get("name"))
        return names

    def _online(self):
        """Loginy z aktywną sesją w pamięci MPAGR."""
        snapshot = self.cache.snapshot() if self.cache is not None else {}
        return {str(s.get("username") or "").lower() for s in snapshot.values()}

    def top(self, reply="rejected", days=1, limit=10):
        """Loginy z największą liczbą błędnych albo udanych logowań."""
        code = ACCEPT if reply == "accepted" else REJECT
        days, limit = max(1, min(int(days), 90)), max(1, min(int(limit), 500))
        key = (code, days, limit)
        with self._lock:
            hit = self._memo.get(key)
            if hit and time.monotonic() - hit[0] < TOP_TTL:
                return hit[1]
        since = (datetime.now() - timedelta(days=days - 1)).strftime("%Y-%m-%d")
        rows = self.conn.query_dict(
            "SELECT username, SUM(`count`) AS attempts, MAX(authday) AS last_day "
            "FROM " + self.counters + " WHERE reply = %s AND authday >= %s "
            "GROUP BY username ORDER BY attempts DESC LIMIT %s", (code, since, limit))
        online = self._online()
        result = {"reply": "accepted" if code == ACCEPT else "rejected", "days": days,
                  "since": since, "rows": [{
                      "login": row.get("username") or "",
                      "attempts": int(row.get("attempts") or 0),
                      "last_day": str(row.get("last_day") or ""),
                      "online": str(row.get("username") or "").lower() in online,
                  } for row in rows]}
        with self._lock:
            self._memo[key] = (time.monotonic(), result)
        return result

    def _usernames(self, clause, params, since):
        """Loginy z radacct spełniające warunek w oknie wyszukiwania."""
        rows = self.conn.query_dict(
            "SELECT DISTINCT username FROM radacct WHERE " + clause +
            " AND acctstarttime >= %s LIMIT 200", tuple(params) + (since,))
        return [row["username"] for row in rows]

    def _search(self, text):
        """Warunek na radpostauth dla frazy: login, adres IP albo MAC w dowolnym zapisie."""
        since = datetime.now() - timedelta(days=self.search_days)
        login = ["username LIKE %s"], ["%" + _like(text) + "%"]
        names = None
        if _IP_RE.match(text):
            exact = len(text.split(".")) == 4 and not text.endswith(".")
            names = self._usernames(
                "framedipaddress " + ("= %s" if exact else "LIKE %s"),
                [text if exact else _like(text) + "%"], since)
            login = [], []
        elif looks_like_mac(text):
            digits = mac_hex(text)
            if len(digits) == 12:
                variants = mac_variants(digits)
                names = self._usernames(
                    "callingstationid IN (%s)" % ",".join(["%s"] * len(variants)), variants, since)
                # Login IPoE to ten sam MAC w zapisie xxxx:xxxx:xxxx.
                login[0].append("username LIKE %s")
                login[1].append(variants[4] + "%")
            else:
                names = self._usernames(
                    "REPLACE(REPLACE(REPLACE(callingstationid, ':', ''), '-', ''), '.', '') LIKE %s",
                    [digits + "%"], since)
        clauses, params = login
        if names:
            clauses.append("username IN (%s)" % ",".join(["%s"] * len(names)))
            params += names
        if not clauses:
            return None
        return "(%s) AND authdate >= %%s" % " OR ".join(clauses), params + [since]

    def _attempts(self, where, params, limit, every):
        """Najnowsze próby; bez 'every' po jednej, ostatniej, na login."""
        picked, seen, last_id = [], set(), None
        for _ in range(SCAN_BATCHES):
            clauses, values = list(where), list(params)
            if last_id is not None:
                clauses.append("id < %s")
                values.append(last_id)
            size = limit if every else SCAN_BATCH
            rows = self.conn.query_dict(
                "SELECT id, username, reply, authdate FROM radpostauth" +
                (" WHERE " + " AND ".join(clauses) if clauses else "") +
                " ORDER BY id DESC LIMIT %s", tuple(values + [size]))
            for row in rows:
                name = str(row.get("username") or "").lower()
                if every or name not in seen:
                    seen.add(name)
                    picked.append(row)
                    if len(picked) >= limit:
                        return picked
            if len(rows) < size:
                break
            last_id = rows[-1]["id"]
        return picked

    def _sessions(self, attempts):
        """Sesje radacct loginów z udanych prób, pogrupowane po loginie."""
        accepted = [a for a in attempts if a.get("reply") == ACCEPT and a.get("authdate")]
        names = sorted({a["username"] for a in accepted if a.get("username")})
        if not names:
            return {}
        since = min(a["authdate"] for a in accepted) - timedelta(seconds=ACCT_SKEW)
        rows = self.conn.query_dict(
            "SELECT username, nasipaddress, nasportid, framedipaddress, callingstationid, "
            "acctstarttime, acctupdatetime, acctstoptime, acctsessiontime, acctterminatecause "
            "FROM radacct WHERE username IN (" + ",".join(["%s"] * len(names)) + ") "
            "AND acctstarttime >= %s ORDER BY acctstarttime", tuple(names + [since]))
        grouped = {}
        for row in rows:
            grouped.setdefault(str(row["username"]).lower(), []).append(row)
        return grouped

    def events(self, limit=100, status="all", q="", every=False):
        """Lista logowań ze stanem: ok (udane), rejected (błędne), ended (rozłączone)."""
        limit = max(1, min(int(limit), 500))
        where, params = [], []
        text = str(q or "").strip()
        if text:
            found = self._search(text)
            if found is None:
                return {"rows": []}
            where.append(found[0])
            params += found[1]
        if status == "rejected":
            where.append("reply <> %s")
            params.append(ACCEPT)
        elif status in ("ok", "ended"):
            where.append("reply = %s")
            params.append(ACCEPT)
        # Przy filtrze ok/ended część prób odpadnie po dołączeniu sesji.
        wanted = min(limit * 5, 1000) if status in ("ok", "ended") else limit
        attempts = self._attempts(where, params, wanted, every)
        sessions, names, rows = self._sessions(attempts), self._nas_names(), []
        for attempt in attempts:
            login, when = attempt.get("username") or "", attempt.get("authdate")
            accepted = attempt.get("reply") == ACCEPT
            session = None
            if accepted and when:
                low = when - timedelta(seconds=ACCT_SKEW)
                high = when + timedelta(seconds=ACCT_WINDOW)
                session = next((s for s in sessions.get(login.lower(), [])
                                if low <= s["acctstarttime"] <= high), None)
            state = "rejected" if not accepted else \
                "ended" if session and session.get("acctstoptime") else "ok"
            if status != "all" and state != status:
                continue
            item = {"login": login, "time": _stamp(when), "state": state}
            if session:
                nas = str(session.get("nasipaddress") or "")
                cause = str(session.get("acctterminatecause") or "")
                item.update({
                    "router": names.get(nas) or ("agr" + nas.rsplit(".", 1)[-1] if nas else ""),
                    "port": decode_port(session.get("nasportid")),
                    "ip": session.get("framedipaddress") or "",
                    "mac": mac_text(session.get("callingstationid")) or "",
                    "start": _stamp(session.get("acctstarttime")),
                    "update": _stamp(session.get("acctupdatetime")),
                    "stop": _stamp(session.get("acctstoptime")),
                    "seconds": session.get("acctsessiontime"),
                    "cause": cause_text(cause),
                    "cause_code": cause,
                })
            rows.append(item)
            if len(rows) >= limit:
                break
        return {"rows": rows}
