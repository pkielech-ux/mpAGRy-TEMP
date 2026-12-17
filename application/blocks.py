"""Ręczne blokady PPPoE w tabeli radius.deny_pppoe.

Wpis daje loginowi adres z puli blokad i prędkość blokady. Hasło jest losowane
przy dodaniu (RADIUS nie porównuje go z hasłem klienta) i nie jest odczytywane.
"""
import ipaddress
import re
import secrets
import unicodedata

from .db import DBConn
from .formats import full_mac

TABLE = "deny_pppoe"
OTHER_TABLES = ("wwnet_pppoe", "test_pppoe")
_LOGIN_RE = re.compile(r"[\x21-\x7e]{1,64}")


class BlockError(ValueError):
    """Błąd danych blokady; status to odpowiadający mu kod HTTP."""

    def __init__(self, message, status=422):
        super().__init__(message)
        self.status = status


def plain_text(value):
    """Opis bez polskich znaków, bo kolumna host ma kodowanie latin1."""
    text = str(value or "").replace("ł", "l").replace("Ł", "L")
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return " ".join(text.split())


def check_login(value):
    """Zwraca login gotowy do zapisu albo zgłasza BlockError."""
    login = str(value or "").strip()
    if not _LOGIN_RE.fullmatch(login):
        raise BlockError("login: od 1 do 64 znaków, bez spacji i polskich liter")
    local, at, _ = login.partition("@")
    if at and full_mac(local):
        raise BlockError("to login IPoE (MAC@domena), blokady dotyczą tylko PPPoE")
    return login


class DenyList:
    """Odczyt i zmiany w deny_pppoe oraz rozłączanie dotkniętej sesji."""

    def __init__(self, config, logger, cache=None, diag=None, conn=None):
        """Zapamiętuje konfigurację; połączenie powstaje przy pierwszym zapytaniu."""
        cfg = config.get("deny", {}) or {}
        self.network = ipaddress.ip_network(str(cfg.get("network", "192.168.120.0/23")))
        self.speed = str(cfg.get("speed", "64/64"))
        sources = (config.get("pppoe", {}) or {}).get("sources")
        self.in_sources = sources is None or "deny" in sources
        self.logger = logger
        self.cache = cache
        self.diag = diag
        self.conn = conn or DBConn("radius", (config.get("mysql", {}) or {}).get("radius"), logger)

    # Odczyt
    def _rows(self):
        """Wpisy tabeli bez haseł."""
        return self.conn.query_dict("SELECT ip, speed, host, login FROM " + TABLE)

    def _sessions(self):
        """Aktywne sesje z pamięci MPAGR."""
        return self.cache.snapshot() if self.cache is not None else {}

    def logins(self):
        """Zablokowane loginy małymi literami."""
        return {str(row["login"]).lower() for row in self._rows()}

    def _in_pool(self, value):
        """Adres z puli blokad albo None."""
        try:
            address = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return None
        return address if address in self.network else None

    def _taken(self, rows):
        """Adresy zajęte przez wpisy, inne proste źródła i aktywne sesje."""
        values = [row["ip"] for row in rows] + list(self._sessions())
        for table in OTHER_TABLES:
            try:
                values += [row["ip"] for row in self.conn.query_dict("SELECT ip FROM " + table)]
            except Exception as exc:
                self.logger.display("e3", "blokady: nie odczytano %s: %s" % (table, exc), "DB")
        return {address for address in map(self._in_pool, values) if address}

    def _next_free(self, taken):
        """Pierwszy wolny adres puli; pomija końcówki .0 i .255."""
        for address in self.network.hosts():
            if int(address) & 255 not in (0, 255) and address not in taken:
                return str(address)
        raise BlockError("brak wolnych adresów w %s" % self.network, 409)

    def next_ip(self):
        """Proponowany wolny adres."""
        return {"ip": self._next_free(self._taken(self._rows())), "network": str(self.network)}

    def list(self, q=""):
        """Wpisy posortowane po adresie, ze stanem sesji klienta."""
        online = {}
        for ip, session in self._sessions().items():
            online.setdefault(str(session.get("username") or "").lower(), []).append((ip, session))
        text = str(q or "").strip().lower()
        rows = []
        for row in self._rows():
            login, ip = str(row["login"]), str(row["ip"])
            if text and not any(text in str(v).lower() for v in (login, ip, row["host"])):
                continue
            found = online.get(login.lower(), [])
            # Sesja z innym adresem niż we wpisie nie dostała jeszcze blokady.
            state = "offline" if not found else \
                "blocked" if any(str(a) == ip for a, _ in found) else "pending"
            rows.append({"login": login, "ip": ip, "speed": str(row["speed"]),
                         "host": str(row["host"]), "state": state,
                         "session_ip": str(found[0][0]) if found else None,
                         "router": found[0][1].get("router") if found else None})

        def order(item):
            try:
                return (0, int(ipaddress.ip_address(item["ip"])))
            except ValueError:
                return (1, 0)

        rows.sort(key=order)
        return {"rows": rows, "network": str(self.network), "speed": self.speed,
                "in_sources": self.in_sources}

    # Zmiany
    def add(self, login, host, ip=None, disconnect=True):
        """Dodaje blokadę i opcjonalnie rozłącza trwającą sesję."""
        login = check_login(login)
        host = plain_text(host)
        if not host or len(host) > 64:
            raise BlockError("opis: od 1 do 64 znaków")
        wanted = str(ip or "").strip()
        if wanted and self._in_pool(wanted) is None:
            raise BlockError("adres %s nie należy do puli %s" % (wanted, self.network))
        for attempt in (1, 2, 3):
            rows = self._rows()
            if any(str(r["login"]).lower() == login.lower() for r in rows):
                raise BlockError("login %s jest już zablokowany" % login, 409)
            taken = self._taken(rows)
            if wanted:
                own = {self._in_pool(a) for a, s in self._sessions().items()
                       if str(s.get("username") or "").lower() == login.lower()}
                listed = {self._in_pool(r["ip"]) for r in rows}
                address = self._in_pool(wanted)
                if address in taken and (address in listed or address not in own):
                    raise BlockError("adres %s jest zajęty" % wanted, 409)
                chosen = str(address)
            else:
                chosen = self._next_free(taken)
            try:
                self.conn.query(
                    "INSERT INTO " + TABLE + " (ip, speed, host, login, password) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (chosen, self.speed, host, login, secrets.token_hex(12)), fetch=False)
                break
            except Exception as exc:
                # Ktoś zajął adres lub login między odczytem a zapisem.
                if "duplicate" not in str(exc).lower() or attempt == 3:
                    raise
        self.logger.display("p2", "dodano blokadę %s (%s)" % (login, chosen), "DENY")
        return {"login": login, "ip": chosen, "speed": self.speed, "host": host,
                "in_sources": self.in_sources,
                "disconnect": self._disconnect(login, "blokada") if disconnect else None}

    def remove(self, login, disconnect=True):
        """Usuwa blokadę i opcjonalnie rozłącza sesję, żeby klient połączył się od nowa."""
        text = str(login or "").strip()
        row = next((r for r in self._rows() if str(r["login"]).lower() == text.lower()), None)
        if row is None:
            raise BlockError("nie ma blokady dla %s" % text, 404)
        self.conn.query("DELETE FROM " + TABLE + " WHERE login = %s", (row["login"],), fetch=False)
        self.logger.display("p2", "usunięto blokadę %s (%s)" % (row["login"], row["ip"]), "DENY")
        return {"login": str(row["login"]), "ip": str(row["ip"]),
                "disconnect": self._disconnect(str(row["login"]), "zdjęcie blokady")
                if disconnect else None}

    def _disconnect(self, login, reason):
        """Rozłącza sesje o dokładnie tym loginie; błąd nie cofa zapisu w bazie."""
        if self.diag is None:
            return {"status": "error", "error": "brak modułu rozłączania"}
        try:
            results = self.diag.terminate_many([login], reason=reason) or []
        except Exception as exc:
            self.logger.display("e2", "rozłączenie %s: %s" % (login, exc), "DENY")
            return {"status": "error", "error": str(exc)}
        statuses = [r.get("status") for r in results]
        if not statuses or all(s == "not_found" for s in statuses):
            return {"status": "offline"}
        if all(s == "ok" for s in statuses):
            return {"status": "ok"}
        bad = next(r for r in results if r.get("status") != "ok")
        return {"status": bad.get("status") or "error",
                "error": str(bad.get("error") or bad.get("reason") or "")}
