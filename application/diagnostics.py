"""Diagnostyka MPAGR dla shella, web i API.

Kontrakt wyników:
  title, kv[{title,items}], tables[{title,columns,rows,align,footer,note}],
  notes[], error, count, show_count, results, summary.

Moduł obsługuje różne wersje ClientPPPoE: parent_iface wynika z
raw['inbound-if'] lub raw['access-interface'], a metody parent_iface,
backfill_from_raw, apply_deltas i normalize nie są wymagane. Brak IPv4,
IPv6 albo IPv6 PD nie jest błędem. Błędy bazy trafiają do notes zamiast
kończyć się odpowiedzią HTTP 500.
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time
from datetime import datetime
from types import SimpleNamespace

from .client import ClientPPPoE
from .formats import full_mac, ipoe_login, looks_like_mac, mac_hex



# Podinterfejsy dostępowe NE8000 (strona klientów).
ACCESS_IFACE_RE = re.compile(r"^virtual-ethernet\d+/\d+/2\.\d+$")

SHOW_FIELDS = {
    "ip": "pppoe_ip",
    "login": "username",
    "username": "username",
    "client": "client_id",
    "client_id": "client_id",
    "ip6": "pppoe_ip6",
    "ip6dp": "pppoe_ip6_dp",
    "pd": "pppoe_ip6_dp",
    "if": "iface",
    "iface": "iface",
    "mac": "mac",
    "router": "router",
    "band": "band",
    "state": "state",
    "group": "user_group",
    "user_group": "user_group",
    "type": "access_type",
    "desc": "description",
}

RADACCT_COLS = [
    "start", "stop", "ip", "session_id", "cause",
    "duration", "rx", "tx", "nas", "active",
]


RADACCT_ALIGN = {"duration": "r", "rx": "r", "tx": "r"}
NAT444_COLS = [
    "public_ip", "ports", "framed_ip", "session_id",
    "start", "stop", "active", "minutes",
]
NAT444_ALIGN = {"minutes": "r"}
NAT1N_COLS = ["external_ip", "start", "stop", "active"]
FW_COLS = ["id", "action", "proto", "src_ip", "sport", "dst_ip", "dport"]
FW_ALIGN = {"id": "r", "sport": "r", "dport": "r"}
ACTION_COLS = [
    "time", "id", "kind", "login", "ip", "method", "status", "ms", "nas", "error",
]
ACTION_ALIGN = {"ms": "r"}
SESS_COLS = [
    "login", "ip", "ip6 /64", "ip6 PD", "User-Group", "iface", "band",
    "uptime", "router", "grupa", "tryb", "client_id", "state", "uwagi",
]
LONG_FIELDS = {"output", "raw", "steps"}

# NE8000 podaje brak limitu czasu sesji jako największą liczbę 32-bitową.
UNLIMITED_TIME = 0xFFFFFFFF
# Zapas przed chwilą zalogowania przy szukaniu wpisów radacct i NAT444.
LOGIN_MARGIN = 300
BLOCKED_ROWS = 500
STAT_DEFAULTS = {
    "username": "", "pppoe_ip": "", "router": None, "band": None, "state": None,
    "uptime": None, "rx_bytes": 0, "tx_bytes": 0, "pppoe_ip6": None,
    "pppoe_ip6_dp": None, "user_group": None, "iface": "", "raw": {}, "db": {},
    "ipv6_released": {},
}


def _is_ip(value):
    """Sprawdza, czy tekst jest adresem IP."""
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _bare_mac(text):
    """Usuwa separatory, żeby 0200:0000:0001 i 0200-0000-0001 były tym samym."""
    return re.sub(r"[:.\-]", "", text)


def _access_type(session):
    """Zwraca typ dostępu sesji; starsze wpisy cache bez typu to PPPoE."""
    return "ipoe" if session.get("access_type") == "ipoe" else "pppoe"


def _action_group(status):
    """Zalicza status akcji do grupy: ok, err albo skipped."""
    status = str(status or "").lower()
    if status == "ok":
        return "ok"
    if status in ("skipped", "reported"):
        return "skipped"
    return "err"


def _actions_by_hour(actions, now=None):
    """Liczy akcje z ostatnich 24 godzin w przedziałach godzinowych."""
    now = now or time.time()
    buckets, index = [], {}
    for back in range(23, -1, -1):
        moment = datetime.fromtimestamp(now - back * 3600)
        key = moment.strftime("%Y%m%d%H")
        bucket = {"label": moment.strftime("%H:00"), "ok": 0, "err": 0, "skipped": 0}
        buckets.append(bucket)
        index[key] = bucket
    for action in actions or []:
        stamp = action.get("ts")
        if not stamp:
            continue
        bucket = index.get(datetime.fromtimestamp(stamp).strftime("%Y%m%d%H"))
        if bucket is not None:
            bucket[_action_group(action.get("status"))] += 1
    return buckets


def _table(title, columns, rows, align=None, footer=None, note=None):
    """Buduje blok tabeli zgodny z kontraktem wyników."""
    result = []
    for row in rows or []:
        if isinstance(row, dict):
            result.append([row.get(column) for column in columns])
        else:
            result.append(list(row))
    block = {"title": title, "columns": list(columns), "rows": result}
    if align:
        block["align"] = align
    if footer:
        block["footer"] = list(footer)
    if note:
        block["note"] = note
    return block


def _kv(title, items):
    """Buduje blok par klucz-wartość."""
    return {
        "title": title,
        "items": [[str(key), "" if value is None else str(value)]
                  for key, value in items],
    }


def _iso(timestamp):
    """Zamienia czas uniksowy na zapis ISO."""
    try:
        if timestamp is None:
            return None
        return datetime.fromtimestamp(float(timestamp)).isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _ts(value):
    """Zamienia datę lub liczbę na czas uniksowy."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("T", " ")
    if not text:
        return None
    for fmt in (
        "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
        "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M",
    ):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            pass
    try:
        return float(text)
    except ValueError:
        return None


def _short(value, limit=90):
    """Skraca tekst do limitu znaków."""
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def _band_text(value):
    """Formatuje pasmo down/up w kbps."""
    if value is None or value == "":
        return "-"
    try:
        down, up = str(value).split("/")[:2]
        return "%s/%s kbps" % (int(float(down)), int(float(up)))
    except (ValueError, TypeError, AttributeError):
        return str(value)


def _band_pair(client):
    """Zwraca (down, up) sesji."""
    method = getattr(client, "band_pair", None)
    if callable(method):
        try:
            return method()
        except Exception:
            pass
    value = getattr(client, "band", None)
    if not value:
        return None, None
    try:
        down, up = str(value).split("/")[:2]
        return int(float(down)), int(float(up))
    except (ValueError, TypeError, AttributeError):
        return None, None


def _human_duration(seconds):
    """Formatuje czas w sekundach jako [Nd ]HH:MM:SS."""
    if seconds is None:
        return "-"
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return "-"
    negative = seconds < 0
    seconds = abs(seconds)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    result = (
        "%dd %02d:%02d:%02d" % (days, hours, minutes, secs)
        if days else "%02d:%02d:%02d" % (hours, minutes, secs)
    )
    return ("-" if negative else "") + result


def _human_duration_long(seconds):
    """Formatuje czas jako liczby z jednostkami d, h, min, s."""
    if seconds is None:
        return "-"
    try:
        seconds = abs(int(seconds))
    except (TypeError, ValueError):
        return "-"
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    parts = []
    if days:
        parts.append("%dd" % days)
    if hours:
        parts.append("%dh" % hours)
    if minutes:
        parts.append("%dmin" % minutes)
    if secs or not parts:
        parts.append("%ds" % secs)
    return " ".join(parts)


def _human_bytes(value):
    """Formatuje liczbę bajtów z jednostką binarną."""
    try:
        value = float(value or 0)
    except (TypeError, ValueError):
        value = 0.0
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if abs(value) < 1024.0:
            return "%.1f %s" % (value, unit)
        value /= 1024.0
    return "%.1f PiB" % value


def _hms_to_seconds(value):
    """Zamienia uptime z NE8000 i accel na sekundy.

    Obsługiwane formaty: '01:24:02', '546:55:32', '58.12:41:32' (58 dni),
    '1d 02:03:04', '3600' oraz liczby.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if not text or text in ("-", "n/a", "unknown"):
        return None

    match = re.fullmatch(r"(\d+)\.(\d{1,2}):(\d{1,2}):(\d{1,2})", text)
    if match:
        days, hours, minutes, seconds = (int(x) for x in match.groups())
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(
        r"(\d+)\s*d(?:ay)?s?[, ]\s*(\d{1,2}):(\d{1,2}):(\d{1,2})",
        text,
        flags=re.I,
    )
    if match:
        days, hours, minutes, seconds = (int(x) for x in match.groups())
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(r"(\d{1,6}):(\d{1,2}):(\d{1,2})", text)
    if match:
        hours, minutes, seconds = (int(x) for x in match.groups())
        return hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(r"(\d{1,6}):(\d{1,2})", text)
    if match:
        minutes, seconds = (int(x) for x in match.groups())
        return minutes * 60 + seconds

    if text.isdigit():
        return int(text)
    return None


def _action_login(item):
    """Zwraca login z rekordu akcji."""
    for key in ("login", "username", "user"):
        value = (item or {}).get(key)
        if value:
            return value
    return ""


def _action_error(item):
    """Zwraca opis błędu akcji albo pusty napis."""
    item = item or {}
    for key in ("error", "exception", "detail"):
        if item.get(key):
            return item[key]
    status = str(item.get("status") or "")
    if status in ("error", "blocked", "not_found", "timeout", "skipped"):
        reason = item.get("reason")
        return "status=%s%s" % (status, " (%s)" % reason if reason else "")
    return ""


def _session_iface(session):
    """Interfejs sesji z cache: dla accel VLAN (inbound-if), dla NE8000 iface."""
    if str(session.get("router_kind") or "").lower() == "accel":
        raw = session.get("raw") or {}
        parent = raw.get("inbound_if") or raw.get("inbound-if")
        if parent and parent != "-":
            return str(parent).lower()
    return str(session.get("iface") or "").lower()


def _natural(text):
    """Klucz sortowania, w którym .29 stoi przed .2994."""
    return [(0, int(part)) if part.isdigit() else (1, part)
            for part in re.split(r"(\d+)", str(text))]


def _parent_interface(client):
    """Zwraca interfejs nadrzędny sesji do statystyk.

    Bez atrybutu parent_iface korzysta z inbound-if (accel), potem
    access-interface (NE8000), a na końcu z iface.
    """
    explicit = getattr(client, "parent_iface", None)
    if explicit:
        return explicit

    raw = getattr(client, "raw", None)
    if not isinstance(raw, dict):
        raw = {}
    for key in (
        "inbound-if", "inbound_if", "access-interface", "access_interface",
        "User access interface", "interface",
    ):
        value = raw.get(key)
        if value not in (None, "", "-"):
            return str(value)

    for key in ("access-user-basic-info", "basic"):
        nested = raw.get(key)
        if isinstance(nested, dict):
            for subkey in ("access-interface", "interface"):
                if nested.get(subkey):
                    return str(nested[subkey])
    return getattr(client, "iface", None) or "-"


def _json_client(client, include_raw=False):
    """Zwraca sesję jako słownik."""
    if hasattr(client, "to_dict"):
        try:
            return client.to_dict(include_raw=include_raw)
        except TypeError:
            try:
                return client.to_dict()
            except Exception:
                pass
        except Exception:
            pass
    result = dict(vars(client))
    if not include_raw:
        result["raw"] = {}
    return result


IPV6_LABELS = (
    ("ndra", "pppoe_ip6", "IPv6"),
    ("pd", "pppoe_ip6_dp", "IPv6 PD"),
)


def marks_text(marks):
    """Łączy etykiety oznaczeń do tabeli; sam brak IPv6 widać już w kolumnie."""
    return ", ".join(mark["label"] for mark in marks if mark["level"] != "none")


def session_marks(client, block_profiles=("64/64", "32/32"),
                  block_groups=("pppoe-deny",)):
    """Zwraca oznaczenia sesji: blokadę i stan IPv6 względem bazy.

    Klient jest zablokowany, gdy ma na routerze prędkość blokady, należy do grupy
    blokad albo ma blokadę w bazie. Każde oznaczenie ma code, label, level
    ("bad", "info" lub "none") i title.
    """
    db = getattr(client, "db", None) or {}
    band = str(getattr(client, "band", None) or "")
    group = str(getattr(client, "user_group", None) or "").strip().lower()
    limited = band in set(block_profiles)
    denied = group in {str(name).lower() for name in block_groups}
    db_off = db.get("started") is not None and not db["started"]
    marks = []

    def add(code, label, level, title):
        marks.append({"code": code, "label": label, "level": level, "title": title})

    if limited or denied or db_off:
        reasons = []
        if denied:
            reasons.append("User-Group %s" % group)
        if limited:
            reasons.append("na routerze %s" % band)
        if db_off:
            reasons.append("blokada w bazie")
        label = "BLOKADA"
        if not (limited or denied):
            label = "BLOKADA (router %s)" % (band or "?")
            reasons.append("router nie ma jeszcze prędkości blokady")
        elif limited and db.get("band") and db["band"] not in set(block_profiles):
            reasons.append("w bazie już %s" % db["band"])
        add("blocked", label, "bad", ", ".join(reasons))

    released = getattr(client, "ipv6_released", None) or {}
    for key, attr, name in IPV6_LABELS:
        wanted = db.get(attr)
        used = getattr(client, attr, None)
        if not wanted:
            if used and db.get("src") in ("isas", "mms"):
                add("ipv6_mismatch_%s" % key, "%s spoza bazy" % name, "bad",
                    "w bazie brak, na routerze %s" % used)
            elif not used:
                title = ("zwolniony (Released) %s" % released[key]
                         if released.get(key) else "brak na routerze i w bazie")
                add("ipv6_none_%s" % key, "brak %s" % name, "none", title)
            continue
        if not used:
            reason = ("zwolniony (Released) %s" % released[key]
                      if released.get(key) else "brak na routerze")
            add("ipv6_unused_%s" % key, "%s nieużywany" % name, "info",
                "w bazie %s, na routerze %s" % (wanted, reason))
        elif used != wanted:
            add("ipv6_mismatch_%s" % key, "%s inny niż w bazie" % name, "bad",
                "w bazie %s, na routerze %s" % (wanted, used))
    return marks


class Diagnostics:
    """Buduje widoki diagnostyczne i rozłącza sesje."""
    def __init__(self, ctx, logger=None):
        """Odczytuje limity i zakresy z sekcji "pppoe"."""
        self.ctx = ctx
        self.logger = logger
        cfg = ((getattr(ctx, "cfg", {}) or {}).get("pppoe") or {})
        # Wartości z pppoe.diagnostics mają pierwszeństwo przed wpisami wprost w pppoe.
        cfg = {**cfg, **(cfg.get("diagnostics") or {})}

        self.nat444_days = int(cfg.get("nat444_days", 7))
        self.radacct_days = int(cfg.get("radacct_days", 60))
        self.timeline_days = int(cfg.get("timeline_days", 7))
        self.timeline_fallback_days = int(cfg.get("timeline_fallback_days", 30))
        self.history_limit = int(cfg.get("history_limit", 10))
        self.max_targets = int(cfg.get("max_targets", 25))
        self.action_limit = int(cfg.get("action_limit", 100))
        self.sessions_limit = max(1, min(int(cfg.get("sessions_limit", 50)), 5000))
        self.sessions_sort = str(cfg.get("sessions_sort", "uptime"))
        self.sessions_direction = (
            "desc" if str(cfg.get("sessions_direction", "asc")).lower() == "desc"
            else "asc")
        self.stats_cache_seconds = max(0, int(cfg.get("stats_cache_seconds", 30)))
        self._stats_memo = None
        self._stats_lock = threading.Lock()
        self._stats_running = False

        self.block_profiles = tuple(
            str(value) for value in (cfg.get("block_profiles") or ["64/64", "32/32"]))
        self.block_groups = tuple(
            str(value) for value in (cfg.get("block_groups") or ["pppoe-deny"]))

        self.last_radacct_error = None

    def ui_settings(self):
        """Zwraca ustawienia domyślne konsoli web."""
        return {
            "sessions_limit": self.sessions_limit,
            "sessions_sort": self.sessions_sort,
            "sessions_direction": self.sessions_direction,
            "nat444_days": self.nat444_days,
            "timeline_days": self.timeline_days,
        }

    def _marks(self, client):
        """Zwraca oznaczenia sesji według skonfigurowanych profili blokady."""
        return session_marks(client, self.block_profiles, self.block_groups)

    def _log(self, kind, message):
        """Zapisuje komunikat w logu."""
        if self.logger is not None:
            try:
                self.logger.log(kind, message, "DIAG")
            except Exception:
                pass

    def _sessions(self):
        """Zwraca sesje z cache (bez pełnego RAW)."""
        try:
            cache = self.ctx.cache
            return getattr(cache, "snapshot", cache.all)() or {}
        except Exception as exc:
            self._log("exception", "cache: %s" % exc)
            return {}

    @staticmethod
    def _to_client(session):
        """Odtwarza ClientPPPoE z danych cache."""
        try:
            return ClientPPPoE.from_dict(session)
        except Exception:
            return SimpleNamespace()

    def _call(self, method, *args, **kwargs):
        """Wywołuje metodę bazy; przy braku lub błędzie zwraca None."""
        function = getattr(self.ctx.db, method, None)
        if not callable(function):
            return None
        try:
            return function(*args, **kwargs)
        except Exception as exc:
            self._log("exception", "%s: %s" % (method, exc))
            return None

    def routers(self):
        """Zwraca listę routerów ze stanem."""
        result = []
        try:
            statuses = self.ctx.routers.status()
        except Exception as exc:
            self._log("exception", "routers: %s" % exc)
            return result
        for info in statuses or []:
            result.append({
                "name": info.get("name"),
                "host": info.get("host"),
                "port": info.get("port"),
                "alive": bool(info.get("alive")),
                "last_ok": info.get("last_ok"),
                "last_error": info.get("last_error"),
                "kind": info.get("kind"),
                "group": info.get("group"),
                "mode": info.get("mode"),
            })
        return result

    def router_name(self, value):
        """Zamienia nazwę, host lub host:port na nazwę routera."""
        if not value:
            return None
        needle = str(value).strip().lower()
        for item in self.routers():
            names = {
                str(item.get("name") or "").lower(),
                str(item.get("host") or "").lower(),
                ("%s:%s" % (item.get("host"), item.get("port"))).lower(),
            }
            if needle in names:
                return item["name"]
        return None

    def _cache_age(self):
        """Zwraca wiek cache."""
        try:
            return self.ctx.cache.age()
        except Exception:
            return "?"

    def _jobs_size(self):
        """Zwraca długość kolejki zadań."""
        try:
            return self.ctx.jobs.size()
        except Exception:
            return "?"

    def _ppp_attr(self, name):
        """Zwraca atrybut obiektu PPP."""
        return getattr(getattr(self.ctx, "ppp", None), name, None)

    def _version(self):
        """Zwraca wersję aplikacji."""
        try:
            return self.ctx.status().get("version")
        except Exception:
            return "?"

    def _descriptions(self, router_name):
        """Zwraca opisy interfejsów routera wczytane przy starcie ({nazwa: opis})."""
        getter = getattr(getattr(self.ctx, "routers", None), "get", None)
        router = getter(router_name) if callable(getter) else None
        return getattr(router, "interface_descriptions", None) or {}

    def interfaces(self, router=None):
        """Zwraca interfejsy do podpowiedzi: dostępowe NE8000 i te, na których są sesje."""
        wanted = (self.router_name(router) or router or "").lower()
        found = {}

        def entry(router_name, iface):
            """Zwraca wpis listy dla pary router i interfejs."""
            return found.setdefault((router_name, iface), {
                "router": router_name, "name": iface, "sessions": 0,
                "description": self._descriptions(router_name).get(iface, "")})

        for info in self.routers():
            name = info.get("name")
            if wanted and str(name).lower() != wanted:
                continue
            for iface in self._descriptions(name):
                # Sesje PPPoE i IPoE trafiają na podinterfejsy dostępowe /2.
                if ACCESS_IFACE_RE.match(iface):
                    entry(name, iface)
        for session in self._sessions().values():
            if not isinstance(session, dict):
                continue
            name = session.get("router")
            iface = _session_iface(session)
            if not name or not iface or (wanted and str(name).lower() != wanted):
                continue
            entry(name, iface)["sessions"] += 1
        return sorted(found.values(),
                      key=lambda item: (item["router"], _natural(item["name"])))

    def _match(self, field="login", match="", router=None):
        """Zwraca sesje z cache, których pole zawiera podany tekst."""
        key = str(field or "login").strip().lower()
        if key in ("", "all", "*", "any"):
            attr = None
        else:
            attr = SHOW_FIELDS.get(key)
            if attr is None:
                raise ValueError(
                    "nieznane pole %r (dozwolone: %s)"
                    % (field, ", ".join(sorted(SHOW_FIELDS)))
                )

        needle = str(match or "").strip().lower()
        if attr in (None, "username"):
            needle = ipoe_login(needle).lower()
        # MAC szukany w dowolnym zapisie: polem "mac" albo wpisany w szukanie po loginie.
        mac_needle = None
        if attr == "mac":
            needle = mac_hex(needle) or _bare_mac(needle)
        elif attr in (None, "username") and looks_like_mac(needle):
            mac_needle = mac_hex(needle)
        router_resolved = self.router_name(router) or router
        router_needle = str(router_resolved or "").lower() or None
        found = []

        exact_iface = False
        if attr == "iface" and needle:
            if re.match(r"ve\d", needle):
                needle = "virtual-ethernet" + needle[2:]
            # Pełna nazwa interfejsu trafia tylko w niego (0/1/2.29 to nie 0/1/2.2994).
            exact_iface = any(item["name"] == needle for item in self.interfaces())

        for session in self._sessions().values():
            if not isinstance(session, dict):
                continue
            if router_needle and str(session.get("router") or "").lower() != router_needle:
                continue

            if attr is None and not needle:
                found.append(session)
                continue

            if exact_iface:
                if needle in (_session_iface(session),
                              str(session.get("iface") or "").lower()):
                    found.append(session)
                continue

            values = [session.get(attr)] if attr else list(session.values())
            if attr == "iface":
                # Interfejs sesji, VLAN accela i opis interfejsu z routera.
                parent = _session_iface(session)
                values += [parent,
                           self._descriptions(session.get("router")).get(parent, "")]
            nested = session.get("db")
            if attr and isinstance(nested, dict):
                values.append(nested.get(attr))
            haystack = " ".join("" if value is None else str(value)
                                for value in values).lower()
            if attr == "mac":
                haystack = _bare_mac(haystack)
            elif attr == "access_type":
                haystack = haystack or "pppoe"

            if not needle or needle in haystack or (
                    mac_needle and mac_needle in _bare_mac(str(session.get("mac") or "").lower())):
                found.append(session)
        return found

    def _full_session(self, session):
        """Zwraca sesję z pełnym RAW prosto z Redisa, jeśli cache to umożliwia."""
        getter = getattr(self.ctx.cache, "get", None)
        if callable(getter) and session.get("pppoe_ip"):
            try:
                return getter(session["pppoe_ip"]) or session
            except Exception as exc:
                self._log("exception", "cache: %s" % exc)
        return session

    def _match_ident(self, ident):
        """Zwraca sesje o dokładnie podanym IP albo loginie."""
        ident = ipoe_login(ident).lower()
        if not ident:
            return []
        if _is_ip(ident):
            found = self._sessions().get(ident)
            if isinstance(found, dict):
                return [found]
        exact_ip = [
            session for session in self._match("ip", ident)
            if str(session.get("pppoe_ip") or "").lower() == ident
        ]
        if exact_ip:
            return exact_ip
        return [
            session for session in self._match("login", ident)
            if str(session.get("username") or "").lower() == ident
        ]

    def resolve_ident(self, ident):
        """Zamienia MAC w dowolnym zapisie na login; login i IP zostają."""
        text = ipoe_login(ident)
        digits = full_mac(text)
        if not digits:
            return text
        lowered = text.lower()
        sessions = [s for s in self._sessions().values() if isinstance(s, dict)]
        # Bywają loginy wyglądające jak MAC - wtedy login ma pierwszeństwo.
        if any(str(s.get("username") or "").lower() == lowered for s in sessions):
            return text
        for session in sessions:
            if _bare_mac(str(session.get("mac") or "").lower()) == digits and session.get("username"):
                return session["username"]
        return self._call("username_by_mac", digits) or text

    def _radacct(self, ident, days=None, limit=None, active_only=False, since=None):
        """Pobiera historię radacct; błąd zapisuje w last_radacct_error."""
        self.last_radacct_error = None
        days = int(days or self.radacct_days)
        limit = int(limit or self.history_limit)
        extra = {} if since is None else {"since": since}

        try:
            rows = self.ctx.db.pppoe_history(
                ident=ident,
                days=days,
                limit=limit,
                active_only=active_only,
                **extra,
            ) or []
        except TypeError:
            try:
                rows = self.ctx.db.pppoe_history(
                    ident,
                    days=days,
                    limit=limit,
                ) or []
            except Exception as exc:
                self.last_radacct_error = "%s: %s" % (
                    type(exc).__name__, exc,
                )
                rows = []
        except Exception as exc:
            self.last_radacct_error = "%s: %s" % (
                type(exc).__name__, exc,
            )
            rows = []

        if self.last_radacct_error:
            self.logger.log(
                "exception",
                "radacct: %s" % self.last_radacct_error,
                "DIAG",
            )
            return []

        for row in rows:
            active = bool(row.get("active"))
            row["active"] = "ACTIVE" if active else "CLOSED"
            if active:
                # Otwarta sesja nie ma jeszcze czasu trwania.
                row["duration"] = "—"
        return rows

    def _stats_key(self):
        """Zwraca znacznik wersji danych w cache."""
        try:
            return (self.ctx.cache.updated_at(), self.ctx.cache.count())
        except Exception:
            return None

    def invalidate_stats(self):
        """Wymusza przeliczenie statystyk przy następnym zapytaniu."""
        self._stats_memo = None

    def stats(self):
        """Zwraca statystyki sesji, licząc je najwyżej raz na stats_cache_seconds.

        Gdy zapamiętany wynik jest trochę starszy, jest zwracany od razu,
        a nowy liczy się w tle.
        """
        memo = self._stats_memo
        key = self._stats_key()
        ttl = self.stats_cache_seconds
        if memo is not None and ttl and key is not None:
            age = time.time() - memo[1]
            if memo[0] == key or age < ttl:
                return self._stats_fresh(memo[2])
            if age < 10 * ttl:
                if not self._stats_running:
                    self._stats_running = True
                    threading.Thread(target=self._stats_recompute, daemon=True).start()
                return self._stats_fresh(memo[2])
        with self._stats_lock:
            # Inne zapytanie mogło policzyć wynik w czasie oczekiwania.
            memo = self._stats_memo
            if memo is not None and ttl and key is not None and memo[0] == key:
                return self._stats_fresh(memo[2])
            result = self._stats_compute()
            self._stats_memo = (key, time.time(), result)
        return self._stats_fresh(result)

    def _stats_recompute(self):
        """Liczy statystyki w tle."""
        try:
            with self._stats_lock:
                key = self._stats_key()
                result = self._stats_compute()
                self._stats_memo = (key, time.time(), result)
        except Exception as exc:
            self._log("exception", "stats: %s" % exc)
        finally:
            self._stats_running = False

    def _stats_fresh(self, result):
        """Uzupełnia zapamiętany wynik o bieżący stan usługi."""
        live = {
            "cache_age": self._cache_age(),
            "last_cycle": self._ppp_attr("last_summary"),
            "last_error": self._ppp_attr("last_error"),
            "jobs": self._jobs_size(),
        }
        return {**result, "dashboard": {**result["dashboard"], **live}}

    def _stats_compute(self):
        """Buduje statystyki sesji z cache."""
        # Pola sesji w cache są już wyliczone, więc statystyki nie odtwarzają
        # obiektów ClientPPPoE z RAW (to był najwolniejszy etap).
        clients = [
            SimpleNamespace(**{**STAT_DEFAULTS, **session})
            for session in self._sessions().values()
            if isinstance(session, dict)
        ]

        per_router = {}
        ipoe_router = {}
        for client in clients:
            name = getattr(client, "router", None) or "?"
            per_router[name] = per_router.get(name, 0) + 1
            if getattr(client, "access_type", None) == "ipoe":
                ipoe_router[name] = ipoe_router.get(name, 0) + 1
        ipoe_total = sum(ipoe_router.values())

        router_rows = []
        total = 0
        for info in self.routers():
            count = per_router.get(info["name"], 0)
            total += count
            router_rows.append([
                info["name"],
                "%s:%s" % (info["host"], info["port"]),
                "UP" if info["alive"] else "DOWN",
                count,
                time.strftime("%H:%M:%S", time.localtime(info["last_ok"]))
                if info.get("last_ok") else "-",
                _short(info.get("last_error") or "", 60),
            ])

        buckets = {
            "< 5 min": 0,
            "5 min - 1 h": 0,
            "1 h - 1 d": 0,
            "1 d - 7 d": 0,
            "7 d - 30 d": 0,
            ">= 30 d": 0,
            "brak": 0,
        }
        interfaces = {}
        bands = {}
        states = {}
        rx_total = 0
        tx_total = 0

        for client in clients:
            seconds = _hms_to_seconds(getattr(client, "uptime", None))
            if seconds is None:
                buckets["brak"] += 1
            elif seconds < 300:
                buckets["< 5 min"] += 1
            elif seconds < 3600:
                buckets["5 min - 1 h"] += 1
            elif seconds < 86400:
                buckets["1 h - 1 d"] += 1
            elif seconds < 7 * 86400:
                buckets["1 d - 7 d"] += 1
            elif seconds < 30 * 86400:
                buckets["7 d - 30 d"] += 1
            else:
                buckets[">= 30 d"] += 1

            band = getattr(client, "band", None) or "brak"
            bands[band] = bands.get(band, 0) + 1
            state = getattr(client, "state", None) or "?"
            states[state] = states.get(state, 0) + 1

            iface = str(_parent_interface(client) or "-")
            router = getattr(client, "router", None) or "?"
            key = (router, iface)
            if key not in interfaces:
                interfaces[key] = {
                    "sessions": 0,
                    "rx": 0,
                    "tx": 0,
                    "band": set(),
                }
            interfaces[key]["sessions"] += 1
            rx = getattr(client, "rx_bytes", 0) or 0
            tx = getattr(client, "tx_bytes", 0) or 0
            interfaces[key]["rx"] += rx
            interfaces[key]["tx"] += tx
            if band != "brak":
                interfaces[key]["band"].add(band)
            rx_total += rx
            tx_total += tx

        top_rx = sorted(
            clients,
            key=lambda item: getattr(item, "rx_bytes", 0) or 0,
            reverse=True,
        )[:10]
        top_tx = sorted(
            clients,
            key=lambda item: getattr(item, "tx_bytes", 0) or 0,
            reverse=True,
        )[:10]

        interface_rows = [
            [
                router,
                iface,
                item["sessions"],
                _human_bytes(item["rx"]),
                _human_bytes(item["tx"]),
                ",".join(sorted(item["band"])) or "-",
                self._descriptions(router).get(iface.lower(), ""),
            ]
            for (router, iface), item in sorted(
                interfaces.items(), key=lambda pair: (pair[0][0], pair[0][1])
            )
        ]

        marks = {id(client): self._marks(client) for client in clients}
        blocked = [
            client for client in clients
            if any(mark["code"] == "blocked" for mark in marks[id(client)])
        ]
        ipv6_unused = sum(
            1 for client in clients
            if any(mark["code"].startswith("ipv6_unused") for mark in marks[id(client)]))

        config = getattr(self.ctx, "cfg", {}) or {}
        orphan_policy = (config.get("pppoe") or {}).get("orphan_policy", "report")
        with_nd = sum(1 for client in clients if client.pppoe_ip6)
        with_pd = sum(1 for client in clients if client.pppoe_ip6_dp)
        dashboard = {
            "computed_at": _iso(time.time()),
            "sessions": len(clients),
            "pppoe": len(clients) - ipoe_total,
            "ipoe": ipoe_total,
            "blocked": len(blocked),
            "ipv6_nd": with_nd,
            "ipv6_pd": with_pd,
            "ipv6_unused": ipv6_unused,
            "rx": _human_bytes(rx_total),
            "tx": _human_bytes(tx_total),
            "orphan_policy": orphan_policy,
            "dry_run": bool(config.get("dry_run")),
            "version": self._version(),
            "routers": [
                {"name": row[0], "up": row[2] == "UP", "sessions": row[3],
                 "ipoe": ipoe_router.get(row[0], 0), "error": row[5]}
                for row in router_rows
            ],
            "bands": sorted(
                bands.items(), key=lambda item: (-item[1], str(item[0]))),
            "actions_24h": _actions_by_hour(self.actions(500)),
        }

        return {
            "title": "pppoe stats",
            "dashboard": dashboard,
            "kv": [_kv("Podsumowanie", [
                ("sesje w cache", len(clients)),
                ("PPPoE / IPoE", "%s / %s" % (len(clients) - ipoe_total, ipoe_total)),
                ("wiek cache [s]", self._cache_age()),
                (
                    "per router",
                    ", ".join(
                        "%s=%s" % (key, value)
                        for key, value in sorted(per_router.items())
                    ) or "-",
                ),
                (
                    "w stanach",
                    ", ".join(
                        "%s=%s" % (key, value)
                        for key, value in sorted(states.items())
                    ) or "-",
                ),
                ("z IPv6 ND", with_nd),
                ("z IPv6 PD", with_pd),
                ("zablokowani", len(blocked)),
                ("IPv6 w bazie, nieużywany", ipv6_unused),
                (
                    "ruch RX / TX",
                    "%s / %s" % (_human_bytes(rx_total), _human_bytes(tx_total)),
                ),
                ("ostatni cykl", self._ppp_attr("last_summary") or "-"),
                ("ostatni błąd", self._ppp_attr("last_error") or "-"),
                ("kolejka jobs", self._jobs_size()),
                ("orphan_policy", orphan_policy),
                ("dry_run", config.get("dry_run")),
                ("wersja", dashboard["version"]),
            ])],
            "tables": [
                _table(
                    "Routery",
                    ["router", "adres", "stan", "sesje", "last_ok", "błąd"],
                    router_rows,
                    align={"sesje": "r"},
                    footer=["SUM", "", "", total, "", ""],
                ),
                _table(
                    "Interfejsy",
                    ["router", "interfejs", "sesje", "rx", "tx", "band", "opis"],
                    interface_rows,
                    align={"sesje": "r"},
                ),
                _table(
                    "Uptime sesji",
                    ["bucket", "sesje"],
                    [[key, value] for key, value in buckets.items()],
                    align={"sesje": "r"},
                ),
                dict(_table(
                    "Top 10 RX",
                    ["login", "ip", "rx", "tx"],
                    [
                        [
                            getattr(client, "username", "-"),
                            getattr(client, "pppoe_ip", "-"),
                            _human_bytes(getattr(client, "rx_bytes", 0)),
                            _human_bytes(getattr(client, "tx_bytes", 0)),
                        ]
                        for client in top_rx
                    ],
                    align={"rx": "r", "tx": "r"},
                ), marks=[marks[id(client)] for client in top_rx]),
                dict(_table(
                    "Top 10 TX",
                    ["login", "ip", "tx", "rx"],
                    [
                        [
                            getattr(client, "username", "-"),
                            getattr(client, "pppoe_ip", "-"),
                            _human_bytes(getattr(client, "tx_bytes", 0)),
                            _human_bytes(getattr(client, "rx_bytes", 0)),
                        ]
                        for client in top_tx
                    ],
                    align={"tx": "r", "rx": "r"},
                ), marks=[marks[id(client)] for client in top_tx]),
                dict(_table(
                    "Klienci w blokadzie",
                    ["login", "ip", "band", "router", "uwagi"],
                    [
                        [
                            client.username,
                            client.pppoe_ip,
                            client.band or "-",
                            client.router or "-",
                            marks_text(marks[id(client)]),
                        ]
                        for client in blocked[:BLOCKED_ROWS]
                    ],
                ), marks=[marks[id(client)] for client in blocked[:BLOCKED_ROWS]]),
                _table(
                    "Prędkości (down/up)",
                    ["band", "sesje"],
                    [
                        [key, value]
                        for key, value in sorted(
                            bands.items(), key=lambda item: (-item[1], item[0])
                        )[:12]
                    ],
                    align={"sesje": "r"},
                ),
            ],
        }

    @staticmethod
    def _sort_value(session, field):
        """Zwraca klucz sortowania sesji; None oznacza brak wartości."""
        if field == "uptime":
            return _hms_to_seconds(session.get("uptime"))
        if field in ("ip", "pppoe_ip"):
            try:
                return int(ipaddress.ip_address(session.get("pppoe_ip")))
            except (ValueError, TypeError):
                return None
        if field in ("pppoe_ip6", "pppoe_ip6_dp"):
            try:
                network = ipaddress.ip_network(str(session.get(field)), strict=False)
            except (ValueError, TypeError):
                return None
            return int(network.network_address), network.prefixlen
        if field in ("client", "client_id"):
            try:
                return int(session.get("client_id"))
            except (TypeError, ValueError):
                return None
        if field == "band":
            try:
                down, up = str(session.get("band")).split("/")[:2]
                return float(down), float(up)
            except (ValueError, TypeError):
                return None
        if field == "login":
            field = "username"
        text = str(session.get(field) or "").strip().lower()
        if not text or text == "-":
            return None
        # Liczby porównywane jako liczby: VE0/1/0.2 przed VE0/1/0.10.
        return tuple(int(part) if part.isdigit() else part
                     for part in re.split(r"(\d+)", text))

    def _sort_sessions(self, sessions, field, descending):
        """Sortuje sesje; te bez wartości w polu są na końcu w obu kierunkach."""
        keyed, empty = [], []
        for session in sessions:
            key = self._sort_value(session, field)
            if key is None:
                empty.append(session)
            else:
                keyed.append((key, session))
        keyed.sort(key=lambda item: item[0], reverse=descending)
        return [session for _, session in keyed] + empty

    def show(self, field="login", match="", router=None, limit=200,
             sort="uptime", direction="desc", include_raw=True, page=1,
             access_type="all"):
        """Buduje listę sesji spełniających kryterium."""
        router_resolved = self.router_name(router)
        sessions = self._match(field, match, router_resolved or router)

        wanted = str(access_type or "all").strip().lower()
        if wanted not in ("all", "pppoe", "ipoe"):
            raise ValueError("nieznany typ %r (dozwolone: all, pppoe, ipoe)" % access_type)
        types = {"pppoe": 0, "ipoe": 0}
        for session in sessions:
            types[_access_type(session)] += 1
        if wanted != "all":
            sessions = [s for s in sessions if _access_type(s) == wanted]

        allowed_sort = {
            "uptime", "login", "ip", "pppoe_ip", "pppoe_ip6", "pppoe_ip6_dp",
            "router", "band", "client", "client_id", "state", "iface", "user_group",
        }
        if sort not in allowed_sort:
            sort = "uptime"
        direction = "asc" if str(direction).lower() == "asc" else "desc"
        sessions = self._sort_sessions(sessions, sort, direction == "desc")

        limit = max(1, min(int(limit or 200), 5000))
        pages = max(1, (len(sessions) + limit - 1) // limit)
        page = max(1, min(int(page or 1), pages))
        offset = (page - 1) * limit
        returned = []
        for session in sessions[offset:offset + limit]:
            session = dict(session)
            session["marks"] = self._marks(self._to_client(session))
            parent = _session_iface(session)
            if parent != str(session.get("iface") or "").lower():
                session["vlan"] = parent
            session["iface_descr"] = self._descriptions(session.get("router")).get(parent, "")
            if not include_raw:
                session["raw"] = {}
            returned.append(session)
        rows = [
            [
                session.get("username"),
                session.get("pppoe_ip"),
                session.get("pppoe_ip6") or "-",
                session.get("pppoe_ip6_dp") or "-",
                session.get("user_group") or "-",
                session.get("iface") or "-",
                session.get("band") or "-",
                _human_duration(session.get("uptime")),
                session.get("router") or "-",
                session.get("router_group") or "-",
                session.get("router_mode") or "-",
                session.get("client_id") or "-",
                session.get("state") or "-",
                marks_text(session["marks"]) or "-",
            ]
            for session in returned
        ]

        result = {
            "title": "pppoe show",
            "count": len(sessions),
            "returned": len(returned),
            "limit": limit,
            "page": page,
            "pages": pages,
            "offset": offset,
            "type": wanted,
            "types": types,
            "sort": sort,
            "direction": direction,
            "kv": [],
            "show_count": True,
            "rows": returned,
            "tables": [
                _table(
                    "pppoe show %s '%s'%s" % (
                        field, match,
                        " router=%s" % router_resolved if router_resolved else "",
                    ),
                    SESS_COLS,
                    rows,
                    align={"band": "c", "uptime": "r"},
                )
            ],
        }
        if router and not router_resolved:
            result["notes"] = [
                "nieznany router '%s', przeszukano wszystkie (%s)"
                % (
                    router,
                    ", ".join(item["name"] for item in self.routers()) or "brak",
                )
            ]
        return result

    @staticmethod
    def _login_since(uptime, days):
        """Zwraca początek okna zapytań dla sesji starszej niż days dni, inaczej None."""
        if uptime is None:
            return None
        now = time.time()
        since = now - uptime - LOGIN_MARGIN
        if since >= now - days * 86400:
            return None
        return datetime.fromtimestamp(since).replace(microsecond=0)

    def _offline_client(self, result, ident, days, limit):
        """Uzupełnia diagnostykę loginu lub IP bez aktywnej sesji w cache."""
        hist = self._radacct(ident, days=days, limit=limit)
        span = max(days, self.radacct_days)
        if not hist and not self.last_radacct_error and span > days:
            hist = self._radacct(ident, days=span, limit=limit)
            if hist:
                result["notes"].append(
                    "brak sesji w %s dni, pokazano ostatnie z %s dni" % (days, span))
                days = span
        error = self.last_radacct_error
        result["session"] = None
        result["history"] = hist

        current = next(
            (row for row in hist if row.get("active") == "ACTIVE"),
            hist[0] if hist else None,
        )
        is_active = bool(current) and current.get("active") == "ACTIVE"
        if is_active:
            alert = {"code": "nocache", "level": "warn", "label": "BRAK W CACHE",
                     "title": "radacct pokazuje aktywną sesję, której nie ma "
                              "w ostatnim odczycie z routerów"}
        else:
            stopped = (current or {}).get("stop")
            alert = {"code": "offline", "level": "bad", "label": "OFFLINE",
                     "title": "brak aktywnej sesji PPPoE"
                              + (", ostatnia zakończona %s" % stopped if stopped else "")}
        result["alerts"] = [alert]

        if current:
            result["kv"].append(_kv("Ostatnia sesja", [
                ("stan", "ONLINE w radacct (brak w cache)" if is_active
                else "OFFLINE (brak sesji w cache)"),
                ("login", current.get("username") or ident),
                ("IPv4", current.get("ip") or "-"),
                ("MAC", current.get("mac") or "-"),
                ("router / NAS", current.get("nas") or "-"),
                ("session_id", current.get("session_id") or "-"),
                ("acctuniqueid", current.get("unique_id") or "-"),
                ("początek sesji", current.get("start") or "-"),
                ("koniec sesji", current.get("stop") or "nadal aktywna"),
                ("powód zakończenia", current.get("cause") or "-"),
                ("czas trwania", current.get("duration") or "—"),
                ("RX / TX", "%s / %s" % (
                    current.get("rx") or "-",
                    current.get("tx") or "-",
                )),
            ]))
        else:
            result["notes"].append(
                "brak aktywnej sesji w cache dla %s; brak wpisów w radacct "
                "za ostatnie %s dni" % (ident, span)
            )

        username = (current or {}).get("username")
        if not username and not _is_ip(ident):
            username = str(ident)
        client_id = self._call("client_id_by_username", username) if username else None
        customer = self._call("client_info", client_id) if client_id else None
        if customer:
            result["kv"].append(self._customer_block(customer))

        if error:
            result["notes"].append("radacct: %s" % error)

        if hist:
            result["tables"].append(_table(
                "Historia sesji, ostatnie %s dni" % days,
                RADACCT_COLS,
                hist,
                align=RADACCT_ALIGN,
            ))
        if current and current.get("session_id"):
            nat = self._call("nat444_by_session", current["session_id"]) or []
            if nat:
                result["tables"].append(_table(
                    "NAT444 ostatniej sesji", NAT444_COLS, nat, align=NAT444_ALIGN))
        return result

    @staticmethod
    def _customer_block(customer):
        """Buduje blok z danymi abonenta."""
        return _kv("Abonent (ISAS)", [
            ("kod klienta", customer.get("client_code")),
            ("nazwa", customer.get("name")),
            ("adres", customer.get("address")),
            ("ID", customer.get("id")),
        ])

    @staticmethod
    def _client_card(client, marks, uptime, connected_at, nat_active, customer):
        """Zwraca dane sesji w postaci dla karty klienta (liczby zamiast tekstów)."""
        db = getattr(client, "db", None) or {}
        released = getattr(client, "ipv6_released", None) or {}
        rates = getattr(client, "rates", None) or {}

        def pair(band):
            try:
                down, up = str(band).split("/")[:2]
                return [int(float(down)), int(float(up))]
            except (ValueError, TypeError):
                return None

        def speed(family):
            down = rates.get("%s_outbound" % family)
            up = rates.get("%s_inbound" % family)
            return None if down is None and up is None else [down or 0, up or 0]

        total = None
        if rates:
            total = [getattr(client, "download_kbps", 0),
                     getattr(client, "upload_kbps", 0)]

        prefixes = []
        for key, attr, label in (("ndra", "pppoe_ip6", "IPv6 ND /64"),
                                 ("pd", "pppoe_ip6_dp", "IPv6 PD")):
            prefixes.append({
                "label": label,
                "used": getattr(client, attr, None),
                "db": db.get(attr),
                "released": released.get(key),
                "mark": next((mark for mark in marks if mark["code"].startswith("ipv6_")
                              and mark["code"].endswith("_%s" % key)), None),
            })

        limit = getattr(client, "time_limit", None)
        remain = getattr(client, "time_remain", None)
        time_limit = None
        if any(isinstance(value, int) and value >= UNLIMITED_TIME
               for value in (limit, remain)):
            time_limit = {"unlimited": True}
        elif limit is not None or remain is not None:
            used = (max(0, limit - remain)
                    if limit is not None and remain is not None else None)
            time_limit = {
                "unlimited": False, "limit": limit, "remain": remain, "used": used,
                "limit_text": _human_duration(limit),
                "remain_text": _human_duration(remain),
                "used_text": _human_duration(used),
            }

        blocked = next((mark for mark in marks if mark["code"] == "blocked"), None)
        nat1n = next((row.get("external_ip") for row in getattr(client, "nat1n", None) or []
                      if row.get("active")), None)
        return {
            "login": client.username,
            "access_type": getattr(client, "access_type", None) or "pppoe",
            "ip": client.pppoe_ip,
            "mac": getattr(client, "mac", None),
            "client_id": getattr(client, "client_id", None),
            "user_group": getattr(client, "user_group", None),
            "router": getattr(client, "router", None),
            "interface": _parent_interface(client),
            "state": getattr(client, "state", None),
            "started": getattr(client, "started", None),
            "blocked": blocked,
            "uptime": uptime,
            "connected_at": str(connected_at).replace("T", " ") if connected_at else None,
            "band": pair(getattr(client, "band", None)),
            "band_db": pair(db.get("band")),
            "rate": total,
            "rate_ipv4": speed("ipv4"),
            "rate_ipv6": speed("ipv6"),
            # RX to ruch pobrany przez klienta, TX - wysłany.
            "rx_bytes": getattr(client, "rx_bytes", 0) or 0,
            "tx_bytes": getattr(client, "tx_bytes", 0) or 0,
            "rx_pkts": getattr(client, "rx_pkts", 0) or 0,
            "tx_pkts": getattr(client, "tx_pkts", 0) or 0,
            "ipv6": prefixes,
            "nat444": nat_active,
            "nat1n": nat1n,
            "time_limit": time_limit,
            "customer": customer,
        }

    def cache_age(self):
        """Wiek danych sesji w sekundach (od ostatniego odczytu z routerów) albo None."""
        try:
            return self.ctx.cache.age()
        except Exception:
            return None

    @staticmethod
    def _connected_at(client, uptime):
        """Czas rozpoczęcia sesji: z routera, a bez niego wyliczony z czasu trwania."""
        connected_at = None
        method = getattr(client, "connected_at", None)
        if callable(method):
            try:
                connected_at = method()
            except Exception:
                pass
        if not connected_at and uptime is not None:
            connected_at = _iso(time.time() - uptime)
        return connected_at

    @staticmethod
    def _nat_active(client):
        """Aktywne przydzielenie NAT444 (z sesji albo z wcześniej odczytanych wierszy)."""
        method = getattr(client, "nat_active", None)
        if callable(method):
            try:
                found = method()
                if found:
                    return found
            except Exception:
                pass
        for row in getattr(client, "nat444", None) or []:
            if row.get("active"):
                return "%s:%s-%s" % (row.get("public_ip"), row.get("port_start"),
                                     row.get("port_end"))
        return None

    def _card_for(self, client, marks, uptime, connected_at, nat_active, customer):
        """Karta klienta: ta sama w pełnej diagnostyce i w szybkim odczycie."""
        card = self._client_card(
            client, marks,
            uptime=None if uptime is None else _human_duration(uptime),
            connected_at=connected_at, nat_active=nat_active, customer=customer)
        card["interface_descr"] = self._descriptions(client.router).get(
            str(_parent_interface(client)).lower(), "")
        return card

    def quick(self, ident):
        """Skrót diagnostyczny klienta tylko z pamięci MPAGR: bez bazy abonentów, RADIUS i routerów.

        Zwraca te same karty co client(), bez danych abonenta, oraz wiek danych sesji.
        """
        ident = self.resolve_ident(ident)
        result = {"ident": str(ident), "found": False, "cards": [],
                  "cache_age": self.cache_age()}
        for session in self._match_ident(ident)[:5]:
            client = self._to_client(self._full_session(session))
            uptime = _hms_to_seconds(getattr(client, "uptime", None))
            card = self._card_for(client, self._marks(client), uptime,
                                  self._connected_at(client, uptime),
                                  self._nat_active(client), None)
            result["cards"].append(card)
        result["found"] = bool(result["cards"])
        return result

    def client(self, ident, days=None, include_raw=False, history=None):
        """Buduje pełną diagnostykę abonenta."""
        ident = self.resolve_ident(ident)
        days = int(days or 60)
        limit = int(history or self.history_limit)
        result = {
            "title": "client show %s" % ident,
            "ident": str(ident),
            "days": days,
            "found": False,
            "kv": [],
            "tables": [],
            "notes": [],
            "cache_age": self.cache_age(),
        }

        sessions = self._match_ident(ident)
        if not sessions:
            return self._offline_client(result, ident, days, limit)

        result["found"] = True
        for session in sessions:
            session = self._full_session(session)
            client = self._to_client(session)
            uptime = _hms_to_seconds(getattr(client, "uptime", None))
            since = self._login_since(uptime, days)
            extra = {} if since is None else {"since": since}
            window = "od %s" % since if since else "%s dni" % days
            client.nat444 = self._call(
                "nat444_by_ip", client.pppoe_ip, days=days, **extra) or []
            is_accel = str(getattr(client, "router_kind", "") or "").lower() == "accel"
            client.nat1n = (
                self._call("nat1n_actual", client.pppoe_ip) or []
                if is_accel else []
            )
            firewall = self._call("fw_forward_list", client.pppoe_ip) or []

            customer = (getattr(client, "db", {}) or {}).get("customer")
            if customer is None:
                client_id = getattr(client, "client_id", None) or self._call(
                    "client_id_by_username", client.username
                )
                customer = self._call("client_info", client_id) if client_id else None

            hist = self._radacct(client.username, days=days, limit=limit, since=since)
            if self.last_radacct_error:
                result["notes"].append("radacct: %s" % self.last_radacct_error)

            connected_at = self._connected_at(client, uptime)

            down, up = _band_pair(client)
            marks = self._marks(client)
            result.setdefault("alerts", []).extend(
                mark for mark in marks if mark["level"] != "none")
            blocked = next(
                (mark for mark in marks if mark["code"] == "blocked"), None)
            db_data = getattr(client, "db", {}) or {}
            released = getattr(client, "ipv6_released", {}) or {}

            def ipv6_text(key, attr):
                """Opisuje prefiks używany, zwolniony i ten z bazy."""
                text = getattr(client, attr, None) or "brak"
                if released.get(key):
                    text = "nieużywany (zwolniony: %s)" % released[key]
                if db_data.get(attr) and db_data[attr] != getattr(client, attr, None):
                    text += " · w bazie: %s" % db_data[attr]
                return text

            result["kv"].append(_kv("Sesja: %s" % client.username, [
                ("login", client.username),
                ("typ dostępu", "IPoE" if getattr(client, "access_type", None) == "ipoe"
                 else "PPPoE"),
                ("User-Group", getattr(client, "user_group", None) or "-"),
                ("client_id", getattr(client, "client_id", None)),
                ("ip (framed)", client.pppoe_ip),
                ("MAC", getattr(client, "mac", None)),
                ("interfejs", _parent_interface(client)),
                ("opis interfejsu", self._descriptions(client.router).get(
                    str(_parent_interface(client)).lower()) or "-"),
                ("router", getattr(client, "router", None)),
                ("stan", getattr(client, "state", None)),
                ("blokada", "TAK - %s" % blocked["title"] if blocked else "nie"),
                ("started", getattr(client, "started", None)),
                ("uptime", _human_duration(uptime) if uptime is not None else "-"),
                ("połączony od", connected_at or "-"),
            ]))

            nat_active = self._nat_active(client)

            result["kv"].append(_kv("Adresy", [
                ("IPv4", client.pppoe_ip),
                ("IPv6 ND /64", ipv6_text("ndra", "pppoe_ip6")),
                ("IPv6 PD", ipv6_text("pd", "pppoe_ip6_dp")),
                ("MAC (calling-station-id)", getattr(client, "mac", None)),
                ("NAT444 (aktywne)", nat_active or "-"),
                (
                    "NAT 1:1/1:N (aktywny ext IP)",
                    next(
                        (row.get("external_ip") for row in client.nat1n
                         if row.get("active")),
                        "-",
                    ) if is_accel else "-",
                ),
            ]))

            rate_text = "-"
            method = getattr(client, "rate_text", None)
            if callable(method):
                try:
                    rate_text = method()
                except Exception:
                    pass
            real_v4 = "-"
            real_v6 = "-"
            if callable(method):
                try:
                    real_v4 = method("ipv4")
                    real_v6 = method("ipv6")
                except Exception:
                    pass

            result["kv"].append(_kv("Prędkości i ruch", [
                ("band (router)", _band_text(getattr(client, "band", None))),
                ("band (baza)", _band_text((getattr(client, "db", {}) or {}).get("band"))),
                ("download/upload (real)", rate_text),
                ("download/upload (real) ipv4", real_v4),
                ("download/upload (real) ipv6", real_v6),
                (
                    "RX / TX",
                    "%s / %s" % (
                        _human_bytes(getattr(client, "rx_bytes", 0)),
                        _human_bytes(getattr(client, "tx_bytes", 0)),
                    ),
                ),
                (
                    "pakiety RX / TX",
                    "%s / %s" % (
                        getattr(client, "rx_pkts", 0) or 0,
                        getattr(client, "tx_pkts", 0) or 0,
                    ),
                ),
            ]))

            limits = [getattr(client, "time_limit", None),
                      getattr(client, "time_remain", None)]
            if any(isinstance(value, int) and value >= UNLIMITED_TIME
                   for value in limits):
                result["kv"].append(_kv("Limit czasu sesji", [
                    ("limit", "brak limitu"),
                ]))
            elif any(value is not None for value in limits):
                result["kv"].append(_kv("Limit czasu sesji", [
                    (
                        "Session time limit",
                        client.time_limit_text()
                        if callable(getattr(client, "time_limit_text", None))
                        else client.time_limit,
                    ),
                    (
                        "pozostało",
                        client.time_remain_text()
                        if callable(getattr(client, "time_remain_text", None))
                        else client.time_remain,
                    ),
                    (
                        "wykorzystano",
                        client.time_used_text()
                        if callable(getattr(client, "time_used_text", None))
                        else "-",
                    ),
                    ("State", getattr(client, "state", None) or "-"),
                ]))

            if customer:
                result["kv"].append(self._customer_block(customer))

            result.setdefault("cards", []).append(self._card_for(
                client, marks, uptime, connected_at, nat_active,
                self._customer_block(customer)["items"] if customer else None))

            if hist:
                result["tables"].append(
                    _table(
                        "Historia sesji, %s" % (window if since else "ostatnie %s dni" % days),
                        RADACCT_COLS,
                        hist,
                        align=RADACCT_ALIGN,
                    )
                )
            if client.nat444:
                result["tables"].append(
                    _table(
                        "NAT444 (%s)" % (window if since else "ostatnie %s dni" % days),
                        NAT444_COLS,
                        client.nat444,
                        align=NAT444_ALIGN,
                    )
                )
            if is_accel and client.nat1n:
                result["tables"].append(
                    _table(
                        "Historia NAT 1:N",
                        NAT1N_COLS,
                        client.nat1n,
                    )
                )
            if firewall:
                result["tables"].append(
                    _table("Reguły firewalla (forward)", FW_COLS, firewall, align=FW_ALIGN)
                )
            if include_raw and isinstance(getattr(client, "raw", None), dict):
                rows = [
                    [key, value]
                    for key, value in sorted(client.raw.items())
                    if not str(key).startswith("_")
                ]
                result["tables"].append(
                    _table(
                        "Parametry z routera (%s)" % len(rows),
                        ["parametr", "wartość"],
                        rows,
                    )
                )
            result["session"] = _json_client(client, include_raw=include_raw)
        return result

    def nat444(self, ip=None, days=None, limit=200, active_only=False, login=None):
        """Zwraca przypisania NAT444 klienta podanego adresem IP albo loginem.

        Wynik zawiera wszystkie przypisania aktywne oraz zakończone w ostatnich
        days dniach.
        """
        query = str(ip or login or "").strip()
        if not _is_ip(query):
            query = self.resolve_ident(query)
        days = int(days or self.nat444_days)
        limit = int(limit or 200)
        notes = []
        if not query:
            rows = []
            notes.append("podaj adres IP klienta albo login")
        elif _is_ip(query):
            rows = self._call(
                "nat444_by_ip", query, days=days, limit=limit,
                active_only=active_only) or []
        else:
            rows, notes = self._nat444_by_login(query, days, limit, active_only)
        notes.append("aktywne" if active_only else
                     "aktywne oraz zakończone w ostatnich %s dniach" % days)
        return {
            "title": "nat444 %s" % query,
            "count": len(rows),
            "kv": [],
            "notes": notes,
            "show_count": True,
            "tables": [
                _table(
                    "NAT444 dla %s" % query,
                    NAT444_COLS,
                    rows,
                    align=NAT444_ALIGN,
                )
            ],
            "rows": rows,
        }

    def _nat444_by_login(self, login, days, limit, active_only):
        """Szuka NAT444 dla adresów, które login miał w oknie czasowym.

        Z adresu dzielonego w czasie z innym abonentem brane są tylko wpisy
        należące do sesji podanego loginu.
        """
        now = time.time()
        windows = {}
        ids = set()
        for session in self._match_ident(login):
            uptime = _hms_to_seconds(session.get("uptime"))
            start = now - uptime if uptime is not None else now - days * 86400
            if session.get("pppoe_ip"):
                windows.setdefault(session["pppoe_ip"], []).append((start, now))
            if session.get("session_id"):
                ids.add(session["session_id"])
        for row in self._radacct(login, days=days, limit=200):
            if row.get("session_id"):
                ids.add(row["session_id"])
            if row.get("ip") and row.get("start_ts"):
                windows.setdefault(row["ip"], []).append(
                    (row["start_ts"], row.get("stop_ts") or now))
        notes = []
        if self.last_radacct_error:
            notes.append("radacct: %s" % self.last_radacct_error)
        if not windows:
            notes.append(
                "brak sesji loginu %s w cache i radacct z %s dni" % (login, days))
            return [], notes

        found = []
        for address, spans in sorted(windows.items()):
            first = min(start for start, _ in spans) - LOGIN_MARGIN
            extra = {}
            if first < now - days * 86400:
                extra["since"] = datetime.fromtimestamp(first).replace(microsecond=0)
            for row in self._call(
                    "nat444_by_ip", address, days=days, limit=1000,
                    active_only=active_only, **extra) or []:
                start = _ts(row.get("start"))
                stop = _ts(row.get("stop")) or now
                if row.get("session_id") in ids or (start is not None and any(
                        start < end + LOGIN_MARGIN and stop > begin - LOGIN_MARGIN
                        for begin, end in spans)):
                    found.append(row)
        found.sort(key=lambda row: str(row.get("start") or ""), reverse=True)
        found.sort(key=lambda row: not row.get("active"))
        notes.append("login %s, adresy: %s" % (login, ", ".join(sorted(windows))))
        return found[:limit], notes

    def nat444_find(self, public_ip, port, when=None, limit=500):
        """Wyszukuje, kto korzystał z publicznego IP i portu."""
        data = self._call(
            "nat444_find",
            public_ip,
            port,
            when=when,
            limit=limit,
        ) or {}
        rows = data.get("rows") or []
        if not data.get("session_id"):
            unique = sorted({row.get("session_id") for row in rows if row.get("session_id")})
            if len(unique) == 1:
                data["session_id"] = unique[0]
        data.setdefault("count", len(rows))
        data.setdefault("title", "nat444 find %s:%s" % (public_ip, port))
        data["tables"] = [_table(data["title"], NAT444_COLS, rows,
                                  align=NAT444_ALIGN)]
        return data

    def nat444_lookup(self, public_ip, port, when=None, limit=500):
        """Zwraca wszystkie przypisania publicznego IP i portu."""
        data = self._call(
            "nat444_lookup",
            public_ip,
            port,
            when=when,
            limit=limit,
        ) or {}
        rows = data.get("rows") or []
        data.setdefault("count", len(rows))
        data.setdefault(
            "title", "nat444 lookup %s:%s" % (public_ip, port)
        )
        data["tables"] = [
            _table(data["title"], NAT444_COLS, rows, align=NAT444_ALIGN)
        ]
        return data

    def history(self, ident, days=None, limit=None, active_only=False):
        """Zwraca historię radacct, w razie braku poszerzając okno."""
        ident = self.resolve_ident(ident)
        days = int(days or 60)
        limit = int(limit or self.history_limit)
        rows = self._radacct(ident, days=days, limit=limit,
                             active_only=active_only)
        notes = [
            "szukano po login, acctuniqueid, acctsessionid i IPv4; okno %s dni, limit %s"
            % (days, limit)
        ]
        error = self.last_radacct_error
        if not rows and not error:
            span = max(days, self.timeline_fallback_days)
            rows = self._radacct(ident, days=span, limit=limit,
                                 active_only=active_only)
            error = self.last_radacct_error
            if rows:
                notes.append("brak w %s dni, okno poszerzono do %s dni" % (days, span))
        if error:
            notes.append("błąd radacct: %s" % error)
        result = {
            "title": "radacct %s" % ident,
            "count": len(rows),
            "kv": [],
            "notes": notes,
            "show_count": True,
            "tables": [
                _table(
                    "radacct: %s (%s sesji)" % (ident, len(rows)),
                    RADACCT_COLS,
                    rows,
                    align=RADACCT_ALIGN,
                )
            ],
            "rows": rows,
        }
        if error and not rows:
            result["error"] = "radacct: %s" % error
        return result

    @staticmethod
    def _merge_runs(items, gap=180, now=None):
        """Łączy kolejne sesje z tym samym IP przy przerwie do gap sekund."""
        now = now or time.time()
        runs = []
        for item in sorted(items, key=lambda row: row["start_ts"]):
            start = float(item["start_ts"])
            stop = float(item.get("stop_ts") or now)
            if runs and runs[-1]["ip"] == item["ip"] and \
                    start - runs[-1]["stop_ts"] <= gap:
                runs[-1]["stop_ts"] = max(runs[-1]["stop_ts"], stop)
            else:
                runs.append({"ip": item["ip"], "start_ts": start, "stop_ts": stop})
        return runs

    def timeline(self, ident, days=None):
        """Buduje oś czasu sesji, adresacji i NAT."""
        ident = self.resolve_ident(ident)
        now = time.time()
        req_days = int(days or self.timeline_days)
        notes = []
        timings = []
        mark = [time.time()]

        def step(name):
            """Zapisuje czas etapu do logu diagnostycznego."""
            timings.append("%s %.2fs" % (name, time.time() - mark[0]))
            mark[0] = time.time()

        shown_days = req_days
        hist = self._radacct(ident, days=req_days, limit=2000)
        error = self.last_radacct_error
        if not hist and not error:
            span = max(req_days, self.timeline_fallback_days)
            hist = self._radacct(ident, days=span, limit=2000)
            error = self.last_radacct_error
            if hist:
                shown_days = span
                notes.append(
                    "brak sesji w %s dni, okno poszerzono do %s dni"
                    % (req_days, span)
                )
        if error:
            notes.append("radacct: %s" % error)

        step("radacct")
        sessions = self._match_ident(ident)
        client = self._to_client(sessions[0]) if sessions else None
        step("cache")
        login = client.username if client else (
            hist[0].get("username") if hist else None
        )
        ip = client.pppoe_ip if client else (hist[0].get("ip") if hist else None)

        # Dane obejmują całe sesje, a wykres tylko wybrane okno.
        window_from = now - shown_days * 86400
        uptime = _hms_to_seconds(getattr(client, "uptime", None)) if client else None
        connected = now - uptime if uptime else None
        data_from = min(window_from, connected - LOGIN_MARGIN) if connected else window_from

        def bar(from_ts, to_ts, label, kind, meta=None):
            """Buduje pojedynczy odcinek osi czasu."""
            return {
                "from_ts": float(from_ts),
                "to_ts": float(to_ts or now),
                "from": _iso(from_ts),
                "to": _iso(to_ts or now),
                "label": label or "",
                "kind": kind,
                "meta": meta or {},
            }

        session_bars = []
        for item in hist:
            if not item.get("start_ts"):
                continue
            session_bars.append(
                bar(
                    item["start_ts"],
                    item.get("stop_ts"),
                    item.get("cause") or (
                        "active" if item.get("active") else ""
                    ),
                    "active" if item.get("active") else "done",
                    {
                        key: item.get(key)
                        for key in ("ip", "session_id", "nas", "duration", "rx", "tx")
                    },
                )
            )
        if client and uptime and not any(
                bar_item["kind"] == "active" for bar_item in session_bars):
            session_bars.append(
                bar(
                    now - uptime,
                    now,
                    "active (cache)",
                    "active",
                    {"ip": client.pppoe_ip, "source": "cache"},
                )
            )

        raw_v4 = [
            {
                "ip": item["ip"],
                "start_ts": item["start_ts"],
                "stop_ts": item.get("stop_ts"),
            }
            for item in hist
            if item.get("start_ts") and item.get("ip")
        ]
        merged = [run for run in self._merge_runs(raw_v4, now=now)
                  if run["stop_ts"] > window_from]
        ipv4_bars = [
            bar(run["start_ts"], run["stop_ts"], run["ip"], "v4")
            for run in merged
        ]
        if client and not ipv4_bars:
            ipv4_bars.append(
                bar(now - (uptime or 0), now, client.pppoe_ip, "v4",
                    {"source": "cache"})
            )

        samples = []
        store = getattr(self.ctx, "history", None)
        if login and store is not None:
            try:
                # Przy długim oknie baza łączy próbki o tych samych wartościach.
                samples = store.series(
                    login, since=data_from - 3600, limit=50000,
                    bucket=int((now - data_from) // 3000)) or []
            except Exception as exc:
                self._log("exception", "history: %s" % exc)
        samples.sort(key=lambda sample: sample.get("ts") or 0)
        step("historia")
        if not samples and not hist:
            notes.append("brak próbek historii MPAGR, pojawią się po kilku cyklach poll")

        def runs(field, kind):
            """Zamienia próbki historii na odcinki o stałej wartości pola."""
            output = []
            current = None
            for sample in samples:
                value = sample.get(field)
                if value in (None, ""):
                    continue
                timestamp = sample.get("ts")
                if current is None or current["label"] != str(value):
                    if current is not None:
                        current["to_ts"] = float(timestamp)
                        current["to"] = _iso(timestamp)
                        output.append(current)
                    current = bar(timestamp, None, str(value), kind)
            if current is not None:
                output.append(current)
            attr = {"ip6": "pppoe_ip6", "ip6dp": "pppoe_ip6_dp"}.get(field, field)
            value = getattr(client, attr, None) if client else None
            if value and connected:
                if not output:
                    output.append(
                        bar(connected, now, str(value), kind, {"source": "cache"}))
                elif attr.startswith("pppoe_ip6") and output[0]["label"] == str(value) \
                        and output[0]["from_ts"] > connected:
                    # Prefiks sesji obowiązuje od zalogowania, także sprzed próbek.
                    output[0]["from_ts"] = float(connected)
                    output[0]["from"] = _iso(connected)
            return [item for item in output if item["to_ts"] > window_from]

        nat_bars = []
        if ip:
            for row in self._call(
                    "nat444_by_ip", ip, days=shown_days, limit=1000) or []:
                start_ts = row.get("start_ts") or _ts(row.get("start"))
                if not start_ts:
                    continue
                nat_bars.append(
                    bar(
                        start_ts,
                        row.get("stop_ts") or _ts(row.get("stop")),
                        "%s:%s-%s" % (
                            row.get("public_ip"),
                            row.get("port_start"),
                            row.get("port_end"),
                        ),
                        "active" if row.get("active") else "nat",
                        row,
                    )
                )

        step("nat444")
        nat1n_bars = []
        if ip:
            for row in self._call("nat1n_actual", ip, limit=200) or []:
                start_ts = _ts(row.get("start"))
                if not start_ts:
                    continue
                nat1n_bars.append(
                    bar(
                        start_ts,
                        _ts(row.get("stop")),
                        row.get("external_ip"),
                        "active" if row.get("active") else "nat",
                        row,
                    )
                )

        session_bars = [item for item in session_bars if item["to_ts"] > window_from]
        nat_bars = [item for item in nat_bars if item["to_ts"] > window_from]
        nat1n_bars = [item for item in nat1n_bars if item["to_ts"] > window_from]

        ips = [run["ip"] for run in merged]
        summary = {
            "sessions": len(session_bars),
            "ip_changes": max(0, len(ips) - 1),
            "unique_ips": len(set(ips)),
            "samples": len(samples),
            "nat444": len(nat_bars),
        }
        if summary["ip_changes"]:
            notes.append(
                "zmian IPv4 w oknie: %s (unikalnych adresów: %s)"
                % (summary["ip_changes"], summary["unique_ips"])
            )

        step("nat1n")
        self._log("debug", "timeline %s (%s dni): %s" % (ident, req_days, ", ".join(timings)))

        return {
            "ident": str(ident),
            "login": login,
            "ip": ip,
            "from": _iso(window_from),
            "to": _iso(now),
            "from_ts": window_from,
            "to_ts": now,
            "days": req_days,
            "samples": len(samples),
            "sessions": hist,
            "notes": notes,
            "summary": summary,
            "lanes": [
                {"id": "session", "label": "Sesje PPPoE", "css": "sess",
                 "bars": session_bars},
                {"id": "ipv4", "label": "IPv4 (adresacja)", "css": "v4",
                 "bars": ipv4_bars},
                {"id": "ipv6_nd", "label": "IPv6 ND /64", "css": "v6",
                 "bars": runs("ip6", "v6")},
                {"id": "ipv6_pd", "label": "IPv6 PD", "css": "v6pd",
                 "bars": runs("ip6dp", "v6pd")},
                {"id": "band", "label": "Prędkość d/u", "css": "band",
                 "bars": runs("band", "band")},
                {"id": "nat444", "label": "NAT444 public IP", "css": "nat",
                 "bars": nat_bars},
                {"id": "nat1n", "label": "NAT 1:N (AGRyPrzeladowanie)",
                 "css": "nat1n", "bars": nat1n_bars},
            ],
        }

    def actions(self, limit=50):
        """Zwraca ostatnie akcje z czytelnym czasem."""
        try:
            items = self.ctx.action_log.last(int(limit)) or []
        except Exception as exc:
            self._log("exception", "actions: %s" % exc)
            return []
        for item in items:
            timestamp = item.get("ts")
            item["time"] = (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
                if timestamp else "-"
            )
            if not item.get("login"):
                item["login"] = _action_login(item)
        return items

    def actions_view(self, limit=None):
        """Buduje tabelę ostatnich akcji."""
        limit = int(limit or self.action_limit)
        items = self.actions(limit)
        rows = [
            [
                item.get("time"),
                item.get("id"),
                item.get("kind"),
                _action_login(item),
                item.get("ip"),
                item.get("method") or "-",
                item.get("status"),
                item.get("duration_ms"),
                item.get("nas"),
                _short(_action_error(item), 70),
            ]
            for item in items
        ]
        return {
            "title": "actions",
            "count": len(items),
            "kv": [],
            "show_count": True,
            "rows": items,
            "tables": [
                _table(
                    "Ostatnie akcje (%s)" % len(items),
                    ACTION_COLS,
                    rows,
                    align=ACTION_ALIGN,
                    note="szczegóły: 'action <id>' / GET /diag/action/<id>",
                )
            ],
        }

    def action(self, action_id):
        """Zwraca szczegóły akcji."""
        found = next(
            (item for item in self.actions(500)
             if str(item.get("id")) == str(action_id)),
            None,
        )
        if found is None:
            return {
                "title": "action %s" % action_id,
                "kv": [],
                "tables": [],
                "error": "nie znaleziono akcji %s (ostatnie 500)" % action_id,
            }

        kv = _kv("Akcja %s" % action_id, [
            ("czas", found.get("time")),
            ("kind", found.get("kind")),
            ("login", _action_login(found)),
            ("ip", found.get("ip")),
            ("router", found.get("router")),
            ("metoda", found.get("method")),
            ("status", found.get("status")),
            ("powód", found.get("reason")),
            ("nas", found.get("nas")),
            ("acct-session-id", found.get("session_id")),
            ("kod RADIUS", found.get("code")),
            ("partial", found.get("partial")),
            ("czas [ms]", found.get("duration_ms")),
            ("cut", found.get("cut")),
            ("błąd", _action_error(found)),
        ])

        tables = []
        output = found.get("output") or []
        if output:
            tables.append(
                _table(
                    "Odpowiedź urządzenia (%s linii)" % len(output),
                    ["linia"],
                    [[line] for line in output],
                )
            )
        raw = [
            [key, _short(value, 120)]
            for key, value in sorted(found.items())
            if key not in LONG_FIELDS
        ]
        if raw:
            tables.append(
                _table(
                    "Wszystkie pola akcji (%s)" % len(raw),
                    ["pole", "wartość"],
                    raw,
                    note="pełny zapis z ActionLog (Redis)",
                )
            )
        return {
            "title": "action %s" % action_id,
            "kv": [kv],
            "tables": tables,
            "action": found,
        }

    @staticmethod
    def _method(method):
        """Normalizuje nazwę metody rozłączenia."""
        method = str(method or "auto").lower()
        if method in ("ssh", "router", "cut"):
            return "ssh"
        if method in ("telnet", "accel"):
            return "telnet"
        if method in ("radius", "coa", "disconnect"):
            return "radius"
        return "auto"

    @staticmethod
    def _result_table(results):
        """Buduje tabelę wyniku rozłączania."""
        return _table(
            "Wynik rozłączania",
            ["login", "ip", "router", "method", "status", "cut", "nas", "error"],
            [
                [
                    row.get("login") or row.get("username"),
                    row.get("ip"),
                    row.get("router"),
                    row.get("method"),
                    row.get("status"),
                    row.get("cut"),
                    row.get("nas"),
                    _short(_action_error(row), 70),
                ]
                for row in results
            ],
        )

    def terminate_many(self, logins, router=None, method="auto", dry_run=None,
                       reason="bulk", progress=None):
        """Rozłącza listę loginów jedną serią: po routerach, w jednej sesji na router.

        Sesje są wyszukiwane raz, po dokładnym loginie. progress(login, rekord)
        jest wywoływane po każdej rozłączanej sesji.
        """
        from .compare import Action

        method = self._method(method)
        router_name = self.router_name(router) or router
        wanted = {str(login).strip().lower(): str(login).strip() for login in logins}
        found = {}
        for session in self._sessions().values():
            key = str(session.get("username") or "").lower()
            if key in wanted and (
                    not router_name or str(session.get("router") or "").lower()
                    == str(router_name).lower()):
                found.setdefault(key, []).append(session)

        results, actions = [], []
        for key, login in wanted.items():
            if key not in found:
                record = {"login": login, "username": login, "ip": "",
                          "method": method, "status": "not_found",
                          "error": "brak sesji w cache"}
                results.append(record)
                if progress:
                    progress(login, record)
                continue
            for session in found[key]:
                actions.append(Action(
                    "disconnect", session.get("username"), session.get("pppoe_ip"),
                    session.get("router"), reason,
                    session_id=session.get("session_id")))

        dry = ((getattr(self.ctx, "cfg", {}) or {}).get("dry_run")
               if dry_run is None else bool(dry_run))
        executor = getattr(self.ctx, "executor", None)
        if dry or executor is None:
            done = [{"login": action.username, "username": action.username,
                     "ip": action.ip, "router": action.router, "method": method,
                     "status": "skipped",
                     "reason": "dry_run" if dry else "brak executora"}
                    for action in actions]
            if progress:
                for record in done:
                    progress(record["login"], record)
        else:
            done = executor.execute_all(
                actions, force=True, method=method, limit=len(actions),
                progress=(lambda record: progress(
                    record.get("login") or record.get("username"), record))
                if progress else None) or []
        return results + done

    def terminate(self, field="login", match=None, router=None, method="auto",
                  force=False, dry_run=None, reason="diagnostics", **kwargs):
        """Rozłącza sesje spełniające kryterium, z limitem liczby i trybem dry_run."""
        from .compare import Action

        if not match:
            raise ValueError("brak kryterium (match)")
        method = self._method(method)
        router_resolved = self.router_name(router) or router
        notes = []
        targets = self._match(field, match, router_resolved)
        if field in ("login", "username") and len(targets) > 1:
            # Pełny login nie może rozłączyć innych, które go tylko zawierają.
            wanted = str(match).strip().lower()
            exact = [item for item in targets
                     if str(item.get("username") or "").lower() == wanted]
            targets = exact or targets

        if field == "router" and not bool(
                (getattr(self.ctx, "cfg", {}) or {})
                .get("safety", {}).get("allow_router_cut", False)
        ):
            return {
                "status": "blocked",
                "count": 0,
                "method": method,
                "results": [],
                "error": "masowe rozłączanie całego routera jest wyłączone",
                "tables": [self._result_table([])],
            }

        if not targets and router_resolved and field != "router":
            targets = self._match(field, match, None)
            notes.append(
                "filtr routera %s nie dał trafień, przeszukano wszystkie routery"
                % router_resolved
            )
        if not targets:
            return {
                "status": "not_found",
                "count": 0,
                "method": method,
                "results": [],
                "notes": notes,
                "show_count": True,
                "tables": [self._result_table([])],
                "error": "brak sesji dla %s=%s%s" % (
                    field,
                    match,
                    " (router %s)" % router_resolved if router_resolved else "",
                ),
            }
        if len(targets) > self.max_targets and not force:
            return {
                "status": "blocked",
                "count": len(targets),
                "method": method,
                "results": [],
                "notes": notes,
                "tables": [],
                "error": "liczba sesji %s przekracza limit %s, użyj force"
                         % (len(targets), self.max_targets),
            }

        dry = (
            (getattr(self.ctx, "cfg", {}) or {}).get("dry_run")
            if dry_run is None else bool(dry_run)
        )
        actions = []
        for session in targets:
            client = self._to_client(session)
            actions.append(
                Action(
                    "disconnect",
                    client.username,
                    client.pppoe_ip,
                    client.router,
                    reason,
                )
            )

        executor = getattr(self.ctx, "executor", None)
        if dry or executor is None:
            results = [
                {
                    "login": action.username,
                    "username": action.username,
                    "ip": action.ip,
                    "router": action.router,
                    "method": method,
                    "status": "skipped",
                    "reason": "dry_run" if dry else "brak executora",
                }
                for action in actions
            ]
        else:
            results = executor.execute_all(actions, method=method, force=True) or []

        router_names = sorted({action.router for action in actions if action.router})
        if router_names:
            notes.append(
                "routery: %s (jedno logowanie na router)" % ", ".join(router_names)
            )

        for record in results:
            level = (
                "p2" if record.get("status") == "ok"
                else "e3" if record.get("status") in ("reported", "skipped")
                else "e2"
            )
            if self.logger is not None:
                self.logger.display(
                    level,
                    "terminate %s@%s via %s: %s%s" % (
                        record.get("login") or record.get("username"),
                        record.get("ip"),
                        record.get("method") or method,
                        record.get("status"),
                        " [%s]" % _action_error(record)
                        if _action_error(record) else "",
                    ),
                    "DIAG",
                )
        return {
            "status": "ok",
            "count": len(results),
            "method": method,
            "dry_run": dry,
            "results": results,
            "notes": notes,
            "show_count": True,
            "tables": [self._result_table(results)],
        }