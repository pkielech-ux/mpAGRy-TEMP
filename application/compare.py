"""Porównanie stanu PPPoE na routerach (actual) ze stanem w bazie (desired).

Reguły:
 * zmiana band: CoA (także przy zablokowaniu i odblokowaniu klienta),
 * zmiana IPv4, IPv6, IPv6-PD lub loginu: Disconnect,
 * baza ma IPv6, a klient go nie używa (brak, /0, Released): bez akcji,
 * klient używa IPv6, którego nie ma w bazie: Disconnect (tylko dla źródeł,
   które przechowują IPv6 - ipv6_strict_sources),
 * błąd odczytu któregoś źródła lub zbyt wiele zmian naraz wstrzymuje akcje.

Dane techniczne (znaczniki czasu, liczniki, RAW, grupy routerów, nazwy źródeł)
nie biorą udziału w porównaniu.
"""
from __future__ import annotations

from collections import Counter

import ipaddress
import re
import time
from dataclasses import dataclass, field

from .logger import Logger

FIELD_RE = re.compile(r"root\['([^']+)'\]")


@dataclass
class Action:
    """Opisuje pojedynczą akcję do wykonania na sesji (CoA lub Disconnect)."""
    kind: str
    username: str
    ip: str
    router: str | None = None
    reason: str = ""
    down: int | None = None
    up: int | None = None
    session_id: str | None = None
    old: dict = field(default_factory=dict)
    new: dict = field(default_factory=dict)
    sources: list = field(default_factory=list)

    def to_dict(self):
        """Zwraca akcję jako słownik bez pól old, new i sources."""
        return {
            "kind": self.kind,
            "username": self.username,
            "ip": self.ip,
            "router": self.router,
            "reason": self.reason,
            "down": self.down,
            "up": self.up,
            "session_id": self.session_id,
        }

    def __repr__(self):
        """Zwraca krótki opis akcji do celów diagnostycznych."""
        return "<Action %s %s@%s (%s)>" % (
            self.kind,
            self.username,
            self.ip,
            self.reason,
        )


class Diff:
    """Przechowuje wynik porównania: akcje, zmiany, pominięcia i sesje bez pary."""
    def __init__(self):
        """Tworzy pusty wynik porównania."""
        self.actions: list[Action] = []
        self.changed: list[dict] = []
        self.ignored: list[dict] = []
        self.missing: list[dict] = []
        self.orphaned: list[dict] = []
        self.reported_orphans: list = []
        self.blocked_reason: str | None = None
        self.held: list[Action] = []
        self.orphan_policy = "report"
        self.ipoe_skipped = 0
        self._action_keys = set()

    def add(self, action: Action):
        """Dodaje akcję, o ile identyczna nie została już dodana."""
        key = (
            action.kind,
            str(action.router or "").lower(),
            str(action.ip or "").lower(),
            str(action.username or "").lower(),
            action.down,
            action.up,
        )
        if key not in self._action_keys:
            self._action_keys.add(key)
            self.actions.append(action)

    def ignored_stats(self):
        """Liczy wszystkie pominięte sesje według routera, pól i powodu."""
        counts = Counter(
            (str(item.get("router") or "-"),
             ",".join(item.get("fields") or []) or "-",
             str(item.get("reason") or "-"))
            for item in self.ignored
        )
        return [{"router": router, "fields": fields, "reason": reason, "count": count}
                for (router, fields, reason), count in counts.most_common()]

    def to_dict(self):
        """Zwraca wynik porównania jako słownik; listy changed i ignored są obcięte do 200 pozycji."""
        return {
            "ts": time.time(),
            "orphan_policy": self.orphan_policy,
            "ipoe_skipped": self.ipoe_skipped,
            "actions": [a.to_dict() for a in self.actions],
            "changed": self.changed[:200],
            "ignored": self.ignored[:200],
            "ignored_stats": self.ignored_stats(),
            "missing_count": len(self.missing),
            "orphaned_count": len(self.orphaned),
            "reported_orphans": len(self.reported_orphans),
            "blocked_reason": self.blocked_reason,
            "held_count": len(self.held),
            "held": [a.to_dict() for a in self.held[:200]],
        }

    def summary(self):
        """Zwraca jednowierszowe podsumowanie liczników porównania."""
        coa = sum(1 for a in self.actions if a.kind == "coa")
        disconnect = sum(1 for a in self.actions if a.kind == "disconnect")
        suffix = (
            " BLOCKED:%s" % self.blocked_reason
            if self.blocked_reason else ""
        )
        return (
            "coa=%s disconnect=%s ignored=%s missing_db=%s orphaned=%s%s"
            % (
                coa,
                disconnect,
                len(self.ignored),
                len(self.missing),
                len(self.orphaned),
                suffix,
            )
        )


class Comparator:
    """Porównuje sesje z routerów z bazą i wyznacza akcje."""
    def __init__(self, config: dict, logger=None):
        """Wczytuje reguły porównania i zabezpieczenia z sekcji pppoe konfiguracji."""
        self.config = config or {}
        self.logger = logger or Logger()
        cfg = (config or {}).get("pppoe") or {}

        self.reconnect_on = set(
            cfg.get("reconnect_on")
            or ["pppoe_ip6", "pppoe_ip6_dp", "username"]
        )
        self.orphan_policy = str(
            cfg.get("orphan_policy")
            or ("terminate" if cfg.get("disconnect_missing") else "report")
        ).lower()
        if self.orphan_policy not in ("report", "terminate", "ignore"):
            self.orphan_policy = "report"

        # IPoE: bez automatycznych CoA i rozłączeń, dopóki nie zostanie włączone.
        self.ipoe_actions = bool(cfg.get("ipoe_actions", False))

        self.min_uptime = int(cfg.get("min_uptime", 300))
        self.coa_min_uptime = int(cfg.get("coa_min_uptime", 0))

        guard = cfg.get("missing_guard") or {}
        self.guard_enabled = bool(guard.get("enabled", True))
        self.guard_max = int(guard.get("max_actions", 25))
        self.guard_ratio = float(guard.get("max_ratio", 0.30))

        # Źródła, w których brak IPv6 oznacza, że klient nie powinien go mieć.
        # Tabele wwnet, test i deny nie mają kolumn IPv6.
        self.ipv6_strict_sources = set(
            cfg.get("ipv6_strict_sources", ["isas", "mms"]) or [])

        # Zabezpieczenie zmian: błędne dane w bazie nie mogą rozłączyć ani
        # przestawić wielu klientów naraz.
        changes = cfg.get("change_guard") or {}
        self.change_guard_enabled = bool(changes.get("enabled", True))
        self.max_disconnects = int(changes.get("max_disconnects", 50))
        self.max_coa = int(changes.get("max_coa", 300))

        self.block_profiles = {
            self._norm_band(value)
            for value in (
                cfg.get("block_profiles") or ["64/64", "32/32"]
            )
        }

    @staticmethod
    def _deepdiff():
        """Zwraca klasę DeepDiff lub zgłasza RuntimeError, gdy biblioteka nie jest zainstalowana."""
        try:
            from deepdiff import DeepDiff
            return DeepDiff
        except ImportError as exc:
            raise RuntimeError(
                "brak deepdiff: pip install deepdiff"
            ) from exc

    @staticmethod
    def _text(value):
        """Zwraca wartość jako tekst bez dopisku w nawiasie."""
        if value is None:
            return ""
        return str(value).split("(", 1)[0].strip()

    @classmethod
    def _norm4(cls, value):
        """Zwraca znormalizowany adres IPv4 bez maski albo None."""
        text = cls._text(value).split("/", 1)[0]
        if not text:
            return None
        try:
            return str(ipaddress.IPv4Address(text))
        except ValueError:
            return None

    @classmethod
    def _norm6(cls, value):
        """Zwraca sieć IPv6 albo None dla pustej wartości, :: i każdego prefiksu /0."""
        text = cls._text(value).lower()
        if text in ("", "-", "none", "n/a", "null"):
            return None
        if text in ("::", "::/0"):
            return None
        if "/" not in text:
            text += "/64"

        try:
            network = ipaddress.IPv6Network(text, strict=False)
        except ValueError:
            return None
        if network.prefixlen == 0:
            return None
        return str(network)

    @classmethod
    def _norm_band(cls, value):
        """Sprowadza band do postaci "down/up" z liczbami całkowitymi."""
        text = cls._text(value)
        if not text:
            return None
        try:
            down, up = text.split("/", 1)
            return "%s/%s" % (
                int(float(down)),
                int(float(up)),
            )
        except (TypeError, ValueError):
            return text

    @staticmethod
    def _band_pair(value):
        """Rozdziela band na parę (down, up) albo (None, None)."""
        try:
            down, up = str(value).split("/", 1)
            return int(float(down)), int(float(up))
        except (TypeError, ValueError, AttributeError):
            return None, None

    @staticmethod
    def _session_id(client):
        """Zwraca identyfikator sesji z pól klienta lub z danych RAW."""
        for name in ("session_id", "acct_session_id"):
            value = getattr(client, name, None)
            if value:
                return str(value)

        raw = getattr(client, "raw", {}) or {}
        if isinstance(raw, dict):
            for name in (
                "_session_id",
                "Accounting session ID",
                "acct-session-id",
                "acct_session_id",
            ):
                if raw.get(name):
                    return str(raw[name])
        return None

    def _business(self, client):
        """Zwraca tylko pola wpływające na decyzję, bez metadanych."""
        return {
            "username": str(
                getattr(client, "username", "") or ""
            ).strip().lower(),
            "pppoe_ip": self._norm4(
                getattr(client, "pppoe_ip", None)
            ),
            "pppoe_ip6": self._norm6(
                getattr(client, "pppoe_ip6", None)
            ),
            "pppoe_ip6_dp": self._norm6(
                getattr(client, "pppoe_ip6_dp", None)
            ),
            "band": self._norm_band(
                getattr(client, "band", None)
            ),
        }

    def _canonical(self, clients):
        """Indeksuje klientów znormalizowanym adresem IPv4."""
        result = {}
        for key, client in (clients or {}).items():
            ip = self._norm4(
                getattr(client, "pppoe_ip", None) or key
            )
            if ip:
                result[ip] = client
        return result

    @staticmethod
    def _login_index(clients):
        """Buduje mapę: login na listę adresów IP."""
        result = {}
        for ip, client in clients.items():
            login = str(
                getattr(client, "username", "") or ""
            ).strip().lower()
            if login:
                result.setdefault(login, []).append(ip)
        return result

    def compare(self, actual, desired, allow_missing=True, sources_ok=True):
        """Porównuje sesje z routerów z bazą i zwraca obiekt Diff.

        allow_missing=False oznacza niepełne dane wejściowe: sesje bez odpowiednika
        w bazie nie są wtedy rozłączane. sources_ok=False (błąd odczytu bazy)
        wstrzymuje także akcje wynikające ze zmian.
        """
        diff = Diff()
        diff.orphan_policy = self.orphan_policy

        actual = self._canonical(actual)
        desired = self._canonical(desired)

        if not self.ipoe_actions:
            ipoe = [ip for ip, client in actual.items()
                    if getattr(client, "access_type", None) == "ipoe"]
            for ip in ipoe:
                del actual[ip]
                desired.pop(ip, None)
            diff.ipoe_skipped = len(ipoe)

        common = set(actual) & set(desired)
        actual_left = set(actual) - set(desired)
        desired_left = set(desired) - set(actual)

        # Zmiana IPv4: sesje łączone po unikalnym loginie przed wyznaczeniem sesji bez pary.
        actual_logins = self._login_index(actual)
        desired_logins = self._login_index(desired)
        moved = []

        for login in sorted(set(actual_logins) & set(desired_logins)):
            old_ips = actual_logins[login]
            new_ips = desired_logins[login]
            if len(old_ips) != 1 or len(new_ips) != 1:
                continue

            old_ip, new_ip = old_ips[0], new_ips[0]
            if old_ip == new_ip:
                continue
            if old_ip in actual_left and new_ip in desired_left:
                moved.append((
                    old_ip,
                    actual[old_ip],
                    desired[new_ip],
                ))
                actual_left.remove(old_ip)
                desired_left.remove(new_ip)

        for ip in sorted(common):
            self._compare_pair(ip, actual[ip], desired[ip], diff)

        for old_ip, old_client, new_client in moved:
            self._compare_pair(old_ip, old_client, new_client, diff)

        self._guard_changes(actual, diff, sources_ok)

        # Sesje na routerze bez odpowiednika w bazie.
        diff.orphaned = [
            {
                "ip": ip,
                "username": getattr(actual[ip], "username", ""),
                "router": getattr(actual[ip], "router", None),
            }
            for ip in sorted(actual_left)
        ]

        if actual_left:
            if not allow_missing:
                diff.blocked_reason = "; ".join(part for part in (
                    diff.blocked_reason,
                    "niepełne dane (router lub źródło): sesje bez odpowiednika w bazie nie będą rozłączane",
                ) if part)
            elif self.orphan_policy == "report":
                diff.reported_orphans = diff.orphaned[:200]
            elif self.orphan_policy == "terminate":
                too_many = len(actual_left) > self.guard_max
                too_large = (
                    len(actual_left)
                    > self.guard_ratio * max(1, len(actual))
                )
                if self.guard_enabled and (too_many or too_large):
                    diff.blocked_reason = "; ".join(part for part in (
                        diff.blocked_reason,
                        "blokada bezpieczeństwa: sesji bez odpowiednika w bazie: %s, wszystkich sesji: %s"
                        % (len(actual_left), len(actual)),
                    ) if part)
                else:
                    for ip in sorted(actual_left):
                        client = actual[ip]
                        diff.add(Action(
                            "disconnect",
                            getattr(client, "username", ""),
                            ip,
                            getattr(client, "router", None),
                            "sesja nie występuje w bazie danych",
                            session_id=self._session_id(client),
                        ))

        # Klienci z bazy bez sesji na routerze: tylko informacja.
        for ip in sorted(desired_left):
            client = desired[ip]
            diff.missing.append({
                "ip": ip,
                "username": getattr(client, "username", ""),
                "src": getattr(client, "src", None),
            })

        # Przy Disconnect dla danego IP akcja CoA jest usuwana.
        disconnected = {
            action.ip
            for action in diff.actions
            if action.kind == "disconnect"
        }
        diff.actions = [
            action
            for action in diff.actions
            if not (
                action.kind == "coa"
                and action.ip in disconnected
            )
        ]
        return diff

    def _guard_changes(self, actual, diff, sources_ok):
        """Wstrzymuje akcje ze zmian przy błędzie bazy lub zbyt dużej ich liczbie."""
        if not sources_ok:
            self._hold(diff, list(diff.actions),
                       "błąd odczytu bazy: zmiany wstrzymane")
            return
        if not self.change_guard_enabled:
            return

        def disconnects(action):
            """CoA na accel to w praktyce rozłączenie."""
            client = actual.get(action.ip)
            return (action.kind == "disconnect"
                    or str(getattr(client, "router_kind", "") or "") == "accel")

        for limit, label, selected in (
                (self.max_disconnects, "rozłączeń",
                 [a for a in diff.actions if disconnects(a)]),
                (self.max_coa, "CoA",
                 [a for a in diff.actions if not disconnects(a)]),
        ):
            if len(selected) > limit:
                self._hold(diff, selected,
                           "blokada bezpieczeństwa: %s %s (limit %s)"
                           % (len(selected), label, limit))

    @staticmethod
    def _hold(diff, actions, reason):
        """Przenosi akcje do wstrzymanych i zapisuje powód."""
        if not actions:
            return
        held = {id(action) for action in actions}
        diff.held.extend(actions)
        diff.actions = [a for a in diff.actions if id(a) not in held]
        diff.blocked_reason = "; ".join(
            part for part in (diff.blocked_reason, reason) if part)

    def _compare_pair(self, ip, old, new, diff):
        """Porównuje jedną parę sesji i dopisuje do diff akcję lub powód pominięcia."""
        left = self._business(old)
        right = self._business(new)

        if left["band"] is None or right["band"] is None:
            left.pop("band", None)
            right.pop("band", None)

        deepdiff = self._deepdiff()
        changes = deepdiff(left, right, ignore_order=True)

        raw_changes = {}
        raw_changes.update(changes.get("values_changed") or {})
        raw_changes.update(changes.get("type_changes") or {})

        for path, value in (
            changes.get("dictionary_item_added") or {}
        ).items():
            raw_changes[path] = {
                "old_value": None,
                "new_value": value,
            }

        for path, value in (
            changes.get("dictionary_item_removed") or {}
        ).items():
            raw_changes[path] = {
                "old_value": value,
                "new_value": None,
            }

        fields = set()
        for path in raw_changes:
            match = FIELD_RE.search(str(path))
            if match:
                fields.add(match.group(1))

        if not fields:
            return

        item = {
            "ip": ip,
            "username": right["username"],
            "fields": sorted(fields),
        }
        diff.changed.append(item)

        # Zmiana IPv4 zawsze wymaga Disconnect, także przy jednoczesnej zmianie band.
        if "pppoe_ip" in fields:
            self._disconnect(old, new, ip, "zmiana pppoe_ip", diff)
            return

        # Pusty IPv6 na routerze jest akceptowany. IPv6 na routerze przy pustym
        # wpisie w bazie rozłącza. W obu przypadkach band porównywany jest dalej.
        unreadable = False
        for name in ("pppoe_ip6", "pppoe_ip6_dp"):
            if name not in fields or name not in self.reconnect_on:
                continue

            old_value = left[name]
            new_value = right[name]
            if old_value and new_value and old_value != new_value:
                self._disconnect(
                    old,
                    new,
                    ip,
                    "zmiana %s" % name,
                    diff,
                )
                return
            if (old_value and not new_value
                    and getattr(new, "src", None) in self.ipv6_strict_sources):
                # Wartości, której nie da się odczytać, nie wolno uznać za pustą.
                raw = self._text(getattr(new, name, None)).lower()
                if raw not in ("", "-", "none", "n/a", "null", "::", "::/0", "[]"):
                    unreadable = True
                    continue
                self._disconnect(
                    old, new, ip, "%s na routerze, brak w bazie" % name, diff)
                return

        if (
            "username" in fields
            and "username" in self.reconnect_on
            and left["username"]
            and right["username"]
            and left["username"] != right["username"]
        ):
            self._disconnect(old, new, ip, "zmiana username", diff)
            return

        # Zmiana band obejmuje również blokadę i odblokowanie.
        if "band" in fields and right["band"]:
            down, up = self._band_pair(right["band"])
            if down is None or up is None:
                diff.ignored.append({
                    **item,
                    "reason": "nieprawidłowa wartość band",
                })
                return

            uptime = getattr(old, "uptime", None)
            if (
                self.coa_min_uptime
                and uptime is not None
                and uptime < self.coa_min_uptime
            ):
                diff.ignored.append({
                    **item,
                    "reason": "zbyt krótki czas sesji (%s s)" % uptime,
                })
                return

            old_band = left["band"]
            new_band = right["band"]
            diff.add(Action(
                "coa",
                right["username"],
                ip,
                getattr(old, "router", None),
                "band %s -> %s" % (old_band, new_band),
                down=down,
                up=up,
                session_id=self._session_id(old),
                old={"band": old_band},
                new={"band": new_band},
            ))
            return

        differs = sorted(fields)
        reason = "zmiana nieobjęta akcją"
        if all(name in ("pppoe_ip6", "pppoe_ip6_dp") for name in differs):
            if all(not left[name] for name in differs):
                reason = "brak IPv6/PD na routerze (akceptowane)"
            elif unreadable:
                reason = "nieczytelny IPv6 w bazie"
            elif all(not right[name] for name in differs):
                reason = "brak IPv6/PD w bazie (akceptowane)"
        diff.ignored.append({
            **item,
            "reason": reason,
            "router_values": {name: left.get(name) for name in differs},
            "db_values": {name: right.get(name) for name in differs},
            "router": getattr(old, "router", None),
        })

    def _disconnect(self, old, new, ip, reason, diff):
        """Dodaje akcję Disconnect, chyba że sesja jest młodsza niż min_uptime."""
        uptime = getattr(old, "uptime", None)
        if uptime is not None and uptime < self.min_uptime:
            diff.ignored.append({
                "ip": ip,
                "username": getattr(new, "username", ""),
                "reason": "zbyt krótki czas sesji (%s s, wymagane %s s)" % (
                    uptime,
                    self.min_uptime,
                ),
            })
            return

        diff.add(Action(
            "disconnect",
            getattr(new, "username", ""),
            ip,
            getattr(old, "router", None),
            reason,
            session_id=self._session_id(old),
            old=self._business(old),
            new=self._business(new),
        ))