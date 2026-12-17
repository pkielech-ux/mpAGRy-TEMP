"""Model sesji PPPoE: dane z routera (RAW), z bazy, NAT i prędkości bieżące.

Kierunki ruchu i prędkości:
  * NE8000: Down = download/RX, Up = upload/TX,
  * NE8000 realtime: outbound = download, inbound = upload,
  * accel: tx-bytes[-raw] = download/RX, rx-bytes[-raw] = upload/TX (liczone od strony serwera),
  * RADIUS: acctoutputoctets = download/RX, acctinputoctets = upload/TX.

backfill_from_raw() jest wspólna dla SSH, gNMI i danych odczytanych z cache.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

from .formats import mac_text

KILOBYTE_BYTES = int(os.environ.get("MPAGR_KILOBYTE_BYTES", "1024") or 1024)
REALTIME_RE = re.compile(
    r"^(ipv4|ipv6)\s+realtime\s+speed\s+(inbound|outbound)$", re.I
)
FIRST_INT_RE = re.compile(r"^\s*(\d+)")
SUFFIX_RE = re.compile(r"\([^()]*\)\s*$")
COUNTER_RE = re.compile(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

PARAM_ALIASES = {
    "session_id": (
        "Accounting session ID", "Acct-Session-Id", "AcctSessionId",
        "acct_session_id", "session_id", "acctsessionid",
    ),
    "user_group": (
        "User-Group", "User Group", "User-group", "UserGroup",
        "User group", "usr-grp-name",
    ),
    "time_limit": (
        "Session time limit", "Session-time-limit", "Session Time Limit",
        "Session-time limit", "tim-limt",
    ),
    "time_remain": (
        "Time remained(s)", "Time remained", "Time remain(s)",
        "Time Remained(s)", "Time remained (s)", "tim-remain",
    ),
}

_TIME_UNITS = (
    ("day", 86400),
    ("hour", 3600),
    ("hr", 3600),
    ("min", 60),
    ("sec", 1),
)

COUNTER_FIELDS = {
    "Up bytes number(high,low)",
    "Down bytes number(high,low)",
    "Up packets number(high,low)",
    "Down packets number(high,low)",
    "IPV6 Up bytes number(high,low)",
    "IPV6 Down bytes number(high,low)",
    "IPV6 Up packets number(high,low)",
    "IPV6 Down packets number(high,low)",
}

RAW_ALIASES = {
    "User access index": ("User access index", "access-index", "user-index", "cid"),
    "User name": ("User name", "access-user-name", "username", "login"),
    "Domain name": ("Domain name", "domain-name"),
    "State": ("State", "user-state", "used-flag"),
    "User access type": ("User access type", "access-type", "accesstype"),
    "User access interface": ("User access interface", "access-interface", "ifname"),
    "User access PeVlan/CeVlan": ("User access PeVlan/CeVlan", "pevlan-cevlan"),
    "User MAC": ("User MAC", "access-mac-address", "mac-address"),
    "Calling-station-id": ("Calling-station-id", "clng-sta-id"),
    "User IP address": ("User IP address", "access-ipaddress", "framed-ip-address"),
    "User IP netmask": ("User IP netmask", "usr-ipaddr-mask"),
    "User IPv6 NDRA Prefix": (
        "User IPv6 NDRA Prefix", "ipv6lla-addr-prefix",
        "ipv6-nd-prefix", "ndra-prefix",
    ),
    "User IPv6 PD Prefix": (
        "User IPv6 PD Prefix", "ipv6-pd-addr-prefix",
        "delegated-ipv6-prefix", "pd-prefix",
    ),
    "IPv6 DUID": ("IPv6 DUID", "v6duiid"),
    "User-Group": ("User-Group", "usr-grp-name", "group-name"),
    "Inbound cir": ("Inbound cir", "car-cir"),
    "Outbound cir": ("Outbound cir", "sq-cir"),
    "Inbound pir": ("Inbound pir", "car-pir"),
    "Outbound pir": ("Outbound pir", "sq-pir"),
    "Accounting session ID": ("Accounting session ID", "acct-session-id"),
    "Accounting state": ("Accounting state", "acct-state"),
    "Online time (h:min:sec)": ("Online time (h:min:sec)", "acc-onlinetime"),
    "Access start time": ("Access start time", "access-start-time"),
    "Accounting start time": ("Accounting start time", "acc-starttime"),
    "Session time limit": ("Session time limit", "tim-limt", "session-timeout"),
    "Time remained(s)": ("Time remained(s)", "tim-remain"),
    "NAT IP address": ("NAT IP address", "nat-ipaddr", "nat-public-address"),
    "NAT Port Scope(Start,End)": ("NAT Port Scope(Start,End)", "nat-port-scope"),
    "NATStartPort": ("NATStartPort", "nat-start-port"),
    "NATEndPort": ("NATEndPort", "nat-end-port"),
    "Ipv4 Realtime speed inbound": (
        "Ipv4 Realtime speed inbound", "ip4-acct-up-flw",
    ),
    "Ipv4 Realtime speed outbound": (
        "Ipv4 Realtime speed outbound", "ip4-acct-dn-flw",
    ),
    "Ipv6 Realtime speed inbound": (
        "Ipv6 Realtime speed inbound", "ip6-acct-up-flw",
    ),
    "Ipv6 Realtime speed outbound": (
        "Ipv6 Realtime speed outbound", "ip6-acct-dn-flw",
    ),
    "Up bytes number(high,low)": ("Up bytes number(high,low)", "ip4-flw-up-st-byt"),
    "Down bytes number(high,low)": (
        "Down bytes number(high,low)", "ip4-flw-dn-st-byt",
    ),
    "Up packets number(high,low)": (
        "Up packets number(high,low)", "ip4-flw-up-st-pkt",
    ),
    "Down packets number(high,low)": (
        "Down packets number(high,low)", "ip4-flw-dn-st-pkt",
    ),
    "IPV6 Up bytes number(high,low)": (
        "IPV6 Up bytes number(high,low)", "ip6-flw-up-st-byt",
    ),
    "IPV6 Down bytes number(high,low)": (
        "IPV6 Down bytes number(high,low)", "ip6-flw-dn-st-byt",
    ),
    "IPV6 Up packets number(high,low)": (
        "IPV6 Up packets number(high,low)", "ip6-flw-up-st-pkt",
    ),
    "IPV6 Down packets number(high,low)": (
        "IPV6 Down packets number(high,low)", "ip6-flw-dn-st-pkt",
    ),
    "Remain IPv6 lease(sec)": ("Remain IPv6 lease(sec)", "ip6-rem-leas"),
    "User gateway address": ("User gateway address", "gate-way-addr"),
    "User Primary-DNS": ("User Primary-DNS", "dns-addr"),
    "User Secondary-DNS": ("User Secondary-DNS", "dns-sec-addr"),
    "Vpn-Instance": ("Vpn-Instance", "vpnname"),
    "MTU": ("MTU", "ipv4-mtu"),
    "MRU": ("MRU", "mru"),
    "RADIUS-server-template": ("RADIUS-server-template", "rds-template-name"),
    "Author result": ("Author result", "authored-result"),
    "Authen result": ("Authen result", "cur-authen-result"),
}

_ALIAS_LOOKUP = {}
for _canonical, _names in RAW_ALIASES.items():
    for _name in _names:
        _ALIAS_LOOKUP[re.sub(r"[^a-z0-9]", "", str(_name).lower())] = _canonical


def normalize_access_type(value):
    """Zwraca 'pppoe', 'ipoe' albo None dla nieznanego typu dostępu."""
    if value is None:
        return None

    text = str(value).strip().lower()
    text = re.sub(r"[\s_+]+", "-", text)

    if text in (
        "pppoe", "ppp", "pppoe-plus", "pppoeplus", "pppoe+",
        "pppoe-user", "pppoe-client",
    ):
        return "pppoe"

    if text in (
        "ipoe", "ipo", "dhcp", "dhcpv4", "dhcpv6",
        "ipoe-dhcp", "ipoe-client", "ipoe-user",
    ):
        return "ipoe"

    return None

def human_duration(seconds):
    """Formatuje liczbę sekund jako "[Nd ]HH:MM:SS"."""
    if seconds is None:
        return None
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return None

    days, rest = divmod(abs(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    sign = "-" if seconds < 0 else ""

    if days:
        return "%s%dd %02d:%02d:%02d" % (
            sign, days, hours, minutes, secs
        )
    return "%s%02d:%02d:%02d" % (sign, hours, minutes, secs)


def human_duration_long(seconds):
    """Formatuje liczbę sekund jako tekst z jednostkami d, h, min, s."""
    if seconds is None:
        return None
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return None

    sign = "-" if seconds < 0 else ""
    seconds = abs(seconds)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)

    parts = []
    if days:
        parts.append("%d d" % days)
    if hours:
        parts.append("%d h" % hours)
    if minutes:
        parts.append("%d min" % minutes)
    if secs or not parts:
        parts.append("%d s" % secs)
    return sign + " ".join(parts)


def human_bytes(value):
    """Formatuje liczbę bajtów z jednostką binarną."""
    try:
        value = float(value or 0)
    except (TypeError, ValueError):
        return "0 B"

    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024.0:
            return "%.1f %s" % (value, unit)
        value /= 1024.0
    return "%.1f PiB" % value


def first_int(value):
    """Zwraca pierwszą liczbę całkowitą z początku wartości albo None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)

    match = FIRST_INT_RE.match(str(value))
    return int(match.group(1)) if match else None


def kbyte_per_min_to_kbps(value, kbyte_bytes=KILOBYTE_BYTES):
    """Przelicza kilobajty na minutę na kbit/s."""
    number = first_int(value)
    if number is None:
        return None
    return int(round(number * float(kbyte_bytes) * 8.0 / 60.0 / 1000.0))


def clean_value(value):
    """Usuwa dopisek w nawiasie; dla pustej wartości lub "-" zwraca None."""
    if value is None:
        return None
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-") else text


def clean_ip4(value):
    """Zwraca poprawny adres IPv4 bez maski albo None."""
    value = clean_value(value)
    if not value:
        return None
    try:
        address = ipaddress.ip_interface(str(value).strip()).ip
    except ValueError:
        return None
    if address.version != 4 or str(address) in ("0.0.0.0", "255.255.255.255"):
        return None
    return str(address)


def norm_prefix(value):
    """Normalizuje prefiks IPv6 (domyślnie /64); dla pustego lub /0 zwraca None."""
    value = clean_value(value)
    if not value:
        return None

    text = str(value).strip().lower()
    if text in ("", "-", "::", "::/0", "none", "n/a"):
        return None
    if text.endswith("/0"):
        return None

    try:
        if "/" not in text:
            text += "/64"
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return None


def split_ipv6(value, cpe_flag=None):
    """Rozdziela prefiks z routera na używany i zwolniony: (aktywny, zwolniony).

    Zwolnienie zgłasza SSH dopiskiem "Released", a gNMI prefiksem /0 (PD)
    albo flagą cpe-ipv6 / cpe-ipv6-pd równą "no" (wtedy NDRA ma nadal /64).
    Zwolniony prefiks nie jest traktowany jako adresacja klienta.
    """
    text = str(value or "").strip()
    if not text:
        return None, None

    released = ("released" in text.lower()
                or str(cpe_flag).strip().lower() in ("no", "false"))
    cleaned = clean_value(text)
    if cleaned and cleaned.endswith("/0"):
        cleaned = cleaned[:-2]
        released = True

    prefix = norm_prefix(cleaned)
    return (None, prefix) if released else (prefix, None)


def first_prefix(value):
    """Zwraca pierwszy prefiks także wtedy, gdy baza oddaje listę JSON."""
    text = str(value or "").strip()
    if text.startswith("["):
        try:
            items = json.loads(text)
        except ValueError:
            return value
        return items[0] if items else None
    return value


# Klucz oznaczenia, pole klienta, parametr prefiksu i flaga CPE z gNMI.
IPV6_FIELDS = (
    ("ndra", "pppoe_ip6", "User IPv6 NDRA Prefix", "CPE IPv6"),
    ("pd", "pppoe_ip6_dp", "User IPv6 PD Prefix", "CPE IPv6 PD"),
)


def iface_vlan(value):
    """Wyciąga numer VLAN z nazwy interfejsu."""
    if value is None:
        return None

    text = str(value).strip().lower()
    if not text or text in ("-", "none", "n/a"):
        return None
    if re.fullmatch(r"vlan\d+", text):
        return text[4:]
    if re.fullmatch(r"\d+", text):
        return text

    match = re.search(r"\.(\d+)$", text)
    return match.group(1) if match else None


def parse_bytes_value(value):
    """Zwraca licznik w bajtach.

    Obsługuje zapis (hi,lo), słownik high/low i wartości z jednostkami.
    """
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)

    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                try:
                    low = value.get("low", value.get("Low", 0)) or 0
                    return (int(value[high]) << 32) + int(low)
                except (TypeError, ValueError):
                    return 0
        for key in ("value", "bytes", "packets", "count"):
            if key in value:
                return parse_bytes_value(value[key])
        return 0

    text = str(value).strip().replace("\u00a0", " ")
    match = COUNTER_RE.fullmatch(text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))

    match = re.match(
        r"^([\d.,]+)\s*"
        r"(B|KB|KiB|MB|MiB|GB|GiB|TB|TiB|PB|PiB|K|M|G|T|P)?$",
        text,
        re.I,
    )
    if not match:
        match = re.match(
            r"^([\d.,]+)\s*"
            r"(B|KB|KiB|MB|MiB|GB|GiB|TB|TiB|PB|PiB|K|M|G|T|P)\b",
            text,
            re.I,
        )
    if not match:
        return 0

    try:
        number = float(match.group(1).replace(",", "."))
    except ValueError:
        return 0

    unit = (match.group(2) or "B").lower()
    multiplier = {
        "b": 1,
        "k": 1024, "kb": 1024, "kib": 1024,
        "m": 1024 ** 2, "mb": 1024 ** 2, "mib": 1024 ** 2,
        "g": 1024 ** 3, "gb": 1024 ** 3, "gib": 1024 ** 3,
        "t": 1024 ** 4, "tb": 1024 ** 4, "tib": 1024 ** 4,
        "p": 1024 ** 5, "pb": 1024 ** 5, "pib": 1024 ** 5,
    }.get(unit, 1)
    return int(number * multiplier)


def extract_session_id(params):
    """Wyszukuje identyfikator sesji w parametrach pod znanymi nazwami."""
    if not params:
        return None
    if isinstance(params, str):
        return params.strip() or None

    for name in PARAM_ALIASES["session_id"]:
        if name in params and params[name] not in (None, ""):
            value = clean_value(params[name])
            if value:
                return str(value)

    lowered = {str(k).strip().lower(): v for k, v in params.items()}
    for name in PARAM_ALIASES["session_id"]:
        value = clean_value(lowered.get(name.lower()))
        if value:
            return str(value)

    raw = params.get("raw") or params.get("_raw") or {}
    if isinstance(raw, dict):
        for key in ("_session_id", "Accounting session ID", "acct-session-id"):
            value = clean_value(raw.get(key))
            if value:
                return str(value)
    return None


def parse_time_limit(value):
    """Zwraca limit czasu sesji w sekundach i jego źródło z nawiasu."""
    if value is None or value == "":
        return None, None

    text = str(value).strip()
    number = first_int(text)
    if number is None:
        return None, None

    source = None
    match = re.search(r"\(([^)]+)\)\s*$", text)
    if match:
        source = match.group(1).strip() or None

    head = re.sub(r"\([^)]*\)", " ", text).lower()
    for name, multiplier in _TIME_UNITS:
        if name in head:
            number *= multiplier
            break
    return number, source


def _pick(params, names):
    """Zwraca pierwszą niepustą wartość spod podanych nazw, bez względu na wielkość liter."""
    if not params:
        return None
    for name in names:
        if name in params and params[name] not in (None, ""):
            return params[name]

    lowered = {str(k).strip().lower(): v for k, v in params.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return value
    return None


def _hms_to_seconds(value):
    """Przelicza "HH:MM:SS" na sekundy albo zwraca None."""
    if value is None:
        return None
    try:
        hours, minutes, seconds = (
            int(part) for part in str(value).split(":")
        )
    except (AttributeError, ValueError):
        return None
    return hours * 3600 + minutes * 60 + seconds


def _norm_key(value):
    """Zwraca klucz złożony tylko z małych liter i cyfr."""
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _flatten_raw(node, path=()):
    """Zwraca pary (ścieżka, wartość) ze słowników, list i kluczy z ukośnikami."""
    if isinstance(node, dict):
        for key, value in node.items():
            key_path = tuple(str(key).split("/"))
            if isinstance(value, (dict, list)):
                yield from _flatten_raw(value, path + key_path)
            else:
                yield path + key_path, value
    elif isinstance(node, list):
        for item in node:
            yield from _flatten_raw(item, path)


def _canonical_for_path(path):
    """Dopasowuje nazwę kanoniczną po liściu, a potem po końcówkach ścieżki."""
    if not path:
        return None

    candidates = [_norm_key(path[-1])]
    for depth in (2, 3, 4, 5):
        if len(path) >= depth:
            candidates.append(_norm_key("".join(path[-depth:])))
    candidates.append(_norm_key("".join(path)))

    for candidate in candidates:
        if candidate in _ALIAS_LOOKUP:
            return _ALIAS_LOOKUP[candidate]
    return None


def _raw_params(raw):
    """Sprowadza RAW z SSH i gNMI do wspólnych nazw parametrów Huawei."""
    if not isinstance(raw, dict):
        return {}

    values = {}
    compounds = {}

    for path, value in _flatten_raw(raw):
        if value is None or isinstance(value, (dict, list)):
            continue

        original_leaf = _norm_key(path[-1]) if path else ""
        lookup = list(path)

        # RAW może mieć końcówki .../high, .../low albo .../high/high,
        # które przed rozpoznaniem pola są usuwane ze ścieżki.
        while lookup and _norm_key(lookup[-1]) in ("high", "low", "hi", "lo"):
            lookup.pop()

        canonical = _canonical_for_path(tuple(lookup))
        if not canonical:
            continue

        direction = None
        if original_leaf in ("high", "hi"):
            direction = "high"
        elif original_leaf in ("low", "lo"):
            direction = "low"

        if canonical in COUNTER_FIELDS and direction:
            compounds.setdefault(canonical, {})[direction] = value
            continue

        if canonical not in values or values[canonical] in (None, "", "-"):
            values[canonical] = value

    for canonical, pair in compounds.items():
        if pair:
            values[canonical] = pair
    return values


@dataclass
class ClientPPPoE:
    """Sesja PPPoE z danymi z routera i bazy."""
    id: object = None
    client_id: object = None
    session_id: str | None = None
    username: str = ""
    pppoe_ip: str = ""
    pppoe_ip6: str | None = None
    pppoe_ip6_dp: str | None = None
    # Prefiksy przydzielone, ale zwolnione przez klienta: {"ndra": ..., "pd": ...}.
    ipv6_released: dict = field(default_factory=dict)
    mac: str = ""
    iface: str = ""
    user_group: str | None = None
    access_type: str = "pppoe"

    band: str | None = None
    state: str | None = None
    started: bool | None = None
    canceled: bool | None = None
    renounced: bool | None = None

    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_pkts: int = 0
    tx_pkts: int = 0
    uptime: int | None = None

    time_limit: int | None = None
    time_limit_src: str | None = None
    time_remain: int | None = None

    rates: dict = field(default_factory=dict)
    description: str | None = None
    firewall: list = field(default_factory=list)

    router: str | None = None
    router_kind: str | None = None
    router_group: str | None = None
    router_mode: str | None = None
    src: str | None = None

    raw: dict = field(default_factory=dict)
    db: dict = field(default_factory=dict)
    nat444: list = field(default_factory=list)
    nat1n: list = field(default_factory=list)

    collected_at: float | None = None
    seen_at: float | None = None
    def backfill_from_raw(self):
        """Uzupełnia puste pola klienta danymi z RAW (SSH i gNMI).

        RX to Down bytes (do klienta), TX to Up bytes (od klienta). Obsługuje klucze
        kanoniczne, zagnieżdżone drzewo gNMI oraz liczniki w postaci "(high,low)",
        {"high": X, "low": Y} i zwykłych liczb.
        """
        import re
        import time

        raw = self.raw if isinstance(self.raw, dict) else {}
        values = {}

        def norm(name):
            """Zwraca klucz złożony tylko z małych liter i cyfr."""
            return re.sub(r"[^a-z0-9]", "", str(name).lower())

        def put(canonical, value):
            """Zapisuje wartość, jeśli nie jest pusta."""
            if value not in (None, "", "-"):
                values[canonical] = value

        def flatten(node):
            """Spłaszcza drzewo, zachowując nazwę pola z parą high/low."""
            if isinstance(node, dict):
                for key, value in node.items():
                    if isinstance(value, dict):
                        if "high" in value or "low" in value:
                            # Na przykład ip4-flw-up-st-byt jako cały licznik.
                            put(norm(key), value)
                        else:
                            flatten(value)
                    elif isinstance(value, list):
                        for item in value:
                            if isinstance(item, (dict, list)):
                                flatten(item)
                            else:
                                put(norm(key), item)
                    else:
                        put(norm(key), value)
            elif isinstance(node, list):
                for item in node:
                    flatten(item)

        # Najpierw zwykłe klucze, potem rekurencyjnie całe drzewo RAW.
        for key, value in raw.items():
            if isinstance(value, (dict, list)):
                flatten(value)
            else:
                put(norm(str(key).rsplit("/", 1)[-1]), value)
                # RAW z SSH ma już klucze kanoniczne; po normalizacji nie pasowałyby do aliasów,
                # więc są przepisywane bezpośrednio, żeby liczniki nie były zerowane.
            for canonical in (
                    "Up bytes number(high,low)",
                    "Down bytes number(high,low)",
                    "Up packets number(high,low)",
                    "Down packets number(high,low)",
                    "IPV6 Up bytes number(high,low)",
                    "IPV6 Down bytes number(high,low)",
                    "IPV6 Up packets number(high,low)",
                    "IPV6 Down packets number(high,low)",
                    "Ipv4 Realtime speed inbound",
                    "Ipv4 Realtime speed outbound",
                    "Ipv6 Realtime speed inbound",
                    "Ipv6 Realtime speed outbound",
                    "Inbound cir",
                    "Outbound cir",
                    "Inbound pir",
                    "Outbound pir",
                    "Online time (h:min:sec)",
                    "Accounting session ID",
                    "User name",
                    "User IP address",
                    "User access interface",
                    "User IPv6 NDRA Prefix",
                    "User IPv6 PD Prefix",
                    "Calling-station-id",
                    "User MAC",
                    "User-Group",
                    "State",
            ):
                if canonical in raw:
                    put(canonical, raw[canonical])

        aliases = {
            "accessindex": "User access index",
            "userindex": "User access index",
            "acconlinetime": "Online time (h:min:sec)",
            "onlinetime": "Online time (h:min:sec)",
            "accstarttime": "Access start time",
            "accessstarttime": "Access start time",
            "accountingsessionid": "Accounting session ID",
            "acctsessionid": "Accounting session ID",
            "clngstaid": "Calling-station-id",
            "callingstationid": "Calling-station-id",
            "accessusername": "User name",
            "username": "User name",
            "accessipaddress": "User IP address",
            "useripaddress": "User IP address",
            "accessinterface": "User access interface",
            "useraccessinterface": "User access interface",
            "accessmacaddress": "User MAC",
            "usermac": "User MAC",
            "accesstype": "User access type",
            "useraccesstype": "User access type",
            "usrgrpname": "User-Group",
            "usergroup": "User-Group",
            "ipv6llaaddrprefix": "User IPv6 NDRA Prefix",
            "ipv6ndraprefix": "User IPv6 NDRA Prefix",
            "ipv6pdaddrprefix": "User IPv6 PD Prefix",
            "ipv6pdprefix": "User IPv6 PD Prefix",
            "carcir": "Inbound cir",
            "inboundcir": "Inbound cir",
            "sqcir": "Outbound cir",
            "outboundcir": "Outbound cir",
            "carpir": "Inbound pir",
            "sqpir": "Outbound pir",
            "ip4acctupflw": "Ipv4 Realtime speed inbound",
            "ip4acctdnflw": "Ipv4 Realtime speed outbound",
            "ip6acctupflw": "Ipv6 Realtime speed inbound",
            "ip6acctdnflw": "Ipv6 Realtime speed outbound",
            "ip4flwupstbyt": "Up bytes number(high,low)",
            "ip4flwdnstbyt": "Down bytes number(high,low)",
            "ip4flwupstpkt": "Up packets number(high,low)",
            "ip4flwdnstpkt": "Down packets number(high,low)",
            "ip6flwupstbyt": "IPV6 Up bytes number(high,low)",
            "ip6flwdnstbyt": "IPV6 Down bytes number(high,low)",
            "ip6flwupstpkt": "IPV6 Up packets number(high,low)",
            "ip6flwdnstpkt": "IPV6 Down packets number(high,low)",
            "acctstate": "Accounting state",
            "timlimt": "Session time limit",
            "timremain": "Time remained(s)",
            "natipaddr": "NAT IP address",
            "natstartport": "NATStartPort",
            "natendport": "NATEndPort",
            "usedflag": "State",
            "rdstemplatename": "RADIUS-server-template",
            "dnsaddr": "User Primary-DNS",
            "dnssecaddr": "User Secondary-DNS",
            "gatewayaddr": "User gateway address",
            "vpnname": "Vpn-Instance",
            "ipv4mtu": "MTU",
            "ipv6mtu": "IPv6 MTU",
            "mru": "MRU",
        }

        for source, canonical in aliases.items():
            if source in values:
                put(canonical, values[source])

        def counter(value):
            """Zamienia licznik w dowolnym zapisie na liczbę."""
            if value is None:
                return 0

            if isinstance(value, dict):
                if "high" in value or "low" in value:
                    try:
                        high = int(value.get("high", 0) or 0)
                        low = int(value.get("low", 0) or 0)
                        return (high << 32) + low
                    except (TypeError, ValueError):
                        return 0
                for nested in ("value", "bytes", "packets", "count"):
                    if nested in value:
                        return counter(value[nested])
                return 0

            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return int(value)

            text = str(value).strip()
            match = re.fullmatch(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", text)
            if match:
                return (int(match.group(1)) << 32) + int(match.group(2))

            match = re.match(r"^\s*(\d+)", text)
            return int(match.group(1)) if match else 0

        def number(value):
            """Zwraca liczbę z początku wartości albo None."""
            if value is None or isinstance(value, bool):
                return None
            if isinstance(value, (int, float)):
                return int(value)
            match = re.match(r"^\s*(\d+)", str(value))
            return int(match.group(1)) if match else None

        # Identyfikacja i adresacja.
        if not self.session_id and values.get("Accounting session ID"):
            self.session_id = str(values["Accounting session ID"]).strip()

        if not self.username and values.get("User name"):
            self.username = str(values["User name"]).strip().lower()

        if not self.pppoe_ip and values.get("User IP address"):
            self.pppoe_ip = clean_ip4(values["User IP address"]) or ""

        if not self.iface and values.get("User access interface"):
            self.iface = str(values["User access interface"]).strip().lower()

        if not self.user_group and values.get("User-Group"):
            self.user_group = str(values["User-Group"])

        if not self.mac:
            mac = values.get("Calling-station-id") or values.get("User MAC")
            if mac:
                self.mac = mac_text(mac)

        for key, attr, param, flag in IPV6_FIELDS:
            if getattr(self, attr) or key in self.ipv6_released:
                continue
            active, released = split_ipv6(
                values.get(param) or raw.get(param), raw.get(flag))
            if active:
                setattr(self, attr, active)
            elif released:
                self.ipv6_released[key] = released

        # Band down/up [kbps].
        if not self.band:
            down = number(values.get("Outbound cir"))
            up = number(values.get("Inbound cir"))
            if down is not None and up is not None:
                self.band = "%s/%s" % (down, up)

        # Uptime: HH:MM:SS albo DD.HH:MM:SS.
        if self.uptime is None and values.get("Online time (h:min:sec)"):
            match = re.match(
                r"^(?:(\d+)\.)?(\d+):(\d+):(\d+)$",
                str(values["Online time (h:min:sec)"]).strip(),
            )
            if match:
                days = int(match.group(1) or 0)
                hours = int(match.group(2))
                minutes = int(match.group(3))
                seconds = int(match.group(4))
                self.uptime = (
                    days * 86400 + hours * 3600 + minutes * 60 + seconds
                )

            # Liczniki IPv4 i IPv6: najpierw bezpośrednio z RAW (z pominięciem aliasów),
            # potem z wartości kanonicznych.

        def direct_counter(raw_name, canonical_name):
            """Czyta licznik z RAW, a w razie braku spod nazwy kanonicznej."""
            direct = raw.get(raw_name)
            if direct is not None:
                return counter(direct)
            return counter(values.get(canonical_name))

        # Pole jest nadpisywane tylko wtedy, gdy RAW zawiera licznik. RAW z accel
        # nie ma tych kluczy, więc zostają wartości odczytane z urządzenia.
        for attr, direction, unit, label in (
                ("rx_bytes", "dn", "byt", "Down bytes"),
                ("tx_bytes", "up", "byt", "Up bytes"),
                ("rx_pkts", "dn", "pkt", "Down packets"),
                ("tx_pkts", "up", "pkt", "Up packets"),
        ):
            sources = [
                ("ip%s-flw-%s-st-%s" % (family, direction, unit),
                 "%s%s number(high,low)" % (prefix, label))
                for family, prefix in (("4", ""), ("6", "IPV6 "))
            ]
            if any(raw.get(name) is not None or values.get(canonical) is not None
                   for name, canonical in sources):
                setattr(self, attr, sum(direct_counter(*pair) for pair in sources))

        if self.state in (None, ""):
            state = str(values.get("State") or "").strip().lower()
            self.state = (
                "active" if state in ("used", "active", "up", "") else state
            )

        if self.started is None:
            self.started = self.band != "64/64"

        # Prędkości i limity: ten sam parser co przy SSH.
        try:
            self.apply_huawei_params(values)
        except Exception:
            pass

        if self.collected_at is None:
            self.collected_at = raw.get("_collected_at") or time.time()

        return self

    def set_router_ipv6(self, params, normalize=None):
        """Ustawia prefiksy IPv6 z parametrów routera; zwolnione trafiają do ipv6_released."""
        self.ipv6_released = {}
        for key, attr, param, flag in IPV6_FIELDS:
            active, released = split_ipv6(params.get(param), params.get(flag))
            if active and normalize is not None:
                active = normalize(active)
            setattr(self, attr, active)
            if released:
                self.ipv6_released[key] = released
        return self

    def apply_huawei_params(self, params, kbyte_bytes=KILOBYTE_BYTES):
        """Ustawia identyfikator sesji, grupę, limity czasu i prędkości z parametrów Huawei."""
        if not params:
            return self

        sid = extract_session_id(params)
        if sid:
            self.session_id = sid

        group = clean_value(_pick(params, PARAM_ALIASES["user_group"]))
        if group:
            self.user_group = group

        limit, source = parse_time_limit(
            _pick(params, PARAM_ALIASES["time_limit"])
        )
        if limit is not None:
            self.time_limit = limit
            self.time_limit_src = source

        remain = first_int(_pick(params, PARAM_ALIASES["time_remain"]))
        if remain is not None:
            self.time_remain = remain

        for key, value in params.items():
            match = REALTIME_RE.match(str(key).strip())
            if not match:
                continue

            kbps = kbyte_per_min_to_kbps(value, kbyte_bytes)
            if kbps is not None:
                family = match.group(1).lower()
                direction = match.group(2).lower()
                self.rates["%s_%s" % (family, direction)] = kbps
        return self

    def merge_db(self, other):
        """Uzupełnia sesję danymi klienta z bazy."""
        if other is None:
            return self

        if self.client_id is None:
            self.client_id = getattr(other, "client_id", None)
        if not self.description:
            self.description = getattr(other, "description", None)
        if not self.band:
            self.band = getattr(other, "band", None)
        # Blokada z bazy obowiązuje także wtedy, gdy router nie ma jeszcze 64/64.
        if self.started is None or getattr(other, "started", None) is False:
            self.started = getattr(other, "started", None)

        merged = dict(self.db or {})
        for key in (
            "id", "client_id", "username", "description",
            "band", "started", "src",
        ):
            value = getattr(other, key, None)
            if value is not None:
                merged[key] = value

        # Adresacja z bazy, do porównania z tym, czego klient faktycznie używa.
        for key in ("pppoe_ip6", "pppoe_ip6_dp"):
            merged[key] = norm_prefix(first_prefix(getattr(other, key, None)))

        merged.setdefault("src", getattr(other, "src", None))
        previous_customer = (self.db or {}).get("customer")
        if previous_customer and "customer" not in merged:
            merged["customer"] = previous_customer
        self.db = merged
        return self

    def merge_customer(self, customer):
        """Dopisuje dane abonenta do sekcji db."""
        if not customer:
            return self
        data = dict(self.db or {})
        data["customer"] = customer
        self.db = data
        return self

    def rate(self, family="ipv4", direction="inbound"):
        """Zwraca prędkość dla rodziny adresów i kierunku."""
        return self.rates.get("%s_%s" % (family, direction))

    def rate_download(self, family="ipv4"):
        """Zwraca prędkość pobierania (na NE8000 outbound)."""
        return self.rate(family, "outbound")

    def rate_upload(self, family="ipv4"):
        """Zwraca prędkość wysyłania (na NE8000 inbound)."""
        return self.rate(family, "inbound")

    @property
    def download_kbps(self):
        """Zwraca łączną prędkość pobierania IPv4 i IPv6 w kbit/s."""
        ipv4 = self.rate_download("ipv4")
        ipv6 = self.rate_download("ipv6")
        if ipv4 is not None or ipv6 is not None:
            return (ipv4 or 0) + (ipv6 or 0)
        return int(self.rates.get("total_download") or 0)

    @property
    def upload_kbps(self):
        """Zwraca łączną prędkość wysyłania IPv4 i IPv6 w kbit/s."""
        ipv4 = self.rate_upload("ipv4")
        ipv6 = self.rate_upload("ipv6")
        if ipv4 is not None or ipv6 is not None:
            return (ipv4 or 0) + (ipv6 or 0)
        return int(self.rates.get("total_upload") or 0)

    def rate_text(self, family=None):
        """Zwraca prędkości jako tekst."""
        if family:
            down = self.rate_download(family)
            up = self.rate_upload(family)
            if down is None and up is None:
                return "-"
            return "download %s / upload %s kbps" % (down or 0, up or 0)

        if self.rates:
            return "download %s / upload %s kbps" % (
                self.download_kbps,
                self.upload_kbps,
            )
        return "-"

    def apply_deltas(self, previous, elapsed_seconds):
        """Wylicza total_download i total_upload [kbit/s] z różnicy dwóch próbek."""
        try:
            elapsed = float(elapsed_seconds)
        except (TypeError, ValueError):
            return self
        if elapsed <= 0:
            return self

        rx_now = parse_bytes_value(self.rx_bytes)
        tx_now = parse_bytes_value(self.tx_bytes)

        if isinstance(previous, dict):
            rx_old = parse_bytes_value(
                previous.get("rx_bytes", previous.get("rx", 0))
            )
            tx_old = parse_bytes_value(
                previous.get("tx_bytes", previous.get("tx", 0))
            )
        elif isinstance(previous, (list, tuple)) and len(previous) >= 2:
            rx_old = parse_bytes_value(previous[0])
            tx_old = parse_bytes_value(previous[1])
        else:
            return self

        rx_delta = max(0, rx_now - rx_old)
        tx_delta = max(0, tx_now - tx_old)

        self.rates["total_download"] = int(round(
            rx_delta * 8.0 / elapsed / 1000.0
        ))
        self.rates["total_upload"] = int(round(
            tx_delta * 8.0 / elapsed / 1000.0
        ))
        return self

    def band_pair(self):
        """Rozdziela band na parę (down, up)."""
        if not self.band:
            return None, None
        try:
            down, up = str(self.band).split("/", 1)
            return int(float(down)), int(float(up))
        except (ValueError, AttributeError):
            return None, None

    def band_text(self):
        """Zwraca band jako tekst z jednostką."""
        down, up = self.band_pair()
        if down is None and up is None:
            return "-"
        return "%s/%s kbps" % (down, up)

    def db_band(self):
        """Zwraca band z bazy jako tekst z jednostką."""
        value = (self.db or {}).get("band") or None
        if not value:
            return "-"
        try:
            down, up = str(value).split("/", 1)
            return "%s/%s kbps" % (int(float(down)), int(float(up)))
        except (ValueError, AttributeError):
            return str(value)

    def time_limit_text(self):
        """Zwraca limit czasu sesji jako tekst."""
        if self.time_limit is None:
            return "-"
        text = "%s s = %s" % (
            self.time_limit,
            human_duration_long(self.time_limit),
        )
        if self.time_limit_src:
            text += " [%s]" % self.time_limit_src
        return text

    def time_remain_text(self):
        """Zwraca pozostały czas sesji jako tekst."""
        if self.time_remain is None:
            return "-"
        return "%s s = %s" % (
            self.time_remain,
            human_duration_long(self.time_remain),
        )

    def time_used(self):
        """Zwraca wykorzystany czas sesji w sekundach albo None."""
        if self.time_limit is None or self.time_remain is None:
            return None
        return max(0, self.time_limit - self.time_remain)

    def time_used_text(self):
        """Zwraca wykorzystany czas sesji jako tekst."""
        used = self.time_used()
        if used is None:
            return "-"
        return "%s s = %s" % (used, human_duration_long(used))

    def uptime_human(self):
        """Zwraca czas trwania sesji w czytelnej postaci."""
        return human_duration(self.uptime)

    def connected_at(self):
        """Zwraca wyliczony czas zestawienia sesji."""
        if not self.uptime:
            return None
        return (
            datetime.now() - timedelta(seconds=int(self.uptime))
        ).strftime("%Y-%m-%d %H:%M:%S")

    def nat_active(self):
        """Zwraca pierwsze aktywne przypisanie NAT444 jako "ip:start-koniec" albo None."""
        active = [item for item in self.nat444 if item.get("active")]
        if not active:
            return None

        item = active[0]
        return "%s:%s-%s" % (
            item.get("public_ip"),
            item.get("port_start"),
            item.get("port_end"),
        )

    def raw_rows(self):
        """Zwraca pary [klucz, wartość] z RAW, bez kluczy technicznych."""
        return [
            [key, value]
            for key, value in sorted(self.raw.items())
            if not str(key).startswith("_")
        ]

    def to_dict(self, include_raw=True):
        """Zwraca sesję jako słownik, opcjonalnie bez RAW."""
        data = asdict(self)
        data["uptime_human"] = self.uptime_human()
        data["band"] = self.band
        data["firewall"] = list(self.firewall or [])
        data["download_kbps"] = self.download_kbps
        data["upload_kbps"] = self.upload_kbps
        if not include_raw:
            data["raw"] = {}
        return data

    @classmethod
    def from_dict(cls, data):
        """Tworzy sesję ze słownika i uzupełnia ją z RAW."""
        known = set(cls.__dataclass_fields__)
        obj = cls(**{
            key: value
            for key, value in (data or {}).items()
            if key in known
        })
        return obj.backfill_from_raw()

    def short(self):
        """Zwraca krótki opis sesji."""
        return "%s@%s band=%s src=%s" % (
            self.username,
            self.pppoe_ip,
            self.band,
            self.src,
        )

    def __repr__(self):
        """Zwraca opis sesji do celów diagnostycznych."""
        return "<ClientPPPoE %s>" % self.short()