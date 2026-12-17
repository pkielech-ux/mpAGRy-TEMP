"""Zbieranie sesji z Huawei NE8000 przez gNMI (telemetria) i SSH.

Tryby SSH (pppoe.access_mode):  interface | bulk | cid
Źródło (pppoe.access_source):   auto | telemetry | ssh

CLI:
  python3 -m application.huawei_access --selftest
  python3 -m application.huawei_access --probe 172.31.8.34 --user X --password Y --mode interface
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
import time

from .client import ClientPPPoE, normalize_access_type


def _as_float(value, default=0.0):
    """Zamienia wartość na float; dla None, funkcji i niepoprawnych danych zwraca default."""
    if callable(value):
        return float(default)
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


PROMPT_RE = re.compile(r"[\r\n][<\[][^\r\n<>\[\]]+[>\]]\s*$")
PROMPT_NAME_RE = re.compile(r"[<\[][~*]?([^\r\n<>\[\]]+)[>\]]\s*$")
MORE_RE = re.compile(r"-{2,}\s*More\s*-{2,}", re.I)
SEP_RE = re.compile(r"^\s*-{5,}\s*$")
PROMPT_LINE_RE = re.compile(r"^\s*[<\[][^<>\[\]]+[>\]]")

SUFFIX_RE = re.compile(r"\([^()]*\)\s*$")
DIGITS_RE = re.compile(r"^\s*(\d+)")
COUNTER_RE = re.compile(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

PLACEHOLDER_IPS = frozenset({
    "", "-", "none", "n/a", "null",
    "0.0.0.0", "255.255.255.255", "127.0.0.1",
})

DEFAULT_BULK_CMD = "display access-user user-type pppoe verbose nop"
DEFAULT_BRIEF_CMD = "display access-user user-type pppoe brief"
DEFAULT_IFACE_CMD = "display access-user interface {iface} verbose nop"
DEFAULT_CID_CMD = "display access-user user-id {cid} verbose nop"
DEFAULT_BULK_CMD_DHCP = "display access-user user-type dhcp verbose nop"
DEFAULT_BRIEF_CMD_DHCP = "display access-user user-type dhcp brief"

_IFACE_PREFIX_RE = re.compile(
    r"^(PW-Virtual-Ethernet|Global-Virtual-Ethernet|Virtual-Ethernet|"
    r"PW-VE|Global-VE|VE|XGigabitEthernet|XGE|GigabitEthernet|GE|"
    r"FastEthernet|FE|Eth-Trunk|ET|400GE|100GE|50GE|40GE|25GE|10GE)(?=\d)",
    re.I,
)
_IFACE_FULL = {
    "ve": "Virtual-Ethernet", "virtual-ethernet": "Virtual-Ethernet",
    "pw-ve": "PW-Virtual-Ethernet", "pw-virtual-ethernet": "PW-Virtual-Ethernet",
    "global-ve": "Global-Virtual-Ethernet",
    "global-virtual-ethernet": "Global-Virtual-Ethernet",
    "et": "Eth-Trunk", "eth-trunk": "Eth-Trunk",
    "ge": "GigabitEthernet", "gigabitethernet": "GigabitEthernet",
    "xge": "XGigabitEthernet", "xgigabitethernet": "XGigabitEthernet",
    "fe": "FastEthernet", "fastethernet": "FastEthernet",
    "10ge": "10GE", "25ge": "25GE", "40ge": "40GE",
    "50ge": "50GE", "100ge": "100GE", "400ge": "400GE",
}


DEFAULT_IFACE_LIST_CMD = "display interface brief Virtual-Ethernet"
IFACE_BRIEF_RE = re.compile(r"^Virtual-Ethernet\d+/\d+/2\.\d+$", re.I)


def parse_interface_brief_up(raw):
    """Zwraca interfejsy Virtual-Ethernet z indeksem /2, które mają PHY i Protocol w stanie up."""
    interfaces = set()

    for line in (raw or "").splitlines():
        parts = line.strip().split()
        if len(parts) < 3:
            continue

        name, phy, protocol = parts[0], parts[1].lower(), parts[2].lower()
        if not IFACE_BRIEF_RE.fullmatch(name):
            continue
        if phy != "up" or protocol != "up":
            continue

        interfaces.add(normalize_interface(name))

    return sorted(interfaces, key=_iface_sort_key)

IFACE_DESCR_RE = re.compile(r"^((?:Virtual-Ethernet|Eth-Trunk)\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$", re.I)


def parse_interface_descriptions(raw):
    """Parsuje 'display interface description' na {nazwa: opis} (nazwy małymi literami)."""
    result = {}
    for line in (raw or "").splitlines():
        match = IFACE_DESCR_RE.match(line.strip())
        if match:
            name = normalize_interface(match.group(1)).lower()
            result[name] = (match.group(4) or "").strip()
    return result


def _usable_ipv4(value):
    """Sprawdza, czy adres nadaje się na klucz sesji (adresy zastępcze są odrzucane)."""
    if value is None:
        return False
    text = str(value).split("/", 1)[0].strip()
    if text.lower() in PLACEHOLDER_IPS:
        return False
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_multicast or addr.is_reserved
                or addr.is_loopback or addr.is_link_local)


def split_kv(line):
    """Dzieli wiersz 'klucz : wartość' po pierwszym dwukropku poza nawiasami."""
    depth = 0
    for i, ch in enumerate(line):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            return line[:i].strip(), line[i + 1:].strip()
    return None


def _clean(value):
    """Usuwa dopisek w nawiasach i zwraca None dla pustej wartości."""
    if value is None:
        return None
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-") else text


def _int(value):
    """Zwraca początkową liczbę całkowitą z wartości lub None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    match = DIGITS_RE.match(str(value))
    return int(match.group(1)) if match else None


def _counter(params, key):
    """Zwraca licznik parametru z pary (high,low), słownika lub liczby; 0, gdy brak."""
    value = (params or {}).get(key)
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                try:
                    return (int(value[high]) << 32) + int(value.get("low")
                                                            or value.get("Low")
                                                            or 0)
                except (TypeError, ValueError):
                    return 0
        for sub in ("value", "bytes", "packets", "count"):
            if sub in value:
                return _counter({"v": value[sub]}, "v")
        return 0
    text = str(value)
    match = COUNTER_RE.search(text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))
    match = DIGITS_RE.match(text)
    return int(match.group(1)) if match else 0


def _hms_to_seconds(value):
    """Zamienia czas 'godziny:minuty:sekundy' na sekundy lub zwraca None."""
    try:
        h, m, s = (int(x) for x in str(value).split(":"))
    except (AttributeError, ValueError):
        return None
    return h * 3600 + m * 60 + s


def _default_ip6_network(value):
    """Zwraca sieć IP dla podanego prefiksu jako napis."""
    return str(ipaddress.ip_network(str(value), strict=False))


def normalize_mac(value):
    """Zwraca MAC jako 12 cyfr szesnastkowych lub oryginalny tekst, gdy to nie MAC."""
    text = str(value or "").strip().lower()
    if not text or text in ("-", "0"):
        return ""
    digits = re.sub(r"[^0-9a-f]", "", text)
    return digits if len(digits) == 12 else text


def normalize_interface(name):
    """Rozwija skrócony przedrostek nazwy interfejsu do pełnej nazwy."""
    text = str(name or "").strip()
    if not text:
        return text
    match = _IFACE_PREFIX_RE.match(text)
    if not match:
        return text
    full = _IFACE_FULL.get(match.group(1).lower(), match.group(1))
    return full + text[match.end():]


def _sample(text, lines=40, limit=4000):
    """Zwraca początek surowego wyniku polecenia do logu."""
    if not text:
        return "(pusto)"
    return "\n".join((text or "").splitlines()[:lines])[:limit]


def _is_section_header(text):
    """Sprawdza, czy wiersz jest nagłówkiem sekcji."""
    return bool(text) and text.endswith(":") and text.count(":") == 1

"""Nazwy routera i puli udostępniane z application.router dla zgodności."""

from .router import *


from .netnorm import AccessUsers

__all__ = ["AccessUsers", "Router", "RouterPool", "parse_access_users",
           "build_clients", "normalize_huawei_interface", "parse_cid_table",
           "parse_pppoe_brief"]


def parse_access_users(raw):
    """Zwraca listę parametrów sesji, korzystając z parsera z application/router.py."""
    from .router import parse_access_users as parse_output
    return parse_output(raw).param_list()


def build_clients(sessions, client_cls=ClientPPPoE, ip6_network=None,
                  router_name=None, src="huawei", raw_exclude=(),
                  access_types=None):
    """Buduje klientów PPPoE i IPoE ze wspólnych rekordów SSH i gNMI.

    Sesje puste, bez użytecznego IPv4 oraz o nieznanym typie dostępu są pomijane.
    Brak IPv6 lub PD nie wyklucza klienta.
    """
    from .client import normalize_access_type

    ip6_network = ip6_network or _default_ip6_network
    raw_exclude = set(raw_exclude or ())
    allowed = set(access_types or ("pppoe", "ipoe"))

    clients = {}
    scores = {}

    for params in sessions or []:
        if not isinstance(params, dict):
            continue

        normalized_type = normalize_access_type(
            params.get("User access type")
        )
        if normalized_type is None or normalized_type not in allowed:
            continue

        ip = _clean(params.get("User IP address"))
        if not ip:
            continue
        ip = str(ip).split("/")[0].strip()
        if not IPV4_RE.match(ip) or not _usable_ipv4(ip):
            continue

        score = _session_score(params)
        if ip in clients and score <= scores.get(ip, -1):
            continue

        scores[ip] = score
        clients[ip] = _client_from_params(
            params,
            ip,
            client_cls,
            ip6_network,
            router_name,
            src,
            raw_exclude,
        )

    return clients

def _brief_field(token):
    """Rozpoznaje rodzaj pola w tabeli brief (ip, mac, ipv6, iface, vlan)."""
    if IPV4_RE.match(token):
        return "ip"
    if re.fullmatch(r"[0-9a-fA-F]{4}(?:-[0-9a-fA-F]{4}){2}", token):
        return "mac"
    if re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", token):
        return "mac"
    if ":" in token:
        return "ipv6"
    if re.match(r"[A-Za-z]", token):
        return "iface"
    if re.fullmatch(r"\d+/\d+", token):
        return "vlan"
    return None


def parse_brief_users(raw):
    """Parsuje wielowierszową tabelę brief na listę rekordów użytkowników."""
    records, current = [], None
    for line in (raw or "").splitlines():
        line = line.rstrip("\r")
        if not line.strip():
            continue
        stripped = line.strip()
        if SEP_RE.match(line) or PROMPT_LINE_RE.match(stripped):
            current = None
            continue
        low = stripped.lower()
        if low.startswith(("normal users", "rui local", "rui remote",
                           "total users", "userid", "interface",
                           "ip address", "ipv6 address", "mac", "vlan")):
            current = None
            continue

        head = re.match(r"^(\s*)(\d{1,9})\s+(\S+)\s*$", line)
        if head and len(head.group(1)) <= 6:
            current = {"cid": int(head.group(2)), "username": head.group(3)}
            records.append(current)
            continue
        if current is None:
            continue
        if (len(line) - len(line.lstrip())) <= 6:
            current = None
            continue
        if stripped in ("-", "::"):
            continue
        kind = _brief_field(stripped)
        if kind and kind not in current:
            current[kind] = stripped
    return records


def _iface_sort_key(name):
    """Zwraca klucz sortowania nazw interfejsów uwzględniający liczby."""
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", name)]


def interfaces_from_brief(records, raw=None):
    """Zwraca interfejsy z rekordów brief, a gdy ich brak, wyszukane w surowym tekście."""
    found = {}
    for record in records or []:
        iface = normalize_interface(record.get("iface"))
        if iface:
            found[iface.lower()] = iface

    if not found and raw:
        for token in re.findall(
                r"(?:Virtual-Ethernet|PW-Virtual-Ethernet|Global-Virtual-Ethernet|"
                r"PW-VE|Global-VE|VE|Eth-Trunk|ET)\d[\w./:-]*", raw, re.I):
            iface = normalize_interface(token)
            found[iface.lower()] = iface

    return sorted(found.values(), key=_iface_sort_key)


def parse_cid_table(raw):
    """Zwraca numery CID z sekcji 'used CID table', rozwijając zakresy."""
    grab, chunks = False, []
    for line in (raw or "").splitlines():
        low = line.lower()
        if "used cid table" in low:
            grab = True
            tail = line.split(":", 1)[-1] if ":" in line else ""
            if tail.strip():
                chunks.append(tail)
            continue
        if not grab:
            continue
        if SEP_RE.match(line) or PROMPT_LINE_RE.match(line.strip()):
            break
        if not line.strip():
            break
        if ":" in line and not re.search(r"[\d,-]", line):
            break
        chunks.append(line)

    text = re.sub(r"\s+", "", "".join(chunks))
    ids = []
    for part in text.split(","):
        if not part:
            continue
        if "-" in part:
            left, _, right = part.partition("-")
            try:
                start, end = int(left), int(right)
            except ValueError:
                continue
            if 0 <= start <= end <= 9_999_999:
                ids.extend(range(start, end + 1))
        else:
            try:
                ids.append(int(part))
            except ValueError:
                continue
    return ids


def read_until_prompt(chan, timeout, logger=None, label="ssh", idle=1.2):
    """Odbiera dane z kanału SSH do znaku zachęty, obsługując stronicowanie."""
    deadline = time.time() + _as_float(timeout, 60.0)
    parts = []
    last = time.time()

    while time.time() < deadline:
        got = False
        if chan.recv_ready():
            data = chan.recv(65535)
            if not data:
                raise ConnectionError("%s: kanał zamknięty" % (label or "ssh"))
            parts.append(data.decode("utf-8", "replace"))
            last = time.time()
            got = True
        if getattr(chan, "recv_stderr_ready", lambda: False)():
            data = chan.recv_stderr(65535)
            if data:
                parts.append(data.decode("utf-8", "replace"))
                last = time.time()
                got = True

        text = "".join(parts)
        if MORE_RE.search(text[-300:]):
            chan.send(" ")
            parts = [MORE_RE.sub("", text)]
            continue
        if PROMPT_RE.search(text):
            return text
        if not got:
            time.sleep(0.05)

    text = "".join(parts)
    if logger is not None:
        logger.display("e2", "%s: brak znaku zachęty (%ss, odebrano %d B)"
                       % (label or "ssh", timeout, len(text)), label or None)
        if text:
            logger.display("e3", "koniec bufora: %r" % text[-300:], label or None)
    raise TimeoutError("%s: brak znaku zachęty (%ss)" % (label or "ssh", timeout))


class AccessUsers(dict):
    """Sesje: login i parametry oraz duplikaty loginów."""
    def __init__(self):
        """Tworzy pusty zbiór sesji."""
        super().__init__()
        self.duplicates = {}

    def get_param(self, username, param, default=None):
        """Zwraca parametr sesji podanego użytkownika lub wartość domyślną."""
        return self.get(username, {}).get(param, default)

    def column(self, param):
        """Zwraca słownik login: wartość wskazanego parametru."""
        return {user: params.get(param) for user, params in self.items()}

    def find(self, param, value):
        """Zwraca loginy, których parametr ma podaną wartość."""
        return [user for user, params in self.items()
                if params.get(param) == value]

    def parameters(self):
        """Zwraca nazwy wszystkich parametrów występujących w sesjach."""
        names = {}
        for params in self.values():
            names.update(dict.fromkeys(params))
        return list(names)


def _session_score(params):
    """Ocenia kompletność sesji przy wyborze jednej z kilku o tym samym IP."""
    state = str(params.get("State") or "").strip().lower()
    score = 0
    if state in ("used", "active", "up", "online"):
        score += 1
    if params.get("Accounting session ID"):
        score += 1
    if params.get("User IP address"):
        score += 1
    return score


def _client_from_params(params, ip, client_cls, ip6_network, router_name, src,
                        raw_exclude):
    """Tworzy obiekt klienta z parametrów sesji."""
    tmp = client_cls()
    tmp.username = (params.get("User name") or "").strip().lower()
    tmp.pppoe_ip = ip
    tmp.iface = (params.get("User access interface") or "").strip().lower()
    tmp.router = router_name
    tmp.src = src
    tmp.router_kind = "huawei"
    tmp.access_type = normalize_access_type(
        params.get("User access type")
    ) or "pppoe"


    session_id = _clean(params.get("Accounting session ID"))
    for attr in ("session_id", "acct_session_id", "acctsessionid"):
        if hasattr(tmp, attr):
            try:
                setattr(tmp, attr, session_id)
            except Exception:
                pass

    tmp.set_router_ipv6(params, ip6_network)

    tmp.mac = normalize_mac(params.get("Calling-station-id")
                            or params.get("User MAC") or "")

    down = _int(params.get("Outbound cir"))
    up = _int(params.get("Inbound cir"))
    tmp.band = "%s/%s" % (down, up) if down is not None and up is not None else None
    tmp.started = tmp.band != "64/64"

    state = str(params.get("State") or "").strip().lower()
    tmp.state = "active" if state in ("used", "up", "active", "online", "") else state

    tmp.rx_bytes = _counter(params, "Down bytes number(high,low)") + \
                   _counter(params, "IPV6 Down bytes number(high,low)")
    tmp.tx_bytes = _counter(params, "Up bytes number(high,low)") + \
                   _counter(params, "IPV6 Up bytes number(high,low)")
    tmp.rx_pkts = _counter(params, "Down packets number(high,low)") + \
                  _counter(params, "IPV6 Down packets number(high,low)")
    tmp.tx_pkts = _counter(params, "Up packets number(high,low)") + \
                  _counter(params, "IPV6 Up packets number(high,low)")
    tmp.uptime = _hms_to_seconds(params.get("Online time (h:min:sec)"))

    raw = {k: v for k, v in params.items() if k not in raw_exclude}
    raw["_router"] = router_name
    raw["_iface"] = tmp.iface
    raw["_session_id"] = session_id
    raw["_source"] = src
    raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    tmp.raw = raw
    tmp.collected_at = time.time()

    apply = getattr(tmp, "apply_huawei_params", None)
    if callable(apply):
        try:
            apply(params)
        except Exception:
            pass
    backfill = getattr(tmp, "backfill_from_raw", None)
    if callable(backfill):
        backfill()

    return tmp
class AccessCollector:
    """Zbiera sesje z jednego routera przez SSH w trybie bulk, interface lub cid."""
    def __init__(self, router, client_cls=ClientPPPoE, ip6_network=None,
                 mode="interface", logger=None,
                 bulk_timeout=600, iface_timeout=240, brief_timeout=240,
                 dump=0, max_ifaces=None,
                 bulk_cmd=DEFAULT_BULK_CMD, brief_cmd=DEFAULT_BRIEF_CMD,
                 iface_cmd=DEFAULT_IFACE_CMD, cid_cmd=DEFAULT_CID_CMD,
                 raw_exclude=(), access_types=None,
                 iface_list_cmd=DEFAULT_IFACE_LIST_CMD):
        """Zapamiętuje router, tryb, polecenia i limity czasu (w sekundach)."""
        self.router = router
        self.name = getattr(router, "name", "huawei")
        self.client_cls = client_cls
        self.ip6_network = ip6_network or _default_ip6_network
        self.mode = str(mode or "interface").lower()
        self.logger = logger or getattr(router, "logger", None)

        self.bulk_timeout = int(bulk_timeout)
        self.iface_timeout = int(iface_timeout)
        self.brief_timeout = int(brief_timeout)
        self.dump = int(dump or 0)
        self.max_ifaces = int(max_ifaces) if max_ifaces else None

        self.bulk_cmd = bulk_cmd
        self.brief_cmd = brief_cmd
        self.iface_cmd = iface_cmd
        self.cid_cmd = cid_cmd
        self.iface_list_cmd = iface_list_cmd or DEFAULT_IFACE_LIST_CMD
        self.raw_exclude = set(raw_exclude or ())
        self.access_types = set(access_types or ("pppoe", "ipoe"))

    def log(self, level, text):
        """Zapisuje komunikat w logu, jeśli logger jest dostępny."""
        if self.logger is not None:
            self.logger.display(level, text, self.name)

    def _send(self, command, timeout, retries=1):
        """Wysyła polecenie, a po błędzie łączy ponownie i ponawia."""
        last_error = None

        for attempt in range(retries + 1):
            try:
                return self.router.send_command(command, timeout=timeout)
            except Exception as exc:
                last_error = exc
                self.log("e3", "%s: %s" % (command[:70], exc))

                if attempt >= retries:
                    break

                try:
                    self.router.close()
                    time.sleep(0.5)
                    self.router.connect()
                except Exception as exc2:
                    self.log("err", "ponowne połączenie: %s" % exc2)
                    time.sleep(1.0)

        raise last_error

    def _build(self, sessions):
        """Buduje obiekty klientów z zebranych sesji."""
        return build_clients(
            sessions,
            self.client_cls,
            self.ip6_network,
            self.name,
            "huawei",
            self.raw_exclude,
            access_types=self.access_types,
        )

    def collect(self):
        """Zbiera sesje w wybranym trybie; przy pustym wyniku interfejsów przechodzi na CID."""
        started = time.time()

        if self.mode == "bulk":
            clients = self.collect_bulk()
            self._summary(clients, started, "bulk")
            return clients

        if self.mode == "cid":
            clients = self.collect_cid()
            self._summary(clients, started, "cid")
            return clients

        clients = self.collect_interfaces()
        if not clients:
            self.log("e3", "interface: 0 sesji, odczyt po CID")
            clients = self.collect_cid()
            self._summary(clients, started, "interface->cid")
            return clients

        self._summary(clients, started, "interface")
        return clients

    def _summary(self, clients, started, mode):
        """Zapisuje w logu liczbę sesji i czas odczytu."""
        self.log("1v", "[SSH-%s] sesje=%6d, czas=%.1fs"
                 % (mode, len(clients), time.time() - started))

    def collect_bulk(self):
        """Odczytuje wszystkie sesje PPPoE i DHCP pojedynczymi poleceniami."""
        sessions = []
        errors = []

        for command in (self.bulk_cmd, DEFAULT_BULK_CMD_DHCP):
            try:
                raw = self._send(command, self.bulk_timeout)
            except Exception as exc:
                errors.append(str(exc))
                self.log("err", "%s: %s" % (command, exc))
                continue

            part = parse_access_users(raw)
            sessions.extend(part)
            self.log("2v", "[SSH-bulk] %s: %d sesji, %.1f kB"
                     % (command, len(part), len(raw or "") / 1024.0))

            if not part and self.dump:
                self.log("e1", "[SSH-bulk] RAW:\n%s"
                         % _sample(raw, self.dump or 40))

        if not sessions and errors:
            self.log("e1", "bulk: %s" % " | ".join(errors))

        return self._build(sessions)

    def _brief_ids(self):
        """Zwraca CID z tabel brief PPPoE i DHCP, a gdy ich brak, z podsumowania."""
        identifiers = set()
        errors = []

        for command in (self.brief_cmd, DEFAULT_BRIEF_CMD_DHCP):
            try:
                raw = self._send(command, self.brief_timeout)
            except Exception as exc:
                errors.append(str(exc))
                self.log("e3", "brief CID %s: %s" % (command, exc))
                continue

            records = parse_brief_users(raw)
            for record in records:
                if record.get("cid") is not None:
                    identifiers.add(int(record["cid"]))

        if not identifiers:
            raw = self._send("display access-user", self.brief_timeout)
            identifiers.update(parse_cid_table(raw))

        return sorted(identifiers)

    def collect_cid(self):
        """Odczytuje sesje osobno dla każdego CID."""
        ids = self._brief_ids()
        self.log("1v", "CID: %d aktywnych identyfikatorów" % len(ids))

        sessions = []
        started = time.time()

        for index, cid in enumerate(ids, 1):
            try:
                output = self._send(
                    self.cid_cmd.format(cid=cid),
                    self.iface_timeout,
                )
            except Exception as exc:
                self.log("err", "CID %s: %s" % (cid, exc))
                continue

            sessions.extend(parse_access_users(output))

            if index % 500 == 0:
                rate = index / max(0.001, time.time() - started)
                self.log(
                    "i",
                    "CID: %d/%d (%.0f%%) | %.1f cmd/s"
                    % (
                        index,
                        len(ids),
                        index * 100.0 / len(ids),
                        rate,
                    ),
                )

        return self._build(sessions)

    def collect_interfaces(self):
        """Odczytuje sesje po aktywnych interfejsach Virtual-Ethernet."""
        raw = self._send(self.iface_list_cmd, self.brief_timeout)
        interfaces = parse_interface_brief_up(raw)

        self.log("1v", "interface brief: %d aktywnych VE (indeks /2)"
                 % len(interfaces))

        if not interfaces:
            self.log("e3", "brak aktywnych VE /2, odczyt po CID")
            return self.collect_cid()

        if self.max_ifaces:
            interfaces = interfaces[: self.max_ifaces]
            self.log("i", "limit interfejsów: %d" % len(interfaces))

        sessions = []
        started = time.time()
        total = len(interfaces)

        for index, iface in enumerate(interfaces, 1):
            command = self.iface_cmd.format(iface=iface)
            try:
                output = self._send(command, self.iface_timeout)
            except Exception as exc:
                self.log("err", "%s: %s" % (iface, exc))
                continue

            part = parse_access_users(output)
            if not part:
                self.log("e3", "%s: 0 sesji (raw %d B)"
                         % (iface, len(output or "")))

                if self.dump:
                    self.log("e1", "RAW %s:\n%s"
                             % (iface, _sample(output, self.dump)))
            else:
                self.log("2v", "iface %d/%d %s: %d sesji"
                         % (index, total, iface, len(part)))

            sessions.extend(part)

        rate = total / max(0.001, time.time() - started)
        self.log("1v", "IFACE: %d/%d (100%%) | sesji=%d | %.1f iface/s"
                 % (total, total, len(sessions), rate))

        return self._build(sessions)

from time import time as _now

def collect_for_router(router, pppoe_cfg=None, client_cls=ClientPPPoE,
                       ip6_network=None):
    """Zbiera klientów routera z gNMI, a gdy danych brak lub są stare, przez SSH.

    Dopóki gNMI nie dostarczy pierwszej próbki, przez access_telemetry_warmup
    sekund (domyślnie 900) zwraca pusty wynik zamiast odczytu SSH, aby równoległe
    odczyty nie przeciążały routera.
    """
    app_config = getattr(router, "app_config", None) or {}
    cfg = pppoe_cfg if pppoe_cfg is not None else (app_config.get("pppoe") or {})

    router_cfg = ((app_config.get("router") or {}).get(router.name) or {})
    source = str(router_cfg.get("access_source")
                 or cfg.get("access_source") or "ssh").lower()
    max_age = float(router_cfg.get("access_telemetry_max_age")
                    or cfg.get("access_telemetry_max_age") or 1800)
    warmup = float(router_cfg.get("access_telemetry_warmup")
                   or cfg.get("access_telemetry_warmup") or 900)

    log = getattr(router, "logger", None)

    def info(level, text):
        """Zapisuje komunikat w logu routera."""
        if log is not None:
            log.display(level, text, router.name)

    if source in ("auto", "telemetry"):
        try:
            from .gnmi_dialin import GNMI_INFLIGHT, STORE
            store = getattr(router, "telemetry_store", None) or STORE
            age = store.age(router.name)
            params = store.param_list(router.name)

            inflight = router.name in GNMI_INFLIGHT
            if inflight and not params:
                raise RuntimeError(
                    "gNMI: odczyt w toku; należy użyć poprzedniego cache")
            if inflight:
                return build_clients(
                    params, client_cls, ip6_network, router.name,
                    "gnmi", getattr(router, "raw_exclude", ()) or ())
            if params and (age is None or age <= max_age):
                clients = build_clients(params, client_cls, ip6_network,
                                        router.name, "gnmi",
                                        getattr(router, "raw_exclude", ()) or ())
                if clients:
                    age_s = "?" if age is None else "%.0fs" % age
                    info("2v", "gNMI: %d sesji (wiek %s)" % (len(clients), age_s))
                    return clients
                info("e3", "gNMI: %d rekordów, po normalizacji 0; odczyt przez SSH"
                     % len(params))
            elif not params and age is None:
                # W okresie rozruchu nie przechodzimy na SSH.
                started = getattr(router, "_access_started_at", None)
                if started is None:
                    started = _now()
                    try:
                        setattr(router, "_access_started_at", started)
                    except Exception:
                        pass
                elapsed = _now() - started
                if elapsed < warmup:
                    left = int(warmup - elapsed)
                    info("i", "[gNMI] rozruch: oczekiwanie na dane (pozostało %ds), bez SSH" % left)
                    # Pusty wynik oznacza, że dane nie są jeszcze gotowe (zostaje stary cache).
                    return {}
                age_s = "?" if age is None else "%.0fs" % age
                info("e3", "gNMI: brak danych po rozruchu (age=%s), odczyt przez SSH" % age_s)
            else:
                age_s = "?" if age is None else "%.0fs" % age
                max_age_s = "%.0fs" % max_age
                info("e3", "gNMI: stare dane (age=%s > %s), odczyt przez SSH"
                     % (age_s, max_age_s))
        except Exception as exc:
            info("e2", "gNMI: %s; odczyt przez SSH" % exc)
        if source == "telemetry":
            raise RuntimeError(
                "gNMI/telemetria: brak aktualnych danych; "
                "zachowano poprzedni cache")

    mode = str(cfg.get("access_mode") or "interface").lower()

    iface_list_cmd=str(
            cfg.get("access_iface_list_cmd")
            or DEFAULT_IFACE_LIST_CMD
        ),

    collector = AccessCollector(
        router, client_cls, ip6_network, mode=mode,
        logger=getattr(router, "logger", None),
        bulk_timeout=int(cfg.get("access_bulk_timeout") or 600),
        iface_timeout=int(cfg.get("access_iface_timeout") or 180),
        brief_timeout=int(cfg.get("access_brief_timeout") or 90),
        dump=int(cfg.get("access_dump") or 0),
        bulk_cmd=str(cfg.get("access_cmd_bulk") or DEFAULT_BULK_CMD),
        brief_cmd=str(cfg.get("access_cmd_brief") or DEFAULT_BRIEF_CMD),
        iface_cmd=str(cfg.get("access_cmd_iface") or DEFAULT_IFACE_CMD),
        cid_cmd=str(cfg.get("access_cmd_cid") or DEFAULT_CID_CMD),
        raw_exclude=getattr(router, "raw_exclude", ()) or (),
    )
    return collector.collect()

SELFTEST_IFACE = """
[~AGR34-HUA]display access-user interface Virtual-Ethernet0/1/2.2925 verbose nop
Basic:
  State                         : Used
  User name                     : klient001@example.net
  User access interface         : Virtual-Ethernet0/1/2.2925
  User MAC                      : 0200-0000-0001
  User IP address               : 10.16.69.151(Radius)
  User IPv6 NDRA Prefix         : 2001:DB8:80FE:2C8A::/64(Radius)
  User IPv6 PD Prefix           : 2001:DB8:80FE:2C8B::/64(Radius)
  User access type              : PPPoE
  User-Group                    : pppoe-sl-nat1n-4(Radius)
AAA:
  Online time (h:min:sec)       : 21:45:14
  Accounting session ID         : AGR34-H0040229250086363979bAAAABO
  Calling-station-id            : 02:00:00:00:00:01
ACL&QoS:
  Inbound cir                   : 102400(kbps)(Radius)
  Outbound cir                  : 614400(kbps)(Radius)
Flow Statistic:
  Up bytes number(high,low)     : (0,5414604)
  Down bytes number(high,low)   : (0,2569344)
  IPV6 Up bytes number(high,low)       : (0,130)
  IPV6 Down bytes number(high,low)     : (0,236)
"""

SELFTEST_BRIEF = """
  UserID  Username
\tInterface
\tIP address
\tIPv6 address
\tMAC
\tVLAN

  10344      klient002@example.net
             VE0/1/2.3015
             10.16.66.51
             2001:DB8:80FE:261B::/64
             0200-0000-0010
             3015/842
  10345      klient003@example.net
             VE0/1/2.2967
             10.31.218.205
             -
             0200-0000-0011
             2967/845
  Total users                        : 2
"""


def selftest():
    """Sprawdza parsery na przykładowych danych."""
    ok = True

    def check(name, condition, detail=""):
        """Wypisuje wynik pojedynczego sprawdzenia i zapamiętuje błąd."""
        nonlocal ok
        if condition:
            print("[OK  ] %-34s %s" % (name, detail))
        else:
            ok = False
            print("[FAIL] %-34s %s" % (name, detail))

    check("_as_float(None)", _as_float(None, 5) == 5.0)
    check("_as_float('12.5')", _as_float("12.5") == 12.5)
    check("_as_float(funkcja)", _as_float(lambda: 1, 7) == 7.0)

    sessions = parse_access_users(SELFTEST_IFACE)
    check("parse_access_users", len(sessions) == 1, str(len(sessions)))
    params = sessions[0] if sessions else {}
    check("session id", params.get("Accounting session ID") ==
          "AGR34-H0040229250086363979bAAAABO")

    clients = build_clients(sessions, ClientPPPoE, None, "AGR34", "huawei")
    client = clients.get("10.16.69.151")
    check("klient istnieje", client is not None)
    if client is not None:
        check("band", client.band == "614400/102400", str(client.band))
        check("uptime", client.uptime == 21 * 3600 + 45 * 60 + 14)
        check("session_id", getattr(client, "session_id", None) ==
              "AGR34-H0040229250086363979bAAAABO")
        check("rx=down", client.rx_bytes == 2569344 + 236, str(client.rx_bytes))
        check("tx=up", client.tx_bytes == 5414604 + 130, str(client.tx_bytes))
        check("mac", client.mac == "020000000001", client.mac)

    records = parse_brief_users(SELFTEST_BRIEF)
    check("brief records", len(records) == 2, str(len(records)))
    ifaces = interfaces_from_brief(records, SELFTEST_BRIEF)
    check("normalizacja interfejsu",
          "Virtual-Ethernet0/1/2.3015" in ifaces, str(ifaces))
    check("unikalne interfejsy", len(ifaces) == len(set(ifaces)))

    # Adres zastępczy 255.255.255.255 nie może być kluczem.
    bad = build_clients([{"User name": "x@y", "User IP address": "255.255.255.255",
                          "User access type": "PPPoE"}],
                        ClientPPPoE, None, "AGR34", "huawei")
    check("placeholder IPv4", bad == {}, str(bad))

    # Typy z gNMI (dict, int) muszą działać z tymi samymi funkcjami.
    gnmi_params = {
        "User name": "x@multiplay.pl",
        "User IP address": "10.0.0.1",
        "User access type": "PPPoE",
        "Inbound cir": 102400, "Outbound cir": "614400(kbps)(Radius)",
        "Up bytes number(high,low)": {"high": 0, "low": 5414604},
        "Down bytes number(high,low)": 2569344,
        "Accounting session ID": "AGR34-AAA",
    }
    cl = build_clients([gnmi_params], ClientPPPoE, None, "AGR34", "gnmi")
    check("gnmi dict counter", cl["10.0.0.1"].tx_bytes == 5414604)
    check("gnmi int counter", cl["10.0.0.1"].rx_bytes == 2569344)
    check("gnmi cir", cl["10.0.0.1"].band == "614400/102400",
          str(cl["10.0.0.1"].band))

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST FAILED"))
    return 0 if ok else 1


class _PrintLogger:
    """Logger wypisujący komunikaty na standardowe wyjście."""
    def display(self, level="i", message=None, target=None, color=None, **kwargs):
        """Wypisuje komunikat z poziomem i nazwą źródła."""
        if message is None:
            message = kwargs.get("messages", "")
        print("%-4s %-12s %s" % (level, target or "", message))


class _ProbeRouter:
    """Uproszczony router SSH używany przy teście z wiersza poleceń."""
    kind = "huawei"

    def __init__(self, host, port=22, username=None, password=None, key_file=None,
                 timeout=30):
        """Zapamiętuje parametry połączenia."""
        self.name = "probe"
        self.host, self.port = host, int(port)
        self.username, self.password, self.key_file = username, password, key_file
        self.timeout = int(timeout)
        self.command_timeout = int(timeout)
        self.logger = _PrintLogger()
        self.raw_exclude = set()
        self.app_config = {}
        self.last_source = None
        self.config_error = None
        self._client = self._chan = None

    def connect(self):
        """Otwiera powłokę SSH i wyłącza stronicowanie."""
        import paramiko
        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._client.connect(hostname=self.host, port=self.port,
                             username=self.username, password=self.password,
                             key_filename=self.key_file, timeout=self.timeout,
                             look_for_keys=False, allow_agent=False,
                             banner_timeout=self.timeout)
        self._chan = self._client.invoke_shell(width=512, height=2000)
        read_until_prompt(self._chan, self.timeout, self.logger, self.name)
        self.send_command("screen-length 0 temporary")
        return self

    def close(self):
        """Zamyka połączenie SSH."""
        for obj in (self._chan, self._client):
            try:
                if obj is not None:
                    obj.close()
            except Exception:
                pass
        self._chan = self._client = None

    def send_command(self, command, timeout=None):
        """Wysyła polecenie i zwraca jego wynik."""
        if not self._chan:
            self.connect()
        self._chan.send(command + "\n")
        return read_until_prompt(self._chan, timeout or self.command_timeout,
                                 self.logger, self.name)


def _main(argv=None):
    """Obsługuje wywołanie z wiersza poleceń."""
    parser = argparse.ArgumentParser(description="Odczyt sesji access-user z routera Huawei")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--probe")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--mode", default="interface",
                        choices=("interface", "bulk", "cid"))
    parser.add_argument("--dump", type=int, default=0)
    parser.add_argument("--limit-ifaces", type=int, default=None)
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.probe:
        parser.print_help()
        return 2

    router = _ProbeRouter(args.probe, args.port, args.user, args.password,
                          timeout=args.timeout)
    router.connect()
    try:
        collector = AccessCollector(router, mode=args.mode,
                                    bulk_timeout=args.timeout,
                                    iface_timeout=args.timeout,
                                    brief_timeout=args.timeout,
                                    dump=args.dump,
                                    max_ifaces=args.limit_ifaces)
        clients = collector.collect()
    finally:
        router.close()

    print("\nsesje: %d" % len(clients))
    for ip in list(sorted(clients))[:3]:
        c = clients[ip]
        print("  %-15s %-34s band=%-16s sid=%s"
              % (ip, c.username, c.band, getattr(c, "session_id", None)))
    return 0 if clients else 1


if __name__ == "__main__":
    sys.exit(_main())