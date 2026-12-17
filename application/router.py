"""Routery Huawei NE8000 (gNMI i SSH) oraz pula RouterPool.

Źródła danych o sesjach w kolejności użycia:
  1. telemetria gNMI,
  2. SSH: 'display access-user' po aktywnych interfejsach,
  3. SSH: po numerach CID, gdy brak aktywnych interfejsów.

Routery accel-ppp obsługuje AccelRouter (telnet).
"""
from __future__ import annotations

import argparse
import contextlib
import ipaddress
import queue
import re
import socket
import threading
import time

from .huawei_access import (normalize_interface, parse_brief_users,
                            parse_interface_brief_up,
                            parse_interface_descriptions)
from .netnorm import AccessUsers
from .formats import mac_text

import paramiko

from .accel import AccelRouter
from .client import (
    ClientPPPoE,
    clean_ip4,
    extract_session_id,
    norm_prefix,
    parse_bytes_value,
)
from .logger import Logger


PROMPT_RE = re.compile(r"(?:^|[\r\n])[<\[][^\r\n<>\[\]]+[>\]]\s*$")
PROMPT_ANY_RE = re.compile(r"(?:^|[\r\n])[<\[][^\r\n<>\[\]]+[>\]]")
PROMPT_NAME_RE = re.compile(r"[<\[][~\*]?([^\r\n<>\[\]]+)[>\]]\s*$")
MORE_RE = re.compile(r"-+\s*More\s*-+", re.I)
SEPARATOR_RE = re.compile(r"^\s*-{5,}\s*$")
PROMPT_LINE_RE = re.compile(r"^[<\[][^<>\[\]]+[>\]]")
SAFE_USERNAME_RE = re.compile(r"^[\w.@\-+:]+$")
SUFFIX_RE = re.compile(r"\([^()]*\)\s*$")
COUNTER_RE = re.compile(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)")
DIGITS_RE = re.compile(r"^\s*(\d+)")

IFACE_EXPAND_RULES = (
    (re.compile(r"^VE(?=\d)", re.I), "Virtual-Ethernet"),
    (re.compile(r"^GE(?=\d)", re.I), "GigabitEthernet"),
    (re.compile(r"^XGE(?=\d)", re.I), "XGigabitEthernet"),
    (re.compile(r"^FE(?=\d)", re.I), "FastEthernet"),
    (re.compile(r"^ET(?=\d)", re.I), "Eth-Trunk"),
)

IFACE_TOKEN_RE = re.compile(
    r"^(?:VE|Virtual-Ethernet|PW-VE|Global-VE|Eth-Trunk|ET|GE|GigabitEthernet|"
    r"XGE|XGigabitEthernet|FE|FastEthernet|400GE|100GE|50GE|40GE|25GE|10GE)\d\S*",
    re.I,
)


def normalize_huawei_interface(value):
    """Rozwija skróconą nazwę interfejsu, np. VE0/1/2.2925 do Virtual-Ethernet0/1/2.2925."""
    text = str(value or "").strip()
    if not text:
        return text
    for regex, full_name in IFACE_EXPAND_RULES:
        if regex.match(text):
            return regex.sub(full_name, text, count=1)
    return text


def split_kv(line):
    """Dzieli wiersz 'klucz : wartość' po pierwszym dwukropku poza nawiasami."""
    depth = 0
    for index, char in enumerate(line):
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == ":" and depth == 0:
            return line[:index].strip(), line[index + 1:].strip()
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
    if isinstance(value, (int, float)):
        return int(value)
    match = DIGITS_RE.match(str(value))
    return int(match.group(1)) if match else None


def _counter(params, key):
    """Zwraca licznik parametru; obsługuje pary (high,low), słowniki i liczby."""
    value = (params or {}).get(key)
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
                    return (int(value[high]) << 32) + int(
                        value.get("low") or value.get("Low") or 0
                    )
                except (TypeError, ValueError):
                    return 0
        for name in ("value", "bytes", "packets", "count"):
            if name in value:
                return _counter({"v": value[name]}, "v")
        return 0
    text = str(value).strip()
    match = COUNTER_RE.search(text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))
    match = DIGITS_RE.match(text)
    return int(match.group(1)) if match else 0


def _hms_to_seconds(value):
    """Zamienia czas 'godziny:minuty:sekundy' na sekundy lub zwraca None."""
    if value is None:
        return None
    try:
        hours, minutes, seconds = (
            int(part) for part in str(value).split(":")
        )
    except (AttributeError, ValueError):
        return None
    return hours * 3600 + minutes * 60 + seconds


class AccessUsers(dict):
    """Sesje: login i parametry oraz duplikaty sesji tego samego loginu."""

    def __init__(self):
        """Tworzy pusty zbiór sesji."""
        super().__init__()
        self.duplicates = {}

    def get_param(self, username, param, default=None):
        """Zwraca parametr sesji podanego użytkownika lub wartość domyślną."""
        return self.get(username, {}).get(param, default)

    def column(self, param):
        """Zwraca słownik login: wartość wskazanego parametru."""
        return {user: values.get(param) for user, values in self.items()}

    def find(self, param, value):
        """Zwraca loginy, których parametr ma podaną wartość."""
        return [
            user for user, values in self.items()
            if values.get(param) == value
        ]

    def parameters(self):
        """Zwraca nazwy wszystkich parametrów występujących w sesjach."""
        names = {}
        for values in self.values():
            names.update(dict.fromkeys(values))
        return list(names)

    def param_list(self):
        """Zwraca listę parametrów wszystkich sesji wraz z duplikatami."""
        result = []
        for name, values in self.items():
            result.append(values)
            result.extend(self.duplicates.get(name, []))
        return result


def parse_access_users(raw) -> AccessUsers:
    """Parsuje wynik 'display access-user ... verbose [nop]' i 'user-id N'."""
    sessions = []
    current = None
    owners = None
    section = None

    for original in (raw or "").splitlines():
        line = original.rstrip("\r")
        if not line.strip():
            continue
        stripped = line.strip()

        if PROMPT_LINE_RE.match(stripped):
            if current and section is None:
                sessions.append(current)
                current = None
            continue
        if SEPARATOR_RE.match(line):
            continue

        if not line.startswith(" ") and stripped.endswith(":"):
            section = stripped[:-1].strip()
            if section.lower() == "basic":
                current, owners = {}, {}
                sessions.append(current)
            continue

        values = split_kv(line)
        if not values or not values[0]:
            continue
        key, value = values

        if key == "User access index" and section is None:
            if current:
                sessions.append(current)
            current, owners = {}, {}
        elif current is None:
            continue

        if section is not None and owners is not None:
            if key in owners and owners[key] != section:
                key = "%s/%s" % (section, key)
            owners[key] = section
        current[key] = value

    if current and section is None:
        sessions.append(current)

    result = AccessUsers()
    for params in sessions:
        name = params.get("User name")
        if not name:
            continue
        if name in result:
            result.duplicates.setdefault(name, []).append(params)
        else:
            result[name] = params
    return result


def parse_pppoe_brief(raw):
    """Zwraca CID, unikalne interfejsy i liczbę użytkowników z krótkiej tabeli PPPoE.

    Obsługuje różne wersje NE8000 i rekordy wielowierszowe w układzie:
    CID i login, interfejs, IPv4, IPv6, MAC, VLAN.
    """
    cids = []
    ifaces = []
    seen_cids = set()
    seen_ifaces = set()
    total = None

    for original in (raw or "").splitlines():
        stripped = original.strip()
        if not stripped:
            continue

        low = stripped.lower()
        if low.startswith("total users"):
            match = re.search(r"(\d+)\s*$", low)
            if match:
                total = int(match.group(1))
            continue

        if (
            "userid" in low
            or low.startswith("interface")
            or low.startswith("ip address")
            or low.startswith("ipv6 address")
            or low.startswith("mac")
            or low.startswith("vlan")
        ):
            continue
        if SEPARATOR_RE.match(stripped) or PROMPT_LINE_RE.match(stripped):
            continue
        if low.startswith(("info:", "error:")):
            continue

        match = re.match(r"^(\d+)\s+(\S+)\s*$", stripped)
        if not match:
            continue

        username = match.group(2)
        tokens = stripped.split()
        if len(tokens) < 2 or "@" not in username:
            continue

        cid = int(match.group(1))
        if cid not in seen_cids:
            seen_cids.add(cid)
            cids.append(cid)

        # Interfejs może być w tym samym wierszu albo w kolejnych.
        for token in tokens[2:]:
            if IFACE_TOKEN_RE.match(token):
                iface = normalize_huawei_interface(token)
                if iface not in seen_ifaces:
                    seen_ifaces.add(iface)
                    ifaces.append(iface)
                break

    return cids, ifaces, total


def parse_pppoe_brief_cids(raw):
    """Alias parse_pppoe_brief zachowany dla zgodności ze starszym kodem."""
    return parse_pppoe_brief(raw)


def parse_cid_table(raw):
    """Zwraca numery CID z sekcji 'The used CID table are' polecenia 'display access-user'."""
    collecting = False
    parts = []
    for line in (raw or "").splitlines():
        stripped = line.strip()
        if not collecting:
            if "the used cid table are" in stripped.lower():
                collecting = True
                if ":" in stripped:
                    parts.append(stripped.split(":", 1)[1])
            continue
        if not stripped or SEPARATOR_RE.match(stripped) \
                or PROMPT_LINE_RE.match(stripped):
            break
        parts.append(stripped)

    joined = re.sub(r"\s+", "", "".join(parts))
    if not joined:
        return []

    cids = set()
    for token in joined.split(","):
        if not token:
            continue
        if "-" in token:
            left, right = token.split("-", 1)
            if left.isdigit() and right.isdigit():
                start, end = int(left), int(right)
                if start <= end:
                    cids.update(range(start, end + 1))
        elif token.isdigit():
            cids.add(int(token))
    return sorted(cids)


class Router:
    """Router Huawei NE8000 odczytywany przez gNMI lub SSH."""
    def __init__(self, name, host, port=22, username=None, password=None,
                 key_file=None, timeout=30, command_timeout=300, logger=None):
        """Zapamiętuje parametry połączenia i ustawienia domyślne routera."""
        self.name = name
        self.app_config = {}
        self.host = host
        self.port = int(port or 22)
        self.username = username
        self.password = password or None
        self.key_file = key_file or None
        self.timeout = int(timeout or 30)
        self.command_timeout = int(command_timeout or 300)
        self.logger = logger or Logger()

        self._client = None
        self._chan = None
        self._prompt_name = None
        self._lock = threading.RLock()

        self.kind = "huawei"
        self.group = "default"
        self.mode = "enforce"
        self.poll_interval = 0
        self.last_poll = 0.0
        self.last_error = None
        self.last_ok = None
        self.radius_nas = None
        self.terminate_command = None
        self.terminate_config = None
        self.raw_exclude = set()

        self.fetch_mode = "auto"
        self.ssh_fetch_mode = "interface"
        self.access_source = "auto"
        self.access_telemetry_max_age = 900.0
        self.access_telemetry_warmup = 60.0
        self.telemetry_store = None

        self.cid_workers = 1
        self.cid_batch_size = 1
        self.cid_batch_timeout = 30.0
        self.cid_log_every = 500
        self.cid_source = "pppoe"
        self.cid_filter_type = "pppoe"
        self.ipoe = True

    @classmethod
    def from_config(cls, name, cfg, logger=None, raw_exclude=(),
                    telemetry_store=None, default_fetch_mode="auto"):
        """Tworzy router na podstawie wpisu z konfiguracji."""
        router = cls(
            name=name,
            host=cfg.get("host"),
            port=cfg.get("port", 22),
            username=cfg.get("username"),
            password=cfg.get("password"),
            key_file=cfg.get("key_file"),
            timeout=cfg.get("timeout", 30),
            command_timeout=cfg.get("command_timeout", 300),
            logger=logger,
        )
        raw_nas = (
            cfg.get("radius_nas")
            or cfg.get("nas_ip")
            or cfg.get("nas")
            or cfg.get("coa_nas")
            or cfg.get("radius_host")
            or cfg.get("nasipaddress")
        )
        router.radius_nas = str(raw_nas).strip() if raw_nas not in (None, "") else None
        router.terminate_command = cfg.get("terminate_command")
        router.terminate_config = cfg.get("terminate") or (
            {"command": cfg["terminate_command"]}
            if cfg.get("terminate_command") else None
        )
        router.raw_exclude = set(raw_exclude or ())

        router.fetch_mode = str(
            cfg.get("fetch_mode") or default_fetch_mode or "auto"
        ).lower()
        router.ssh_fetch_mode = str(
            cfg.get("ssh_fetch_mode")
            or cfg.get("access_mode")
            or "interface"
        ).lower()
        router.access_source = str(
            cfg.get("access_source") or router.fetch_mode
        ).lower()
        router.access_telemetry_max_age = float(
            cfg.get("access_telemetry_max_age") or 900
        )
        router.access_telemetry_warmup = float(
            cfg.get("access_telemetry_warmup") or 60
        )

        router.cid_workers = max(1, int(cfg.get("cid_workers", 1)))
        router.cid_batch_size = max(1, int(cfg.get("cid_batch_size", 1)))
        router.cid_batch_timeout = float(cfg.get("cid_batch_timeout", 30))
        router.cid_log_every = max(50, int(cfg.get("cid_log_every", 500)))
        router.cid_source = str(cfg.get("cid_source") or "pppoe").lower()
        router.cid_filter_type = str(
            cfg.get("cid_filter_type", "pppoe") or ""
        ).lower()
        router.ipoe = bool(cfg.get("ipoe", True))
        router.telemetry_store = telemetry_store
        return router

    def _clone_worker(self):
        """Tworzy kopię routera z osobnym połączeniem SSH."""
        worker = Router(
            name=self.name,
            host=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            key_file=self.key_file,
            timeout=self.timeout,
            command_timeout=self.command_timeout,
            logger=self.logger,
        )
        worker.kind = self.kind
        worker.group = self.group
        worker.mode = self.mode
        worker.cid_workers = self.cid_workers
        worker.cid_batch_size = self.cid_batch_size
        worker.cid_batch_timeout = self.cid_batch_timeout
        worker.cid_log_every = self.cid_log_every
        worker.cid_source = self.cid_source
        worker.cid_filter_type = self.cid_filter_type
        worker.ipoe = self.ipoe
        return worker

    def connect(self):
        """Otwiera powłokę SSH i wyłącza stronicowanie."""
        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._client.connect(
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            key_filename=self.key_file,
            timeout=self.timeout,
            look_for_keys=False,
            allow_agent=False,
            banner_timeout=self.timeout,
        )
        self._chan = self._client.invoke_shell(width=512, height=1000)
        banner = self._read_until_prompt(self.timeout)
        match = PROMPT_NAME_RE.search(banner or "")
        self._prompt_name = match.group(1) if match else None
        self.send_command("screen-length 0 temporary")
        self.logger.display("2v", "connected %s:%s" % (self.host, self.port),
                            self.name)
        return self

    def close(self):
        """Zamyka połączenie SSH."""
        with self._lock:
            for obj in (self._chan, self._client):
                try:
                    if obj:
                        obj.close()
                except Exception:
                    pass
            self._chan = self._client = None
            self._prompt_name = None

    def __enter__(self):
        """Otwiera połączenie na wejściu do bloku with."""
        return self.connect()

    def __exit__(self, *exc):
        """Zamyka połączenie na wyjściu z bloku with."""
        self.close()

    def alive(self):
        """Sprawdza, czy sesja SSH jest aktywna."""
        if not self._chan or not self._client:
            return False
        transport = self._client.get_transport()
        return bool(transport and transport.is_active())

    def _ensure(self):
        """Łączy ponownie, gdy sesja SSH nie jest aktywna."""
        if not self.alive():
            self.close()
            self.connect()

    def _prompt_counter_regex(self):
        """Zwraca wzorzec do liczenia znaków zachęty."""
        if self._prompt_name:
            return re.compile(
                r"(?:^|[\r\n])[<\[]" + re.escape(self._prompt_name) + r"[>\]]"
            )
        return PROMPT_ANY_RE

    def _recv_chunk(self, wait_timeout):
        """Odbiera porcję danych z kanału lub zwraca None po upływie czasu."""
        self._chan.settimeout(wait_timeout)
        try:
            chunk = self._chan.recv(65535)
        except socket.timeout:
            return None
        if not chunk:
            raise ConnectionError(
                "%s: urządzenie zamknęło połączenie SSH" % self.name
            )
        return chunk

    def _read_until_prompt(self, timeout):
        """Odbiera dane do pojawienia się znaku zachęty."""
        from .huawei_access import read_until_prompt
        return read_until_prompt(self._chan, timeout, self.logger, self.name)

    def _read_until_n_prompts(self, count, timeout):
        """Odbiera dane do pojawienia się podanej liczby znaków zachęty."""
        buffer = ""
        deadline = time.time() + float(timeout)
        prompt_rx = self._prompt_counter_regex()
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(
                    "%s: nie otrzymano %d znaków zachęty w %ss" % (self.name, count, timeout)
                )
            chunk = self._recv_chunk(min(0.25, remaining))
            if chunk is None:
                continue
            buffer += chunk.decode("utf-8", "replace")
            if MORE_RE.search(buffer[-100:]):
                self._chan.send(" ")
                buffer = MORE_RE.sub("", buffer)
            if PROMPT_RE.search(buffer) and len(prompt_rx.findall(buffer)) >= count:
                return buffer

    def send_command(self, command, timeout=None):
        """Wysyła polecenie i zwraca jego wynik."""
        with self._lock:
            self._ensure()
            self._chan.send(command + "\n")
            return self._read_until_prompt(timeout or self.command_timeout)

    def load_interface_descriptions(self):
        """Czyta opisy interfejsów do pamięci (podpowiedzi w konsoli web)."""
        found = {}
        for kind in ("Virtual-Ethernet", "Eth-Trunk"):
            raw = self.send_command(
                "display interface description %s full-name" % kind,
                timeout=getattr(self, "brief_timeout", self.command_timeout))
            found.update(parse_interface_descriptions(raw))
        if not found:
            raise ValueError("polecenie nie zwróciło żadnego interfejsu")
        self.interface_descriptions = found
        self.logger.display("1v", "opisy interfejsów: %d" % len(found), self.name)
        return len(found)

    def send_commands_batch(self, commands, timeout=None):
        """Wysyła kilka poleceń naraz i zwraca ich łączny wynik."""
        if not commands:
            return ""
        if len(commands) == 1:
            return self.send_command(commands[0], timeout=timeout)
        with self._lock:
            self._ensure()
            self._chan.send("\n".join(commands) + "\n")
            return self._read_until_n_prompts(
                len(commands),
                timeout or self.cid_batch_timeout or self.command_timeout,
            )

    def _telemetry_clients(self):
        """Zwraca sesje z gNMI jako AccessUsers (nie ClientPPPoE) lub None, gdy brak świeżych danych."""
        store = self.telemetry_store
        if store is None:
            try:
                from .gnmi_dialin import STORE
                store = STORE
            except Exception:
                store = None
        if store is None:
            return None

        try:
            age = store.age(self.name)
            users = store.users(self.name)
        except Exception as exc:
            self.logger.display("e3", "gNMI store: %s" % exc, self.name)
            return None

        if not users:
            self.logger.display(
                "2v", "gNMI: brak danych dla %s" % self.name, self.name
            )
            return None

        # Ta sama granica, po której magazyn gNMI wygasza sesje (min. 2,5 x
        # sample_interval). Krótsza wymuszałaby pełny odczyt SSH w trakcie
        # normalnego cyklu gNMI na dużym routerze.
        expire_after = getattr(store, "expire_after", None)
        max_age = self.access_telemetry_max_age
        if callable(expire_after):
            max_age = max(max_age, expire_after(self.name))
        if age is not None and age > max_age:
            self.logger.display(
                "e3", "gNMI: brak/stare dane (age=%ss > %ss)"
                % (age, max_age), self.name,
            )
            return None

        self.logger.display(
            "2v", "gNMI: %d sesji (wiek %ss)" % (len(users), age),
            self.name,
        )
        return users

    def _collect_cids_list(self):
        """Zwraca CID i interfejsy z krótkich tabel PPPoE i DHCP."""
        if self.cid_source != "summary":
            all_cids = []
            all_ifaces = []
            all_totals = []

            for user_type in ("pppoe", "dhcp"):
                raw = self.send_command(
                    "display access-user user-type %s" % user_type
                )
                cids, ifaces, total = parse_pppoe_brief(raw)

                all_cids.extend(cids)
                all_ifaces.extend(ifaces)
                if total is not None:
                    all_totals.append(total)

                self.logger.display(
                    "2v",
                    "brief %s: %d CID, %d interfejsów (Total=%s)"
                    % (
                        user_type,
                        len(cids),
                        len(ifaces),
                        total if total is not None else len(cids),
                    ),
                    self.name,
                )

            unique_cids = sorted(set(all_cids))
            unique_ifaces = sorted(set(all_ifaces))

            if unique_cids:
                return unique_cids, unique_ifaces

        raw = self.send_command("display access-user")
        cids = parse_cid_table(raw)
        self.logger.display(
            "2v",
            "CID table (summary): %d ID" % len(cids),
            self.name,
        )
        return cids, []

    def _merge_user(self, target, name, params):
        """Dodaje sesję do wyniku, o ile pasuje do filtru typu."""
        from .client import normalize_access_type

        if self.cid_filter_type:
            expected = normalize_access_type(self.cid_filter_type)
            actual = normalize_access_type(params.get("User access type"))

            if expected and actual != expected and not (self.ipoe and actual == "ipoe"):
                return

        if name in target:
            target.duplicates.setdefault(name, []).append(params)
        else:
            target[name] = params


    def _run_queue_workers(self, commands, total_label):
        """Wykonuje kolejno polecenia (partiami) i scala sesje z ich wyników."""
        combined = AccessUsers()
        if not commands:
            return combined

        started = time.time()
        errors = []
        done = 0
        next_log = self.cid_log_every
        batch_size = max(1, int(self.cid_batch_size or 1))

        for start in range(0, len(commands), batch_size):
            batch = commands[start:start + batch_size]
            chunks = []
            # Ostatnie słowo przed "verbose" to nazwa interfejsu lub CID.
            targets = ", ".join(c.split(" verbose")[0].split()[-1] for c in batch)
            batch_started = time.time()

            try:
                if len(batch) > 1:
                    try:
                        chunks.append(
                            self.send_commands_batch(
                                batch,
                                timeout=self.cid_batch_timeout,
                            )
                        )
                    except Exception as exc:
                        self.logger.display(
                            "e3", "błąd dla partii %d poleceń, ponawianie pojedynczo (%s)"
                            % (len(batch), exc), self.name,
                        )
                        for command in batch:
                            chunks.append(self.send_command(command))
                else:
                    chunks.append(self.send_command(batch[0]))
            except Exception as exc:
                errors.append(str(exc))
                self.logger.display(
                    "e3", "%s %d/%d %s: błąd: %s (%.1fs)"
                    % (total_label, done + len(errors), len(commands),
                       targets, exc, time.time() - batch_started),
                    self.name,
                )
                continue

            found = 0
            for chunk in chunks:
                parsed = parse_access_users(chunk)
                found += len(parsed) + sum(
                    len(items) for items in parsed.duplicates.values())
                for name, params in parsed.items():
                    self._merge_user(combined, name, params)
                for name, duplicates in parsed.duplicates.items():
                    for params in duplicates:
                        self._merge_user(combined, name, params)

            done += len(batch)
            self.logger.display(
                "2v", "%s %3d/%d  %-32s %6d sesji %6.2f MB %5.1fs"
                % (total_label, done + len(errors), len(commands), targets,
                   found, sum(len(c) for c in chunks) / 1048576.0,
                   time.time() - batch_started),
                self.name,
            )
            if done >= next_log or done >= len(commands):
                elapsed = max(0.1, time.time() - started)
                self.logger.display(
                    "2v",
                    "%s: %d/%d (%d%%) | pppoe=%d | %.1f cmd/s (%.1fs)"
                    % (
                        total_label,
                        done,
                        len(commands),
                        done * 100 // len(commands),
                        len(combined),
                        done / elapsed,
                        elapsed,
                    ),
                    self.name,
                )
                next_log += self.cid_log_every

        if not combined and errors:
            raise RuntimeError("; ".join(errors))
        return combined

    def _fetch_cids_chunked(self):
        """Odczytuje sesje osobno dla każdego CID."""
        cids, _ = self._collect_cids_list()
        if not cids:
            return AccessUsers()
        return self._run_queue_workers(
            ["display access-user user-id %s" % cid for cid in cids],
            "CID",
        )

    def _fetch_interfaces_chunked(self) -> AccessUsers:
        """Odczytuje sesje po aktywnych interfejsach, a gdy ich brak, po CID."""
        raw = self.send_command(
            getattr(
                self,
                "iface_list_cmd",
                "display interface brief Virtual-Ethernet",
            ),
            timeout=getattr(self, "brief_timeout", self.command_timeout),
        )

        ifaces = parse_interface_brief_up(raw)
        self.logger.display(
            "2v",
            "interface brief: %d aktywnych VE (indeks /2)" % len(ifaces),
            self.name,
        )

        if not ifaces:
            self.logger.display(
                "e3",
                "brak aktywnych VE /2, odczyt po CID",
                self.name,
            )
            return self._fetch_cids_chunked()

        wanted = list(dict.fromkeys(ifaces))
        if self.ipoe:
            wanted += self._ipoe_interfaces(skip=wanted)
        commands = [
            "display access-user interface %s verbose nop" % iface
            for iface in wanted
        ]
        return self._run_queue_workers(commands, total_label="IFACE")


    def _ipoe_interfaces(self, skip=()):
        """Zwraca interfejsy z sesjami IPoE; nie muszą to być Virtual-Ethernet."""
        try:
            raw = self.send_command(
                "display access-user user-type dhcp brief",
                timeout=getattr(self, "brief_timeout", self.command_timeout))
        except Exception as exc:
            self.logger.display("e3", "lista IPoE: %s" % exc, self.name)
            return []
        known = {normalize_interface(name).lower() for name in skip}
        found = {}
        for record in parse_brief_users(raw):
            name = normalize_interface(record.get("iface"))
            if name and name.lower() not in known:
                found[name.lower()] = name
        self.logger.display("2v", "IPoE: %d interfejsów" % len(found), self.name)
        return sorted(found.values())

    def display_access_users(self, username=None):
        """Zwraca sesje routera z gNMI lub SSH, zależnie od access_source."""
        source = str(
            self.access_source or self.fetch_mode or "auto"
        ).lower()

        if source in ("auto", "telemetry", "gnmi"):
            users = self._telemetry_clients()
            if users is not None:
                self._data_started = users.read_started
                return users

            if source == "telemetry":
                return AccessUsers()

        store = self.telemetry_store
        if (username is not None or store is None
                or not store.is_managed(self.name)):
            return self._ssh_access_users(username)

        # Do czasu pierwszej próbki gNMI korzystamy z migawki SSH; nowy odczyt
        # SSH następuje, gdy jest starsza niż access_telemetry_max_age.
        last = getattr(self, "_ssh_snapshot", None)
        if last and time.time() - last[1] < self.access_telemetry_max_age:
            self.logger.display(
                "2v", "gNMI: brak aktualnej próbki, używana migawka SSH "
                "(wiek %.0fs, ważna do %.0fs)"
                % (time.time() - last[1], self.access_telemetry_max_age), self.name,
            )
            self._data_started = last[0]
            return last[2]

        started = time.time()
        try:
            users = self._ssh_access_users()
            self._ssh_snapshot = (started, time.time(), users)
            self._data_started = started
            return users
        finally:
            store.ssh_done(self.name).set()

    def _ssh_access_users(self, username=None):
        """Odczytuje sesje przez SSH: jednego użytkownika albo wszystkie."""
        if username is not None:
            if not SAFE_USERNAME_RE.match(username):
                raise ValueError(
                    "Niedozwolone znaki w nazwie użytkownika: %r" % username
                )

            merged = AccessUsers()

            for user_type in ("pppoe", "dhcp"):
                command = (
                        "display access-user user-type %s username %s verbose nop"
                        % (user_type, username)
                )
                parsed = parse_access_users(
                    self.send_command(command)
                )

                for name, params in parsed.items():
                    self._merge_user(merged, name, params)

                for name, duplicates in parsed.duplicates.items():
                    for params in duplicates:
                        self._merge_user(merged, name, params)

            return merged

        mode = str(self.ssh_fetch_mode or "interface").lower()
        if mode == "cid":
            return self._fetch_cids_chunked()
        if mode == "bulk":
            # Cała tabela jednym poleceniem mocno obciąża NE8000; tylko po jawnym ustawieniu.
            return parse_access_users(
                self.send_command(
                    "display access-user user-type pppoe verbose nop"
                )
            )
        # Domyślnie (także przy nieznanej wartości) odczyt po interfejsach.
        return self._fetch_interfaces_chunked()


    def to_pppoe_clients(self, users, client_cls=ClientPPPoE, ip6_network=None):
        """Zamienia parametry sesji na słownik obiektów klientów według adresu IPv4."""
        ip6_network = ip6_network or norm_prefix

        sessions = []
        if isinstance(users, AccessUsers):
            sessions = users.param_list()
        elif isinstance(users, dict):
            duplicates = getattr(users, "duplicates", {}) or {}
            for name, params in users.items():
                sessions.append(params)
                sessions.extend(duplicates.get(name, []))
        else:
            sessions = list(users or [])

        clients = {}
        for params in sessions:
            if not isinstance(params, dict):
                continue

            ip = clean_ip4(params.get("User IP address"))
            if not ip:
                continue

            from .client import normalize_access_type

            access_type = normalize_access_type(
                params.get("User access type")
            )
            if access_type not in ("pppoe", "ipoe"):
                continue

            # Adres IP może być pusty w części rekordów.
            if not ip:
                continue

            tmp = client_cls()
            tmp.access_type = access_type
            tmp.iface = str(
                params.get("User access interface") or ""
            ).lower()
            tmp.username = str(params.get("User name") or "").lower()
            tmp.session_id = extract_session_id(params)
            tmp.pppoe_ip = ip
            tmp.router = self.name
            tmp.router_kind = self.kind
            tmp.router_group = self.group
            tmp.router_mode = self.mode
            tmp.src = self.name

            tmp.set_router_ipv6(params, ip6_network)

            mac = (
                params.get("Calling-station-id")
                or params.get("User MAC", "")
            )
            tmp.mac = mac_text(mac) or ""

            down = _int(params.get("Outbound cir"))
            up = _int(params.get("Inbound cir"))
            tmp.band = (
                "%s/%s" % (down, up)
                if down is not None and up is not None else None
            )
            tmp.started = tmp.band != "64/64"

            state = str(params.get("State") or "").lower()
            tmp.state = (
                "active"
                if state in ("used", "active", "up", "")
                else state
            )

            tmp.rx_bytes = (
                _counter(params, "Down bytes number(high,low)")
                + _counter(params, "IPV6 Down bytes number(high,low)")
            )
            tmp.tx_bytes = (
                _counter(params, "Up bytes number(high,low)")
                + _counter(params, "IPV6 Up bytes number(high,low)")
            )
            tmp.rx_pkts = (
                _counter(params, "Down packets number(high,low)")
                + _counter(params, "IPV6 Down packets number(high,low)")
            )
            tmp.tx_pkts = (
                _counter(params, "Up packets number(high,low)")
                + _counter(params, "IPV6 Up packets number(high,low)")
            )
            tmp.uptime = _hms_to_seconds(
                params.get("Online time (h:min:sec)")
            )

            raw = {
                key: value for key, value in params.items()
                if key not in self.raw_exclude
            }
            raw["_router"] = self.name
            raw["_iface"] = tmp.iface
            raw["_session_id"] = tmp.session_id
            raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = raw
            tmp.collected_at = time.time()

            apply = getattr(tmp, "apply_huawei_params", None)
            if callable(apply):
                try:
                    apply(params)
                except Exception as exc:
                    self.logger.display(
                        "e3", "apply_huawei_params: %s" % exc,
                        self.name,
                    )
            apply = getattr(tmp, "apply_huawei_params", None)
            if callable(apply):
                try:
                    apply(params)
                except Exception as exc:
                    self.logger.display(
                        "e3", "apply_huawei_params: %s" % exc,
                        self.name,
                    )

            # Po zapisaniu RAW normalizujemy klienta także przy budowie nowego
            # obiektu, a nie tylko przy odtwarzaniu go z cache.
            backfill = getattr(tmp, "backfill_from_raw", None)
            if callable(backfill):
                backfill()

            clients[ip] = tmp
        return clients

    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None):
        """Odczytuje sesje routera i zwraca je jako obiekty klientów."""
        users = self.display_access_users()
        clients = self.to_pppoe_clients(
            users,
            client_cls=client_cls,
            ip6_network=ip6_network,
        )
        self.last_ok = time.time()
        self.last_poll = self.last_ok
        self.last_error = None
        return clients

    TERMINATE_DEFAULT = {
        "enter": ["system-view", "aaa"],
        "command": "cut access-user username {username} all",
        "leave": ["return"],
    }

    def cut_access_user(self, username, terminate=None):
        """Rozłącza sesje użytkownika poleceniem 'cut access-user'."""
        with self.cut_batch(terminate) as cut:
            return cut(username)

    @contextlib.contextmanager
    def cut_batch(self, terminate=None):
        """Udostępnia funkcję cut(login) dla wielu rozłączeń w jednej sesji SSH.

        Polecenia wejścia do widoku AAA są wysyłane raz, przed pierwszym cięciem,
        a polecenia wyjścia po ostatnim.
        """
        cfg = terminate or self.terminate_config or self.TERMINATE_DEFAULT
        enter = cfg.get("enter") or self.TERMINATE_DEFAULT["enter"]
        template = cfg.get("command") or self.TERMINATE_DEFAULT["command"]
        leave = cfg.get("leave") or self.TERMINATE_DEFAULT["leave"]
        state = {"entered": False}

        def cut(username):
            """Rozłącza jeden login i zwraca wynik."""
            if not SAFE_USERNAME_RE.match(str(username)):
                raise ValueError(
                    "Niedozwolone znaki w nazwie użytkownika: %r" % username
                )
            command = template.format(username=username)
            steps = []
            try:
                if not state["entered"]:
                    state["entered"] = True
                    for step in enter:
                        self.send_command(step)
                        steps.append(step)
                raw = self.send_command(command)
            except Exception:
                # Po zerwaniu połączenia widok trzeba wybrać od nowa.
                state["entered"] = False
                raise
            steps.append(command)
            return self._cut_result(raw, steps)

        with self._lock:
            try:
                yield cut
            finally:
                if state["entered"]:
                    for step in leave:
                        try:
                            self.send_command(step)
                        except Exception:
                            pass

    def _cut_result(self, raw, steps):
        """Ocenia odpowiedź urządzenia na 'cut access-user'."""
        count = None
        match = re.search(r"Totally,\s*(\d+)\s+user", raw or "", re.I)
        if match:
            count = int(match.group(1))
        if count is None:
            status = "ok" if "Info:" in (raw or "") else "error"
        else:
            status = "ok" if count > 0 else "not_found"

        lines = [
            line.strip() for line in (raw or "").splitlines() if line.strip()
        ]
        result = {
            "status": status,
            "cut": count,
            "steps": steps,
            "output": lines[-6:],
        }
        if status == "error":
            result["error"] = (
                " | ".join(lines[-2:]) or "brak odpowiedzi urządzenia"
            )
        return result

    def due(self, now=None):
        """Sprawdza, czy minął czas na kolejne odpytanie routera."""
        if self.poll_interval <= 0:
            return True
        now = time.time() if now is None else float(now)
        return (now - (self.last_poll or 0.0)) >= self.poll_interval

    def status(self):
        """Zwraca konfigurację i stan połączenia routera."""
        try:
            alive = bool(self.alive())
        except Exception:
            alive = False
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "radius_nas": self.radius_nas,
            "fetch_mode": self.fetch_mode,
            "kind": self.kind,
            "group": self.group,
            "mode": self.mode,
            "enforce": self.mode != "monitor",
            "alive": alive,
            "last_ok": self.last_ok,
            "last_error": self.last_error,
        }

    def terminate_batch(self, sessions, reason=""):
        """Rozłącza podane sesje; w trybie monitor tylko je raportuje."""
        results = []
        if self.mode == "monitor":
            for session in sessions or []:
                results.append(self._result(
                    session,
                    "reported",
                    method="ssh",
                    reason="tryb monitor: nie wykonano cut access-user",
                ))
            self.logger.display(
                "e3", "tryb monitor: pominięto cut access-user (%d)"
                % len(sessions or []), self.name,
            )
            return results

        for session in sessions or []:
            username = session.get("username")
            if not username:
                results.append(self._result(
                    session, "error", method="ssh", error="brak loginu",
                ))
                continue
            try:
                out = self.cut_access_user(username) or {}
                results.append(self._result(
                    session,
                    out.get("status", "ok"),
                    method="ssh",
                    output=out.get("output"),
                    error=out.get("error"),
                    cut=out.get("cut"),
                ))
            except Exception as exc:
                results.append(self._result(
                    session, "error", method="ssh",
                    error="%s: %s" % (type(exc).__name__, exc),
                ))
        return results

    def _result(self, session, status, method="ssh", output=None, error=None,
                reason=None, cut=None):
        """Buduje wpis wyniku rozłączenia jednej sesji."""
        return {
            "login": session.get("username") or "",
            "username": session.get("username") or "",
            "ip": session.get("pppoe_ip") or "",
            "iface": session.get("iface") or "",
            "router": self.name,
            "router_kind": self.kind,
            "router_group": self.group,
            "method": method,
            "status": status,
            "output": output,
            "error": error,
            "reason": reason,
            "cut": cut,
        }

    def __repr__(self):
        """Zwraca krótki opis routera."""
        return "<Router %s %s:%s>" % (self.name, self.host, self.port)


class RouterPool:
    """Pula routerów Huawei i accel-ppp z pamięcią ostatnich odczytów."""

    def __init__(self, config, logger=None, telemetry_store=None):
        """Tworzy routery na podstawie konfiguracji."""
        self.tracker = None     # filtr rozłączonych sesji (ActionExecutor)
        self.logger = logger or Logger()
        self.routers = []
        self._last = {}
        cfg = config or {}
        raw_exclude = ((cfg.get("pppoe") or {}).get("raw_exclude") or [])
        default_fetch = (cfg.get("pppoe") or {}).get("fetch_mode") or "auto"
        self.telemetry_store = telemetry_store

        for name, entry in (cfg.get("router") or {}).items():
            entry = dict(entry or {})
            kind = str(entry.get("type") or "huawei").lower()
            if kind == "accel":
                entry.setdefault(
                    "mode", (cfg.get("accel") or {}).get("mode") or "monitor"
                )
                self.routers.append(AccelRouter(name, entry, self.logger))
                continue

            router = Router.from_config(
                name,
                entry,
                self.logger,
                raw_exclude,
                telemetry_store=telemetry_store,
                default_fetch_mode=default_fetch,
            )
            router.app_config = cfg
            router.telemetry_store = telemetry_store
            router.kind = "huawei"
            router.group = str(entry.get("group") or "default").lower()
            router.mode = str(entry.get("mode") or "enforce").lower()
            router.poll_interval = int(entry.get("poll_interval") or 0)
            self.routers.append(router)

        self._add_accel(cfg, raw_exclude)

        if not self.routers:
            self.logger.display("e1", "brak routerów w konfiguracji", "ROUTER")

    def _add_accel(self, cfg, raw_exclude):
        """Dodaje routery accel-ppp z grup zdefiniowanych w sekcji accel."""
        accel_cfg = cfg.get("accel") or {}
        if not accel_cfg.get("enabled", False):
            return

        template = accel_cfg.get("host_template") or "172.31.8.%s"
        aliases = {
            "agr_knu_list": "knu",
            "agr_opo_list": "opo",
            "agr_knu_opo": "opo",
            "agr_knu": "knu",
            "agr_opo": "opo",
        }
        known = {router.name.lower() for router in self.routers}

        for group_name, numbers in (accel_cfg.get("groups") or {}).items():
            group = aliases.get(
                str(group_name).lower(),
                str(group_name).lower(),
            )
            for number in numbers or []:
                name = "agr%s" % number
                if name.lower() in known:
                    continue

                mode = accel_cfg.get("mode", "monitor")
                monitor_interval = int(accel_cfg.get("monitor_interval") or 0)
                entry = {
                    "number": int(number),
                    "host": template % number,
                    "port": int(accel_cfg.get("port", 55200)),
                    "ports": accel_cfg.get("ports"),
                    "username": accel_cfg.get("username"),
                    "password": accel_cfg.get("password"),
                    "timeout": accel_cfg.get("timeout", 10),
                    "command_timeout": accel_cfg.get("command_timeout", 60),
                    "terminate_prefer": accel_cfg.get(
                        "terminate_prefer", "ifname"
                    ),
                    "raw_exclude": raw_exclude,
                    "group": group,
                    "mode": mode,
                    "poll_interval": (
                        monitor_interval
                        if str(mode).lower() == "monitor" else 0
                    ),
                }
                entry.update(
                    (accel_cfg.get("overrides") or {}).get(name) or {}
                )
                self.routers.append(AccelRouter(name, entry, self.logger))
                known.add(name.lower())

    def get(self, name):
        """Zwraca router o podanej nazwie (bez względu na wielkość liter) lub None."""
        if not name:
            return None
        target = str(name).strip().lower()
        for router in self.routers:
            if router.name.lower() == target:
                return router
        return None

    def by_kind(self, kind):
        """Zwraca routery podanego rodzaju."""
        return [
            router for router in self.routers
            if getattr(router, "kind", "") == kind
        ]

    def by_group(self, group):
        """Zwraca routery podanej grupy."""
        wanted = str(group or "").lower()
        return [
            router for router in self.routers
            if str(getattr(router, "group", "")).lower() == wanted
        ]

    def names(self):
        """Zwraca nazwy routerów."""
        return [router.name for router in self.routers]

    def collect(self, client_cls=ClientPPPoE, ip6_network=None, only=None,
                force=False):
        """Zbiera sesje z routerów i zwraca (klienci, routery z błędem).

        Dla routera pominiętego z powodu poll_interval lub błędu używany jest
        ostatni udany odczyt.
        """
        clients, failed, skipped = {}, [], []
        now = time.time()

        for router in self.routers:
            if only and router.name not in only:
                continue

            due = True
            if not force:
                checker = getattr(router, "due", None)
                if callable(checker):
                    due = checker(now)
            if not due:
                cached = self._last.get(router.name) or {}
                clients.update(cached)
                skipped.append(router.name)
                continue

            try:
                read_at = time.time()
                router._data_started = None
                part = router.read_clients(client_cls, ip6_network)
                router.data_ts = router._data_started or read_at

                previous_clients = self._last.get(router.name) or {}

                for ip, client in part.items():
                    previous = previous_clients.get(ip)
                    if previous is None:
                        continue

                    previous_raw = dict(getattr(previous, "raw", {}) or {})
                    current_raw = dict(getattr(client, "raw", {}) or {})
                    current_raw_keys = set(current_raw)

                    # Nowe wartości mają pierwszeństwo, a brakujące pola
                    # są uzupełniane z poprzedniego odczytu.
                    client.raw = {**previous_raw, **current_raw}

                    # Brak prędkości bieżących w nowym odczycie nie może kasować starego
                    # pomiaru. Zero jest natomiast poprawną wartością.
                    has_realtime = any(
                        str(key).startswith((
                            "Ipv4 Realtime speed",
                            "Ipv6 Realtime speed",
                            "ip4-acct-up-flw",
                            "ip4-acct-dn-flw",
                            "ip6-acct-up-flw",
                            "ip6-acct-dn-flw",
                        ))
                        for key in current_raw_keys
                    )
                    if not has_realtime:
                        client.rates = dict(
                            getattr(previous, "rates", {}) or {}
                        )

                    # Po scaleniu RAW ponownie wyznaczamy liczniki i prędkości bieżące.
                    backfill = getattr(client, "backfill_from_raw", None)
                    if callable(backfill):
                        backfill()

                for client in part.values():
                    client.router = router.name
                    client.router_kind = getattr(router, "kind", "huawei")
                    client.router_group = getattr(router, "group", "default")
                    client.router_mode = getattr(router, "mode", "enforce")
                    client.src = getattr(router, "kind", "huawei")
                self._last[router.name] = part
                clients.update(part)
                self.logger.display(
                    "2v", "%s sesji PPPoE [%s/%s/%s]"
                    % (
                        len(part),
                        getattr(router, "group", "-"),
                        getattr(router, "mode", "-"),
                        getattr(router, "fetch_mode", "-"),
                    ),
                    router.name,
                )
            except Exception as exc:
                failed.append(router.name)
                router.last_error = str(exc)
                self.logger.display("err", "odczyt sesji: %s" % exc, router.name)
                cached = self._last.get(router.name) or {}
                clients.update(cached)
                if getattr(router, "kind", "") == "huawei":
                    try:
                        router.close()
                    except Exception:
                        pass

        if self.tracker is not None:
            clients = self.tracker(clients)

        if skipped:
            self.logger.display(
                "2v", "routery pominięte w tym cyklu: %s"
                % ", ".join(skipped), "ROUTER",
            )
        return clients, failed

    def load_interface_descriptions(self, attempts=12, pause=300):
        """Czyta opisy interfejsów z NE8000; po błędzie ponawia co pause sekund."""
        pending = self.by_kind("huawei")
        for attempt in range(attempts):
            failed = []
            for router in pending:
                try:
                    router.load_interface_descriptions()
                except Exception as exc:
                    self.logger.display("e3", "opisy interfejsów: %s" % exc, router.name)
                    failed.append(router)
            pending = failed
            if not pending or attempt == attempts - 1:
                break
            time.sleep(pause)

    def poll_all(self, client_cls=ClientPPPoE, ip6_network=None):
        """Odczytuje wszystkie routery z pominięciem poll_interval."""
        return self.collect(client_cls, ip6_network, force=True)

    def status(self):
        """Zwraca stan wszystkich routerów."""
        result = []
        for router in self.routers:
            getter = getattr(router, "status", None)
            info = {}
            if callable(getter):
                try:
                    info = getter() or {}
                except Exception:
                    info = {}
            result.append({
                "name": info.get("name", router.name),
                "host": info.get("host", getattr(router, "host", "")),
                "port": info.get("port", getattr(router, "port", "")),
                "radius_nas": info.get(
                    "radius_nas", getattr(router, "radius_nas", None)
                ),
                "fetch_mode": info.get(
                    "fetch_mode", getattr(router, "fetch_mode", "auto")
                ),
                "kind": info.get("kind", getattr(router, "kind", "huawei")),
                "group": info.get("group", getattr(router, "group", "default")),
                "mode": info.get("mode", getattr(router, "mode", "enforce")),
                "enforce": info.get(
                    "enforce",
                    getattr(router, "mode", "enforce") != "monitor",
                ),
                "alive": bool(info.get("alive", False)),
                "last_ok": info.get("last_ok", getattr(router, "last_ok", None)),
                "last_error": info.get(
                    "last_error", getattr(router, "last_error", None)
                ),
                "poll_interval": info.get(
                    "poll_interval", getattr(router, "poll_interval", 0)
                ),
                "last_poll": info.get(
                    "last_poll", getattr(router, "last_poll", 0)
                ),
            })
        return result

    def close(self):
        """Zamyka połączenia wszystkich routerów."""
        for router in self.routers:
            close = getattr(router, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass


def _main():
    """Obsługuje wywołanie z wiersza poleceń: listę routerów lub test jednego."""
    parser = argparse.ArgumentParser(description="Huawei/accel router probe")
    parser.add_argument("--config", default="data/config.json")
    parser.add_argument("--probe", metavar="NAME", help="nazwa routera z konfiguracji")
    args = parser.parse_args()

    from .config import ConfigLoader

    cfg = ConfigLoader(args.config).getConfig()
    pool = RouterPool(cfg)

    if not args.probe:
        print("%-8s %-7s %-16s %-6s %-8s %-9s %-9s %-7s %s" % (
            "name", "kind", "host", "port", "group", "mode", "fetch", "status", "error"
        ))
        for info in pool.status():
            print("%-8s %-7s %-16s %-6s %-8s %-9s %-9s %-7s %s" % (
                info["name"], info["kind"], info["host"], info["port"],
                info["group"], info["mode"], info["fetch_mode"],
                "OK" if not info["last_error"] else "FAIL",
                info["last_error"] or "-",
            ))
        print("\nrouterów: %d, z błędem konfiguracji: %d" % (
            len(pool.routers),
            sum(1 for item in pool.status() if item["last_error"]),
        ))
        return 0

    router = pool.get(args.probe)
    if router is None:
        print("nie ma routera %r w konfiguracji" % args.probe)
        return 2
    try:
        clients = router.read_clients()
    except Exception as exc:
        print("%s: BŁĄD %s: %s" % (args.probe, type(exc).__name__, exc))
        return 1
    print("%s: ok, %d sesji" % (args.probe, len(clients)))
    for ip in list(sorted(clients))[:3]:
        client = clients[ip]
        print("  %s %s band=%s sid=%s" % (
            ip, client.username, client.band, client.session_id
        ))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())