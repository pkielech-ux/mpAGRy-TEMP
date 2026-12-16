"""Odczyt access-table z NE8000 kolumnami (bez limitu wielkości odpowiedzi)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time

PATH_IDX_RE = re.compile(r"\[access-index=(\d+)\](?:/(.*))?$")
MODULE_RE = re.compile(r"^[a-z0-9-]+:(?=[A-Za-z])")

TABLE_PATH = (
    "/huawei-bras-user-manage:bras-user-manage/access-tables/access-table"
)
DEFAULT_TIMEOUT = "120s"
DEFAULT_MAX_MSG = 64 * 1024 * 1024

CORE_PATHS = (
    "access-user-basic-info/access-user-name",
    "access-user-basic-info/access-ipaddress",
    "access-user-basic-info/ipv6lla-addr-prefix",
    "access-user-basic-info/ipv6-pd-addr-prefix",
    "access-interface",
    "access-user-basic-info/access-mac-address",
    "access-user-basic-info/access-type",
    "access-user-basic-info/domain-name",
    "access-user-basic-info/usr-grp-name",
    "access-user-basic-info/nat-ipaddr",
    "access-user-basic-info/nat-start-port",
    "access-user-basic-info/nat-end-port",
    "access-user-basic-info/gate-way-addr",
    "access-user-basic-info/used-flag",
    "access-user-aaa-info/acct-session-id",
    "access-user-aaa-info/acc-onlinetime",
    "access-user-aaa-info/acc-starttime",
    "access-user-aaa-info/acct-state",
    "access-user-aaa-info/clng-sta-id",
    "access-user-aaa-info/tim-limt",
    "access-user-aaa-info/tim-remain",
    "access-user-aaa-info/ipv4-mtu",
    "access-user-aaa-info/mru",
    "access-user-aaa-info/dns-addr",
    "access-user-aaa-info/rds-template-name",
)

QOS_PATHS = (
    "access-user-acl-qos-info/user-qos-inbound-info/car-cir",
    "access-user-acl-qos-info/user-qos-inbound-info/car-pir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-cir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-pir",
)

# Czy klient korzysta z przydzielonego IPv6; bez tych kolumn zwolniony prefiks
# NDRA wygląda jak używany.
IPV6_STATE_PATHS = (
    "access-user-aaa-info/cpe-ipv6",
    "access-user-aaa-info/cpe-ipv6-pd",
)

FLOW_BASES = (
    "ip4-flw-up-st-byt", "ip4-flw-dn-st-byt",
    "ip4-flw-up-st-pkt", "ip4-flw-dn-st-pkt",
    "ip6-flw-up-st-byt", "ip6-flw-dn-st-byt",
    "ip6-flw-up-st-pkt", "ip6-flw-dn-st-pkt",
)
FLOW_PATHS = tuple(
    "access-user-flow-statistic-info/%s%s" % (base, suffix)
    for base in FLOW_BASES for suffix in ("-hi", "-lo")
)
FLOW_GROUP = "access-user-flow-statistic-info"


class ColumnError(Exception):
    """Błąd odczytu kolumny tabeli access przez gNMI."""
    pass


def _set_nested(target, keys, value):
    """Ustawia wartość w zagnieżdżonym słowniku pod ścieżką kluczy."""
    node = target
    for key in keys[:-1]:
        node = node.setdefault(key, {})
        if not isinstance(node, dict):
            raise ValueError("Niespójna struktura danych: %s" % "/".join(keys))
    node[keys[-1]] = value


def _deep_merge(target, keys, source):
    """Scala fragment drzewa ze słownikiem docelowym, usuwając przedrostki modułów YANG."""
    if not keys:
        if isinstance(source, dict):
            for key, value in source.items():
                name = MODULE_RE.sub("", key)
                if isinstance(value, dict):
                    _deep_merge(target, [name], value)
                else:
                    target[name] = value
        return

    head = keys[0]
    bucket = target.get(head)
    if not isinstance(bucket, dict):
        bucket = {}
        target[head] = bucket
    if len(keys) == 1:
        if isinstance(source, dict):
            for key, value in source.items():
                name = MODULE_RE.sub("", key)
                if isinstance(value, dict):
                    _deep_merge(bucket, [name], value)
                else:
                    bucket[name] = value
        else:
            target[head] = source
        return
    _deep_merge(bucket, keys[1:], source)


def _parse_payload(payload, merged):
    """Scala aktualizacje z odpowiedzi gnmic według numeru access-index."""
    objects = payload if isinstance(payload, list) else [payload]
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        updates = obj.get("updates") or obj.get("update") or []
        if not isinstance(updates, list):
            updates = [updates]
        for update in updates:
            if not isinstance(update, dict):
                continue
            path = str(update.get("Path") or update.get("path") or "")
            match = PATH_IDX_RE.search(path)
            if not match:
                continue
            index = int(match.group(1))
            suffix = (match.group(2) or "").strip("/")
            keys = [key for key in suffix.split("/") if key]
            for value in (update.get("values") or {}).values():
                _deep_merge(merged.setdefault(index, {}), keys, value)


def _collapse_pairs(node):
    """Łączy pola z przyrostkami -hi i -lo w jeden słownik high/low."""
    if isinstance(node, list):
        return [_collapse_pairs(item) for item in node]
    if not isinstance(node, dict):
        return node
    out, consumed = {}, set()
    for key, value in node.items():
        if key in consumed:
            continue
        if isinstance(value, (dict, list)):
            out[key] = _collapse_pairs(value)
            continue
        if key.endswith("-hi"):
            base = key[:-3]
            low_key = base + "-lo"
            if low_key in node:
                out[base] = {"high": value, "low": node[low_key]}
                consumed.add(low_key)
                continue
        out[key] = value
    return out


def _base_cmd(cfg, address):
    """Buduje polecenie gnmic wspólne dla odczytu i testu połączenia."""
    cmd = [
        cfg.get("binary") or "/usr/local/bin/gnmic",
        "-a", address,
    ]
    if cfg.get("username"):
        cmd += ["-u", cfg["username"]]
    if cfg.get("password") and not cfg.get("password_via_env", True):
        cmd += ["-p", cfg["password"]]
    cmd += [
        "--encoding", str(cfg.get("encoding") or "json"),
        "--format", "json",
        "--timeout", str(cfg.get("columns_timeout") or DEFAULT_TIMEOUT),
        "--max-msg-size", str(int(cfg.get("max_msg_size") or DEFAULT_MAX_MSG)),
    ]
    if (cfg.get("tls") or {}).get("enabled"):
        cmd += ["--skip-verify"]
    else:
        cmd += ["--insecure"]
    return cmd


def _env(cfg):
    """Zwraca środowisko procesu gnmic z hasłem w GNMIC_PASSWORD."""
    env = dict(os.environ)
    if cfg.get("password"):
        env["GNMIC_PASSWORD"] = cfg["password"]
    return env


def fetch_column(cfg, address, column, logger=None, name=""):
    """Pobiera jedną kolumnę lub grupę i zwraca słownik access-index: drzewo pól."""
    path = TABLE_PATH + "/" + column.strip("/")
    cmd = _base_cmd(cfg, address) + ["get", "--path", path]
    started = time.time()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=int(cfg.get("subprocess_timeout", 240)),
            env=_env(cfg),
        )
    except subprocess.TimeoutExpired as exc:
        raise ColumnError("timeout %ss: %s" % (column, exc))
    except OSError as exc:
        raise ColumnError("%s: %s" % (column, exc))

    lasted = time.time() - started
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        detail = tail[-1] if tail else "rc=%s" % proc.returncode
        if logger is not None:
            logger.display(
                "e3",
                "kolumna %s: %s (%.1fs)" % (column, detail[:200], lasted),
                name or None,
            )
        raise ColumnError(detail)

    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise ColumnError("%s: odpowiedź nie jest poprawnym JSON: %s" % (column, exc))

    merged = {}
    _parse_payload(payload, merged)
    if logger is not None:
        logger.display(
            "2v",
            "kolumna %-56s %6d wpisów %6.2f MB %5.1fs"
            % (column, len(merged), len(proc.stdout) / 1048576.0, lasted),
            name or None,
        )
    return merged


def _merge_into(target, part):
    """Dołącza pobraną kolumnę do zebranych rekordów."""
    for index, tree in part.items():
        _deep_merge(target.setdefault(index, {}), [], tree)


def preflight(cfg, address, logger=None, name=""):
    """Sprawdza połączenie gNMI poleceniem capabilities."""
    cmd = _base_cmd(cfg, address) + ["capabilities"]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=int(cfg.get("preflight_timeout", 20)),
                          env=_env(cfg))
    text = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        detail = text.strip().splitlines()
        message = detail[-1] if detail else "test połączenia gNMI nieudany"
        if logger is not None:
            logger.display("e2", "preflight: %s" % message[:220], name or None)
        raise ColumnError(message)
    if logger is not None:
        logger.display("2v", "gNMI preflight: odpowiedź capabilities poprawna", name or None)


def _complete_columns(cfg, address, parts, logger=None, name=""):
    """Ponawia kolumny z brakującymi wpisami i zwraca listę tych, które nadal są niepełne.

    Router potrafi zwrócić tylko część kolumny bez błędu. Punktem odniesienia jest
    najliczniejsza kolumna odczytu.
    """
    ratio = float(cfg.get("columns_min_ratio", 0.95))
    retries = int(cfg.get("columns_retries", 1))
    expected = max((len(part) for part in parts.values()), default=0)
    short = []
    for column, part in parts.items():
        attempt = 0
        while len(part) < expected * ratio and attempt < retries:
            attempt += 1
            try:
                again = fetch_column(cfg, address, column, logger, name)
            except ColumnError:
                continue
            if len(again) > len(part):
                part = parts[column] = again
        if len(part) < expected * ratio:
            short.append("%s: niepełna kolumna (%d z %d)" % (column, len(part), expected))
            if logger is not None:
                logger.display("e1", "kolumna %s" % short[-1], name or None)
    return short


def fetch(cfg, address, logger=None, name="", paths=None,
          with_qos=True, with_flow=True, allow_flow_group=False,
          keep_empty=False, with_ipv6_state=True):
    """Zwraca pełną tabelę jako listę rekordów zgodnych z gnmi_dialin.to_params().

    Błąd kolumny wymaganej odrzuca cały odczyt, aby nie publikować niepełnych danych.
    """
    cfg = cfg or {}
    name = name or cfg.get("name") or "gnmi"
    paths = list(paths or cfg.get("columns") or CORE_PATHS)
    if with_qos:
        paths += list(QOS_PATHS)
    if with_ipv6_state:
        paths += [path for path in IPV6_STATE_PATHS if path not in paths]

    if cfg.get("preflight", True):
        preflight(cfg, address, logger, name)

    parts, errors = {}, []

    def read(column):
        """Pobiera kolumnę do parts; błąd trafia do errors."""
        try:
            parts[column] = fetch_column(cfg, address, column, logger, name)
        except ColumnError as exc:
            errors.append("%s: %s" % (column, exc))
            return False
        return True

    for column in paths:
        read(column)

    # Grupa liczników w jednym zapytaniu mocno obciąża router i na dużych tablicach
    # kończy się błędem, więc domyślnie każdy licznik jest czytany osobno.
    if with_flow and allow_flow_group and not read(FLOW_GROUP):
        errors.pop()
        allow_flow_group = False
    if with_flow and not allow_flow_group:
        for column in FLOW_PATHS:
            read(column)

    errors += _complete_columns(cfg, address, parts, logger, name)

    merged = {}
    for part in parts.values():
        _merge_into(merged, part)

    required = {
        "access-user-basic-info/access-user-name",
        "access-user-basic-info/access-ipaddress",
        "access-user-aaa-info/acct-session-id",
        "access-user-basic-info/access-type",
    }
    if with_qos:
        required.update(QOS_PATHS)
    if with_flow:
        if allow_flow_group:
            required.add(FLOW_GROUP)
        else:
            required.update(FLOW_PATHS)

    mandatory_errors = [
        err for err in errors
        if any(err.startswith(column + ":")
               for column in required)
    ]
    if mandatory_errors:
        raise ColumnError(
            "niekompletny snapshot gNMI; "
            "dane nie zostały opublikowane: %s"
            % " | ".join(mandatory_errors[:4])
        )

    nodes = []
    for index in sorted(merged):
        tree = _collapse_pairs(merged[index])
        if not isinstance(tree, dict):
            continue
        tree.setdefault("access-index", index)
        if not keep_empty:
            basic = tree.get("access-user-basic-info") or {}
            if not basic.get("access-user-name"):
                continue
        nodes.append(tree)

    if logger is not None:
        logger.display(
            "1v",
            "kolumny: %d użytkowników, %d błędów (workers=%s, batch=%s)"
            % (len(nodes), len(errors),
               cfg.get("columns_workers", 1), cfg.get("columns_batch", 4)),
            name,
        )
        for item in errors[:5]:
            logger.display("e3", "  %s" % item[:200], name)
    return nodes