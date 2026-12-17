"""Metryki Prometheus udostępniane pod /metrics.

Sesje opisują etykiety `login` i `router`. Etykiety `ip` i `router_kind` oraz
liczniki bajtów są opcjonalne (include_ip, include_kind, include_counters).
Prędkości pochodzą z pomiaru routera; gdy go brak, są liczone z przyrostu
liczników między kolejnymi odczytami metryk.

Konfiguracja:
  "metrics": {
    "enabled": true,
    "open": true,
    "prefix": "mpagr",
    "per_login": true,
    "include_ip": false,
    "include_kind": false,
    "include_counters": false
  }
"""
from __future__ import annotations

import time

# Typy i opisy metryk
TYPES = {
    "up": "gauge", "cache_sessions": "gauge", "cache_age_seconds": "gauge",
    "jobs_queued": "gauge", "blocked": "gauge", "router_up": "gauge",
    "session_download_kbps": "gauge", "session_upload_kbps": "gauge",
    "session_band_down_kbps": "gauge", "session_band_up_kbps": "gauge",
    "session_uptime_seconds": "gauge", "session_started": "gauge",
    "session_rx_bytes": "counter", "session_tx_bytes": "counter",
}

HELP = {
    "up": "Proces MPAGR działa",
    "cache_sessions": "Sesje PPPoE w pamięci podręcznej",
    "cache_age_seconds": "Wiek danych w pamięci podręcznej [s]",
    "jobs_queued": "Zadania w kolejce",
    "blocked": "Blokada systemu (0/1)",
    "router_up": "Dostępność routera (0/1)",
    "session_download_kbps": "Bieżąca prędkość pobierania [kbps]",
    "session_upload_kbps": "Bieżąca prędkość wysyłania [kbps]",
    "session_band_down_kbps": "Limit pobierania z pola band [kbps]",
    "session_band_up_kbps": "Limit wysyłania z pola band [kbps]",
    "session_uptime_seconds": "Czas trwania sesji [s]",
    "session_started": "Usługa aktywna (0/1)",
    "session_rx_bytes": "Licznik RX [B]",
    "session_tx_bytes": "Licznik TX [B]",
}

# Etykiety
def _esc(v):
    """Zabezpiecza wartość etykiety zgodnie z formatem Prometheus."""
    s = "" if v is None else str(v)
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").strip()


def _labels(pairs):
    """Buduje blok etykiet, pomijając puste wartości."""
    kept = [(k, v) for k, v in (pairs or []) if v not in (None, "")]
    if not kept:
        return ""
    return "{" + ",".join('%s="%s"' % (k, _esc(v)) for k, v in kept) + "}"


def _num(v):
    """Zamienia wartość na liczbę albo zwraca None."""
    try:
        n = float(v)
    except (TypeError, ValueError):
        return None
    return None if n != n else n


def _fmt(v):
    """Formatuje wartość liczbową do zapisu w metryce."""
    n = _num(v)
    if n is None:
        return None
    return str(int(n)) if n == int(n) and abs(n) < 1e15 else "%.4f" % n


def _band(client):
    """Zwraca limity (download, upload) z pola band."""
    raw = client.get("band")
    if not raw:
        return None, None
    try:
        d, u = str(raw).split("/")[:2]
        return _num(d), _num(u)
    except (ValueError, AttributeError):
        return None, None


# Ostatnia próbka liczników każdej sesji, potrzebna do liczenia prędkości.
_LAST = {}


def _delta_rate(key, rx, tx):
    """Liczy (download_kbps, upload_kbps) z przyrostu liczników; None, gdy brak poprzedniej próbki."""
    now = time.monotonic()
    prev = _LAST.get(key)
    _LAST[key] = (now, rx, tx)

    if len(_LAST) > 60000:
        stale = [k for k, v in _LAST.items() if now - v[0] > 3600]
        for k in stale:
            _LAST.pop(k, None)

    if prev is None:
        return None, None
    prev_ts, prev_rx, prev_tx = prev
    dt = now - prev_ts
    if dt < 2 or dt > 3600:
        return None, None

    # rx to ruch do klienta (download), tx to ruch od klienta (upload).
    dl = (rx - prev_rx) * 8 / dt / 1000 if rx >= prev_rx else 0.0
    up = (tx - prev_tx) * 8 / dt / 1000 if tx >= prev_tx else 0.0
    return max(0.0, dl), max(0.0, up)


# Zbieranie metryk
def collect(ctx, config=None):
    """Zbiera próbki metryk jako listę par (nazwa, próbki)."""
    config = config or getattr(ctx, "cfg", {}) or {}
    mcfg = config.get("metrics") or {}
    prefix = str(mcfg.get("prefix") or "mpagr")
    per_login = bool(mcfg.get("per_login", True))
    include_ip = bool(mcfg.get("include_ip", False))
    include_kind = bool(mcfg.get("include_kind", False))
    include_counters = bool(mcfg.get("include_counters", False))

    out = []

    def add(name, samples):
        """Dodaje metrykę, jeśli ma próbki."""
        if samples:
            out.append((name, samples))

    add(prefix + "_up", [([], 1)])

    try:
        sessions = getattr(ctx.cache, "snapshot", ctx.cache.all)() or {}
    except Exception:
        sessions = {}
    add(prefix + "_cache_sessions", [([], len(sessions))])

    try:
        age = ctx.cache.age()
    except Exception:
        age = None
    if _fmt(age) is not None:
        add(prefix + "_cache_age_seconds", [([], age)])

    try:
        add(prefix + "_jobs_queued", [([], ctx.jobs.size())])
    except Exception:
        pass

    try:
        from .mem import Mem
        add(prefix + "_blocked", [([], 1 if Mem.blocked() else 0)])
    except Exception:
        add(prefix + "_blocked", [([], 0)])

    try:
        routers = [([("router", i.get("name")), ("kind", i.get("kind")),
                     ("group", i.get("group")), ("mode", i.get("mode"))],
                    1 if i.get("alive") else 0)
                   for i in ctx.routers.status()]
    except Exception:
        routers = []
    add(prefix + "_router_up", routers)

    by_type = {"pppoe": 0, "ipoe": 0}
    for client in sessions.values():
        if isinstance(client, dict):
            by_type["ipoe" if client.get("access_type") == "ipoe" else "pppoe"] += 1
    add(prefix + "_sessions_by_type",
        [([("type", name)], count) for name, count in by_type.items()])

    if not per_login:
        return out

    dl_b, ul_b, bd_b, bu_b, up_b, st_b = ([] for _ in range(6))
    rx_b, tx_b = [], []

    for key, client in sessions.items():
        if not isinstance(client, dict):
            continue

        pairs = [("login", client.get("username") or key),
                 ("router", client.get("router"))]
        if include_ip:
            pairs.append(("ip", client.get("pppoe_ip") or key))
        if include_kind:
            pairs.append(("router_kind", client.get("router_kind")))

        limit_d, limit_u = _band(client)
        if limit_d is not None:
            bd_b.append((pairs, limit_d))
        if limit_u is not None:
            bu_b.append((pairs, limit_u))

        rates = client.get("rates") or {}
        if rates:
            # NE8000: inbound to upload, outbound to download.
            dl = sum(_num(rates.get("%s_outbound" % f)) or 0
                     for f in ("ipv4", "ipv6"))
            ul = sum(_num(rates.get("%s_inbound" % f)) or 0
                     for f in ("ipv4", "ipv6"))
        else:
            dl, ul = _delta_rate(
                key,
                _num(client.get("rx_bytes")) or 0,
                _num(client.get("tx_bytes")) or 0)
            if dl is None:
                dl, ul = 0.0, 0.0  # brak poprzedniej próbki

        dl_b.append((pairs, dl))
        ul_b.append((pairs, ul))

        v = _num(client.get("uptime"))
        if v is not None:
            up_b.append((pairs, v))

        st_b.append((pairs, 1 if client.get("started") else 0))

        if include_counters:
            for src, bucket in ((client.get("rx_bytes"), rx_b),
                                (client.get("tx_bytes"), tx_b)):
                n = _num(src)
                if n is not None:
                    bucket.append((pairs, n))

    add(prefix + "_session_download_kbps", dl_b)
    add(prefix + "_session_upload_kbps", ul_b)
    add(prefix + "_session_band_down_kbps", bd_b)
    add(prefix + "_session_band_up_kbps", bu_b)
    add(prefix + "_session_uptime_seconds", up_b)
    add(prefix + "_session_started", st_b)
    if include_counters:
        add(prefix + "_session_rx_bytes", rx_b)
        add(prefix + "_session_tx_bytes", tx_b)
    return out


def render_metrics(ctx, config=None) -> str:
    """Zwraca metryki w tekstowym formacie Prometheus."""
    config = config or getattr(ctx, "cfg", {}) or {}
    prefix = str((config.get("metrics") or {}).get("prefix") or "mpagr")
    lines = []
    for name, samples in collect(ctx, config):
        short = name[len(prefix) + 1:] if name.startswith(prefix + "_") else name
        if short in HELP:
            lines.append("# HELP %s %s" % (name, HELP[short]))
        if short in TYPES:
            lines.append("# TYPE %s %s" % (name, TYPES[short]))
        for labels, value in samples:
            text = _fmt(value)
            if text is not None:
                lines.append("%s%s %s" % (name, _labels(labels), text))
    lines.append("# generated %d" % int(time.time() * 1000))
    return "\n".join(lines) + "\n"


def metrics_enabled(config=None):
    """Informuje, czy endpoint metryk jest włączony."""
    return bool(((config or {}).get("metrics") or {}).get("enabled", True))


def metrics_open(config=None):
    """Informuje, czy metryki są dostępne bez uwierzytelnienia."""
    return bool(((config or {}).get("metrics") or {}).get("open", False))
