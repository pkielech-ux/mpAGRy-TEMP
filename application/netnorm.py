"""Normalizacja danych sieciowych wspólna dla accel-ppp, NE8000 i porównywarki."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

EMPTY = {"", "-", "none", "null", "n/a", "invalid", "unknown"}


def clean_ip4(value: Any) -> str | None:
    """Zwraca adres IPv4 bez maski albo None, gdy wartość nie jest użytecznym adresem."""
    if value is None:
        return None

    text = str(value).strip()
    if text.lower() in EMPTY:
        return None

    text = text.split("/", 1)[0]
    try:
        address = ipaddress.IPv4Address(text)
    except (ipaddress.AddressValueError, ValueError):
        return None

    if str(address) in ("0.0.0.0", "255.255.255.255"):
        return None
    return str(address)


def norm6(value: Any, released_to_none=True, zero_to_64=True) -> str | None:
    """Sprowadza prefiks IPv6 do postaci kanonicznej.

    Wartości puste, niepoprawne, ::/0 i Released dają None. Prefiks /0 przy
    niezerowym adresie (gNMI dla zwolnionej dzierżawy) jest zamieniany na /64,
    gdy zero_to_64 jest włączone. Bity hosta są zerowane.
    """
    if value is None:
        return None

    text = str(value).strip().lower()
    if text in EMPTY:
        return None
    if released_to_none and "released" in text:
        return None

    # Dopiski w nawiasach, np. (Radius), nie są częścią adresu.
    text = re.sub(r"\(.*?\)", "", text).strip()
    if text in EMPTY or text in ("::", "::/0"):
        return None

    try:
        addr, separator, prefix_len = text.rpartition("/")
        if not separator:
            return str(ipaddress.IPv6Network(text + "/128", strict=False))

        if prefix_len == "0" and zero_to_64:
            prefix_len = "64"
        return str(ipaddress.IPv6Network(addr + "/" + prefix_len, strict=False))
    except ValueError:
        return None


def parse_bytes_value(value: Any) -> int:
    """Zamienia licznik (liczba, napis, para high/low, wartość z jednostką) na bajty."""
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)

    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                low = value.get("low", value.get("Low", 0)) or 0
                try:
                    return (int(value[high]) << 32) + int(low)
                except (TypeError, ValueError):
                    return 0
        for key in ("value", "bytes", "packets", "count"):
            if key in value:
                return parse_bytes_value(value[key])
        return 0

    text = str(value).strip()
    match = re.fullmatch(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))

    match = re.match(
        r"^([\d.,]+)\s*"
        r"(B|KB|KiB|MB|MiB|GB|GiB|TB|TiB|PB|PiB|K|M|G|T|P)?",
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
    multipliers = {
        "b": 1,
        "k": 1024, "kb": 1024, "kib": 1024,
        "m": 1024 ** 2, "mb": 1024 ** 2, "mib": 1024 ** 2,
        "g": 1024 ** 3, "gb": 1024 ** 3, "gib": 1024 ** 3,
        "t": 1024 ** 4, "tb": 1024 ** 4, "tib": 1024 ** 4,
        "p": 1024 ** 5, "pb": 1024 ** 5, "pib": 1024 ** 5,
    }
    return int(number * multipliers.get(unit, 1))


def hms_to_seconds(value: Any) -> int | None:
    """Zamienia czas w zapisie zegarowym (np. '58.12:41:32', '1d 02:03:04') na sekundy."""
    if value is None:
        return None

    text = str(value).strip()
    if not text or text in EMPTY:
        return None

    match = re.fullmatch(
        r"(\d+)\.(\d{1,2}):(\d{1,2}):(\d{1,2})",
        text,
    )
    if match:
        days, hours, minutes, seconds = (
            int(part) for part in match.groups()
        )
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(
        r"(\d+)\s*d(?:ay)?s?[, ]\s*"
        r"(\d{1,2}):(\d{1,2}):(\d{1,2})",
        text,
        re.I,
    )
    if match:
        days, hours, minutes, seconds = (
            int(part) for part in match.groups()
        )
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(r"(\d{1,4}):(\d{1,2}):(\d{1,2})", text)
    if match:
        hours, minutes, seconds = (
            int(part) for part in match.groups()
        )
        return hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(r"(\d{1,4}):(\d{1,2})", text)
    if match:
        minutes, seconds = (
            int(part) for part in match.groups()
        )
        return minutes * 60 + seconds

    try:
        return int(text)
    except ValueError:
        return None


def norm_band(value: Any) -> str | None:
    """Zwraca limit prędkości w postaci 'down/up' bez dopisków routera."""
    if value is None:
        return None

    text = str(value).strip()
    if not text or text.lower() in EMPTY:
        return None

    numbers = re.findall(r"\d+(?:\.\d+)?", text)
    if len(numbers) >= 2:
        return "%s/%s" % (
            int(float(numbers[0])),
            int(float(numbers[1])),
        )
    if len(numbers) == 1:
        return "%s/%s" % (
            int(float(numbers[0])),
            int(float(numbers[0])),
        )
    return None


def norm_mac(value: Any) -> str:
    """Zwraca MAC jako 12 cyfr szesnastkowych lub oryginalny tekst, gdy to nie MAC."""
    if value is None:
        return ""

    text = str(value).strip().lower()
    digits = re.sub(r"[^0-9a-f]", "", text)
    return digits if len(digits) == 12 else text


def group_interface(client: Any) -> str:
    """Zwraca interfejs używany w statystykach: inbound-if (accel) lub access-interface (NE)."""
    for key in ("inbound_if", "inbound-if", "inbound_interface"):
        value = getattr(client, key, None)
        if value:
            return str(value).strip().lower()

    raw = getattr(client, "raw", {}) or {}
    if isinstance(raw, dict):
        for key in ("inbound-if", "inbound_if", "inbound-interface"):
            value = raw.get(key)
            if value:
                return str(value).strip().lower()

    return str(getattr(client, "iface", "") or "").strip().lower()


class AccessUsers(dict):
    """Wynik 'display access-user': login i parametry sesji oraz duplikaty loginów."""

    def __init__(self):
        """Tworzy pusty zbiór sesji z osobnym słownikiem duplikatów."""
        super().__init__()
        self.duplicates = {}

    def get_param(self, username, param, default=None):
        """Zwraca parametr sesji podanego użytkownika lub wartość domyślną."""
        return self.get(username, {}).get(param, default)

    def column(self, param):
        """Zwraca słownik login: wartość wskazanego parametru."""
        return {
            user: params.get(param)
            for user, params in self.items()
        }

    def find(self, param, value):
        """Zwraca loginy, których parametr ma podaną wartość."""
        return [
            user
            for user, params in self.items()
            if params.get(param) == value
        ]

    def parameters(self):
        """Zwraca nazwy wszystkich parametrów występujących w sesjach."""
        names = {}
        for params in self.values():
            names.update(dict.fromkeys(params))
        return list(names)