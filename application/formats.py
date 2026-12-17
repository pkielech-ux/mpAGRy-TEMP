"""Wspólny zapis adresów MAC i powodów rozłączenia."""
import re

# Separatory dopuszczane przy szukaniu po MAC.
_SEPARATORS = re.compile(r"[\s:.\-]")
# Zapis, który bez wątpliwości jest (początkiem) adresu MAC, a nie loginem czy IP.
_MAC_SHAPES = re.compile(
    r"^(?:(?:[0-9a-f]{2}[:\- ]){2,5}[0-9a-f]{0,2}"
    r"|[0-9a-f]{4}([:.\- ])[0-9a-f]{4}(?:\1[0-9a-f]{0,4})?"
    r"|(?=\d*[a-f])[0-9a-f]{12})$", re.I)

CAUSES = {
    "user-request": "rozłączył się klient",
    "lost-carrier": "utrata połączenia",
    "lost-service": "utrata usługi",
    "admin-reset": "rozłączenie przez system",
    "admin-reboot": "restart przez administratora",
    "session-timeout": "limit czasu sesji",
    "idle-timeout": "bezczynność",
    "nas-reboot": "restart routera",
    "nas-request": "rozłączył router",
    "nas-error": "błąd routera",
    "port-error": "błąd portu",
    "port-preempted": "port przejęty",
    "user-error": "błąd po stronie klienta",
    "host-request": "żądanie hosta",
    "service-unavailable": "usługa niedostępna",
}


def mac_hex(value):
    """Zwraca cyfry MAC (lub jego fragmentu) bez separatorów, inaczej None."""
    digits = _SEPARATORS.sub("", str(value or "")).lower()
    return digits if re.fullmatch(r"[0-9a-f]{1,12}", digits) else None


def looks_like_mac(value):
    """Czy tekst jest zapisany jak adres MAC (pełny albo jego początek)."""
    return bool(_MAC_SHAPES.match(str(value or "").strip()))


def full_mac(value):
    """12 cyfr, gdy tekst jest pełnym adresem MAC w dowolnym zapisie."""
    if not looks_like_mac(value):
        return None
    digits = mac_hex(value)
    return digits if digits and len(digits) == 12 else None


def _grouped(digits, size, separator):
    """Dzieli cyfry na grupy."""
    return separator.join(digits[i:i + size] for i in range(0, len(digits), size))


def mac_text(value):
    """MAC jako aa:bb:cc:dd:ee:ff; inne teksty wracają bez zmian (małymi literami)."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("-", "0"):
        return ""
    digits = _SEPARATORS.sub("", text)
    return _grouped(digits, 2, ":") if re.fullmatch(r"[0-9a-f]{12}", digits) else text


def mac_variants(digits):
    """Zapisy tego samego MAC spotykane w bazie RADIUS."""
    return [_grouped(digits, 2, ":"), _grouped(digits, 2, "-"), _grouped(digits, 4, "-"),
            _grouped(digits, 4, "."), _grouped(digits, 4, ":"), digits]


def ipoe_login(value):
    """Login IPoE (MAC@domena) w zapisie xxxx:xxxx:xxxx; inne loginy bez zmian."""
    text = str(value or "").strip()
    local, at, domain = text.partition("@")
    digits = full_mac(local) if at else None
    return _grouped(digits, 4, ":") + "@" + domain.lower() if digits else text


def cause_text(value):
    """Powód rozłączenia po polsku i angielsku, np. 'utrata połączenia (Lost-Carrier)'."""
    code = str(value or "").strip()
    known = CAUSES.get(code.lower())
    return "%s (%s)" % (known, code) if known else code
