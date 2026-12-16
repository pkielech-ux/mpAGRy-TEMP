"""Warstwa zgodności dla starszych importów telemetrii.

Magazyn, normalizacja i endpoint znajdują się w application.gnmi_dialin,
który obsługuje zarówno gnmic (dial-in), jak i dane przesyłane z Telegrafa.
"""
from .gnmi_dialin import (  # noqa: F401
    STORE, TelemetryAccessUsers, TelemetryStore, create_telemetry_router,
    extract_from_gnmic, extract_user_nodes, flatten_leaves, to_params,
)

__all__ = ["STORE", "TelemetryStore", "TelemetryAccessUsers",
           "create_telemetry_router", "to_params", "extract_from_gnmic",
           "extract_user_nodes", "flatten_leaves", "get_store"]


def get_store(ctx=None):
    """Zwraca magazyn telemetrii z kontekstu aplikacji lub magazyn globalny."""
    return getattr(ctx, "telemetry_store", None) or STORE