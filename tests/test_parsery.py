"""Parsowanie danych RAW z NE8000 (SSH, gNMI) i accel-ppp."""
import json

from application import gnmi_columns, gnmi_dialin
from application.accel import parse_sessions
from application.router import RouterPool, parse_access_users

LOGIN = "klient001_abcd@example.net"
BAJTY_DOWN = 248713754 + 210775324
BAJTY_UP = 41927804 + 23371235


def _router():
    pool = RouterPool({"router": {"AGR1": {"host": "x", "username": "u", "password": "p"}}})
    return pool.get("AGR1")


def _sprawdz(client):
    assert client.username == LOGIN
    assert client.pppoe_ip == "10.0.0.66"
    assert client.mac == "02:00:00:00:00:01"
    assert (client.rx_bytes, client.tx_bytes) == (BAJTY_DOWN, BAJTY_UP)
    assert client.session_id == "AGR1-H0000000000000000000AAAAAA"


def test_ne8000_ssh(probka):
    users = parse_access_users(probka("ne8000_access_user_verbose.txt"))
    _sprawdz(_router().to_pppoe_clients(users)["10.0.0.66"])


def test_ne8000_gnmi(probka):
    payload = json.loads(probka("ne8000_gnmi_access_table.json"))
    merged = {}
    gnmi_columns._parse_payload(payload, merged)
    node = gnmi_columns._collapse_pairs(merged[21515])
    params = gnmi_dialin.to_params(node)
    store = gnmi_dialin.TelemetryStore()
    store.ingest_params("AGR1", [params])
    _sprawdz(_router().to_pppoe_clients(store.users("AGR1"))["10.0.0.66"])


def test_accel_show_sessions(probka):
    sessions = parse_sessions(probka("accel_show_sessions.txt"))
    assert len(sessions) == 6
    assert sessions[0]["ip"] == "10.0.1.1"
    assert sessions[0]["band"] == "358400/35840"
    # pusta kolumna ip6 nie przesuwa pozostałych pól
    assert not sessions[-1]["ip6"] and sessions[-1]["ip6_dp"].startswith("2001:db8")
