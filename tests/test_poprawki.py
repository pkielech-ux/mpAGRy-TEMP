"""Poprawki błędów z przeglądu: kierunki ruchu, kolumny gNMI, proxy Grafany, SSH."""
import pytest

from application import gnmi_columns
from application.client import ClientPPPoE
from application.compare import Comparator
from application.grafana_proxy import is_read_only
from application.router import RouterPool

IP_COL = "access-user-basic-info/access-ipaddress"
NAME_COL = "access-user-basic-info/access-user-name"


def test_accel_rx_to_pobieranie(probka, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from application.accel import AccelRouter

    router = AccelRouter("agr30", {"number": 30})
    cli = SimpleNamespace(port=None,
                          show_sessions=lambda: probka("accel_show_sessions.txt"))
    monkeypatch.setattr(router, "client", lambda: nullcontext(cli))
    client = router.read_clients()["10.0.1.1"]
    assert client.rx_bytes == 1654503771110
    assert client.tx_bytes == 71257909140
    # RAW bez kluczy NE8000 nie zeruje liczników
    client.raw = {"ifname": "ppp240"}
    client.backfill_from_raw()
    assert client.rx_bytes == 1654503771110


def test_backfill_z_raw_ne8000():
    client = ClientPPPoE.from_dict({"raw": {"Down bytes number(high,low)": "(0,100)"}})
    assert client.rx_bytes == 100


def _gnmi(monkeypatch, sizes):
    calls = []

    def fake(cfg, address, column, logger=None, name=""):
        calls.append(column)
        queue = sizes.get(column, [100])
        count = queue.pop(0) if len(queue) > 1 else queue[0]
        return {i: {"access-user-basic-info": {"access-user-name": "k%d" % i}}
                for i in range(count)}

    monkeypatch.setattr(gnmi_columns, "fetch_column", fake)
    return calls


def test_niepelna_kolumna_jest_ponawiana(monkeypatch):
    calls = _gnmi(monkeypatch, {IP_COL: [30, 100]})
    nodes = gnmi_columns.fetch({"preflight": False}, "x", paths=[NAME_COL, IP_COL],
                               with_qos=False, with_flow=False)
    assert len(nodes) == 100 and calls.count(IP_COL) == 2


def test_niepelna_kolumna_wymagana_odrzuca_odczyt(monkeypatch):
    _gnmi(monkeypatch, {IP_COL: [30]})
    with pytest.raises(gnmi_columns.ColumnError, match="niepełna"):
        gnmi_columns.fetch({"preflight": False}, "x", paths=[NAME_COL, IP_COL],
                           with_qos=False, with_flow=False)


def test_liczniki_domyslnie_osobno(monkeypatch):
    calls = _gnmi(monkeypatch, {})
    gnmi_columns.fetch({"preflight": False}, "x", paths=[NAME_COL], with_qos=False)
    assert gnmi_columns.FLOW_GROUP not in calls
    assert set(gnmi_columns.FLOW_PATHS) <= set(calls)


@pytest.mark.parametrize("method,path,expected", [
    ("GET", "d-solo/abc", True),
    ("POST", "api/ds/query", True),
    ("POST", "api/datasources/proxy/uid/abc/api/v1/query_range", True),
    ("POST", "api/annotations", False),
    ("DELETE", "api/dashboards/uid/abc", False),
    ("PUT", "api/ds/query", False),
])
def test_proxy_grafany(method, path, expected):
    assert is_read_only(method, path) is expected


@pytest.mark.parametrize("mode,pelna_tabela", [("interface", False), ("literowka", False),
                                               ("bulk", True)])
def test_ssh_domyslnie_po_interfejsach(monkeypatch, mode, pelna_tabela):
    router = RouterPool({"router": {"AGR1": {"host": "x", "username": "u", "password": "p",
                                             "ssh_fetch_mode": mode}}}).get("AGR1")
    sent = []
    monkeypatch.setattr(router, "send_command", lambda cmd, *a, **k: sent.append(cmd) or "")
    monkeypatch.setattr(router, "_fetch_interfaces_chunked", lambda: "interfejsy")
    router._ssh_access_users()
    assert bool(sent) is pelna_tabela


def test_rozbicie_ignorowanych():
    def session(ip6):
        return {"10.0.0.1": ClientPPPoE(username="a", pppoe_ip="10.0.0.1",
                                        pppoe_ip6=ip6, router="AGR1", uptime=9999)}

    diff = Comparator({}).compare(session(None), session("2001:db8::/64"))
    assert not diff.actions
    assert diff.ignored_stats() == [{
        "router": "AGR1", "fields": "pppoe_ip6",
        "reason": "brak IPv6/PD na routerze (akceptowane)", "count": 1}]
