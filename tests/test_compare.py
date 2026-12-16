"""Reguły porównania stanu routerów ze stanem z baz."""
from application.actions import ActionExecutor
from application.client import ClientPPPoE
from application.compare import Comparator

CFG = {"verbose": False, "pppoe": {
    "reconnect_on": ["pppoe_ip6", "pppoe_ip6_dp", "username"],
    "missing_guard": {"enabled": True, "max_actions": 2, "max_ratio": 0.5},
    "orphan_policy": "terminate", "min_uptime": 300,
}}
IP = "10.0.0.1"


def client(**kw):
    base = dict(username="a@example.net", pppoe_ip=IP, band="100000/100000",
                pppoe_ip6="2001:db8:1::/64", uptime=1000, src="isas")
    base.update(kw)
    return ClientPPPoE(**base)


def diff(actual, desired, **kw):
    return Comparator(CFG).compare(actual, desired, **kw)


def test_zmiana_predkosci_daje_coa():
    action, = diff({IP: client()}, {IP: client(band="50000/20000")}).actions
    assert (action.kind, action.down, action.up) == ("coa", 50000, 20000)


def test_zmiana_ipv6_daje_disconnect():
    result = diff({IP: client()}, {IP: client(pppoe_ip6="2001:db8:2::/64")})
    assert [a.kind for a in result.actions] == ["disconnect"]


def test_inny_zapis_ipv6_nie_daje_akcji():
    assert diff({IP: client(pppoe_ip6="2001:DB8:1:0::/64")}, {IP: client()}).actions == []


def test_pola_robocze_nie_ukrywaja_zmiany_predkosci():
    old = client(band="600/100", router="AGR1", router_kind="huawei",
                 router_mode="enforce", collected_at=100)
    action, = diff({IP + "/32": old}, {IP: client(band="50/10")}).actions
    assert (action.kind, action.down, action.up) == ("coa", 50, 10)


def test_prog_bezpieczenstwa_dla_sesji_spoza_baz():
    actual = {"10.0.0.%d" % i: client(pppoe_ip="10.0.0.%d" % i) for i in range(1, 6)}
    result = diff(actual, {}, allow_missing=True)
    assert result.actions == [] and result.blocked_reason


def test_pojedyncza_sesja_spoza_baz_jest_rozlaczana():
    others = {"10.0.0.%d" % i: client(pppoe_ip="10.0.0.%d" % i, username="u%d" % i)
              for i in (2, 3)}
    result = diff({IP: client(), **others}, others, allow_missing=True)
    assert [a.kind for a in result.actions] == ["disconnect"]


def test_router_w_trybie_monitor_tylko_raportuje():
    class Router:
        name, kind, mode = "agr30", "accel", "monitor"

    class Pool:
        def get(self, name):
            return Router()

    actions = diff({IP: client(router="agr30")}, {IP: client(band="50/10")}).actions
    records = ActionExecutor({}, routers=Pool()).execute_all(actions)
    assert [r["status"] for r in records] == ["reported"]
