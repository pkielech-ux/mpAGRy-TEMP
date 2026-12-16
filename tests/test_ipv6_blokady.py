"""Zwolniony IPv6 (SSH i gNMI), blokady i oznaczenia w web."""
import pytest

from application.client import ClientPPPoE, split_ipv6
from application.compare import Comparator
from application.db import DB
from application.diagnostics import session_marks
from application.gnmi_dialin import to_params

NDRA = "2001:db8:80fe:3396::/64"
PD = "2001:db8:80fe:3397::/64"


@pytest.mark.parametrize("value, flag, expected", [
    ("2001:DB8:80FE:3396::/64(Radius)", None, (NDRA, None)),
    ("2001:DB8:80FE:3397::/64(Radius,Released)", None, (None, PD)),
    ("2001:DB8:80FE:3397::/0", "no", (None, PD)),     # gNMI: zwolnione PD
    ("2001:DB8:80FE:3396::/64", "no", (None, NDRA)),  # gNMI: zwolnione NDRA
    ("2001:DB8:80FE:3396::/64", "yes", (NDRA, None)),
    ("::/0", "no", (None, None)),                     # klient bez IPv6
    (None, None, (None, None)),
])
def test_split_ipv6(value, flag, expected):
    assert split_ipv6(value, flag) == expected


def _session(cpe_ndra="yes", cpe_pd="yes", pd="2001:DB8:80FE:3397::/64"):
    node = {
        "access-index": 7,
        "access-user-basic-info": {
            "access-user-name": "test@example.invalid",
            "access-ipaddress": "10.0.0.7",
            "access-type": "PPPoE",
            "ipv6lla-addr-prefix": "2001:DB8:80FE:3396::/64",
            "ipv6-pd-addr-prefix": pd,
        },
        "access-user-aaa-info": {"cpe-ipv6": cpe_ndra, "cpe-ipv6-pd": cpe_pd},
    }
    client = ClientPPPoE(username="test@example.invalid", pppoe_ip="10.0.0.7")
    params = to_params(node)
    client.set_router_ipv6(params)
    client.raw = params
    return client.backfill_from_raw()


def _wanted(started=True, ip6=NDRA, ip6_dp=PD, band="819200/102400"):
    return ClientPPPoE(username="test@example.invalid", pppoe_ip="10.0.0.7",
                       pppoe_ip6=ip6, pppoe_ip6_dp=ip6_dp, started=started,
                       band=band)


def test_gnmi_zwolniony_prefiks_nie_jest_uzywany():
    client = _session(cpe_pd="no", pd="2001:DB8:80FE:3397::/0")
    assert client.pppoe_ip6 == NDRA
    assert client.pppoe_ip6_dp is None
    assert client.ipv6_released == {"pd": PD}
    # odtworzenie z cache nie przywraca zwolnionego prefiksu
    cached = ClientPPPoE.from_dict(client.to_dict())
    assert cached.pppoe_ip6_dp is None and cached.ipv6_released == {"pd": PD}


def test_znaczniki_nieuzywany_i_inny_ipv6():
    client = _session(cpe_ndra="no")
    client.band = "819200/102400"
    client.merge_db(_wanted(ip6_dp="2001:db8:80fe:9999::/64"))
    codes = {mark["code"]: mark["level"] for mark in session_marks(client)}
    assert codes == {"ipv6_unused_ndra": "info", "ipv6_mismatch_pd": "bad"}


def test_brak_ipv6_i_lista_json_z_bazy():
    client = ClientPPPoE(username="test@example.invalid", pppoe_ip="10.0.0.7",
                         band="819200/102400")
    client.merge_db(_wanted(ip6='["2001:db8:80fe:3396::/64"]', ip6_dp=None))
    codes = {mark["code"] for mark in session_marks(client)}
    assert codes == {"ipv6_unused_ndra", "ipv6_none_pd"}


@pytest.mark.parametrize("started, band, level", [
    (False, "64/64", "bad"),
    (False, "819200/102400", "bad"),
    (True, "64/64", "bad"),
    (True, "819200/102400", None),
])
def test_znacznik_blokady(started, band, level):
    client = _session()
    client.band = band
    client.backfill_from_raw()
    client.merge_db(_wanted(started=started))
    marks = [mark for mark in session_marks(client) if mark["code"] == "blocked"]
    assert (marks[0]["level"] if marks else None) == level
    if started is False:
        assert client.started is False


def test_grupa_deny_to_blokada():
    client = ClientPPPoE(username="test@example.invalid", pppoe_ip="10.0.0.7",
                         band="819200/102400", user_group="pppoe-deny")
    marks = [mark for mark in session_marks(client) if mark["code"] == "blocked"]
    assert marks[0]["label"] == "BLOKADA" and marks[0]["level"] == "bad"


def test_blokada_z_bazy_gdy_mysql_zwraca_zero():
    row = (1, 1, "test@example.invalid", "", "10.0.0.7", 64, 64, "", 0, 0, 0,
           NDRA, PD)
    db = DB.__new__(DB)
    db.fw_all = lambda *args: []
    clients = db.complement_pppoe([row], source="mms",
                                  cache={"block": [], "firewall": []})
    assert clients["10.0.0.7"].started is False


def _actions(client, wanted):
    diff = Comparator({}).compare({client.pppoe_ip: client},
                                  {wanted.pppoe_ip: wanted})
    return [action.kind for action in diff.actions]


def test_zwolniony_ipv6_nie_rozlacza_a_inny_uzywany_tak():
    other = "2001:db8:80fe:9999::/64"
    released = _session(cpe_ndra="no", cpe_pd="no", pd="2001:DB8:80FE:3397::/0")
    released.band = "819200/102400"
    assert _actions(released, _wanted(ip6=other, ip6_dp=other)) == []

    used = _session()
    used.band = "819200/102400"
    assert _actions(used, _wanted(ip6=other)) == ["disconnect"]
