"""Reguły CoA i Disconnect oraz zabezpieczenia przed masowymi akcjami."""
import pytest

from application.client import ClientPPPoE
from application.compare import Comparator

NDRA = "2001:db8:1::/64"


def _router(n=1, ip6=NDRA, band="819200/102400", kind="huawei"):
    ip = "10.0.%d.%d" % (n // 250, n % 250 + 1)
    return ClientPPPoE(username="k%d@example.invalid" % n, pppoe_ip=ip,
                       pppoe_ip6=ip6, band=band, router_kind=kind, uptime=3600)


def _baza(n=1, ip6=NDRA, band="819200/102400", src="mms", ip=None):
    client = _router(n, ip6, band)
    client.src = src
    client.pppoe_ip = ip or client.pppoe_ip
    return client


def _diff(actual, desired, cfg=None, **kwargs):
    return Comparator({"pppoe": cfg or {}}).compare(
        {c.pppoe_ip: c for c in actual}, {c.pppoe_ip: c for c in desired}, **kwargs)


def _kinds(diff):
    return [action.kind for action in diff.actions]


@pytest.mark.parametrize("router, baza, expected", [
    (_router(), _baza(), []),
    (_router(), _baza(ip6=None), ["disconnect"]),        # IPv6 spoza bazy
    (_router(), _baza(ip6=None, src="deny"), []),        # źródło bez IPv6
    (_router(), _baza(ip6="zly-wpis"), []),              # nieczytelny wpis
    (_router(), _baza(ip6="2001:db8:1::"), []),          # wpis bez maski
    (_router(ip6=None), _baza(), []),                    # klient nie używa IPv6
    (_router(), _baza(ip6="2001:db8:2::/64"), ["disconnect"]),
    (_router(), _baza(band="64/64"), ["coa"]),
    (_router(), _baza(ip="10.9.9.9"), ["disconnect"]),   # zmiana IPv4
])
def test_reguly(router, baza, expected):
    assert _kinds(_diff([router], [baza])) == expected


def test_brak_w_bazie_rozlacza_przy_terminate():
    actual = [_router(n) for n in range(1, 11)]
    desired = [_baza(n) for n in range(2, 11)]
    assert _kinds(_diff(actual, desired, {"orphan_policy": "terminate"})) == ["disconnect"]
    assert _kinds(_diff(actual, desired, {"orphan_policy": "terminate"},
                        allow_missing=False)) == []


def test_pusta_baza_nie_rozlacza_wszystkich():
    actual = [_router(n) for n in range(1, 101)]
    diff = _diff(actual, [], {"orphan_policy": "terminate"})
    assert diff.actions == [] and "blokada" in diff.blocked_reason


def test_blad_zrodla_wstrzymuje_zmiany():
    diff = _diff([_router()], [_baza(band="64/64")], sources_ok=False)
    assert diff.actions == [] and len(diff.held) == 1


def test_limit_masowych_zmian():
    actual = [_router(n) for n in range(1, 61)]
    wyzerowane_ip6 = [_baza(n, ip6=None) for n in range(1, 61)]
    diff = _diff(actual, wyzerowane_ip6)
    assert diff.actions == [] and len(diff.held) == 60

    inne_band = [_baza(n, band="1000/1000") for n in range(1, 61)]
    assert len(_diff(actual, inne_band).actions) == 60          # CoA poniżej 300
    assert _diff(actual, inne_band, {"change_guard": {"max_coa": 20}}).actions == []

    accel = [_router(n, kind="accel") for n in range(1, 61)]    # CoA = rozłączenie
    assert _diff(accel, inne_band).actions == []
