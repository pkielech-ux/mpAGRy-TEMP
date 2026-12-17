"""Statystyki, okna czasowe radacct/NAT444, klient offline i uprawnienia odświeżania."""
import time
from datetime import datetime
from types import SimpleNamespace

from fastapi.testclient import TestClient

from application.api import create_app
from application.auth import AuthManager, Principal
from application.client import ClientPPPoE
from application.db import DB
from application.diagnostics import Diagnostics

LOG = SimpleNamespace(log=lambda *a, **k: None, display=lambda *a, **k: None)
NOW = time.time()


def session(n=1, **extra):
    client = ClientPPPoE(username="klient%d@example.invalid" % n, pppoe_ip="10.0.0.%d" % n,
                         band="300000/50000", router="NE1", uptime=3600, state="active",
                         session_id="S%d" % n)
    data = client.to_dict(include_raw=False)
    data.update(extra)
    return data


def diagnostics(sessions, db=None, cfg=None, actions=()):
    data = {item["pppoe_ip"]: item for item in sessions}
    stamp = [NOW]
    ctx = SimpleNamespace(
        cfg=cfg or {}, db=db, history=None, ppp=None, jobs=None,
        cache=SimpleNamespace(all=lambda: data, age=lambda: 1, count=lambda: len(data),
                              updated_at=lambda: stamp[0]),
        routers=SimpleNamespace(status=lambda: []),
        action_log=SimpleNamespace(last=lambda n: [dict(a) for a in actions]))
    return Diagnostics(ctx, LOG), data, stamp


def fake_db(history=(), nat=(), calls=None):
    calls = calls if calls is not None else []

    def pppoe_history(ident=None, **kwargs):
        calls.append(("radacct", ident, kwargs))
        return [dict(row) for row in history]

    def nat444_by_ip(ip, **kwargs):
        calls.append(("nat", ip, kwargs))
        return [dict(row) for row in nat if row["framed_ip"] == ip]

    return SimpleNamespace(
        pppoe_history=pppoe_history, nat444_by_ip=nat444_by_ip,
        nat444_by_session=lambda *a, **k: [], nat1n_actual=lambda *a, **k: [],
        fw_forward_list=lambda *a: [], client_id_by_username=lambda u: None,
        client_info=lambda i: None)


def test_statystyki_dashboard_i_pamiec():
    diag, data, stamp = diagnostics(
        [session(1), session(2, band="64/64")],
        actions=[{"ts": NOW, "status": "ok"}, {"ts": NOW, "status": "skipped"}])
    first = diag.stats()
    assert first["dashboard"]["sessions"] == 2
    assert first["dashboard"]["blocked"] == 1
    assert sum(h["ok"] for h in first["dashboard"]["actions_24h"]) == 1
    assert sum(h["skipped"] for h in first["dashboard"]["actions_24h"]) == 1
    titles = [table["title"] for table in first["tables"]]
    assert "Klienci w blokadzie" in titles and "Ostatnie akcje" not in titles
    data["10.0.0.3"] = session(3)
    assert diag.stats()["dashboard"]["sessions"] == 2      # z pamięci
    diag.invalidate_stats()
    assert diag.stats()["dashboard"]["sessions"] == 3


def test_od_najnowszych_nieznany_uptime_na_koncu():
    diag, _, _ = diagnostics([session(1, uptime=500), session(2, uptime=None),
                              session(3, uptime=10)])
    rows = diag.show(sort="uptime", direction="asc", include_raw=False)["rows"]
    assert [r["pppoe_ip"] for r in rows] == ["10.0.0.3", "10.0.0.1", "10.0.0.2"]


def test_stara_sesja_szuka_od_zalogowania():
    calls = []
    diag, _, _ = diagnostics([session(1, uptime=40 * 86400)], db=fake_db(calls=calls))
    diag.client("10.0.0.1", days=7)
    for kind, _, kwargs in calls:
        assert kwargs["since"].timestamp() < NOW - 40 * 86400, kind
    calls.clear()
    diag.client("10.0.0.1", days=60)
    assert all("since" not in kwargs for _, _, kwargs in calls)


def test_brak_limitu_i_offline():
    diag, _, _ = diagnostics(
        [session(1, time_limit=4294967295, time_remain=0)], db=fake_db())
    card = diag.client("10.0.0.1", days=7)
    block = next(b for b in card["kv"] if b["title"] == "Limit czasu sesji")
    assert block["items"] == [["limit", "brak limitu"]]
    off = diag.client("nikt@example.invalid", days=7)
    assert off["alerts"][0]["label"] == "OFFLINE"


def test_nat444_po_loginie_pomija_cudze_wpisy():
    old = datetime.fromtimestamp(NOW - 3 * 86400).strftime("%Y-%m-%d %H:%M:%S")
    stopped = datetime.fromtimestamp(NOW - 2 * 86400).strftime("%Y-%m-%d %H:%M:%S")
    new = datetime.fromtimestamp(NOW - 600).strftime("%Y-%m-%d %H:%M:%S")
    nat = [
        {"framed_ip": "10.0.0.1", "session_id": "S1", "start": new, "stop": None, "active": True},
        {"framed_ip": "10.0.0.1", "session_id": "OBCA", "start": old, "stop": stopped,
         "active": False},
    ]
    diag, _, _ = diagnostics([session(1)], db=fake_db(nat=nat))
    by_login = diag.nat444(login="klient1@example.invalid", days=7)
    assert [row["session_id"] for row in by_login["rows"]] == ["S1"]
    assert diag.nat444("10.0.0.1", days=7)["count"] == 2


def test_timeline_pokazuje_tylko_okno_filtra():
    start = NOW - 40 * 86400
    history = [{"ip": "10.0.0.1", "start_ts": start, "stop_ts": None, "active": True,
                "username": "klient1@example.invalid"}]
    diag, _, _ = diagnostics([session(1, uptime=40 * 86400, pppoe_ip6="2001:db8::/64")],
                             db=fake_db(history=history))
    result = diag.timeline("10.0.0.1", days=7)
    assert abs(result["from_ts"] - (NOW - 7 * 86400)) < 5
    lanes = {lane["id"]: lane["bars"] for lane in result["lanes"]}
    assert lanes["ipv4"][0]["from_ts"] < result["from_ts"]
    assert lanes["ipv6_nd"][0]["label"] == "2001:db8::/64"


def test_zapytania_obejmuja_sesje_sprzed_okna():
    seen = []

    class Conn:
        def query_dict(self, sql, params=None):
            seen.append(sql)
            return []

    database = DB.__new__(DB)
    database.config, database.logger = {}, LOG
    database.conn = lambda name: Conn()
    database.pppoe_history(ident="klient1@example.invalid", days=7)
    database.nat444_by_ip("10.0.0.1", days=7)
    assert "acctstoptime IS NULL OR acctstoptime >= %s" in seen[0]
    assert "NATStopTime IS NULL OR NATStopTime >= %s" in seen[1]


def test_odswiezanie_tylko_lokalny_admin():
    config = {"auth": {"enabled": True, "mode": "local", "session_secret": "test",
                       "local_users": [{"user": "admin", "password": "x", "role": "admin"}]}}
    diag, _, _ = diagnostics([session(1)])
    auth = AuthManager(config, LOG)
    ctx = SimpleNamespace(cfg=config, logger=LOG, diag=diag, auth=auth, cache=diag.ctx.cache,
                          status=lambda: {"version": "t"},
                          diag_refresh=lambda router=None: {"count": 1})
    web = TestClient(create_app(ctx))

    def post(principal):
        web.cookies.set(auth.sessions.cookie, auth.sessions.create(principal))
        return web.post("/diag/refresh").status_code, web.get("/me").json()["can_refresh"]

    assert post(Principal(name="admin", method="local", role="admin")) == (200, True)
    assert post(Principal(name="jan", method="pam", role="admin")) == (403, False)
    assert post(Principal(name="op", method="local", role="operator",
                          scopes=("read", "terminate"))) == (403, False)
