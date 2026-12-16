"""Pierwszy odczyt SSH -> gNMI oraz akcje wykonywane raz na odczyt."""
import time

from application.actions import ActionExecutor
from application.compare import Action
from application.gnmi_dialin import TelemetryStore
from application.router import AccessUsers, RouterPool

IP = "10.0.0.1"
USER = {"User name": "a@example.net", "User IP address": IP, "User access type": "PPPoE",
        "User access index": 1}


class State:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, ttl=None):
        self.data[key] = value

    get_json = get
    set_json = set


class Radius:
    calls = 0

    def coa(self, *a, **kw):
        self.calls += 1
        return {"status": "ok"}

    disconnect = coa


def pool(store):
    p = RouterPool({"router": {"AGR1": {"host": "x", "username": "u", "password": "p",
                                        "access_source": "auto",
                                        "access_telemetry_max_age": 1000}}},
                   telemetry_store=store)
    router = p.get("AGR1")
    router.reads = 0

    def ssh(username=None):
        router.reads += 1
        users = AccessUsers()
        users["a@example.net"] = dict(USER)
        return users

    router._ssh_access_users = ssh
    return p, router


def test_ssh_once_then_wait_for_gnmi():
    store = TelemetryStore()
    store.manage("AGR1")
    p, router = pool(store)
    assert not store.ssh_done("AGR1").is_set()
    p.collect(force=True)
    assert store.ssh_done("AGR1").is_set()
    clients, _ = p.collect(force=True)
    assert router.reads == 1 and IP in clients
    router._ssh_snapshot = (0, time.time() - 1001, router._ssh_snapshot[2])
    p.collect(force=True)
    assert router.reads == 2


def test_action_once_until_new_data():
    store = TelemetryStore()
    store.manage("AGR1")
    p, router = pool(store)
    radius = Radius()
    executor = ActionExecutor({}, radius=radius, state=State(), routers=p)
    executor.cooldown = 0
    p.tracker = executor.drop_disconnected
    p.collect(force=True)

    coa = Action("coa", "a@example.net", IP, "AGR1", "band", down=10, up=5)
    assert executor.execute_all([coa])[0]["status"] == "ok"
    assert executor.execute_all([coa])[0]["pending"]
    assert radius.calls == 1

    dm = Action("disconnect", "a@example.net", IP, "AGR1", "ip6")
    assert executor.execute_all([dm])[0]["status"] == "ok"
    assert p.collect(force=True)[0] == {}           # stare dane: sesja ukryta
    store.ingest_params("AGR1", [dict(USER)], source="gnmi-columns",
                        read_started=time.time() + 1)
    assert IP in p.collect(force=True)[0]           # nowy odczyt: wraca


def test_snapshot_removes_gone_sessions():
    store = TelemetryStore()
    many = [dict(USER, **{"User name": "u%d" % i, "User access index": i})
            for i in range(20)]
    store.ingest_params("AGR1", many, source="gnmi-columns")
    store.ingest_params("AGR1", many[:19], source="gnmi-columns")
    assert len(store.users("AGR1")) == 19
    store.ingest_params("AGR1", many[:5], source="gnmi-columns")   # niepelna
    assert len(store.users("AGR1")) == 19
