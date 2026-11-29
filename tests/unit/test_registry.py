import pytest
from fastapi.testclient import TestClient

from common.config import RunConfig
from common.eventlog import EventLog
from pki.init_pki import generate
from services.registry.app import AuthzTable, Entry, create_app


@pytest.fixture(scope="module")
def public(tmp_path_factory):
    root = tmp_path_factory.mktemp("reg")
    generate(root, 3)
    return root / "public"


def _cfg(experiment="E0"):
    return RunConfig(run_id="r1", approach="gk", experiment=experiment, n_subscribers=3)


def test_table_e0_members(public):
    t = AuthzTable.from_config(_cfg(), public)
    assert sorted(e.subject for e in t.members(0)) == [
        "publisher", "sub-authorized-0", "sub-authorized-1", "sub-authorized-2"]
    assert {e.role for e in t.members(0)} == {"publisher", "subscriber"}
    assert all("PUBLIC KEY" in e.wrap_pub_pem for e in t.members(0))


def test_table_e1_includes_revoked(public):
    assert "sub-revoked" in {e.subject for e in AuthzTable.from_config(_cfg("E1"), public).members(0)}


def test_never_authorized(public):
    t = AuthzTable.from_config(_cfg("E1"), public)
    for s in ("rogue", "sub-unauthorized", "archive", "late-joiner", "gk-server", "mosquitto"):
        assert not t.is_authorized(s, 0)
        assert s not in {e.subject for e in t.members(0)}


def test_validity_range():
    t = AuthzTable([Entry("x", "subscriber", "pem", 0, 2)])
    assert t.is_authorized("x", 2) and not t.is_authorized("x", 3)
    assert [e.subject for e in t.members(3)] == []


def test_members_endpoint_restricted(public, tmp_path):
    log = EventLog(tmp_path / "registry.jsonl", "r1", "registry", "registry")
    app = create_app(AuthzTable.from_config(_cfg(), public), log,
                     cn_getter=lambda request: request.headers.get("x-test-cn"))
    with TestClient(app) as client:
        ok = client.get("/members", params={"epoch": 0}, headers={"x-test-cn": "gk-server"})
        assert ok.status_code == 200
        assert {m["subject"] for m in ok.json()} >= {"publisher", "sub-authorized-0"}
        assert all("PUBLIC KEY" in m["wrap_pub"] for m in ok.json())
        assert client.get("/members", params={"epoch": 0}, headers={"x-test-cn": "publisher"}).status_code == 403
        auth = client.get("/authorized", params={"subject": "rogue", "epoch": 0}, headers={"x-test-cn": "kas"})
        assert auth.json() == {"authorized": False, "role": None, "wrap_pub": None}


def test_authorized_returns_role_and_wrap_pub(public, tmp_path):
    log = EventLog(tmp_path / "registry.jsonl", "r1", "registry", "registry")
    app = create_app(AuthzTable.from_config(_cfg(), public), log,
                     cn_getter=lambda request: request.headers.get("x-test-cn"))
    with TestClient(app) as client:
        r = client.get("/authorized", params={"subject": "sub-authorized-0", "epoch": 0},
                       headers={"x-test-cn": "kas"}).json()
        assert r["authorized"] is True and r["role"] == "subscriber" and "PUBLIC KEY" in r["wrap_pub"]
        p = client.get("/authorized", params={"subject": "publisher", "epoch": 0},
                       headers={"x-test-cn": "kas"}).json()
        assert p["role"] == "publisher"


# ---------------------------------------------------------------------------
# P5: revocation, scenario scheduler, notifier
# ---------------------------------------------------------------------------
import asyncio
import time

import httpx

from services.registry.app import Notifier, run_scenario


def _e1_table(public):
    return AuthzTable.from_config(_cfg("E1"), public)


class Rec:
    def __init__(self):
        self.events = []

    def __call__(self, event, **fields):
        self.events.append((event, fields))

    def named(self, name):
        return [f for e, f in self.events if e == name]


def test_revoked_subject_not_authorized_nor_member(public):
    t = _e1_table(public)
    assert t.revoke("sub-revoked") is True and t.revoke("sub-revoked") is False
    for epoch in (0, 1, 50):
        assert not t.is_authorized("sub-revoked", epoch)
        assert "sub-revoked" not in {e.subject for e in t.members(epoch)}
    assert t.is_authorized("sub-authorized-0", 3)


class RecordingNotifier:
    def __init__(self, table):
        self.table, self.calls = table, []

    async def notify(self, subject, notification_id):
        self.calls.append((subject, notification_id, self.table.is_authorized(subject, 0)))


def _cfg_t0(**kw):
    return _cfg("E1").replace(t0_ns=time.time_ns(), duration_s=5, warmup_s=1, drain_s=1, **kw)


def test_table_updated_before_notify(public):
    t = _e1_table(public)
    n = RecordingNotifier(t)
    asyncio.run(run_scenario(t, [{"t": 0, "event": "revoke", "subject": "sub-revoked"}], _cfg_t0(), n, Rec()))
    assert n.calls == [("sub-revoked", "0:sub-revoked", False)]


class FlakyClient:
    def __init__(self, failures):
        self.failures, self.posts = failures, []

    async def post_json(self, path, body):
        self.posts.append((path, body))
        if len(self.posts) <= self.failures:
            raise httpx.ConnectError("key service down")
        return None


def test_notifier_retries_with_same_id():
    rec, client = Rec(), FlakyClient(failures=2)
    n = Notifier("https://kas:8443", client, rec, retry_s=0.01)
    asyncio.run(n.notify("sub-revoked", "0:sub-revoked"))
    assert client.posts == [("/notify/revoked", {"subject": "sub-revoked", "notification_id": "0:sub-revoked"})] * 3
    assert len(rec.named("notify_failed")) == 2


def test_notifier_noop_without_key_service():
    rec = Rec()
    asyncio.run(Notifier(None, None, rec).notify("x", "0:x"))
    assert rec.events == []


def test_scheduler_applies_at_t0_and_skips_after_end(public):
    t, rec = _e1_table(public), Rec()
    n = RecordingNotifier(t)
    events = [{"t": 999, "event": "revoke", "subject": "sub-authorized-0"},
              {"t": 0, "event": "revoke", "subject": "sub-revoked"}]
    t_start = time.monotonic()
    asyncio.run(run_scenario(t, events, _cfg_t0(), n, rec))
    assert time.monotonic() - t_start < 1.0
    assert [f["subject"] for f in rec.named("revoked")] == ["sub-revoked"]
    assert [f["t"] for f in rec.named("scenario_event_skipped")] == [999]
    assert t.is_authorized("sub-authorized-0", 0)


def test_unknown_event_ignored(public):
    t, rec = _e1_table(public), Rec()
    asyncio.run(run_scenario(t, [{"t": 0, "event": "join", "subject": "x"}], _cfg_t0(),
                             RecordingNotifier(t), rec))
    assert [f["name"] for f in rec.named("scenario_event_ignored")] == ["join"]


class WarmClient:
    def __init__(self, failures):
        self.failures, self.gets = failures, 0

    async def get_json(self, path):
        self.gets += 1
        if self.gets <= self.failures:
            raise httpx.ConnectError("not up yet")
        req = httpx.Request("GET", "https://kas:8443" + path)
        raise httpx.HTTPStatusError("404", request=req, response=httpx.Response(404, request=req))


def test_notifier_warms_connection_before_events():
    rec, client = Rec(), WarmClient(failures=2)
    asyncio.run(Notifier("https://kas:8443", client, rec, retry_s=0.01).warm())
    assert client.gets == 3
    assert rec.named("notifier_warm")


def test_revoke_without_subject_rejected_at_load(tmp_path):
    import yaml

    from common.config import load_scenario
    path = tmp_path / "s.yaml"
    path.write_text(yaml.safe_dump([{"t": 1, "event": "revoke"}]), encoding="utf-8")
    with pytest.raises(ValueError, match="subject"):
        load_scenario(path)


def test_unknown_subject_not_notified(public):
    t, rec = _e1_table(public), Rec()
    n = RecordingNotifier(t)
    asyncio.run(run_scenario(t, [{"t": 0, "event": "revoke", "subject": "nobody"}], _cfg_t0(), n, rec))
    assert n.calls == [] and rec.named("scenario_event_invalid")


# ---------------------------------------------------------------------------
# P6: S-suite subjects
# ---------------------------------------------------------------------------
def test_table_s_authorizes_topicbind_and_knows_guest(public):
    t = AuthzTable.from_config(_cfg("S"), public)
    assert t.is_authorized("sub-topicbind", 0)
    assert "sub-topicbind" in {e.subject for e in t.members(0)}
    for epoch in (0, 5):
        assert not t.is_authorized("sub-unauthorized", epoch)
        assert "sub-unauthorized" not in {e.subject for e in t.members(epoch)}
    assert t.entry("sub-unauthorized").role == "guest"


def test_s_subjects_only_in_s(public):
    t = AuthzTable.from_config(_cfg("E0"), public)
    assert t.entry("sub-topicbind") is None and t.entry("sub-unauthorized") is None


def test_authorized_reports_guest_role_without_wrap_pub(public, tmp_path):
    log = EventLog(tmp_path / "registry.jsonl", "r1", "registry", "registry")
    app = create_app(AuthzTable.from_config(_cfg("S"), public), log,
                     cn_getter=lambda request: request.headers.get("x-test-cn"))
    with TestClient(app) as client:
        r = client.get("/authorized", params={"subject": "sub-unauthorized", "epoch": 0},
                       headers={"x-test-cn": "abe-authority"}).json()
        assert r == {"authorized": False, "role": "guest", "wrap_pub": None}
        members = client.get("/members", params={"epoch": 0}, headers={"x-test-cn": "gk-server"})
        assert "sub-unauthorized" not in {m["subject"] for m in members.json()}
