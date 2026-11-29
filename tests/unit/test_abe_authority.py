import asyncio
import base64
import json

import pytest
from fastapi.testclient import TestClient

from common import abe
from common.eventlog import EventLog
from services.abe_authority.app import create_app, userkey_events, version_events
from services.abe_authority.core import Authority

SUBS = ["m0", "m1", "m2"]


async def members_source(mv):
    return [{"subject": "publisher", "role": "publisher", "wrap_pub": ""}] + [
        {"subject": s, "role": "subscriber", "wrap_pub": ""} for s in SUBS]


class Recorder:
    def __init__(self):
        self.events = []

    def __call__(self, event, **fields):
        self.events.append((event, fields))

    def ops(self, op):
        return [f for e, f in self.events if e == "crypto_op" and f["op"] == op]


def _authority():
    rec = Recorder()
    a = Authority(members_source, rec)
    a.setup()
    asyncio.run(a.issue_all("initial"))
    return a, rec


def test_initial_issue_one_key_per_subscriber():
    a, rec = _authority()
    assert len(rec.ops("abe_keygen")) == 3 and len(rec.ops("abe_setup")) == 1
    pk = abe.loads(a.pk_bytes)
    dek, ct = abe.encapsulate(pk, 0)
    uk = abe.loads(a.user_key("m1"))
    assert abe.decapsulate(pk, uk, ct, 0) == dek
    assert a.user_key("publisher") is None and a.user_key("rogue") is None


def test_revocation_bump_idempotent_and_reissues_remaining():
    a, rec = _authority()

    async def go():
        return [await a.revoke("m2", "n1"), await a.revoke("m2", "n1")]

    assert asyncio.run(go()) == [True, False]
    assert a.member_version == 1
    assert len(rec.ops("abe_keygen")) == 3 + 2
    assert a.user_key("m2") is None and a.user_key("m0") is not None
    (issued,) = [f for e, f in rec.events if e == "userkeys_issued" and f["reason"] == "revocation"]
    assert issued["n"] == 2 and issued["member_version"] == 1


class FakeAuthz:
    roles = {"publisher": "publisher", "m0": "subscriber", "m1": "subscriber", "m2": "subscriber"}

    async def __call__(self, subject, epoch):
        role = self.roles.get(subject)
        return {"authorized": role is not None, "role": role, "wrap_pub": "x" if role else None}


def test_routes_require_authorization(tmp_path):
    a, _ = _authority()
    log = EventLog(tmp_path / "abe.jsonl", "r1", "abe-authority", "abe-authority")
    app = create_app(a, log, FakeAuthz(), cn_getter=lambda r: r.headers.get("x-test-cn"))
    with TestClient(app) as c:
        h = lambda cn: {"x-test-cn": cn}
        assert c.get("/params", headers=h("rogue")).status_code == 403
        r = c.get("/params", headers=h("m0"))
        assert r.status_code == 200 and base64.b64decode(r.json()["pk"]) == a.pk_bytes
        assert c.get("/userkey/stream", headers=h("rogue")).status_code == 403
        assert c.get("/userkey/stream", headers=h("publisher")).status_code == 403
        assert c.get("/version/stream", headers=h("m0")).status_code == 403
        assert c.post("/notify/revoked", json={"subject": "m2", "notification_id": "n"},
                      headers=h("rogue")).status_code == 403


def test_userkey_stream_first_event_is_current_key():
    a, _ = _authority()

    async def go():
        gen = userkey_events(a, "m0", lambda e, **f: None)
        first = json.loads((await gen.__anext__())["data"])
        nxt = asyncio.ensure_future(gen.__anext__())
        await asyncio.sleep(0.01)
        await a.revoke("m2", "n1")
        second = json.loads((await asyncio.wait_for(nxt, 5))["data"])
        await gen.aclose()
        vgen = version_events(a, "publisher", lambda e, **f: None)
        v = json.loads((await vgen.__anext__())["data"])
        await vgen.aclose()
        return first, second, v

    first, second, v = asyncio.run(go())
    assert first["member_version"] == 0 and second["member_version"] == 1
    assert abe.loads(base64.b64decode(second["key"]))["attr_list"] == ["TELEMETRY", "MV1"]
    assert v == {"member_version": 1}


def test_revoke_retries_until_registry_answers():
    calls = {"n": 0}

    async def flaky(mv):
        calls["n"] += 1
        if mv >= 1 and calls["n"] < 4:
            raise ConnectionError("registry down")
        return await members_source(mv)

    rec = Recorder()
    a = Authority(flaky, rec, retry_s=0.01)
    a.setup()
    asyncio.run(a.issue_all("initial"))
    assert asyncio.run(a.revoke("m2", "n1")) is True
    assert a.member_version == 1 and a.user_key("m0") is not None
    assert [e for e, _ in rec.events if e == "issue_failed"]


def test_revoked_subject_gets_keyless_version_event():
    a, _ = _authority()

    async def go():
        gen = userkey_events(a, "m2", lambda e, **f: None)
        first = json.loads((await gen.__anext__())["data"])
        nxt = asyncio.ensure_future(gen.__anext__())
        await asyncio.sleep(0.01)
        await a.revoke("m2", "n1")
        second = json.loads((await asyncio.wait_for(nxt, 5))["data"])
        await gen.aclose()
        return first, second

    first, second = asyncio.run(go())
    assert first["member_version"] == 0 and first["key"]
    assert second == {"member_version": 1, "key": None}


def test_member_reconnecting_during_reissue_gets_its_new_key():
    gate = asyncio.Event()

    async def slow(mv):
        if mv >= 1:
            await gate.wait()
        return await members_source(mv)

    a = Authority(slow, Recorder())
    a.setup()
    asyncio.run(a.issue_all("initial"))

    async def go():
        revoke = asyncio.ensure_future(a.revoke("m2", "n1"))
        await asyncio.sleep(0.01)          # member_version bumped, keys not issued yet
        gen = userkey_events(a, "m0", lambda e, **f: None)   # m0 (re)connects in the window
        first = json.loads((await gen.__anext__())["data"])
        nxt = asyncio.ensure_future(gen.__anext__())
        await asyncio.sleep(0.01)
        assert not nxt.done()              # no key-less event during the window
        gate.set()
        await revoke
        second = json.loads((await asyncio.wait_for(nxt, 5))["data"])
        await gen.aclose()
        vgen = version_events(a, "publisher", lambda e, **f: None)
        v = json.loads((await vgen.__anext__())["data"])
        await vgen.aclose()
        return first, second, v

    first, second, v = asyncio.run(go())
    assert first["member_version"] == 0 and first["key"]
    assert second["member_version"] == 1 and second["key"]
    assert v == {"member_version": 1}


# ---------------------------------------------------------------------------
# P6: S2 guest keys (decryption fails for a missing attribute)
# ---------------------------------------------------------------------------
class GuestAuthz(FakeAuthz):
    async def __call__(self, subject, epoch):
        if subject == "guest1":
            return {"authorized": False, "role": "guest", "wrap_pub": None}
        return await super().__call__(subject, epoch)


def test_guest_key_lacks_telemetry_and_fails_policy():
    a, rec = _authority()
    asyncio.run(a.issue_guest("guest1"))
    asyncio.run(a.issue_guest("guest1"))  # idempotent
    guest_ops = [f for f in rec.ops("abe_keygen") if f.get("guest")]
    assert len(guest_ops) == 1 and guest_ops[0]["subject"] == "guest1"
    uk = abe.loads(a.user_key("guest1"))
    assert "TELEMETRY" not in uk["attr_list"] and "MV0" in uk["attr_list"]
    pk = abe.loads(a.pk_bytes)
    _, ct = abe.encapsulate(pk, 0)
    with pytest.raises(abe.AbeDenied):
        abe.decapsulate(pk, uk, abe.ct_from_bytes(abe.ct_to_bytes(ct), 0), 0)


def test_guest_never_reissued_on_revocation():
    a, rec = _authority()
    asyncio.run(a.issue_guest("guest1"))
    asyncio.run(a.revoke("m2", "n1"))
    (issued,) = [f for e, f in rec.events if e == "userkeys_issued" and f["reason"] == "revocation"]
    assert issued["n"] == 2 and a.user_key("guest1") is None


def test_guest_routes(tmp_path):
    a, _ = _authority()
    log = EventLog(tmp_path / "abe.jsonl", "r1", "abe-authority", "abe-authority")
    app = create_app(a, log, GuestAuthz(), cn_getter=lambda r: r.headers.get("x-test-cn"))
    with TestClient(app) as c:
        h = {"x-test-cn": "guest1"}
        assert c.get("/params", headers=h).status_code == 200
        assert c.get("/version/stream", headers=h).status_code == 403
        assert c.get("/params", headers={"x-test-cn": "rogue"}).status_code == 403

    async def first_event():
        await a.issue_guest("guest1")
        gen = userkey_events(a, "guest1", lambda e, **f: None)
        ev = json.loads((await gen.__anext__())["data"])
        await gen.aclose()
        return ev

    ev = asyncio.run(first_event())
    assert ev["member_version"] == 0
    assert "TELEMETRY" not in abe.loads(base64.b64decode(ev["key"]))["attr_list"]
