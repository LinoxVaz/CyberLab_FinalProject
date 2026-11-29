"""P6 S3: the rogue's injections, fed through the real ProtectedReceiver, end with exactly the
rejection reasons the S-suite expects (common.s_suite), and never in an acceptance."""
import asyncio
import os
import time

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from clients.rogue import build_injections, pick_sources
from common import tamper
from common.config import RunConfig
from common.envelope import open_signed, seal
from common.pipeline import Accepted, ProtectedReceiver, Rejected
from common.replay import ReplayGuard
from common.s_suite import BASELINE_CASES, MOVED_TOPIC, PROTECTED_CASES, SEQ_OFFSET
from common.telemetry import build_payload, parse_payload
from common.trust import PublisherTrust
from keyproviders.static import StaticKeyProvider
from pki.init_pki import generate

TOPIC = "telemetry/s0"
KID = "gk:telemetry/s0:0:0"
AES = {KID: os.urandom(32)}


@pytest.fixture(scope="module")
def ids(tmp_path_factory):
    root = tmp_path_factory.mktemp("rogue")
    generate(root, 1)

    def key(container):
        return load_pem_private_key((root / container / container / "sign.key").read_bytes(), None)

    trust = PublisherTrust.from_dir(root / "public", root / "ca-private" / "ca.crt")
    return {"publisher": key("publisher"), "rogue": key("rogue"),
            "trust": PublisherTrust({"publisher": trust.get("publisher")})}


def _cfg(approach="gk"):
    return RunConfig(run_id="s-test", approach=approach, experiment="S", topic=TOPIC)


def _original(ids, seq):
    return seal(AES[KID], KID, TOPIC, build_payload("s-test", 1, seq, 256), ids["publisher"],
                "publisher", seq, time.time_ns())


class Rx:
    def __init__(self, ids):
        self.results = []
        self.rx = ProtectedReceiver(StaticKeyProvider(AES), ids["trust"], ReplayGuard(1024),
                                    self.results.append, lambda *a, **k: None, 1000, 2.0)

    def feed(self, items):
        async def go():
            for topic, data in items:
                await self.rx.receive(topic, data)
            await self.rx.drain()
        asyncio.run(go())


def _captured(ids, n):
    return [(TOPIC, _original(ids, s), False) for s in range(n)]


def test_pick_sources_newest_distinct_publisher_messages(ids):
    cap = _captured(ids, 12)
    cap.insert(3, ("keys/telemetry/s0/x", b"retained-key", True))
    cap.append((TOPIC, b"\x00junk", False))
    cap.append((TOPIC, cap[-2][1], False))  # duplicate of seq 11
    picked = pick_sources("gk", cap, TOPIC, 9)
    assert [s for s, _ in picked] == list(range(11, 2, -1))


def test_every_case_injected_once_with_its_own_identity(ids):
    sources = pick_sources("gk", _captured(ids, 12), TOPIC, len(PROTECTED_CASES))
    inj = build_injections(_cfg(), sources, ids["rogue"])
    assert [i.case for i in inj] == list(PROTECTED_CASES)
    keyed = [(i.publisher_id, i.seq) for i in inj if i.seq is not None]
    assert len(set(keyed)) == len(keyed)
    by_case = {i.case: i for i in inj}
    assert by_case["moved_topic"].topic == MOVED_TOPIC
    assert {i.topic for i in inj if i.case != "moved_topic"} == {TOPIC}
    assert by_case["resigned_rogue"].publisher_id == "rogue"
    assert by_case["seq_modified"].seq >= SEQ_OFFSET
    assert open_signed(by_case["seq_modified"].data).seq == by_case["seq_modified"].seq


def test_pool_rejects_every_injection_with_expected_reason(ids):
    originals = _captured(ids, 12)
    inj = build_injections(_cfg(), pick_sources("gk", originals, TOPIC, 9), ids["rogue"])
    rx = Rx(ids)
    rx.feed([(t, d) for t, d, _ in originals])
    assert all(isinstance(r, Accepted) for r in rx.results) and len(rx.results) == 12
    rx.results.clear()
    rx.feed([(i.topic, i.data) for i in inj])
    got = [(r.reason, r.publisher_id, r.seq) for r in rx.results]
    want = [(PROTECTED_CASES[i.case]["pool"], i.publisher_id, i.seq) for i in inj]
    assert got == want
    assert all(isinstance(r, Rejected) for r in rx.results)


def test_fresh_receiver_sees_moved_copy_fail_on_topic_aad(ids):
    originals = _captured(ids, 12)
    inj = build_injections(_cfg(), pick_sources("gk", originals, TOPIC, 9), ids["rogue"])
    moved = [i for i in inj if i.case == "moved_topic"]
    rx = Rx(ids)  # never saw the original: replay window empty
    rx.feed([(i.topic, i.data) for i in moved])
    assert [r.reason for r in rx.results] == [PROTECTED_CASES["moved_topic"]["topicbind"]]


def test_mutations_change_only_what_they_claim(ids):
    m = _original(ids, 7)
    assert tamper.headers(tamper.flip_ciphertext(m)) == tamper.headers(m)
    assert tamper.kid_of(tamper.flip_signature(m)) == KID
    assert tamper.headers(tamper.set_seq(m, 99))["seq"] == 99
    assert tamper.kid_of(tamper.set_kid(m, "gk:telemetry/s0:5:0")) == "gk:telemetry/s0:5:0"
    r = tamper.resign(m, ids["rogue"], "rogue")
    assert open_signed(r).publisher_id == "rogue" and open_signed(r).seq == 7


def test_baseline_injections(ids):
    cap = [(TOPIC, build_payload("s-test", 1, s, 256), False) for s in range(5)]
    sources = pick_sources("tls_only", cap, TOPIC, len(BASELINE_CASES))
    inj = build_injections(_cfg("tls_only"), sources, ids["rogue"])
    assert [i.case for i in inj] == list(BASELINE_CASES)
    forged = [i for i in inj if i.case == "forged_plaintext"][0]
    assert parse_payload(forged.data)["seq"] == forged.seq == SEQ_OFFSET


def test_too_few_captured_messages_is_an_error(ids):
    with pytest.raises(ValueError, match="captured"):
        build_injections(_cfg(), pick_sources("gk", _captured(ids, 3), TOPIC, 9), ids["rogue"])
