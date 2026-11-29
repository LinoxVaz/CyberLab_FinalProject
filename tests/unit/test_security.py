"""P6: the host-side S-suite evaluator (controller/security.py) on synthetic run outputs."""
import base64
import csv
import json

import pytest

from common.s_suite import MOVED_TOPIC, PROTECTED_CASES, SEQ_OFFSET
from controller.security import evaluate, write_csv

N = 2
CASE_IDS = {  # case -> (publisher_id, seq) as the rogue logs it
    "replay": ("publisher", 50), "ct_bitflip": ("publisher", 49), "sig_bitflip": ("publisher", 48),
    "seq_modified": ("publisher", 47 + SEQ_OFFSET), "kid_modified": ("publisher", 46),
    "resigned_rogue": ("rogue", 45), "forged_as_publisher": ("publisher", 44),
    "truncated": (None, None), "moved_topic": ("publisher", 42),
}


def _write(path, events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")


def _ev(event, **f):
    return {"ts_ns": 1, "event": event, **f}


def _pool_log(overrides=None):
    events = [_ev("received")] + [_ev("accepted", publisher_id="publisher", seq=s, msg_id=str(s))
                                  for s in range(60)]
    for case, (pid, seq) in CASE_IDS.items():
        reason = (overrides or {}).get(case, PROTECTED_CASES[case]["pool"])
        if reason == "accepted":
            events.append(_ev("accepted", publisher_id=pid, seq=seq, msg_id="x"))
        else:
            events.append(_ev("rejected", reason=reason, publisher_id=pid, seq=seq))
    return events


@pytest.fixture
def run(tmp_path):
    run_dir, results = tmp_path / "runs" / "r", tmp_path / "results" / "r"
    (run_dir / "capture").mkdir(parents=True)
    (run_dir / "mosquitto-data").mkdir()
    results.mkdir(parents=True)

    def build(approach="gk", payload=b"\xa2ciphertext", pool_overrides=None, db=b"db\x00ct"):
        cap = [{"ts_ns": 1, "topic": "telemetry/s0", "retain": False,
                "payload_b64": base64.b64encode(payload).decode()}]
        _write(run_dir / "capture" / "rogue-capture.jsonl", cap)
        (run_dir / "mosquitto-data" / "mosquitto.db").write_bytes(db)
        for i in range(N):
            _write(results / f"sub-authorized-sub-authorized-{i}.jsonl", _pool_log(pool_overrides))
        _write(results / "sub-topicbind-sub-topicbind.jsonl",
               [_ev("rejected", reason="decrypt_failed", publisher_id="publisher", seq=42)])
        _write(results / "rogue.jsonl", [_ev("injected", case=c, topic=MOVED_TOPIC if c == "moved_topic"
                                             else "telemetry/s0", publisher_id=p, seq=s)
                                         for c, (p, s) in CASE_IDS.items()])
        unauth = [_ev("received"), _ev("received"),
                  _ev("rejected", reason="key_unavailable", publisher_id="publisher", seq=1)]
        _write(results / "sub-unauthorized-sub-unauthorized.jsonl", unauth)
        return evaluate("r", approach, run_dir, results)

    return build, results


def _by(rows, test, case):
    return [r for r in rows if r["test"] == test and r["case"] == case]


def test_clean_gk_run_all_pass(run):
    build, results = run
    rows = build()
    assert {r["result"] for r in rows} == {"PASS"}, [r for r in rows if r["result"] != "PASS"]
    assert {r["case"] for r in rows if r["test"] == "S3"} >= set(PROTECTED_CASES)
    assert len(_by(rows, "S3", "moved_topic")) == 2  # pool and topicbind
    write_csv(rows, results / "security.csv")
    assert len(list(csv.DictReader((results / "security.csv").open()))) == len(rows)


def test_injected_copy_accepted_fails(run):
    build, _ = run
    rows = build(pool_overrides={"forged_as_publisher": "accepted"})
    assert _by(rows, "S3", "forged_as_publisher")[0]["result"] == "FAIL"


def test_wrong_reason_fails(run):
    build, _ = run
    rows = build(pool_overrides={"ct_bitflip": "decrypt_failed"})
    assert _by(rows, "S3", "ct_bitflip")[0]["result"] == "FAIL"


def test_canary_in_broker_db_fails_protected(run):
    build, _ = run
    rows = build(db=b"..CANARY-r-3..")
    assert _by(rows, "S1", "broker_db")[0]["result"] == "FAIL"
    assert _by(rows, "S1", "rogue_capture")[0]["result"] == "PASS"


def test_tls_only_positive_control(run):
    build, _ = run
    rows = build(approach="tls_only", payload=b'{"canary":"CANARY-r-1"}', db=b"x CANARY-r-1 y")
    assert _by(rows, "S1", "rogue_capture")[0]["result"] == "PASS"
    assert _by(rows, "S1", "broker_db")[0]["result"] == "PASS"
    assert {r["result"] for r in rows if r["test"] == "S2"} == {"INFO"}


def test_tls_only_without_canary_in_db_fails(run):
    build, _ = run
    rows = build(approach="tls_only", payload=b'{"canary":"CANARY-r-1"}', db=b"empty")
    assert _by(rows, "S1", "broker_db")[0]["result"] == "FAIL"


def test_canary_in_results_fails(run):
    build, results = run
    (results / "leak.jsonl").write_bytes(b"CANARY-r-1")
    rows = build()
    assert _by(rows, "S1", "logs_free_of_canary")[0]["result"] == "FAIL"


def test_gk_unauthorized_holding_a_key_fails(run):
    build, results = run
    build()
    path = results / "sub-unauthorized-sub-unauthorized.jsonl"
    path.write_text(path.read_text() + json.dumps(_ev("key_update", kid="k")) + "\n")
    rows = evaluate("r", "gk", results.parents[1] / "runs" / "r", results)
    assert _by(rows, "S2", "no_wrapped_key")[0]["result"] == "FAIL"


def test_unauthorized_accepting_fails(run):
    build, results = run
    build()
    path = results / "sub-unauthorized-sub-unauthorized.jsonl"
    path.write_text(path.read_text() + json.dumps(_ev("accepted", seq=1)) + "\n")
    rows = evaluate("r", "gk", results.parents[1] / "runs" / "r", results)
    assert _by(rows, "S2", "no_decryption")[0]["result"] == "FAIL"
