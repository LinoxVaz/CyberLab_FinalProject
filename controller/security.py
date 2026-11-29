"""S-suite evaluator (spec §9): runs on the host after an S run and writes
``results/<run_id>/security.csv`` (one row per check, ``result`` = PASS / FAIL / INFO).

Standard library only (plus common.s_suite), like the rest of the controller.

- **S1** broker cannot read payloads: canary prefix in (a) the rogue's capture of everything it
  saw on the broker and (b) ``mosquitto.db``; 0 for gk/abe/kas, present for tls_only (positive
  control). A third check guards against S1 passing for the wrong reason: no result file may
  contain the canary (spec §14).
- **S2** unauthorized subscriber cannot decrypt: 0 accepted, plus each approach's own form of
  refusal (gk: no wrapped key; kas: requests denied; abe: decapsulation fails the policy).
- **S3** altered messages fail verification: every injected message is rejected, with the
  expected reason, by every receiver, and no injected copy is ever accepted.
tls_only rows for S2/S3 are INFO: the baseline has no protection, and the rows show it.
"""
from __future__ import annotations

import base64
import csv
import json
from collections import Counter
from pathlib import Path

from common.s_suite import (
    CANARY_PREFIX,
    CAPTURE_FILE,
    REUSES_ORIGINAL,
    TOPICBIND,
    UNAUTHORIZED,
    cases_for,
)

COLUMNS = ("run_id", "approach", "test", "case", "receiver", "expected", "observed", "result")
POOL_GLOB = "sub-authorized-*.jsonl"


def _jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def _verdict(ok: bool, info: bool = False) -> str:
    return "INFO" if info else ("PASS" if ok else "FAIL")


class _Rows:
    def __init__(self, run_id: str, approach: str) -> None:
        self.run_id, self.approach, self.rows = run_id, approach, []

    def add(self, test, case, receiver, expected, observed, result) -> None:
        self.rows.append({"run_id": self.run_id, "approach": self.approach, "test": test,
                          "case": case, "receiver": receiver, "expected": expected,
                          "observed": observed, "result": result})


# ---------------------------------------------------------------------------
# S1
# ---------------------------------------------------------------------------
def scan_capture(path: Path) -> tuple[int, int, int]:
    """(records, telemetry records, records containing the canary prefix)."""
    records = telemetry = hits = 0
    for rec in _jsonl(path):
        records += 1
        payload = base64.b64decode(rec.get("payload_b64", ""))
        if str(rec.get("topic", "")).startswith("telemetry/"):
            telemetry += 1
        if CANARY_PREFIX in payload:
            hits += 1
    return records, telemetry, hits


def _s1(rows: _Rows, run_dir: Path, results_dir: Path) -> None:
    protected = rows.approach != "tls_only"
    expected = "0 canary matches" if protected else "canary present (positive control)"

    records, telemetry, hits = scan_capture(run_dir / "capture" / CAPTURE_FILE)
    ok = telemetry > 0 and ((hits == 0) if protected else (hits > 0))
    rows.add("S1", "rogue_capture", "rogue", expected,
             f"{hits} matches in {records} records ({telemetry} telemetry)", _verdict(ok))

    db = run_dir / "mosquitto-data" / "mosquitto.db"
    data = db.read_bytes() if db.is_file() else b""
    db_hits = data.count(CANARY_PREFIX)
    ok = bool(data) and ((db_hits == 0) if protected else (db_hits > 0))
    rows.add("S1", "broker_db", "mosquitto", expected,
             f"{db_hits} matches in mosquitto.db ({len(data)} bytes)" if data else "mosquitto.db missing",
             _verdict(ok))

    leaked = sorted(p.name for p in results_dir.iterdir()
                    if p.is_file() and p.name != "security.csv" and CANARY_PREFIX in p.read_bytes())
    rows.add("S1", "logs_free_of_canary", "results/", "no result file contains the canary",
             f"files with canary: {leaked or 'none'}", _verdict(not leaked))


# ---------------------------------------------------------------------------
# S2
# ---------------------------------------------------------------------------
def _s2(rows: _Rows, results_dir: Path) -> None:
    log = _jsonl(results_dir / f"{UNAUTHORIZED}-{UNAUTHORIZED}.jsonl")
    received = sum(e["event"] == "received" for e in log)
    accepted = sum(e["event"] == "accepted" for e in log)
    genuine = Counter(e.get("reason") for e in log
                      if e["event"] == "rejected" and e.get("publisher_id") == "publisher")
    observed = f"received={received} accepted={accepted} rejected={dict(genuine)}"
    if rows.approach == "tls_only":
        rows.add("S2", "no_decryption", UNAUTHORIZED, "baseline: reads plaintext", observed,
                 _verdict(True, info=True))
        return
    rows.add("S2", "no_decryption", UNAUTHORIZED, "0 accepted (of >0 received)", observed,
             _verdict(received > 0 and accepted == 0))

    if rows.approach == "gk":
        updates = sum(e["event"] == "key_update" for e in log)
        unwraps = sum(e["event"] == "crypto_op" and e.get("op") == "unwrap" for e in log)
        rows.add("S2", "no_wrapped_key", UNAUTHORIZED, "no wrapped key received",
                 f"key_update={updates} unwrap={unwraps} key_unavailable={genuine['key_unavailable']}",
                 _verdict(updates == 0 and unwraps == 0 and genuine["key_unavailable"] > 0))
    elif rows.approach == "kas":
        requests = [e for e in _jsonl(results_dir / "kas.jsonl")
                    if e["event"] == "kas_request" and e.get("subject") == UNAUTHORIZED]
        decisions = Counter(e.get("decision") for e in requests)
        denied_client = sum(e["event"] == "key_denied" for e in log)
        rows.add("S2", "key_requests_denied", UNAUTHORIZED, "every key request denied (403)",
                 f"kas decisions={dict(decisions)} client key_denied={denied_client}",
                 _verdict(bool(requests) and set(decisions) == {"denied"} and denied_client > 0))
    elif rows.approach == "abe":
        decaps = Counter(e.get("outcome") for e in log
                         if e["event"] == "crypto_op" and e.get("op") == "abe_decap")
        guest_keys = sum(e["event"] == "key_update" for e in log)
        rows.add("S2", "policy_not_satisfied", UNAUTHORIZED,
                 "holds a GUEST key; every decapsulation denied (missing TELEMETRY)",
                 f"user keys={guest_keys} abe_decap={dict(decaps)}",
                 _verdict(guest_keys > 0 and decaps.get("denied", 0) > 0
                          and set(decaps) == {"denied"}))


# ---------------------------------------------------------------------------
# S3
# ---------------------------------------------------------------------------
def judge_injection(log: list[dict], case: str, publisher_id, seq, expected: str,
                    saw_original: bool) -> tuple[bool, str]:
    """Did this receiver handle this one injected message as expected?"""
    if seq is None:  # unparseable injection (truncated): rejected without identity
        n = sum(e["event"] == "rejected" and e.get("seq") is None
                and e.get("reason") == expected for e in log)
        return n == 1, f"{expected} x{n}"
    mine = [e for e in log if e.get("publisher_id") == publisher_id and e.get("seq") == seq]
    reasons = Counter(e.get("reason") for e in mine if e["event"] == "rejected")
    accepted = sum(e["event"] == "accepted" for e in mine)
    legit = 1 if saw_original and case in REUSES_ORIGINAL else 0
    observed = f"rejected={dict(reasons)} accepted={accepted}"
    if expected == "accepted":  # tls_only baseline
        return accepted > legit, observed
    return reasons == Counter({expected: 1}) and accepted == legit, observed


def _s3(rows: _Rows, results_dir: Path) -> None:
    rogue = _jsonl(results_dir / "rogue.jsonl")
    injected = [e for e in rogue if e["event"] == "injected"]
    cases = cases_for(rows.approach)
    info = rows.approach == "tls_only"
    failed = [e for e in rogue if e["event"] == "inject_failed"]
    missing = sorted(set(cases) - {e["case"] for e in injected})
    rows.add("S3", "all_cases_injected", "rogue", f"{len(cases)} cases per round",
             f"injected={len(injected)} missing={missing or 'none'} failed={len(failed)}",
             _verdict(bool(injected) and not missing and not failed))

    receivers = {"pool": sorted(results_dir.glob(POOL_GLOB)),
                 "topicbind": sorted(results_dir.glob(f"{TOPICBIND}-*.jsonl"))}
    logs = {p: _jsonl(p) for group in receivers.values() for p in group}
    for inj in injected:
        if inj.get("case") not in cases:  # never crash the evaluation; report it instead
            rows.add("S3", str(inj.get("case")), "rogue", f"one of {sorted(cases)}",
                     "unexpected case for this approach", _verdict(False))
            continue
        for group, expected in cases[inj["case"]].items():
            paths = receivers[group]
            outcomes = [judge_injection(logs[p], inj["case"], inj.get("publisher_id"),
                                        inj.get("seq"), expected, saw_original=(group == "pool"))
                        for p in paths]
            ok = bool(paths) and all(o for o, _ in outcomes)
            passed = sum(o for o, _ in outcomes)
            detail = "; ".join(sorted({d for _, d in outcomes}))
            name = "sub-authorized" if group == "pool" else TOPICBIND
            rows.add("S3", inj["case"], f"{name} ({passed}/{len(paths)} as expected)",
                     expected, detail or "no receiver log", _verdict(ok, info=info))


def evaluate(run_id: str, approach: str, run_dir: Path, results_dir: Path) -> list[dict]:
    rows = _Rows(run_id, approach)
    _s1(rows, Path(run_dir), Path(results_dir))
    _s2(rows, Path(results_dir))
    _s3(rows, Path(results_dir))
    return rows.rows


def write_csv(rows: list[dict], path: Path) -> None:
    with Path(path).open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)


def summary(rows: list[dict]) -> str:
    c = Counter(r["result"] for r in rows)
    return f"PASS={c['PASS']} FAIL={c['FAIL']} INFO={c['INFO']}"
