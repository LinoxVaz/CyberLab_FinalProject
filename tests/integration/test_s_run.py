"""M6: the S-suite (spec §9) for every approach. Pass condition (spec §12 M6): every S test
passes for the protected approaches, and S1 detects the canary in tls_only."""
from __future__ import annotations

import csv

import pytest

from common.s_suite import BASELINE_CASES, PROTECTED_CASES
from controller.run_experiment import REPO_ROOT, run
from tests.integration.conftest import new_config

pytestmark = pytest.mark.integration

APPROACHES = ["tls_only", "gk", "kas", "abe"]
S2_CHECK = {"gk": "no_wrapped_key", "kas": "key_requests_denied", "abe": "policy_not_satisfied"}


@pytest.fixture(scope="module", params=APPROACHES)
def s_run(request, app_image):
    approach = request.param
    cfg = new_config(f"s{approach.replace('_', '')}", approach=approach, experiment="S",
                     duration_s=25, warmup_s=5, rotation_period_s=8, n_subscribers=2,
                     drain_s=3, key_wait_timeout_s=3)
    result = run(cfg, [], startup_margin_s=12)  # default scenario: one inject at mid-run
    path = REPO_ROOT / "results" / cfg.run_id / "security.csv"
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    return approach, result, rows


def _rows(rows, test, case=None):
    return [r for r in rows if r["test"] == test and (case is None or r["case"] == case)]


def test_s_run_succeeds(s_run):
    _, result, rows = s_run
    assert result.ok, result.exit_codes
    assert {"publisher", "sub-authorized", "sub-unauthorized", "sub-topicbind", "rogue"} <= set(
        result.exit_codes)
    assert len(rows) == len(result.security)


def test_no_check_fails(s_run):
    _, _, rows = s_run
    assert not [r for r in rows if r["result"] == "FAIL"], [r for r in rows if r["result"] == "FAIL"]


def test_s1_canary(s_run):
    approach, _, rows = s_run
    s1 = {r["case"]: r["result"] for r in _rows(rows, "S1")}
    assert s1 == {"rogue_capture": "PASS", "broker_db": "PASS", "logs_free_of_canary": "PASS"}


def test_s2_unauthorized(s_run):
    approach, _, rows = s_run
    if approach == "tls_only":
        assert {r["result"] for r in _rows(rows, "S2")} == {"INFO"}
        return
    assert _rows(rows, "S2", "no_decryption")[0]["result"] == "PASS"
    assert _rows(rows, "S2", S2_CHECK[approach])[0]["result"] == "PASS"


def test_s3_every_case_judged(s_run):
    approach, _, rows = s_run
    cases = BASELINE_CASES if approach == "tls_only" else PROTECTED_CASES
    judged = {(r["case"], r["receiver"].split(" ")[0]) for r in _rows(rows, "S3")
              if r["case"] != "all_cases_injected"}
    expected = {(c, "sub-authorized" if g == "pool" else "sub-topicbind")
                for c, groups in cases.items() for g in groups}
    assert judged == expected
    want = "INFO" if approach == "tls_only" else "PASS"
    assert {r["result"] for r in _rows(rows, "S3") if r["case"] != "all_cases_injected"} == {want}
