import datetime as dt

import yaml

from common.config import RunConfig, load_config
from controller.run_experiment import compose_env, make_run_id, prepare_run, set_t0


def _cfg(**kw):
    base = {"run_id": "e0-tls_only-t", "approach": "tls_only", "experiment": "E0"}
    return RunConfig(**{**base, **kw})


def test_make_run_id():
    now = dt.datetime(2026, 11, 28, 16, 5, 9)
    assert make_run_id({"experiment": "E1", "approach": "gk"}, now) == "e1-gk-20261128t160509"


def test_prepare_run_layout(tmp_path):
    cfg = _cfg()
    scenario = [{"t": 5, "event": "revoke", "subject": "sub-revoked"}]
    run_dir = prepare_run(tmp_path, cfg, scenario)
    assert run_dir == tmp_path / "runs" / cfg.run_id
    for sub in ("pki", "mosquitto-data"):
        assert (run_dir / sub).is_dir()
    assert (tmp_path / "results" / cfg.run_id).is_dir()
    assert load_config(run_dir / "config.yaml") == cfg
    assert yaml.safe_load((run_dir / "scenario.yaml").read_text()) == scenario


def test_set_t0_persists(tmp_path):
    run_dir = prepare_run(tmp_path, _cfg(), [])
    cfg = set_t0(run_dir, 1_234_567_890)
    assert cfg.t0_ns == 1_234_567_890
    assert load_config(run_dir / "config.yaml").t0_ns == 1_234_567_890


def test_compose_env_profiles():
    assert compose_env(_cfg())["COMPOSE_PROFILES"] == ""
    assert compose_env(_cfg(approach="gk", experiment="E1"))["COMPOSE_PROFILES"] == "gk,e1"
    assert compose_env(_cfg(approach="kas", experiment="S"))["COMPOSE_PROFILES"] == "kas,s"
    assert compose_env(_cfg())["RUN_ID"] == "e0-tls_only-t"


def test_compose_env_cpu_limits():
    env = compose_env(_cfg(cpu_limits={"sub-authorized": 2.0}))
    assert env["CPUS_SUB_AUTHORIZED"] == "2.0"
    assert env["CPUS_PUBLISHER"] == "1.0"
    assert env["CPUS_MOSQUITTO"] == "1.0"


def test_s_run_gets_default_inject_event():
    from controller.run_experiment import with_default_events

    cfg = _cfg(experiment="S", duration_s=30, warmup_s=10)
    assert with_default_events(cfg, []) == [{"t": 20.0, "event": "inject"}]
    own = [{"t": 12, "event": "inject"}]
    assert with_default_events(cfg, own) == own
    assert with_default_events(_cfg(), []) == []


def test_prepare_run_creates_capture_dir(tmp_path):
    run_dir = prepare_run(tmp_path, _cfg(), [])
    assert (run_dir / "capture").is_dir()
    assert not (tmp_path / "results" / "e0-tls_only-t" / "capture").exists()
