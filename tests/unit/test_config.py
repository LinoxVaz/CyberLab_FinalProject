import pytest
import yaml

from common.config import RunConfig, dump_config, load_config, load_scenario
from common.telemetry import MIN_PAYLOAD_BYTES


def _write(path, data):
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


BASE = {"run_id": "e0-tls_only-x", "approach": "tls_only", "experiment": "E0"}


def test_defaults_and_ttl_resolution(tmp_path):
    cfg = load_config(_write(tmp_path / "c.yaml", BASE))
    assert cfg.n_subscribers == 5
    assert cfg.payload_bytes == 256
    assert cfg.qos == 1
    assert cfg.warmup_s == 10.0
    assert cfg.rotation_period_s == 30.0
    assert cfg.kas_cache_ttl_s == 30.0
    assert cfg.kas_rotate_on_revoke is False
    assert cfg.t0_ns is None


def test_roundtrip_dump_load(tmp_path):
    cfg = RunConfig(**BASE, seed=42, rate_hz=20.0, cpu_limits={"publisher": 1.5}, t0_ns=123)
    dump_config(cfg, tmp_path / "c.yaml")
    assert load_config(tmp_path / "c.yaml") == cfg


def test_unknown_approach_rejected(tmp_path):
    with pytest.raises(ValueError, match="approach"):
        load_config(_write(tmp_path / "c.yaml", {**BASE, "approach": "foo"}))


def test_unknown_key_rejected(tmp_path):
    with pytest.raises(ValueError, match="rate"):
        load_config(_write(tmp_path / "c.yaml", {**BASE, "rate": 5}))


def test_payload_bytes_too_small_rejected(tmp_path):
    with pytest.raises(ValueError, match=str(MIN_PAYLOAD_BYTES)):
        load_config(_write(tmp_path / "c.yaml", {**BASE, "payload_bytes": 32}))


def test_scenario_events_validated(tmp_path):
    ok = [{"t": 60, "event": "revoke", "subject": "sub-revoked"}]
    assert load_scenario(_write(tmp_path / "s.yaml", ok)) == ok
    with pytest.raises(ValueError):
        load_scenario(_write(tmp_path / "bad.yaml", [{"event": "revoke"}]))
    (tmp_path / "empty.yaml").write_text("", encoding="utf-8")
    assert load_scenario(tmp_path / "empty.yaml") == []


@pytest.mark.parametrize("bad", ["../x", "a/b", "UPPER", "", "x" * 65, "-lead", "ok" + chr(10)])
def test_bad_run_id_rejected(bad):
    with pytest.raises(ValueError, match="run_id"):
        RunConfig(**{**BASE, "run_id": bad})


def test_unknown_cpu_limit_service_rejected():
    with pytest.raises(ValueError, match="sub_authorized"):
        RunConfig(**BASE, cpu_limits={"sub_authorized": 2.0})


def test_known_services_match_pki_and_compose():
    from pathlib import Path

    from common.config import KNOWN_SERVICES
    from pki.init_pki import identities

    assert set(KNOWN_SERVICES) == set(identities(1)) | {"init-pki"}
    compose = yaml.safe_load((Path(__file__).parents[2] / "docker-compose.yml").read_text())
    assert set(compose["services"]) <= set(KNOWN_SERVICES)


def test_new_fields_defaults(tmp_path):
    cfg = load_config(_write(tmp_path / "c.yaml", BASE))
    assert cfg.replay_window == 1024
    assert cfg.pending_buffer == 1000
    assert cfg.key_wait_timeout_s == 10.0


@pytest.mark.parametrize("topic", ["telemetry/#", "telemetry/+", "other/s0", "telemetry/a:b",
                                   "telemetry/", "telemetry"])
def test_bad_topic_rejected(topic):
    with pytest.raises(ValueError, match="topic"):
        RunConfig(**BASE, topic=topic)


@pytest.mark.parametrize("field,value", [("replay_window", 0), ("pending_buffer", 0),
                                         ("key_wait_timeout_s", 0)])
def test_new_fields_validated(field, value):
    with pytest.raises(ValueError, match=field):
        RunConfig(**BASE, **{field: value})


def test_denial_backoff_default_and_validation():
    assert RunConfig(**BASE).denial_backoff_s == 1.0
    with pytest.raises(ValueError, match="denial_backoff_s"):
        RunConfig(**BASE, denial_backoff_s=-1)


def test_untrusted_parties_never_on_control_net():
    """Spec §2/§5.1: the broker and the rogue reach no key service; the rogue mounts no
    public material of other identities and no PKI but its own."""
    from pathlib import Path

    compose = yaml.safe_load((Path(__file__).parents[2] / "docker-compose.yml").read_text())
    svc = compose["services"]
    assert svc["mosquitto"]["networks"] == ["data-net"]
    assert svc["rogue"]["networks"] == ["data-net"]
    pki_mounts = [v for v in svc["rogue"]["volumes"] if "/pki/" in v]
    assert pki_mounts == ["./runs/${RUN_ID}/pki/rogue:/pki/self:ro"]
    assert svc["sub-topicbind"]["environment"]["SUBSCRIPTION"] == "telemetry/moved"
    for name in ("sub-unauthorized", "sub-topicbind", "rogue"):
        assert svc[name]["profiles"] == ["s"], name
