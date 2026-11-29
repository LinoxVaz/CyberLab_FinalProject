"""Run configuration and scenario files (spec §8)."""
from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from common.telemetry import MIN_PAYLOAD_BYTES

APPROACHES = ("tls_only", "gk", "abe", "kas")
EXPERIMENTS = ("E0", "E1", "S", "E2")
# Every docker-compose service; cpu_limits keys must be one of these (fairness rule 2).
KNOWN_SERVICES = (
    "init-pki", "mosquitto", "registry", "gk-server", "abe-authority", "kas", "publisher",
    "sub-authorized", "sub-revoked", "sub-unauthorized", "sub-topicbind", "rogue", "archive",
    "late-joiner",
)
# run_id becomes host paths and bind mounts; telemetry.MIN_PAYLOAD_BYTES assumes <= 64 chars.
RUN_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# One concrete telemetry topic: no MQTT wildcards, and no ':' (the kid separator).
TOPIC_RE = re.compile(r"telemetry/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*")


@dataclass(frozen=True)
class RunConfig:
    run_id: str
    approach: str
    experiment: str
    seed: int = 1
    n_subscribers: int = 5
    payload_bytes: int = 256
    rate_hz: float = 10.0
    qos: int = 1
    duration_s: float = 60.0
    warmup_s: float = 10.0
    drain_s: float = 5.0
    rotation_period_s: float = 30.0
    kas_cache_ttl_s: float | None = None
    kas_rotate_on_revoke: bool = False
    cpu_limits: dict[str, float] = field(default_factory=dict)
    topic: str = "telemetry/s0"
    replay_window: int = 1024
    pending_buffer: int = 1000
    key_wait_timeout_s: float = 10.0
    denial_backoff_s: float = 1.0
    t0_ns: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not RUN_ID_RE.fullmatch(self.run_id):
            raise ValueError(f"run_id must match {RUN_ID_RE.pattern}, got {self.run_id!r}")
        unknown = set(self.cpu_limits) - set(KNOWN_SERVICES)
        if unknown:
            raise ValueError(f"cpu_limits has unknown services: {sorted(unknown)}")
        if self.approach not in APPROACHES:
            raise ValueError(f"approach must be one of {APPROACHES}, got {self.approach!r}")
        if self.experiment not in EXPERIMENTS:
            raise ValueError(f"experiment must be one of {EXPERIMENTS}, got {self.experiment!r}")
        if self.payload_bytes < MIN_PAYLOAD_BYTES:
            raise ValueError(
                f"payload_bytes={self.payload_bytes} is below MIN_PAYLOAD_BYTES={MIN_PAYLOAD_BYTES}"
            )
        if self.qos not in (0, 1, 2):
            raise ValueError(f"qos must be 0, 1 or 2, got {self.qos}")
        if not isinstance(self.topic, str) or not TOPIC_RE.fullmatch(self.topic):
            raise ValueError(f"topic must match {TOPIC_RE.pattern}, got {self.topic!r}")
        for name in ("replay_window", "pending_buffer"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")
        if self.key_wait_timeout_s <= 0:
            raise ValueError("key_wait_timeout_s must be > 0")
        if self.denial_backoff_s < 0:
            raise ValueError("denial_backoff_s must be >= 0")
        if self.n_subscribers < 1:
            raise ValueError("n_subscribers must be >= 1")
        for name in ("rate_hz", "duration_s", "rotation_period_s"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be > 0")
        for name in ("warmup_s", "drain_s"):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must be >= 0")
        if self.warmup_s >= self.duration_s:
            raise ValueError("warmup_s must be shorter than duration_s")
        if self.kas_cache_ttl_s is None:
            object.__setattr__(self, "kas_cache_ttl_s", float(self.rotation_period_s))

    def replace(self, **changes) -> "RunConfig":
        return dataclasses.replace(self, **changes)


_FIELDS = {f.name for f in dataclasses.fields(RunConfig)}


def config_from_dict(data: dict) -> RunConfig:
    unknown = set(data) - _FIELDS
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    return RunConfig(**data)


def load_config(path: Path) -> RunConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: config must be a mapping")
    return config_from_dict(data)


def dump_config(cfg: RunConfig, path: Path) -> None:
    Path(path).write_text(yaml.safe_dump(dataclasses.asdict(cfg), sort_keys=False), encoding="utf-8")


def load_scenario(path: Path) -> list[dict]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError(f"{path}: scenario must be a list of events")
    for i, ev in enumerate(data):
        if not isinstance(ev, dict):
            raise ValueError(f"scenario event {i} is not a mapping")
        t = ev.get("t")
        if isinstance(t, bool) or not isinstance(t, (int, float)) or t < 0:
            raise ValueError(f"scenario event {i}: 't' must be a number >= 0")
        if not isinstance(ev.get("event"), str):
            raise ValueError(f"scenario event {i}: 'event' must be a string")
        if ev["event"] == "revoke" and not isinstance(ev.get("subject"), str):
            raise ValueError(f"scenario event {i}: 'revoke' needs a 'subject'")
    return data
