"""Rogue client (spec §2, §9): the active adversary. On data-net only; no key material.

It holds its own CA-issued identity (the broker accepts it) but no authorization.

- **Broker's-eye recorder (S1a):** subscribes to ``#`` and keeps every message in memory; at
  the end they are written to ``/capture/rogue-capture.jsonl`` (``runs/<run_id>/capture``,
  never ``results/``: in tls_only the payloads contain the canary, which must stay out of the
  logs). Payloads are base64 there; the evaluator decodes them before scanning.
- **Offline persistent session (S1b):** before t0 a second client (``rogue-offline``,
  clean_session = false) subscribes to ``telemetry/#`` at QoS 1 and disconnects. The broker
  then queues every telemetry message for it and writes them to ``mosquitto.db`` at shutdown,
  so the database holds what the broker stores about the payloads.
- **Injection (S3):** at each scenario ``inject`` event, it takes the newest captured
  publisher messages, one per case, and publishes the mutations from ``common.tamper``.
  Each is logged as ``injected(case, topic, publisher_id, seq)``, never with its payload.
"""
from __future__ import annotations

import base64
import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from clients.mqtt import MqttConnection
from common.config import RunConfig
from common.eventlog import EventLog
from common.s_suite import (
    CAPTURE_FILE,
    INJECT_EVENT,
    MOVED_TOPIC,
    ROGUE,
    SEQ_OFFSET,
    cases_for,
)
from common.schedule import wait_until_wall_ns

ROLE = "rogue"
OFFLINE_CLIENT_ID = "rogue-offline"
INJECT_SPACING_S = 0.05
PUBLISHER_ID = "publisher"


@dataclass(frozen=True)
class Injection:
    case: str
    topic: str
    data: bytes
    publisher_id: str | None
    seq: int | None


def _source_identity(approach: str, payload: bytes) -> tuple[str, int] | None:
    """(publisher_id, seq) of a captured telemetry message, unverified."""
    try:
        if approach == "tls_only":
            from common.telemetry import parse_payload
            return PUBLISHER_ID, int(parse_payload(payload)["seq"])
        from common.envelope import TELEMETRY_TYPE, open_signed
        signed = open_signed(payload)
        if signed.msg_type != TELEMETRY_TYPE:
            return None
        return signed.publisher_id, signed.seq
    except Exception:
        return None


def pick_sources(approach: str, captured: list[tuple[str, bytes, bool]], topic: str,
                 n: int) -> list[tuple[int, bytes]]:
    """The newest ``n`` distinct publisher messages on ``topic`` as (seq, payload), newest
    first. Retained messages and anything not from the publisher are skipped."""
    out, seen = [], set()
    for t, payload, retained in reversed(captured):
        if t != topic or retained:
            continue
        ident = _source_identity(approach, payload)
        if ident is None or ident[0] != PUBLISHER_ID or ident[1] in seen:
            continue
        seen.add(ident[1])
        out.append((ident[1], payload))
        if len(out) == n:
            break
    return out


def build_injections(cfg: RunConfig, sources: list[tuple[int, bytes]], sign_key,
                     round_no: int = 0) -> list[Injection]:
    """One injection per case of ``cases_for(cfg.approach)``, each from its own source message,
    so every rejection maps to exactly one case by (publisher_id, seq)."""
    cases = list(cases_for(cfg.approach))
    if len(sources) < len(cases):
        raise ValueError(f"need {len(cases)} captured messages, have {len(sources)}")
    topic = cfg.topic
    out = []
    for case, (seq, data) in zip(cases, sources):
        if case == "replay":
            out.append(Injection(case, topic, data, PUBLISHER_ID, seq))
        elif case == "moved_topic":
            out.append(Injection(case, MOVED_TOPIC, data, PUBLISHER_ID, seq))
        elif case == "forged_plaintext":
            from common.telemetry import build_payload
            fseq = SEQ_OFFSET + round_no
            out.append(Injection(case, topic, build_payload(cfg.run_id, cfg.seed, fseq,
                                                            cfg.payload_bytes),
                                 PUBLISHER_ID, fseq))
        else:
            out.append(_protected_mutation(case, topic, seq, data, sign_key, round_no))
    return out


def _protected_mutation(case: str, topic: str, seq: int, data: bytes, sign_key,
                        round_no: int) -> Injection:
    from common import tamper
    from common.kid import make_kid, parse_kid

    if case == "ct_bitflip":
        return Injection(case, topic, tamper.flip_ciphertext(data), PUBLISHER_ID, seq)
    if case == "sig_bitflip":
        return Injection(case, topic, tamper.flip_signature(data), PUBLISHER_ID, seq)
    if case == "seq_modified":
        new_seq = seq + SEQ_OFFSET + round_no
        return Injection(case, topic, tamper.set_seq(data, new_seq), PUBLISHER_ID, new_seq)
    if case == "kid_modified":
        k = parse_kid(tamper.kid_of(data))
        other = make_kid(k.approach, k.topic, k.key_epoch + 1000, k.member_version)
        return Injection(case, topic, tamper.set_kid(data, other), PUBLISHER_ID, seq)
    if case == "resigned_rogue":
        return Injection(case, topic, tamper.resign(data, sign_key, ROGUE), ROGUE, seq)
    if case == "forged_as_publisher":
        return Injection(case, topic, tamper.resign(data, sign_key, PUBLISHER_ID), PUBLISHER_ID,
                         seq)
    if case == "truncated":
        return Injection(case, topic, tamper.truncate(data), None, None)
    raise ValueError(f"unknown case {case!r}")


def _sleep_until_wall_ns(target_ns: int) -> None:
    remaining = (target_ns - time.time_ns()) / 1e9
    if remaining > 0:
        time.sleep(remaining)


def run(cfg: RunConfig, container: str, results_dir: Path, identity_root: Path,
        scenario: list[dict], capture_dir: Path) -> None:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    log = EventLog(results_dir / f"{container}.jsonl", cfg.run_id, container, ROLE)
    log.start()
    identity_dir = identity_root / container
    sign_key = load_pem_private_key((identity_dir / "sign.key").read_bytes(), None)
    captured: list[tuple[int, str, bytes, bool]] = []
    lock = threading.Lock()

    def on_message(client, userdata, msg) -> None:  # paho network thread
        with lock:
            captured.append((time.time_ns(), msg.topic, bytes(msg.payload), bool(msg.retain)))

    pre_t0 = max(1.0, (cfg.t0_ns - time.time_ns()) / 1e9)
    offline = MqttConnection(OFFLINE_CLIENT_ID, identity_dir, clean_session=False,
                             on_connect_extra=lambda c: c.subscribe("telemetry/#", qos=1),
                             on_event=log.emit)
    recorder = MqttConnection(container, identity_dir,
                              on_connect_extra=lambda c: c.subscribe("#", qos=1),
                              on_event=log.emit)
    recorder.client.on_message = on_message
    log.emit("started")
    injected = 0
    try:
        offline.start()
        ok = offline.subscribed.wait(timeout=pre_t0)
        offline.stop()  # clean_session=false: the broker keeps the session and queues for it
        log.emit("offline_session", subscribed=ok, client_id=OFFLINE_CLIENT_ID)
        recorder.start()
        ok = recorder.subscribed.wait(timeout=max(1.0, (cfg.t0_ns - time.time_ns()) / 1e9))
        log.emit("subscribed" if ok else "subscribe_timeout", topic="#")
        wait_until_wall_ns(cfg.t0_ns)
        events = sorted((e for e in scenario if e.get("event") == INJECT_EVENT),
                        key=lambda e: e["t"])
        for round_no, ev in enumerate(events):
            if ev["t"] > cfg.duration_s:
                log.emit("scenario_event_skipped", t=ev["t"], name=INJECT_EVENT,
                         reason="after_publishing_ends")
                continue
            _sleep_until_wall_ns(cfg.t0_ns + int(float(ev["t"]) * 1e9))
            injected += _inject(cfg, recorder, captured, lock, sign_key, log, round_no)
        _sleep_until_wall_ns(cfg.t0_ns + int((cfg.duration_s + cfg.drain_s) * 1e9))
    finally:
        recorder.stop()
        with lock:
            records = list(captured)
        _write_capture(capture_dir / CAPTURE_FILE, records)
        log.emit("stopped", captured=len(records), injected=injected)
        log.close()


def _inject(cfg: RunConfig, conn: MqttConnection, captured, lock, sign_key, log: EventLog,
            round_no: int) -> int:
    with lock:
        snapshot = [(t, p, r) for _, t, p, r in captured]
    sources = pick_sources(cfg.approach, snapshot, cfg.topic, len(cases_for(cfg.approach)))
    try:
        injections = build_injections(cfg, sources, sign_key, round_no)
    except ValueError as exc:
        log.emit("inject_failed", round=round_no, error=str(exc))
        return 0
    for inj in injections:
        info = conn.client.publish(inj.topic, inj.data, qos=1)
        log.emit("injected", round=round_no, case=inj.case, topic=inj.topic,
                 publisher_id=inj.publisher_id, seq=inj.seq, bytes=len(inj.data))
        try:
            info.wait_for_publish(timeout=2)
        except (RuntimeError, ValueError):
            pass
        time.sleep(INJECT_SPACING_S)
    return len(injections)


def _write_capture(path: Path, records) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for ts_ns, topic, payload, retained in records:
            fh.write(json.dumps({"ts_ns": ts_ns, "topic": topic, "retain": retained,
                                 "payload_b64": base64.b64encode(payload).decode()}) + "\n")
