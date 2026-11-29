"""Security validation suite (spec §9): definitions shared by the rogue client (which injects)
and the host-side evaluator (which judges). Standard library only: the controller imports it.

Receiver groups:
- ``pool``: every ``sub-authorized-<i>``. It has already seen (and accepted) the original of
  every captured message, so copies that keep a valid signature are ``replay``.
- ``topicbind``: ``sub-topicbind``, authorized in S runs and subscribed only to MOVED_TOPIC.
  It never sees an original, so a moved copy reaches decryption and fails on the topic AAD
  (DECISIONS P2a: the replay check runs before decrypt).
"""
from __future__ import annotations

INJECT_EVENT = "inject"
MOVED_TOPIC = "telemetry/moved"
SEQ_OFFSET = 10**9  # seq_modified / forged plaintext: far outside the run's real seq range
CANARY_PREFIX = b"CANARY-"
CAPTURE_FILE = "rogue-capture.jsonl"
UNAUTHORIZED = "sub-unauthorized"
TOPICBIND = "sub-topicbind"
ROGUE = "rogue"

# case -> {receiver group: expected rejection reason}
PROTECTED_CASES: dict[str, dict[str, str]] = {
    "replay": {"pool": "replay"},
    "ct_bitflip": {"pool": "bad_signature"},
    "sig_bitflip": {"pool": "bad_signature"},
    "seq_modified": {"pool": "bad_signature"},
    "kid_modified": {"pool": "bad_signature"},
    "resigned_rogue": {"pool": "unknown_publisher"},
    "forged_as_publisher": {"pool": "bad_signature"},
    "truncated": {"pool": "malformed"},
    "moved_topic": {"pool": "replay", "topicbind": "decrypt_failed"},
}
# tls_only has no envelope: the same attacks are accepted (informational, never PASS/FAIL).
BASELINE_CASES: dict[str, dict[str, str]] = {
    "replay": {"pool": "accepted"},
    "forged_plaintext": {"pool": "accepted"},
    "moved_topic": {"pool": "accepted", "topicbind": "accepted"},
}
# Cases whose injected copy carries the identity (publisher_id, seq) of a message the pool
# legitimately accepted once; for these one `accepted` per pool member is the original.
REUSES_ORIGINAL = frozenset({"replay", "ct_bitflip", "sig_bitflip", "kid_modified",
                             "forged_as_publisher", "moved_topic"})


def cases_for(approach: str) -> dict[str, dict[str, str]]:
    return BASELINE_CASES if approach == "tls_only" else PROTECTED_CASES
