"""CP-ABE helpers (spec §6.2): AC17 on MNT224, used by the authority, publisher and subscribers.

- Attributes ``{TELEMETRY, MV<member_version>}``; policy ``(TELEMETRY and MV<mv>)``.
- Encapsulation: random GT element -> ABE-encrypt -> DEK = SHA-256(serialized element).
- Ciphertexts travel without their parsed policy; receivers rebuild it from the kid's
  member_version and never trust a policy string from the wire (DECISIONS P0).
- An unsatisfied policy is detected with ``util.prune`` before decrypting, so charm's
  ``print("Policy not satisfied.")`` never runs (fairness rule 4).
- Key messages go through the untrusted broker, so they are signed (COSE Sign1, Ed25519) with
  the publisher's key and verified against the publisher trust store.
"""
from __future__ import annotations

import functools
import hashlib
import time

import cbor2
from charm.core.math.pairing import pc_element
from charm.schemes.abenc.ac17 import AC17CPABE
from charm.toolbox.pairinggroup import GT, PairingGroup
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from common.envelope import open_signed, sign_only, verify
from common.trust import PublisherTrust

GROUP_NAME = "MNT224"
KEY_MESSAGE_TYPE = "key"
ASSUMPTION_SIZE = 2


class AbeDenied(Exception):
    """The user key does not satisfy the ciphertext policy (missing attribute)."""


@functools.lru_cache(maxsize=1)
def group() -> PairingGroup:
    return PairingGroup(GROUP_NAME)


@functools.lru_cache(maxsize=1)
def scheme() -> AC17CPABE:
    return AC17CPABE(group(), ASSUMPTION_SIZE)


def policy_for(mv: int) -> str:
    return f"(TELEMETRY and MV{mv})"


def attributes_for(mv: int) -> list[str]:
    return ["TELEMETRY", f"MV{mv}"]


def guest_attributes_for(mv: int) -> list[str]:
    """S2 (spec §9): a known but unauthorized subject holds a real AC17 key that satisfies only
    half of the policy (MV<mv>, no TELEMETRY), so decapsulation fails for a missing attribute."""
    return ["GUEST", f"MV{mv}"]


# Serialization: CBOR with group elements stored UNCOMPRESSED. charm's objectToBytes compresses
# points, and decompressing one MNT224 G2 element costs ~13 ms (an AC17 ciphertext has three),
# which would be measured as "decapsulation" on the hot path. Uncompressed parsing is ~0.01 ms.
_ELEMENT_TAG = 40000


def _encode(obj):
    if isinstance(obj, pc_element):
        return cbor2.CBORTag(_ELEMENT_TAG, group().serialize(obj, compression=False))
    if isinstance(obj, dict):
        return {k: _encode(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_encode(v) for v in obj]
    return obj


def _tag_hook(decoder, tag):
    if tag.tag == _ELEMENT_TAG:
        return group().deserialize(tag.value, compression=False)
    return tag


def dumps(obj) -> bytes:
    return cbor2.dumps(_encode(obj))


def loads(data: bytes):
    return cbor2.loads(data, tag_hook=_tag_hook)


def _derive(element) -> bytes:
    return hashlib.sha256(group().serialize(element)).digest()


def encapsulate(pk, mv: int) -> tuple[bytes, dict]:
    element = group().random(GT)
    ct = scheme().encrypt(pk, element, policy_for(mv))
    return _derive(element), ct


def ct_to_bytes(ct: dict) -> bytes:
    return dumps({k: v for k, v in ct.items() if k != "policy"})


def ct_from_bytes(data: bytes, mv: int) -> dict:
    ct = loads(data)
    if not isinstance(ct, dict):
        raise ValueError("ABE ciphertext is not a mapping")
    ct.pop("policy", None)
    ct["policy"] = scheme().util.createPolicy(policy_for(mv))
    return ct


def decapsulate(pk, user_key, ct: dict, mv: int) -> bytes:
    s = scheme()
    if not s.util.prune(ct["policy"], user_key["attr_list"]):
        raise AbeDenied(f"user key lacks the attributes for MV{mv}")
    element = s.decrypt(pk, ct, user_key)
    if element is None:
        raise AbeDenied("decryption failed")
    return _derive(element)


def sign_key_message(kid: str, ct_bytes: bytes, sign_key: Ed25519PrivateKey,
                     publisher_id: str, key_epoch: int) -> bytes:
    payload = cbor2.dumps({"kid": kid, "ct": ct_bytes})
    return sign_only(payload, sign_key, publisher_id, key_epoch, time.time_ns(),
                     msg_type=KEY_MESSAGE_TYPE)


def open_key_message(data: bytes, trust: PublisherTrust, expected_kid: str) -> bytes:
    try:
        signed = open_signed(data)
        if signed.msg_type != KEY_MESSAGE_TYPE:
            raise ValueError("not a key message")
        public_key = trust.get(signed.publisher_id)
        if public_key is None:
            raise ValueError(f"unknown publisher {signed.publisher_id!r}")
        verify(signed, public_key)
        body = cbor2.loads(signed.payload)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"invalid key message: {type(exc).__name__}") from exc
    if not isinstance(body, dict) or body.get("kid") != expected_kid or not isinstance(body.get("ct"), bytes):
        raise ValueError("key message does not match the expected kid")
    return body["ct"]
