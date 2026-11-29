"""S3 message mutations (spec §9), used by the rogue client.

Every function takes a captured protected message (``COSE_Sign1(COSE_Encrypt0)``, spec §7.1)
and returns a modified copy. The structures are edited with cbor2 directly, so a mutation
changes exactly one thing and leaves everything else (headers, IV, ciphertext, signature)
byte-identical; the receiver therefore rejects it for that one reason.

Expected receiver outcome (DECISIONS, "S3 expected rejection reasons"):
- ciphertext bit flip, signature bit flip, modified seq, modified kid -> ``bad_signature``
  (encrypt-then-sign: the signature covers the protected headers and the whole Encrypt0);
- re-signed with the rogue's own CA-issued key as ``rogue`` -> ``unknown_publisher``;
- signed with the rogue's key but claiming to be ``publisher`` -> ``bad_signature``;
- truncated -> ``malformed``.
"""
from __future__ import annotations

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pycose.algorithms import EdDSA
from pycose.headers import Algorithm
from pycose.messages import Sign1Message

from common.envelope import HDR_PUBLISHER, HDR_SEQ, HDR_TS, _okp_private

SIGN1_TAG = 18
ENCRYPT0_TAG = 16
KID_LABEL = 4


def _split(data: bytes, tag: int) -> list:
    obj = cbor2.loads(data)
    if not isinstance(obj, cbor2.CBORTag) or obj.tag != tag:
        raise ValueError(f"expected a CBOR tag {tag} COSE structure")
    return list(obj.value)


def _join(parts: list, tag: int) -> bytes:
    return cbor2.dumps(cbor2.CBORTag(tag, parts))


def _flip(data: bytes, index: int) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


def headers(data: bytes) -> dict:
    """The outer protected header map (publisher_id, seq, ts_ns, alg), unverified."""
    return cbor2.loads(_split(data, SIGN1_TAG)[0])


def flip_ciphertext(data: bytes) -> bytes:
    outer = _split(data, SIGN1_TAG)
    inner = _split(outer[2], ENCRYPT0_TAG)
    inner[2] = _flip(inner[2], len(inner[2]) // 2)
    outer[2] = _join(inner, ENCRYPT0_TAG)
    return _join(outer, SIGN1_TAG)


def flip_signature(data: bytes) -> bytes:
    outer = _split(data, SIGN1_TAG)
    outer[3] = _flip(outer[3], 0)
    return _join(outer, SIGN1_TAG)


def set_seq(data: bytes, seq: int) -> bytes:
    outer = _split(data, SIGN1_TAG)
    phdr = cbor2.loads(outer[0])
    phdr[HDR_SEQ] = seq
    outer[0] = cbor2.dumps(phdr)
    return _join(outer, SIGN1_TAG)


def set_kid(data: bytes, kid: str) -> bytes:
    outer = _split(data, SIGN1_TAG)
    inner = _split(outer[2], ENCRYPT0_TAG)
    phdr = cbor2.loads(inner[0])
    phdr[KID_LABEL] = kid.encode("utf-8")
    inner[0] = cbor2.dumps(phdr)
    outer[2] = _join(inner, ENCRYPT0_TAG)
    return _join(outer, SIGN1_TAG)


def kid_of(data: bytes) -> str:
    inner = _split(_split(data, SIGN1_TAG)[2], ENCRYPT0_TAG)
    return cbor2.loads(inner[0])[KID_LABEL].decode("utf-8")


def resign(data: bytes, sign_key: Ed25519PrivateKey, publisher_id: str) -> bytes:
    """The same Encrypt0, seq and ts_ns, signed with ``sign_key`` under ``publisher_id``."""
    outer = _split(data, SIGN1_TAG)
    phdr = cbor2.loads(outer[0])
    msg = Sign1Message(
        phdr={Algorithm: EdDSA, HDR_PUBLISHER: publisher_id, HDR_SEQ: phdr[HDR_SEQ],
              HDR_TS: phdr[HDR_TS]},
        payload=outer[2],
    )
    msg.key = _okp_private(sign_key)
    return msg.encode()


def truncate(data: bytes) -> bytes:
    return data[: len(data) // 2]
