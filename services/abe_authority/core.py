"""CP-ABE attribute authority (spec §6.2).

Issues each authorized subscriber an AC17 user key for ``{TELEMETRY, MV<member_version>}``.
``member_version`` changes only on revocation: the authority then issues new user keys to every
remaining member (never to the revoked one) and the publisher re-encapsulates under the new
policy. Periodic DEK rotation is done by the publisher alone and issues no user keys.

S2: a *guest* (known to the registry, never authorized) gets one user key for
``{GUEST, MV<member_version>}`` on request, which never satisfies ``(TELEMETRY and MV<mv>)``.
Guests are not members: revocation re-issues never include them.
"""
from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable

from common import abe

MembersSource = Callable[[int], Awaitable[list[dict]]]
Emit = Callable[..., None]


class Authority:
    def __init__(self, members_source: MembersSource, emit: Emit, retry_s: float = 0.5) -> None:
        self._members_source = members_source
        self._retry_s = retry_s
        self._emit = emit
        self.member_version = 0
        self.issued_version = -1  # member_version whose user keys are fully issued
        self.pk = None
        self._msk = None
        self.pk_bytes = b""
        self._user_keys: dict[str, dict[int, bytes]] = {}
        self._seen_notifications: set[str] = set()
        self.changed = asyncio.Condition()
        self._lock = asyncio.Lock()

    def setup(self) -> None:
        t = time.perf_counter_ns()
        self.pk, self._msk = abe.scheme().setup()
        self.pk_bytes = abe.dumps(self.pk)
        self._emit("crypto_op", op="abe_setup", duration_ns=time.perf_counter_ns() - t,
                   bytes=len(self.pk_bytes))

    async def issue_all(self, reason: str, exclude: frozenset[str] = frozenset()) -> None:
        mv = self.member_version
        members = await self._members_source(mv)
        subjects = [m["subject"] for m in members
                    if m.get("role") == "subscriber" and m["subject"] not in exclude]
        total_ns = total_bytes = 0
        for subject in subjects:
            t = time.perf_counter_ns()
            key = abe.dumps(abe.scheme().keygen(self.pk, self._msk, abe.attributes_for(mv)))
            dt = time.perf_counter_ns() - t
            total_ns += dt
            total_bytes += len(key)
            self._user_keys.setdefault(subject, {})[mv] = key
            self._emit("crypto_op", op="abe_keygen", duration_ns=dt, bytes=len(key),
                       subject=subject, member_version=mv)
        self._emit("userkeys_issued", member_version=mv, n=len(subjects), duration_ns=total_ns,
                   bytes=total_bytes, reason=reason)
        self.issued_version = mv
        async with self.changed:
            self.changed.notify_all()

    async def issue_guest(self, subject: str) -> None:
        """Idempotent: one guest key per subject for the current issued member_version."""
        async with self.changed:
            await self.changed.wait_for(lambda: self.issued_version >= 0)
        mv = self.issued_version
        if mv in self._user_keys.get(subject, {}):
            return
        t = time.perf_counter_ns()
        key = abe.dumps(abe.scheme().keygen(self.pk, self._msk, abe.guest_attributes_for(mv)))
        self._user_keys.setdefault(subject, {})[mv] = key
        self._emit("crypto_op", op="abe_keygen", duration_ns=time.perf_counter_ns() - t,
                   bytes=len(key), subject=subject, member_version=mv, guest=True)
        self._emit("guest_key_issued", subject=subject, member_version=mv)
        async with self.changed:
            self.changed.notify_all()

    def user_key(self, subject: str) -> bytes | None:
        """The subject's key for the last fully issued member_version. During a re-issue the
        streams keep serving the previous version, so a member reconnecting in that window is
        never told it was revoked."""
        return self._user_keys.get(subject, {}).get(self.issued_version)

    def ever_issued(self, subject: str) -> bool:
        return bool(self._user_keys.get(subject))

    async def revoke(self, subject: str, notification_id: str) -> bool:
        async with self._lock:
            if notification_id in self._seen_notifications:
                return False
            self._seen_notifications.add(notification_id)
            self.member_version += 1
            self._emit("member_version_bumped", member_version=self.member_version,
                       subject=subject, notification_id=notification_id)
            # The registry updates its table before notifying; excluding the subject here as
            # well guarantees the revoked member never receives an MV<new> key.
            while True:  # never leave a bumped member_version without keys (registry hiccup)
                try:
                    await self.issue_all("revocation", exclude=frozenset({subject}))
                    return True
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._emit("issue_failed", member_version=self.member_version,
                               error=type(exc).__name__)
                    await asyncio.sleep(self._retry_s)
