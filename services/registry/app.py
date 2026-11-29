"""Registry: CA trust anchor + authorization server (spec §5.2).

Holds the authorization table. Each entry has a validity range in key epochs
(``authorized_from_epoch`` / ``authorized_until_epoch``, the E2 hook of spec §11). Only key
services may read it.

E1: the registry applies the scenario's authorization events at ``t0 + t`` (spec §8). A
``revoke`` takes effect at once and at request time: the subject is refused for every epoch and
leaves the member lists (DECISIONS P3). The table is updated *before* the active key service is
notified (``POST /notify/revoked``), retried with a stable ``notification_id``.

S (spec §9): ``sub-topicbind`` is an authorized subscriber (the fresh receiver for the moved-
topic test). ``sub-unauthorized`` is a known *guest*: never authorized and never a member, for
every approach. ``/authorized`` reports its role, so the CP-ABE authority can issue it a user
key without the TELEMETRY attribute (S2: decryption fails for missing attributes).
"""
from __future__ import annotations

import asyncio
import json
import time

import httpx
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response

from common.config import RunConfig
from common.eventlog import EventLog
from services.http import ABE_URL, GK_URL, KAS_URL, client_cn

KEY_SERVICES = frozenset({"gk-server", "kas", "abe-authority"})
KEY_SERVICE_URL = {"gk": GK_URL, "kas": KAS_URL, "abe": ABE_URL}
POOL_PREFIX = "sub-authorized-"
GUEST_ROLE = "guest"


@dataclass
class Entry:
    subject: str
    role: str
    wrap_pub_pem: str
    authorized_from_epoch: int = 0
    authorized_until_epoch: int | None = None
    revoked: bool = False

    def valid_at(self, epoch: int) -> bool:
        if self.role == GUEST_ROLE:  # known identity, never authorized for telemetry
            return False
        if self.revoked:  # revocation is decided at request time, for every epoch
            return False
        return self.authorized_from_epoch <= epoch and (
            self.authorized_until_epoch is None or epoch <= self.authorized_until_epoch)


class AuthzTable:
    def __init__(self, entries: list[Entry]) -> None:
        self._entries = {e.subject: e for e in entries}

    @classmethod
    def from_config(cls, cfg: RunConfig, public_dir: Path) -> "AuthzTable":
        public_dir = Path(public_dir)
        subjects = [("publisher", "publisher")]
        subjects += [(d.name, "subscriber") for d in sorted(public_dir.iterdir())
                     if d.is_dir() and d.name.startswith(POOL_PREFIX)]
        if cfg.experiment == "E1":
            subjects.append(("sub-revoked", "subscriber"))
        if cfg.experiment == "S":
            subjects += [("sub-topicbind", "subscriber"), ("sub-unauthorized", GUEST_ROLE)]
        entries = [Entry(s, role, (public_dir / s / "wrap.pub").read_text(encoding="utf-8"))
                   for s, role in subjects]
        return cls(entries)

    def members(self, epoch: int) -> list[Entry]:
        return [e for e in self._entries.values() if e.valid_at(epoch)]

    def is_authorized(self, subject: str, epoch: int) -> bool:
        e = self._entries.get(subject)
        return e is not None and e.valid_at(epoch)

    def entry(self, subject: str) -> Entry | None:
        return self._entries.get(subject)

    def revoke(self, subject: str) -> bool:
        e = self._entries.get(subject)
        if e is None or e.revoked:
            return False
        e.revoked = True
        return True


class Notifier:
    """Tells the active key service about a revocation; retried until delivered, always with
    the same notification_id, so the receiver's idempotency makes it exactly-once."""

    def __init__(self, url: str | None, client, emit, retry_s: float = 0.5) -> None:
        self._url, self._client, self._emit, self._retry_s = url, client, emit, retry_s

    async def warm(self) -> None:
        """Open the mTLS connection to the key service before any event fires, so the first
        notification does not pay a cold handshake (keep-alive does the rest, P2b). Any HTTP
        answer (even 404) means the connection is up."""
        if self._url is None:
            return
        while True:
            try:
                await self._client.get_json("/")
            except asyncio.CancelledError:
                raise
            except httpx.HTTPStatusError:
                pass
            except Exception as exc:
                self._emit("notifier_warm_retry", error=type(exc).__name__)
                await asyncio.sleep(self._retry_s)
                continue
            self._emit("notifier_warm", url=self._url)
            return

    async def notify(self, subject: str, notification_id: str) -> None:
        if self._url is None:  # tls_only: no key service
            return
        body = {"subject": subject, "notification_id": notification_id}
        while True:
            try:
                await self._client.post_json("/notify/revoked", body)
                self._emit("notified", subject=subject, notification_id=notification_id,
                           url=self._url)
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._emit("notify_failed", subject=subject, notification_id=notification_id,
                           error=type(exc).__name__)
                await asyncio.sleep(self._retry_s)


async def run_scenario(table: AuthzTable, events: list[dict], cfg: RunConfig, notifier,
                       emit) -> None:
    end_s = cfg.duration_s + cfg.drain_s
    warm = getattr(notifier, "warm", None)
    if warm is not None:
        await warm()
    for index, ev in sorted(enumerate(events), key=lambda item: item[1]["t"]):
        t = float(ev["t"])
        if t > end_s:
            emit("scenario_event_skipped", t=t, name=ev.get("event"), reason="after_run_end")
            continue
        await asyncio.sleep(max(0.0, (cfg.t0_ns + int(t * 1e9) - time.time_ns()) / 1e9))
        if ev.get("event") != "revoke":
            emit("scenario_event_ignored", t=t, name=ev.get("event"))
            continue
        subject = ev["subject"]
        notification_id = f"{index}:{subject}"
        if not table.revoke(subject):  # unknown or already revoked: nothing to notify
            emit("scenario_event_invalid", t=t, name="revoke", subject=subject,
                 reason="unknown_or_already_revoked")
            continue
        emit("revoked", subject=subject, notification_id=notification_id, t=t)  # table first
        await notifier.notify(subject, notification_id)


def create_app(table: AuthzTable, log: EventLog, cn_getter=client_cn,
               scenario=None) -> FastAPI:
    """``scenario`` is an optional coroutine function run in the lifespan (the E1 schedule)."""
    @asynccontextmanager
    async def lifespan(app):
        log.start()
        log.emit("started")
        task = asyncio.create_task(scenario()) if scenario else None
        yield
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        log.emit("stopped")
        log.close()

    app = FastAPI(lifespan=lifespan)

    def _require_key_service(request: Request) -> str:
        cn = cn_getter(request)
        if cn not in KEY_SERVICES:
            raise HTTPException(status_code=403)
        return cn

    def _reply(body, cn: str, path: str) -> Response:
        data = json.dumps(body).encode()
        log.emit("ctrl_bytes", direction="out", bytes=len(data), peer=cn, path=path)
        return Response(data, media_type="application/json")

    @app.get("/members")
    async def members(request: Request, epoch: int):
        cn = _require_key_service(request)
        body = [{"subject": e.subject, "role": e.role, "wrap_pub": e.wrap_pub_pem}
                for e in table.members(epoch)]
        return _reply(body, cn, "/members")

    @app.get("/authorized")
    async def authorized(request: Request, subject: str, epoch: int):
        cn = _require_key_service(request)
        ok = table.is_authorized(subject, epoch)
        e = table.entry(subject)
        # role: authorized subjects, and guests (so the ABE authority can recognise them);
        # wrap_pub only when authorized.
        role = e.role if e is not None and (ok or e.role == GUEST_ROLE) else None
        body = {"authorized": ok, "role": role, "wrap_pub": e.wrap_pub_pem if ok else None}
        return _reply(body, cn, "/authorized")

    return app
