"""abe-authority HTTP API (mTLS; the caller is the client-certificate CN).

GET  /params           public parameters (any authorized subject, or a guest).
GET  /userkey/stream   SSE for authorized subscribers: first the caller's user key for the
                       current member_version, then one per revocation bump (push, like GK).
                       A guest (S2) gets a key without the TELEMETRY attribute.
GET  /version/stream   SSE for the publisher: first the current member_version, then bumps.
POST /notify/revoked   from the registry only: bump member_version once per notification_id
                       and re-issue keys to the remaining members.
"""
from __future__ import annotations

import asyncio
import base64
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Awaitable, Callable

from fastapi import FastAPI, HTTPException, Request, Response
from sse_starlette.sse import EventSourceResponse

from common.config import RunConfig
from common.eventlog import EventLog
from services.abe_authority.core import Authority
from services.http import REGISTRY_URL, ServiceClient, client_cn

Authorize = Callable[[str, int], Awaitable[dict]]
REGISTRY_CN = "registry"
GUEST_ROLE = "guest"


async def userkey_events(authority: Authority, cn: str, emit):
    # A member issued keys before but not for the new version (revoked) gets a key-less event,
    # so it learns the version moved on and fails the policy check at once instead of waiting
    # for a key that will never come.
    last = -1
    while True:
        mv = authority.issued_version
        key = authority.user_key(cn)
        if mv > last and (key is not None or authority.ever_issued(cn)):
            last = mv
            data = json.dumps({"member_version": mv,
                               "key": base64.b64encode(key).decode() if key else None})
            emit("ctrl_bytes", direction="out", bytes=len(data.encode()), peer=cn,
                 path="/userkey/stream", member_version=mv)
            yield {"event": "userkey", "data": data}
        async with authority.changed:
            await authority.changed.wait_for(
                lambda: authority.issued_version > last
                and (authority.user_key(cn) is not None or authority.ever_issued(cn)))


async def version_events(authority: Authority, cn: str, emit):
    last = -1
    while True:
        mv = authority.issued_version  # publisher re-encapsulates only once members hold keys
        if mv > last:
            last = mv
            data = json.dumps({"member_version": mv})
            emit("ctrl_bytes", direction="out", bytes=len(data.encode()), peer=cn,
                 path="/version/stream", member_version=mv)
            yield {"event": "version", "data": data}
        async with authority.changed:
            await authority.changed.wait_for(lambda: authority.issued_version > last)


def create_app(authority: Authority, log: EventLog, authorize: Authorize, cn_getter=client_cn,
               startup=None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        log.start()
        log.emit("started")
        task = asyncio.create_task(startup(authority)) if startup else None
        yield
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        log.emit("stopped")
        log.close()

    app = FastAPI(lifespan=lifespan)

    async def _require(request: Request, role: str | None,
                       allow_guest: bool = False) -> tuple[str, bool]:
        """(cn, is_guest). Guests pass only where ``allow_guest`` is set."""
        cn = cn_getter(request)
        if cn is None:
            raise HTTPException(status_code=403)
        try:
            decision = await authorize(cn, authority.member_version)
        except Exception:
            raise HTTPException(status_code=503)
        if allow_guest and not decision.get("authorized") and decision.get("role") == GUEST_ROLE:
            return cn, True
        if not decision.get("authorized") or (role is not None and decision.get("role") != role):
            raise HTTPException(status_code=403)
        return cn, False

    @app.get("/params")
    async def params(request: Request):
        cn, _ = await _require(request, None, allow_guest=True)
        data = json.dumps({"pk": base64.b64encode(authority.pk_bytes).decode()}).encode()
        log.emit("ctrl_bytes", direction="out", bytes=len(data), peer=cn, path="/params")
        return Response(data, media_type="application/json")

    @app.get("/userkey/stream")
    async def userkey_stream(request: Request):
        cn, guest = await _require(request, "subscriber", allow_guest=True)
        if guest:
            await authority.issue_guest(cn)
        return EventSourceResponse(userkey_events(authority, cn, log.emit))

    @app.get("/version/stream")
    async def version_stream(request: Request):
        cn, _ = await _require(request, "publisher")
        return EventSourceResponse(version_events(authority, cn, log.emit))

    @app.post("/notify/revoked", status_code=204)
    async def notify_revoked(request: Request):
        cn = cn_getter(request)
        if cn != REGISTRY_CN:
            raise HTTPException(status_code=403)
        body = await request.body()
        log.emit("ctrl_bytes", direction="in", bytes=len(body), peer=cn, path="/notify/revoked")
        try:
            msg = json.loads(body)
            subject, nid = msg["subject"], str(msg["notification_id"])
        except (ValueError, KeyError, TypeError):
            raise HTTPException(status_code=400)
        bumped = await authority.revoke(subject, nid)
        log.emit("revocation_notified", subject=subject, notification_id=nid, duplicate=not bumped)
        return Response(status_code=204)

    return app


def build_app(cfg: RunConfig, identity_dir: Path, log: EventLog) -> FastAPI:
    registry = ServiceClient(REGISTRY_URL, identity_dir, log.emit)

    async def members_source(mv: int) -> list[dict]:
        return await registry.get_json(f"/members?epoch={mv}")

    async def authorize(subject: str, epoch: int) -> dict:
        return await registry.get_json(f"/authorized?subject={subject}&epoch={epoch}")

    authority = Authority(members_source, log.emit)
    authority.setup()

    async def startup(a: Authority) -> None:
        while True:  # the registry may still be starting
            try:
                await a.issue_all("initial")
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.emit("issue_failed", error=type(exc).__name__)
                await asyncio.sleep(0.5)

    return create_app(authority, log, authorize, startup=startup)
