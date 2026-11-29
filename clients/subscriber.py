"""Subscriber pool (spec §5.3): N logical subscribers in one asyncio process.

Each logical subscriber has its own identity, MQTT client id, receiver (and key provider /
key cache) and its own event log ``<container>-<logical_id>.jsonl``. paho delivers messages on
its network thread; they are handed to the asyncio loop with ``call_soon_threadsafe`` and
processed by the shared pipeline (``common.pipeline``).
"""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

from clients.keychannel import KeyChannel
from clients.mqtt import MqttConnection
from common.config import RunConfig
from common.eventlog import EventLog
from common.pipeline import Accepted, RoleContext, make_receiver

ROLE = "subscriber"
SUBSCRIPTION = "telemetry/#"


class LogicalSubscriber:
    def __init__(self, cfg: RunConfig, container: str, logical_id: str, identity_dir: Path,
                 results_dir: Path, conn_factory=MqttConnection,
                 subscription: str = SUBSCRIPTION) -> None:
        self.log = EventLog(results_dir / f"{container}-{logical_id}.jsonl", cfg.run_id,
                            container, ROLE)
        self.channel = KeyChannel(self.log.emit)
        ctx = RoleContext(container, logical_id, identity_dir, self.log.emit, self.channel)
        self.receiver = make_receiver(cfg, ctx, self._on_result)
        self.received = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._tasks: set[asyncio.Task] = set()
        qos = cfg.qos
        self.conn = conn_factory(logical_id, identity_dir,
                                 on_connect_extra=lambda c: c.subscribe(subscription, qos=qos),
                                 on_event=self.log.emit)
        self.conn.client.on_message = self._on_message

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self.channel.bind(self.conn, loop)

    # paho network thread
    def _on_message(self, client, userdata, msg) -> None:
        if msg.topic.startswith("keys/"):  # key messages have their own callbacks; a late one
            return                         # (after unsubscribe) must not reach telemetry
        self.received += 1
        self.log.emit("received", ts_ns=time.time_ns(), topic=msg.topic, bytes=len(msg.payload))
        self._loop.call_soon_threadsafe(self._schedule, msg.topic, bytes(msg.payload))

    # asyncio loop
    def _schedule(self, topic: str, payload: bytes) -> None:
        task = self._loop.create_task(self.receiver.receive(topic, payload))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _on_result(self, result) -> None:
        if isinstance(result, Accepted):
            self.log.emit("accepted", msg_id=result.msg_id, seq=result.seq,
                          publisher_id=result.publisher_id, kid=result.kid)
        else:
            self.log.emit("rejected", reason=result.reason, seq=result.seq,
                          publisher_id=result.publisher_id, kid=result.kid)

    async def start(self) -> None:
        self.log.start()
        self.log.emit("started")
        if self.receiver.provider is not None:
            await self.receiver.provider.start()
        self.conn.start()

    async def stop(self) -> None:
        self.conn.stop()
        # paho's thread is joined now; let any handoffs it queued with call_soon_threadsafe
        # run, so their tasks exist before we drain (otherwise their results are lost).
        await asyncio.sleep(0)
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
        await self.receiver.drain()
        if self.receiver.provider is not None:
            await self.receiver.provider.stop()
        self.log.emit("stopped", received=self.received)
        self.log.close()


async def _main(cfg: RunConfig, container: str, results_dir: Path, identity_root: Path,
                subscription: str = SUBSCRIPTION) -> None:
    loop = asyncio.get_running_loop()
    logical_ids = sorted(p.name for p in identity_root.iterdir() if p.is_dir())
    members = [LogicalSubscriber(cfg, container, lid, identity_root / lid, results_dir,
                                 subscription=subscription)
               for lid in logical_ids]
    for m in members:
        m.bind(loop)
        await m.start()
    try:
        timeout = max(1.0, (cfg.t0_ns - time.time_ns()) / 1e9)
        for m in members:
            ok = await loop.run_in_executor(None, m.conn.subscribed.wait, timeout)
            m.log.emit("subscribed" if ok else "subscribe_timeout")
        end_ns = cfg.t0_ns + int((cfg.duration_s + cfg.drain_s) * 1e9)
        await asyncio.sleep(max(0.0, (end_ns - time.time_ns()) / 1e9))
    finally:
        for m in members:
            await m.stop()


def run(cfg: RunConfig, container: str, results_dir: Path, identity_root: Path,
        subscription: str = SUBSCRIPTION) -> None:
    asyncio.run(_main(cfg, container, results_dir, identity_root, subscription))
