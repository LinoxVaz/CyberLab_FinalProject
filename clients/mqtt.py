"""paho-mqtt 2.x client construction shared by all client roles."""
from __future__ import annotations

import os
import threading
from pathlib import Path

import paho.mqtt.client as mqtt

from common.tls import client_ssl_context

MQTT_HOST = os.environ.get("MQTT_HOST", "mosquitto")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "8883"))


class MqttConnection:
    """One paho client with mTLS, auto-reconnect, and `connected` / `subscribed` events."""

    def __init__(self, client_id: str, identity_dir: Path, on_connect_extra=None,
                 on_event=None, clean_session: bool = True) -> None:
        self.connected = threading.Event()
        self.subscribed = threading.Event()
        self._on_connect_extra = on_connect_extra
        self._on_event = on_event or (lambda event, **fields: None)
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                        protocol=mqtt.MQTTv311, clean_session=clean_session)
        c.tls_set_context(client_ssl_context(identity_dir))
        c.max_inflight_messages_set(1000)
        c.max_queued_messages_set(0)  # unlimited local queue
        c.reconnect_delay_set(min_delay=0.2, max_delay=2)
        c.on_connect = self._on_connect
        c.on_disconnect = self._on_disconnect
        c.on_subscribe = self._on_subscribe
        self.client = c

    def _on_connect(self, client, userdata, flags, reason_code, properties) -> None:
        if reason_code.is_failure:
            self._on_event("connect_failed", reason=str(reason_code))
            return
        self.connected.set()
        if self._on_connect_extra is not None:
            self._on_connect_extra(client)

    def _on_subscribe(self, client, userdata, mid, reason_code_list, properties) -> None:
        if any(rc.is_failure for rc in reason_code_list):
            self._on_event("subscribe_failed", reasons=[str(rc) for rc in reason_code_list])
            return
        self.subscribed.set()

    def _on_disconnect(self, client, userdata, flags, reason_code, properties) -> None:
        if self.connected.is_set():
            self._on_event("disconnected", reason=str(reason_code))
        self.connected.clear()
        self.subscribed.clear()

    def start(self) -> None:
        self.client.connect_async(MQTT_HOST, MQTT_PORT, keepalive=30)
        self.client.loop_start()

    def stop(self) -> None:
        self.client.disconnect()
        self.client.loop_stop()
