"""
After connecting, the settings of the server and the entities and states of all boxes are queued at once. A
queue without room for them ends the connection, and the next one starts all over again, without an end.

    make test_py TESTS=mqtt_many_boxes
"""

import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import rtnl  # noqa: E402
from sim.box import Box  # noqa: E402
from test_mqtt_commands import Broker, api, set_setting, wait_until  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

MACS = [f"deadbeef08{n:02x}" for n in range(16)]  # as many as there are overlays


class ReconnectBroker(Broker):
    """Takes one connection after the other and counts them."""

    connections = 0

    def serve(self):
        while True:
            try:
                super().serve()
            except OSError:
                return  # closed by the test
            self.connections += 1

    def drop(self):
        self.client.shutdown(socket.SHUT_RDWR)


def test_all_boxes_after_a_reconnect():
    with ThreadPoolExecutor(4) as pool:
        boxes = list(pool.map(lambda mac: Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT), MACS))
    broker = ReconnectBroker()
    set_setting("mqtt.hostname", "127.0.0.1")
    set_setting("mqtt.port", str(broker.port))
    set_setting("mqtt.qosLevel", "0")
    set_setting("mqtt.enabled", "true")

    def missing():
        return [mac for mac in MACS if not any(mac in t and t.endswith("/Online") for t in broker.published)]

    try:
        assert broker.subscribed.wait(30), "teddyCloud did not connect to the test broker"
        # one after the other, so the queue has time to empty between them
        for box in boxes:
            box.rtnl(rtnl.frame(rtnl.volume_changed(3, -20)))
            assert wait_until(lambda: any(box.mac in t and t.endswith("/VolumeLevel") for t in broker.published), 20), box.mac
        ended = broker.connections
        broker.published.clear()
        broker.drop()
        assert wait_until(lambda: broker.connections > ended and not missing(), 30), f"nothing sent for {missing()}"
        ended = broker.connections
        time.sleep(8)  # a new connection comes 5 s after the last one ended
        assert broker.connections == ended, "the connection ended again"
    finally:
        api("POST", "/api/settings/set/mqtt.enabled", "false")
        broker.close()
        for box in boxes:
            box.close()
