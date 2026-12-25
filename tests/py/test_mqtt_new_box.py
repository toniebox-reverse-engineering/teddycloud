"""
A box that sends its first event while MQTT is connected gets its command topics subscribed. That happened
in the HTTP thread of the box, at the same time as the MQTT thread used the connection: both read the same
socket, which crashed the server or lost the answers of the broker.

    make test_py TESTS=mqtt_new_box
"""

import os
import sys
import threading
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import rtnl  # noqa: E402
from sim.box import Box  # noqa: E402
from test_mqtt_commands import api, broker, set_setting, wait_until  # noqa: E402, F401

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")

MACS = [f"deadbeef07{n:02x}" for n in range(3)]


def test_new_boxes_while_mqtt_is_busy(broker):  # noqa: F811
    boxes = [Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT) for mac in MACS]
    # the MQTT thread reads all the time instead of waiting for the acknowledgement of each publish
    set_setting("mqtt.qosLevel", "0")
    assert wait_until(lambda: "teddyCloud/toniebox-max_vol_spk/status" in broker.published, 30), "no status of the server"
    broker.suback_delay = 0.02  # as a broker in the network: the wait for the answer is when it went wrong
    try:
        threads = [threading.Thread(target=b.rtnl, args=(rtnl.frame(rtnl.volume_changed(3, -20)),)) for b in boxes]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)

        def missing():
            return [mac for mac in MACS if not any(mac in s and s.endswith("/CmdStop/set") for s in broker.subscriptions)
                    or not any(mac in t and t.endswith("/VolumeLevel") for t in broker.published)]

        assert wait_until(lambda: not missing(), 15), missing()
        assert api("GET", "/api/getBoxes")[0] == 200
        # and the connection still works in both directions
        broker.published.clear()
        boxes[0].rtnl(rtnl.frame(rtnl.volume_changed(4, -18, sequence=2)))
        assert wait_until(lambda: any(MACS[0] in t and t.endswith("/VolumeLevel") for t in broker.published), 15)
    finally:
        for b in boxes:
            b.close()
