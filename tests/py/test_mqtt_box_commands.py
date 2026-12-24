"""
Home Assistant commands for a box, like its volume limit, reach that box. They
still do after another box was removed, which moves the settings of the boxes
after it to other overlays.

    make test_py TESTS=mqtt_box_commands
"""

import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim.box import Box  # noqa: E402
from test_mqtt_commands import Broker, api, publish_packet, set_setting, wait_until  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))
REMOVED_MAC = "deadbeef0060"
MAC = "deadbeef0061"
SETTING = "toniebox.max_vol_spk"

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")


def overlay(mac):
    boxes = json.loads(api("GET", "/api/getBoxes")[1])["boxes"]
    return next(b["ID"] for b in boxes if mac in b["commonName"].lower())


def volume_limit(mac):
    return api("GET", f"/api/settings/get/{SETTING}?overlay={overlay(mac)}")[1].strip()


def command_topic(broker, mac):
    """The command topic as announced to Home Assistant"""
    for topic, payloads in list(broker.published.items()):
        if mac in topic.lower() and topic.endswith("/CmdVolLimitSpk/config"):
            return json.loads(payloads[-1])["cmd_t"]
    return None


@pytest.fixture
def boxes():
    # The removed box first, so that its settings come before the other box's.
    # Both are known before MQTT connects: a box that shows up later subscribes
    # to its commands from its own thread while the MQTT thread uses the same
    # client, which does not go well every time.
    for mac in (REMOVED_MAC, MAC):
        box = Box(mac, SANDBOX, BASE.hostname, HTTPS_API_PORT)
        try:
            assert box.request("GET", "/v1/time")[0] == 200
        finally:
            box.close()


@pytest.fixture
def broker(boxes):
    broker = Broker()
    set_setting("mqtt.hostname", "127.0.0.1")
    set_setting("mqtt.port", str(broker.port))
    set_setting("mqtt.enabled", "true")
    try:
        assert broker.subscribed.wait(30), "teddyCloud did not connect to the test broker"
        # the boxes are announced once their commands are subscribed
        assert wait_until(lambda: command_topic(broker, MAC) and command_topic(broker, REMOVED_MAC), 30), "the boxes were not announced"
        yield broker
    finally:
        api("POST", "/api/settings/set/mqtt.enabled", "false")
        broker.close()


def test_command_reaches_its_box_after_another_box_was_removed(broker):
    topic, removed_topic = command_topic(broker, MAC), command_topic(broker, REMOVED_MAC)

    broker.write(publish_packet(topic, "1"))
    assert wait_until(lambda: volume_limit(MAC) == "1", 10), "a command did not reach its box"

    assert api("POST", f"/api/settings/removeOverlay?overlay={overlay(REMOVED_MAC)}")[0] == 200

    broker.write(publish_packet(topic, "2"))
    assert wait_until(lambda: volume_limit(MAC) == "2", 10), "a command did not reach its box after another one was removed"

    broker.write(publish_packet(removed_topic, "3"))
    time.sleep(3)
    assert volume_limit(MAC) == "2", "a command for the removed box changed another box"
