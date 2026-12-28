"""
Each box has an Online sensor in Home Assistant. It is on while the box has a
connection open and goes off shortly after the last one is closed, without
waiting for the states that are sent once a minute.

    make test_py TESTS=mqtt_box_online
"""

import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim import rtnl  # noqa: E402
from sim.box import Box  # noqa: E402
from test_mqtt_commands import Broker, api, publish_packet, set_setting, wait_until  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))
MAC = "deadbeef0050"
REMOVED_MAC = "deadbeef0051"
OFFLINE_DELAY = 10  # MQTT_BOX_OFFLINE_DELAY_S

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")


@pytest.fixture
def box():
    b = Box(MAC, SANDBOX, BASE.hostname, HTTPS_API_PORT)
    yield b
    b.close()


@pytest.fixture
def removed_box():
    b = Box(REMOVED_MAC, SANDBOX, BASE.hostname, HTTPS_API_PORT)
    yield b
    b.close()


@pytest.fixture
def broker(removed_box, box):
    # The box is known before MQTT connects. One that shows up later subscribes
    # to its commands from its own thread while the MQTT thread uses the same
    # client, which does not go well every time.
    assert removed_box.request("GET", "/v1/time")[0] == 200  # first, so that its settings come before the other box's
    assert box.request("GET", "/v1/time")[0] == 200
    time.sleep(OFFLINE_DELAY + 2)  # until that request no longer counts as a connection
    broker = Broker()
    set_setting("mqtt.hostname", "127.0.0.1")
    set_setting("mqtt.port", str(broker.port))
    set_setting("mqtt.enabled", "true")
    try:
        assert broker.subscribed.wait(30), "teddyCloud did not connect to the test broker"
        yield broker
    finally:
        api("POST", "/api/settings/set/mqtt.enabled", "false")
        broker.close()


def published(broker, ending, mac=MAC):
    """What was published to the topic of this box that ends like this, oldest first"""
    return [payload
            for topic, payloads in list(broker.published.items())
            if mac in topic.lower() and topic.endswith(ending)
            for payload in payloads]


def overlay(box):
    boxes = json.loads(api("GET", "/api/getBoxes")[1])["boxes"]
    return next(b["ID"] for b in boxes if box.mac in b["commonName"].lower())


def test_box_online_follows_its_connection(broker, box, removed_box):
    # what was queued while MQTT was off is sent first, the state at connecting comes last
    assert wait_until(lambda: published(broker, "/Online")[-1:] == ["OFF"], 20), "a box without a connection is not offline"

    connection = box.rtnl(rtnl.frame(rtnl.tag_placed(1)), keep_open=True)
    try:
        assert wait_until(lambda: published(broker, "/Online")[-1] == "ON", 5), "a connected box stayed offline"
        since_online = len(published(broker, "/Online"))

        config = published(broker, "/Online/config")
        assert config, "the Online sensor was not announced to Home Assistant"
        config = json.loads(config[-1])
        assert config["dev_cla"] == "connectivity"
        assert config["stat_t"].endswith("/Online")

        # changing a server setting loads the settings of every box again
        for value in ["false", "true"] * 5:
            set_setting("core.allowNewBox", value)
            time.sleep(0.1)

        # a reconnect is shorter than the delay and must not show up as offline
        connection.close()
        time.sleep(3)
        connection = box.rtnl(rtnl.frame(rtnl.tag_placed(1, sequence=2)), keep_open=True)
        time.sleep(OFFLINE_DELAY)
        assert "OFF" not in published(broker, "/Online")[since_online:], "a connected box was reported as offline"
    finally:
        connection.close()

    closed = time.monotonic()
    assert wait_until(lambda: published(broker, "/Online")[-1] == "OFF", OFFLINE_DELAY + 10), "a box without a connection stayed online"
    assert time.monotonic() - closed > OFFLINE_DELAY - 2, "offline was reported before the delay"

    connection = box.rtnl(rtnl.frame(rtnl.tag_placed(1, sequence=3)), keep_open=True)
    try:
        assert wait_until(lambda: published(broker, "/Online")[-1] == "ON", 5), "a box that came back stayed offline"

        # removing a box moves the settings of the connected one to where the removed one's were
        assert published(broker, "/Online", REMOVED_MAC)[-1] == "OFF"
        since_removal = len(published(broker, "/Online"))
        assert api("POST", f"/api/settings/removeOverlay?overlay={overlay(removed_box)}")[0] == 200
        connection.close()  # a connection finds the moved settings with its next request only
        connection = box.rtnl(rtnl.frame(rtnl.tag_placed(1, sequence=4)), keep_open=True)
        time.sleep(OFFLINE_DELAY + 3)  # longer than the delay, which would hide a box that is no longer found
        assert published(broker, "/Online", REMOVED_MAC)[-1] == "OFF", "a removed box follows the state of another one"
        assert "OFF" not in published(broker, "/Online")[since_removal:], "the connected box went offline when another one was removed"
    finally:
        connection.close()


def test_box_online_is_sent_again_when_home_assistant_has_started(broker, box, removed_box):
    # Home Assistant does not keep the state over a restart and says "online" when it is back
    macs = (MAC, REMOVED_MAC)
    assert wait_until(lambda: all(len(published(broker, "/Online", mac)) >= 2 for mac in macs), 30), "no Online state after connecting"
    time.sleep(2)
    before = {mac: len(published(broker, "/Online", mac)) for mac in macs}

    broker.write(publish_packet("homeassistant/status", "online"))
    # right away, and once more when Home Assistant listens for the state of an entity it just got to know
    for mac in macs:
        assert wait_until(lambda: len(published(broker, "/Online", mac)) >= before[mac] + 1, 5), f"Online of {mac} was not sent again"
    for mac in macs:
        assert wait_until(lambda: len(published(broker, "/Online", mac)) >= before[mac] + 2, 12), f"Online of {mac} was not sent a second time"
        assert published(broker, "/Online", mac)[-1] == "OFF"

