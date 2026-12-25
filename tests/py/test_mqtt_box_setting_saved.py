"""
A box setting changed by a Home Assistant command, like the volume limit of a
box, is written to the config. It was only kept in memory and gone with the
next restart, as nothing saves the config after a command.

    make test_py TESTS=mqtt_box_setting_saved
"""

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim.box import Box  # noqa: E402
from test_mqtt_commands import Broker, api, publish_packet, set_setting, wait_until  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))
MAC = "deadbeef0070"

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")


def overlay():
    boxes = json.loads(api("GET", "/api/getBoxes")[1])["boxes"]
    return next(b["ID"] for b in boxes if MAC in b["commonName"].lower())


def setting(name):
    return api("GET", f"/api/settings/get/{name}?overlay={overlay()}")[1].strip()


def saved(text, file):
    return text in Path(SANDBOX, "config", file).read_text()


def command_topic(broker, entity):
    """The command topic as announced to Home Assistant"""
    for topic, payloads in list(broker.published.items()):
        if MAC in topic.lower() and topic.endswith(f"/{entity}/config"):
            return json.loads(payloads[-1])["cmd_t"]
    return None


@pytest.fixture
def box():
    # Known before MQTT connects: a box that shows up later subscribes to its
    # commands from its own thread while the MQTT thread uses the same client,
    # which does not go well every time.
    box = Box(MAC, SANDBOX, BASE.hostname, HTTPS_API_PORT)
    try:
        assert box.request("GET", "/v1/time")[0] == 200
    finally:
        box.close()


@pytest.fixture
def broker(box):
    broker = Broker()
    set_setting("mqtt.hostname", "127.0.0.1")
    set_setting("mqtt.port", str(broker.port))
    set_setting("mqtt.enabled", "true")
    try:
        assert broker.subscribed.wait(30), "teddyCloud did not connect to the test broker"
        # the box is announced once its commands are subscribed
        assert wait_until(lambda: command_topic(broker, "CmdSlapEnabled"), 30), "the box was not announced"
        yield broker
    finally:
        api("POST", "/api/settings/set/mqtt.enabled", "false")
        broker.close()


def test_box_setting_from_a_command_survives_loading_the_config_again(broker):
    # a known start that differs from what the commands set
    for name, value in (("toniebox.max_vol_spk", "3"), ("toniebox.slap_enabled", "true")):
        assert api("POST", f"/api/settings/set/{name}?overlay={overlay()}", value)[0] == 200
    assert api("GET", "/api/triggerWriteConfig")[0] == 200

    # a setting of the server that is changed but not saved, the commands must leave it so
    set_setting("toniebox.max_vol_hdp", "2")

    broker.write(publish_packet(command_topic(broker, "CmdVolLimitSpk"), "1"))
    broker.write(publish_packet(command_topic(broker, "CmdSlapEnabled"), "OFF"))
    assert wait_until(lambda: setting("toniebox.max_vol_spk") == "1", 10), "the volume limit command did not reach the box"
    assert wait_until(lambda: setting("toniebox.slap_enabled") == "false", 10), "the slap command did not reach the box"
    # the value is in memory a moment before it is in the file
    assert wait_until(lambda: saved("slap_enabled=false", "config.overlay.ini"), 10), "a slap setting set by a command was not saved"
    assert saved("max_vol_spk=1", "config.overlay.ini"), "a volume limit set by a command was not saved"
    assert not saved("toniebox.max_vol_hdp=2", "config.ini"), "a box command saved a setting of the server"

    # what a restart does to the settings: they are read from the config again
    assert api("GET", "/api/triggerReloadConfig")[0] == 200

    assert setting("toniebox.max_vol_spk") == "1", "a volume limit set by a command was not saved"
    assert setting("toniebox.slap_enabled") == "false", "a slap setting set by a command was not saved"
