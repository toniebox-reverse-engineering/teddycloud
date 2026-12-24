"""
A setting of the server that is changed and not saved yet stays so when a new
box shows up. The box, its pinned certificate and its hardware are written to
the config right away, and that saved the server's settings too or marked them
as saved. A hard lock that was set and not saved yet then started to lock,
which it only does once it is saved.

    make test_py TESTS=config_changed_new_box
"""

import os
import sys
from pathlib import Path
from urllib.parse import urlparse

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sim.box import Box  # noqa: E402
from test_mqtt_commands import api, set_setting  # noqa: E402

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")
HTTPS_API_PORT = int(os.environ.get("TEDDYCLOUD_HTTPS_API_PORT", "0"))
MAC = "deadbeef0080"

pytestmark = pytest.mark.skipif(not SANDBOX or not HTTPS_API_PORT, reason="needs the sandbox from tests/py/with_server.sh")


def changed():
    return api("GET", "/api/settings/get/internal.config_changed")[1].strip()


def saved(text, file):
    return text in Path(SANDBOX, "config", file).read_text()


def test_new_box_leaves_unsaved_server_settings_unsaved():
    assert api("GET", "/api/triggerWriteConfig")[0] == 200
    assert changed() == "false"
    set_setting("toniebox.max_vol_hdp", "2")
    assert changed() == "true"

    # a user agent that tells the hardware, which is saved with the box
    box = Box(MAC, SANDBOX, BASE.hostname, HTTPS_API_PORT, user_agent="TB/1700000000 SP/1 HW/1200000")
    try:
        assert box.request("GET", "/v1/time")[0] == 200
    finally:
        box.close()

    assert saved(MAC, "config.overlay.ini"), "the new box was not written to the config of the boxes"
    assert not saved("toniebox.max_vol_hdp=2", "config.ini"), "a new box saved a setting of the server"
    assert changed() == "true", "a new box marked the settings of the server as saved"

    assert api("GET", "/api/triggerWriteConfig")[0] == 200
    assert changed() == "false"
    assert saved("toniebox.max_vol_hdp=2", "config.ini")
