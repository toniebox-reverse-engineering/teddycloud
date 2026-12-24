"""
ContentPicture after a playback: the picture of the box, from the box models of tonieboxes.custom.json and
tonieboxes.json, and the empty picture only while no known model is set (#186).

    make test_py TESTS=mqtt_box_picture
"""

import hashlib
import json
import os
import sys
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

MAC = "deadbeef0186"
CONFIG = Path(SANDBOX or ".") / "config"
PLAYBACK_STOPPED = 13
OFFICIAL = "http://127.0.0.1:1/official.png"
MODELS = {
    "tonieboxes.json": [
        {"id": "99-0001", "name": "Official", "img_src": OFFICIAL},
        {"id": "99-0002", "name": "Replaced", "img_src": "http://127.0.0.1:1/replaced.png"},
        {"id": "99-0003", "name": "No picture", "img_src": ""},
    ],
    "tonieboxes.custom.json": [{"id": "99-0002", "name": "Custom", "img_src": "/custom_img/box.png"}],
}


@pytest.fixture
def models():
    before = {name: (CONFIG / name).read_bytes() if (CONFIG / name).exists() else None for name in MODELS}
    for name, boxes in MODELS.items():
        (CONFIG / name).write_text(json.dumps(boxes))
    yield
    for name, content in before.items():
        if content is None:
            (CONFIG / name).unlink()
        else:
            (CONFIG / name).write_bytes(content)


def test_picture_of_the_box_while_nothing_plays(broker, models):  # noqa: F811
    host = api("GET", "/api/settings/get/core.host_url")[1].strip().rstrip("/")
    box = Box(MAC, SANDBOX, BASE.hostname, HTTPS_API_PORT)

    def pictures():
        return [p for topic, sent in list(broker.published.items()) if MAC in topic and topic.endswith("/ContentPicture") for p in sent]

    def stopped(model, expected):
        if model is not None:
            assert api("POST", f"/api/settings/set/boxModel?overlay={MAC}", model)[1].strip() == "OK"
        count = len(pictures())
        # the volume first: a log3 record has no line feed, see rtnl.CRLF
        box.rtnl(rtnl.frame(rtnl.volume_changed(3, -20)), rtnl.frame(rtnl.log3(1700000000, PLAYBACK_STOPPED)))
        assert wait_until(lambda: len(pictures()) > count, 30), "no picture was sent"
        assert pictures()[-1] == expected, model

    # each send waits for the acknowledgement else, the discovery of a new box takes long that way
    set_setting("mqtt.qosLevel", "0")
    assert wait_until(lambda: "teddyCloud/toniebox-max_vol_spk/status" in broker.published, 30), "no status of the server"
    try:
        stopped(None, f"{host}/img_empty.png")  # no model set
        stopped("99-0001", OFFICIAL)
        stopped("99-0002", f"{host}/custom_img/box.png")  # the custom list goes first
        stopped("99-0003", f"{host}/img_empty.png")
        stopped("99-9999", f"{host}/img_empty.png")  # unknown model
        # a cached picture is named by its cache URL, as the pictures of the tonies are
        set_setting("tonie_json.cache_images", "true")
        assert api("GET", "/api/tonieboxesJson")[0] == 200  # adds the pictures to the cache
        cached = hashlib.sha256(OFFICIAL.encode()).hexdigest().upper()
        stopped("99-0001", f"{host}/cache/{cached}.png")
    finally:
        set_setting("tonie_json.cache_images", "false")
        api("POST", f"/api/settings/set/boxModel?overlay={MAC}", "")
        box.close()
